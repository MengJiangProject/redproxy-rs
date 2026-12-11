//! The evaluator: walks the compiled tree of a [`Program`](super::Program).
//!
//! Evaluation is async so that host objects and functions may do I/O. It is
//! a recursive tree walk; every compound node is one boxed future and one
//! level of real stack while it is being polled, so nesting is capped by
//! [`EvalLimits::max_depth`] and total work by [`EvalLimits::max_steps`].
//! The counters live in a [`Cx`] passed down explicitly.
//!
//! Scopes are frames: a call frame holds the arguments of one function
//! call, a `let` frame the lazily evaluated, memoized value bindings of one
//! `let` evaluation. A closure keeps its defining frame alive. When a `let`
//! body has been evaluated, the memoized values of its frame are dropped, so
//! a value that contains a closure over the frame does not keep the frame
//! alive through the frame itself; closures that escape the `let` simply
//! re-evaluate bindings when called.

use std::cmp::Ordering as O;
use std::fmt::{self, Write};
use std::future::Future;
use std::mem;
use std::pin::Pin;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context as _, Result, anyhow, bail};
use regex::Regex;

use super::builtins::{self, Builtin};
use super::ir::{
    FnDef, LetDef, MatchArm, MatchInfo, MatchPat, Node, NodeKind, PatKind, Pattern, RecItem,
};
use super::types::{OPTION_ENUM_ID, OPTION_SOME_TAG, Type};
use super::value::{
    Closure, Function, HostFn, MAX_VALUE_DEPTH, MAX_VALUE_SIZE, NoValue, RecordVal, Seq, Value,
    VariantVal,
};
use crate::parser::{BinOp, UnOp};

/// Default maximum nesting of evaluation frames (compound expressions being
/// evaluated, function calls, binding evaluations) within one evaluation.
///
/// The evaluator is a recursive tree walker, so every frame consumes real
/// stack; the limit keeps a debug build well within the 2 MiB stack of a
/// tokio worker thread. Exceeding it yields a "recursion limit exceeded"
/// error. See `tests::depth_limit_is_stack_safe_on_2mib_thread`.
pub const MAX_EVAL_DEPTH: usize = 256;

/// Default maximum number of evaluation steps (compound expressions
/// evaluated, function calls, element comparisons) within one evaluation.
///
/// The depth limit alone does not bound the total work: a program such as
/// `let f(n) = if n == 0 then 0 else f(n-1) + f(n-1) in f(54)` stays shallow
/// but makes 2^54 calls. Exceeding the budget yields an "evaluation step
/// budget exceeded" error. Realistic rule filters take a few dozen steps
/// (see `tests::step_budget_has_headroom_for_realistic_filters`).
pub const DEFAULT_EVAL_STEP_BUDGET: u64 = 250_000;

/// Longest string a program may build (template, `strcat`, `join`,
/// `replace*`); longer results are an error. Bounds memory use of programs
/// that double a string repeatedly.
pub const MAX_STRING_LEN: usize = 16 << 20;

/// Resource limits for one evaluation; see [`Program::eval_with_limits`](super::Program::eval_with_limits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalLimits {
    /// Maximum nesting of evaluation frames.
    pub max_depth: usize,
    /// Maximum total number of evaluation steps.
    pub max_steps: u64,
}

impl Default for EvalLimits {
    fn default() -> Self {
        Self {
            max_depth: MAX_EVAL_DEPTH,
            max_steps: DEFAULT_EVAL_STEP_BUDGET,
        }
    }
}

/// The compiled program, shared by the [`Program`](super::Program) and the
/// closures it creates.
pub(crate) struct Code {
    pub fns: Vec<FnDef>,
    pub lets: Vec<LetDef>,
    pub root: Node,
    pub host_fns: Vec<Arc<HostFn>>,
    pub regex_cache: RegexCache,
    /// The type of the program's result; the values it returns are
    /// conformed to it.
    pub output_type: Type,
}

/// Per-evaluation state.
pub(crate) struct Cx<'g> {
    limits: EvalLimits,
    depth: usize,
    steps: u64,
    globals: &'g [Value],
}

impl<'g> Cx<'g> {
    pub fn new(limits: EvalLimits, globals: &'g [Value]) -> Self {
        Cx {
            limits,
            depth: 0,
            steps: 0,
            globals,
        }
    }

    /// Steps taken so far.
    #[cfg(test)]
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// Counts one evaluation step without entering a frame.
    pub fn step(&mut self) -> Result<()> {
        if self.steps >= self.limits.max_steps {
            bail!(
                "evaluation step budget exceeded: {} steps",
                self.limits.max_steps
            );
        }
        self.steps += 1;
        Ok(())
    }

    /// Charges `n` steps at once, for work proportional to the size of a
    /// value.
    pub fn charge(&mut self, n: u64) -> Result<()> {
        if self.steps.saturating_add(n) > self.limits.max_steps {
            bail!(
                "evaluation step budget exceeded: {} steps",
                self.limits.max_steps
            );
        }
        self.steps += n;
        Ok(())
    }

    /// Enters one evaluation frame; pair with [`Cx::leave`].
    pub fn enter(&mut self) -> Result<()> {
        self.step()?;
        if self.depth >= self.limits.max_depth {
            bail!(
                "recursion limit exceeded: evaluation depth reached {}",
                self.limits.max_depth
            );
        }
        self.depth += 1;
        Ok(())
    }

    pub fn leave(&mut self) {
        self.depth -= 1;
    }
}

/// A scope instance; see the module documentation.
pub(crate) struct Frame {
    parent: Option<Arc<Frame>>,
    kind: FrameKind,
    depth: u32,
}

enum FrameKind {
    Call(Vec<Value>),
    /// The variables bound by the pattern of a `match` arm.
    Arm(Vec<Value>),
    Let {
        let_id: usize,
        slots: Vec<Mutex<SlotState>>,
        closed: AtomicBool,
    },
}

enum SlotState {
    Pending,
    Busy,
    Done(Value),
}

fn lock(m: &Mutex<SlotState>) -> MutexGuard<'_, SlotState> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Frame {
    /// Nesting depth of this frame: frames it keeps alive plus the data in
    /// its arguments; see [`MAX_VALUE_DEPTH`].
    pub fn depth(&self) -> u32 {
        self.depth
    }

    fn new(parent: Option<Arc<Frame>>, kind: FrameKind, data_depth: u32) -> Result<Arc<Frame>> {
        let depth = 1 + parent.as_ref().map_or(0, |p| p.depth).max(data_depth);
        if depth > MAX_VALUE_DEPTH {
            bail!("value nested too deeply (limit {MAX_VALUE_DEPTH})");
        }
        Ok(Arc::new(Frame {
            parent,
            kind,
            depth,
        }))
    }

    /// Drops the memoized bindings of a `let` frame whose body is done.
    fn close(&self) {
        if let FrameKind::Let { slots, closed, .. } = &self.kind {
            closed.store(true, Ordering::Relaxed);
            for s in slots {
                let old = mem::replace(&mut *lock(s), SlotState::Pending);
                drop(old);
            }
        }
    }
}

/// Closes a `let` frame when its body is done, also on error.
struct CloseOnDrop(Arc<Frame>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

type Env = Option<Arc<Frame>>;
type BoxFut<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

fn frame_at(env: &Env, up: u32) -> Result<&Arc<Frame>> {
    let mut f = env.as_ref();
    for _ in 0..up {
        f = f.and_then(|f| f.parent.as_ref());
    }
    f.ok_or_else(|| anyhow!("internal error: scope not found"))
}

/// Evaluates the program's root expression.
pub(crate) async fn eval_root(code: &Arc<Code>, cx: &mut Cx<'_>) -> Result<Value> {
    value(code, &code.root, &None, cx).await
}

/// Evaluates `node`. Leaves are evaluated in place; a compound node is one
/// evaluation frame (see [`Cx::enter`]) running in its own boxed future.
/// Each kind of node has its own small async function so that a frame uses
/// little stack while it is polled, even in unoptimized builds.
async fn value(code: &Arc<Code>, node: &Node, env: &Env, cx: &mut Cx<'_>) -> Result<Value> {
    if let Some(r) = leaf(code, node, env, cx) {
        return r;
    }
    cx.enter()?;
    let r = dispatch(code, node, env, cx).await;
    cx.leave();
    r
}

/// Evaluates `node` and replaces a host object by its value.
async fn scalar(code: &Arc<Code>, node: &Node, env: &Env, cx: &mut Cx<'_>) -> Result<Value> {
    force(value(code, node, env, cx).await?).await
}

/// Replaces a host object by its value (see `HostObject::value`).
pub(crate) async fn force(v: Value) -> Result<Value> {
    match v {
        Value::Object(o) => o.value().await,
        v => Ok(v),
    }
}

/// Like [`force`], but keeps an object without a value
/// ([`NoValue`]): such objects are compared by identity.
pub(crate) async fn force_valued(v: Value) -> Result<Value> {
    match v {
        Value::Object(o) => match o.value().await {
            Err(e) if e.is::<NoValue>() => Ok(Value::Object(o)),
            r => r,
        },
        v => Ok(v),
    }
}

/// Replaces host objects in `v`, also inside arrays and tuples, by their
/// value; used for the result of an evaluation.
pub(crate) fn force_deep(v: Value) -> BoxFut<'static, Value> {
    Box::pin(async move {
        match v {
            Value::Object(o) => o.value().await,
            // only subtrees with objects are rebuilt, so shared parts
            // without objects are not expanded
            Value::Array(ref items) | Value::Tuple(ref items) if v.has_objects() => {
                let is_array = matches!(v, Value::Array(_));
                let mut out = Vec::with_capacity(items.len());
                for x in items.iter() {
                    out.push(force_deep(x.clone()).await?);
                }
                Ok(if is_array {
                    Value::array(out)
                } else {
                    Value::tuple(out)
                })
            }
            Value::Record(ref r) if v.has_objects() => {
                let mut out = Vec::with_capacity(r.len());
                for (k, x) in r.fields() {
                    out.push((k.clone(), force_deep(x.clone()).await?));
                }
                Ok(Value::Record(RecordVal::new(out)))
            }
            Value::Variant(ref var) if v.has_objects() => {
                let payload = match var.payload() {
                    Some(p) => Some(force_deep(p.clone()).await?),
                    None => None,
                };
                Ok(var.with_payload(payload))
            }
            v => Ok(v),
        }
    })
}

/// Makes `v` fit the declared type `ty`.
///
/// Wherever `ty` is not an object type, host objects in `v` are replaced by
/// their values, also inside arrays, tuples, records and variants. Static
/// types do not track where such objects may remain (an `if` or array
/// joining an address object with a string is typed `string`), so values
/// are conformed where they leave the program: the result of an evaluation,
/// host function arguments and enum payloads. `any` positions are forced
/// too unless `keep_any`.
///
/// Where `ty` has optional record fields, records are normalized: an
/// omitted optional field becomes `None`, a bare value in an optional field
/// (or anywhere `Option<T>` is expected) is wrapped in `Some`, and an
/// option stays as it is. The walk descends into options, arrays, tuples
/// and records.
///
/// Filling in `None`s and wrapping in `Some` makes values bigger: each node
/// added is a step, and the result may not exceed [`MAX_VALUE_SIZE`], which
/// is checked as the nodes are added, before they are built in the
/// millions.
pub(crate) async fn conform(v: Value, ty: &Type, keep_any: bool, cx: &mut Cx<'_>) -> Result<Value> {
    let mut grow = Growth {
        base: v.size(),
        added: 0,
    };
    let out = conform_in(v, ty, keep_any, cx, &mut grow).await?;
    check_value_limits(out.depth(), out.size())?;
    Ok(out)
}

/// Nodes `conform` has added to a value of size `base` so far.
struct Growth {
    base: u64,
    added: u64,
}

impl Growth {
    /// Accounts for `n` new nodes, failing as soon as the value would be
    /// too large.
    fn add(&mut self, n: u64, cx: &mut Cx<'_>) -> Result<()> {
        cx.step()?;
        self.added = self.added.saturating_add(n);
        if self.base.saturating_add(self.added) > MAX_VALUE_SIZE {
            bail!("value too large (limit {MAX_VALUE_SIZE})");
        }
        Ok(())
    }
}

fn conform_in<'a>(
    v: Value,
    ty: &'a Type,
    keep_any: bool,
    cx: &'a mut Cx<'_>,
    grow: &'a mut Growth,
) -> BoxFut<'a, Value> {
    Box::pin(async move {
        // `ty.needs_conform()` without the objects `ty` may mention (a
        // value without host objects has nothing to force), and also for a
        // bare value where an option is declared
        if !(v.has_objects() || ty.has_option()) {
            return Ok(v);
        }
        match ty {
            Type::Object(_) => Ok(v),
            Type::Any if keep_any => Ok(v),
            Type::Option(t) => conform_option(v, t, keep_any, cx, grow).await,
            Type::Array(t) if t.needs_conform() || t.has_option() => match force(v).await? {
                Value::Array(items) => {
                    let mut out = Vec::with_capacity(items.len());
                    for x in items.iter() {
                        out.push(conform_in(x.clone(), t, keep_any, cx, grow).await?);
                    }
                    Ok(Value::array(out))
                }
                v => Ok(v),
            },
            Type::Tuple(ts) if ts.iter().any(|t| t.needs_conform() || t.has_option()) => {
                match force(v).await? {
                    Value::Tuple(items) if items.len() == ts.len() => {
                        let mut out = Vec::with_capacity(items.len());
                        for (x, t) in items.iter().zip(ts) {
                            out.push(conform_in(x.clone(), t, keep_any, cx, grow).await?);
                        }
                        Ok(Value::tuple(out))
                    }
                    v => Ok(v),
                }
            }
            Type::Record(def) => match force(v).await? {
                Value::Record(r) => conform_record(&r, def, keep_any, cx, grow).await,
                v => Ok(v),
            },
            Type::Enum(def) => match force(v).await? {
                Value::Variant(var) if var.enum_id() == def.id && var.payload().is_some() => {
                    let payload = var.payload().cloned().unwrap_or_else(Value::option_none);
                    let declared = def
                        .variants
                        .get(var.tag() as usize)
                        .and_then(|d| d.payload.as_ref());
                    let payload = match declared {
                        Some(t) => conform_in(payload, t, keep_any, cx, grow).await?,
                        None => force_deep(payload).await?,
                    };
                    Ok(var.with_payload(Some(payload)))
                }
                v => Ok(v),
            },
            _ => force_deep(v).await,
        }
    })
}

/// `conform` to `Option<t>`.
async fn conform_option(
    v: Value,
    t: &Type,
    keep_any: bool,
    cx: &mut Cx<'_>,
    grow: &mut Growth,
) -> Result<Value> {
    if matches!((&v, t), (Value::Object(_), Type::Object(_))) {
        grow.add(2, cx)?;
        return Ok(Value::option_some(v));
    }
    let v = force(v).await?;
    match &v {
        Value::Variant(var) if var.enum_id() == OPTION_ENUM_ID => match var.payload() {
            Some(p) if p.has_objects() || t.needs_conform() => {
                let p = conform_in(p.clone(), t, keep_any, cx, grow).await?;
                Ok(var.with_payload(Some(p)))
            }
            _ => Ok(v),
        },
        _ => {
            let inner = conform_in(v, t, keep_any, cx, grow).await?;
            grow.add(2, cx)?;
            Ok(Value::option_some(inner))
        }
    }
}

/// `conform` to the record type `def`.
async fn conform_record(
    r: &RecordVal,
    def: &super::types::RecordDef,
    keep_any: bool,
    cx: &mut Cx<'_>,
    grow: &mut Growth,
) -> Result<Value> {
    let mut out = Vec::with_capacity(r.len().max(def.fields.len()));
    for (k, x) in r.fields() {
        match def.fields.get(k) {
            Some(f) => out.push((
                k.clone(),
                conform_in(x.clone(), &f.ty, keep_any, cx, grow).await?,
            )),
            None => out.push((k.clone(), force_deep(x.clone()).await?)),
        }
    }
    for (k, f) in &def.fields {
        if f.optional && r.get(k).is_none() {
            grow.add(2, cx)?;
            out.push((k.clone(), Value::option_none()));
        }
    }
    Ok(Value::Record(RecordVal::new(out)))
}

/// Whether `v` has type `t` (shallowly for functions and objects).
pub(crate) fn has_type(v: &Value, t: &Type) -> bool {
    match (t, v) {
        (Type::Any | Type::Never, _) => true,
        (Type::String, Value::String(_))
        | (Type::Integer, Value::Integer(_))
        | (Type::Boolean, Value::Boolean(_))
        | (Type::Function(_), Value::Function(_)) => true,
        (Type::Object(o), Value::Object(x)) => x.type_name().is_none_or(|n| n == o.name()),
        (Type::Array(t), Value::Array(items)) => items.iter().all(|x| has_type(x, t)),
        (Type::Tuple(ts), Value::Tuple(items)) => {
            ts.len() == items.len() && items.iter().zip(ts).all(|(x, t)| has_type(x, t))
        }
        (Type::Option(t), Value::Variant(var)) if var.enum_id() == OPTION_ENUM_ID => {
            var.payload().is_none_or(|p| has_type(p, t))
        }
        (Type::Enum(def), Value::Variant(var)) if var.enum_id() == def.id => {
            match (
                var.payload(),
                def.variants
                    .get(var.tag() as usize)
                    .map(|d| d.payload.as_ref()),
            ) {
                (None, Some(None)) => true,
                (Some(p), Some(Some(t))) => has_type(p, t),
                _ => false,
            }
        }
        (Type::Record(def), Value::Record(r)) => {
            let known = r.fields().iter().all(|(k, x)| match def.fields.get(k) {
                Some(f) => has_type(x, &f.ty),
                None => def.allow_unknown,
            });
            known
                && def
                    .fields
                    .iter()
                    .all(|(k, f)| f.optional || r.get(k).is_some())
        }
        _ => false,
    }
}

/// Leaves that need no evaluation frame.
fn leaf(code: &Arc<Code>, node: &Node, env: &Env, cx: &Cx<'_>) -> Option<Result<Value>> {
    Some(match &node.kind {
        NodeKind::Const(v) => Ok(v.clone()),
        NodeKind::Arg { up, idx } => frame_at(env, *up).and_then(|f| match &f.kind {
            FrameKind::Call(args) => args
                .get(*idx as usize)
                .cloned()
                .ok_or_else(|| anyhow!("internal error: argument not found")),
            FrameKind::Arm(_) | FrameKind::Let { .. } => bail!("internal error: not a call frame"),
        }),
        NodeKind::Bind { up, idx } => frame_at(env, *up).and_then(|f| match &f.kind {
            FrameKind::Arm(vars) => vars
                .get(*idx as usize)
                .cloned()
                .ok_or_else(|| anyhow!("internal error: pattern variable not found")),
            _ => bail!("internal error: not a match frame"),
        }),
        NodeKind::LocalFn { up, fn_id } => frame_at(env, *up).map(|f| {
            Value::Function(Function::Closure(Arc::new(Closure {
                code: code.clone(),
                fn_id: *fn_id,
                env: Some(f.clone()),
            })))
        }),
        NodeKind::Global(i) => cx
            .globals
            .get(*i as usize)
            .cloned()
            .ok_or_else(|| anyhow!("global #{i} not provided")),
        NodeKind::Builtin(b) => Ok(Value::Function(Function::Builtin(*b))),
        NodeKind::HostFn(i) => Ok(Value::Function(Function::Host(
            code.host_fns[*i as usize].clone(),
        ))),
        _ => return None,
    })
}

fn dispatch<'a>(
    code: &'a Arc<Code>,
    node: &'a Node,
    env: &'a Env,
    cx: &'a mut Cx<'_>,
) -> BoxFut<'a, Value> {
    match &node.kind {
        NodeKind::Const(_)
        | NodeKind::Arg { .. }
        | NodeKind::Bind { .. }
        | NodeKind::LocalFn { .. }
        | NodeKind::Global(_)
        | NodeKind::Builtin(_)
        | NodeKind::HostFn(_) => {
            let r = leaf(code, node, env, cx)
                .unwrap_or_else(|| Err(anyhow!("internal error: not a leaf")));
            Box::pin(async move { r })
        }
        NodeKind::Slot { up, idx } => Box::pin(slot(code, *up, *idx, env, cx)),
        NodeKind::Array(items) => Box::pin(array(code, items, false, env, cx)),
        NodeKind::Tuple(items) => Box::pin(array(code, items, true, env, cx)),
        NodeKind::Template(parts) => Box::pin(template(code, parts, env, cx)),
        NodeKind::Text(a) => Box::pin(text(code, a, env, cx)),
        NodeKind::Unary(op, a) => Box::pin(unary(code, *op, a, env, cx)),
        NodeKind::Binary(op, a, b) => Box::pin(binary(code, *op, a, b, env, cx)),
        NodeKind::Like {
            negate,
            subject,
            pattern,
        } => Box::pin(like(code, *negate, subject, pattern, env, cx)),
        NodeKind::Chain(op, items) => Box::pin(chain(code, *op, items, env, cx)),
        NodeKind::Index(a, i) => Box::pin(index_op(code, a, i, env, cx)),
        NodeKind::Field(a, name) => Box::pin(field(code, a, name, env, cx)),
        NodeKind::TupleGet(a, i) => Box::pin(tuple_get(code, a, *i, env, cx)),
        NodeKind::Call(f, args) => Box::pin(call(code, f, args, env, cx)),
        NodeKind::CallLocal { up, fn_id, args } => {
            Box::pin(call_local(code, *up, *fn_id, args, env, cx))
        }
        NodeKind::CallBuiltin {
            builtin,
            args,
            regex,
        } => Box::pin(call_builtin(code, *builtin, args, regex.as_ref(), env, cx)),
        NodeKind::CallHost { idx, args } => Box::pin(call_host_node(code, *idx, args, env, cx)),
        NodeKind::If(c, a, b) => Box::pin(if_op(code, c, a, b, env, cx)),
        NodeKind::Let { let_id, body } => Box::pin(let_op(code, *let_id, body, env, cx)),
        NodeKind::Record(items) => Box::pin(record(code, items, env, cx)),
        NodeKind::Variant {
            enum_def,
            tag,
            payload,
        } => Box::pin(variant(code, enum_def, *tag, payload.as_deref(), env, cx)),
        NodeKind::Match {
            scrutinee,
            arms,
            info,
        } => Box::pin(match_op(code, scrutinee, arms, info, env, cx)),
        NodeKind::OptionNone => Box::pin(async { Ok(Value::option_none()) }),
        NodeKind::OptionSome(a) => Box::pin(option_some(code, a, env, cx)),
    }
}

/// Checks the limits for the depth and size of a built value.
fn check_value_limits(depth: u32, size: u64) -> Result<()> {
    if depth > MAX_VALUE_DEPTH {
        bail!("value nested too deeply (limit {MAX_VALUE_DEPTH})");
    }
    if size > MAX_VALUE_SIZE {
        bail!("value too large (limit {MAX_VALUE_SIZE})");
    }
    Ok(())
}

async fn record(code: &Arc<Code>, items: &[RecItem], env: &Env, cx: &mut Cx<'_>) -> Result<Value> {
    let mut fields: Vec<(Arc<str>, Value)> = Vec::with_capacity(items.len());
    for item in items {
        match item {
            RecItem::Field(k, n) => fields.push((k.clone(), value(code, n, env, cx).await?)),
            RecItem::Spread(n) => match value(code, n, env, cx).await? {
                Value::Record(r) => {
                    // a spread copies fields: charge for them
                    cx.charge(r.len() as u64)?;
                    fields.extend(r.fields().iter().cloned());
                }
                v => bail!("cannot spread {} into a record", v.kind()),
            },
        }
    }
    let r = RecordVal::new(fields);
    check_value_limits(r.depth(), r.size())?;
    Ok(Value::Record(r))
}

async fn variant(
    code: &Arc<Code>,
    def: &Arc<super::types::EnumDef>,
    tag: u16,
    payload: Option<&Node>,
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let Some(vd) = def.variants.get(tag as usize) else {
        bail!("internal error: variant not found");
    };
    let payload = match (payload, &vd.payload) {
        (Some(n), Some(t)) => {
            let v = value(code, n, env, cx).await?;
            let v = conform(v, t, false, cx).await?;
            if !has_type(&v, t) {
                bail!(
                    "argument of {}::{}: expected {t}, got {}",
                    def.name,
                    vd.name,
                    v.kind()
                );
            }
            Some(v)
        }
        (None, None) => None,
        _ => bail!("internal error: variant payload mismatch"),
    };
    let v = VariantVal::new(def.id, def.name.clone(), tag, vd.name.clone(), payload);
    check_value_limits(v.depth(), v.size())?;
    Ok(Value::Variant(v))
}

/// `match`: the first arm whose pattern matches and whose guard holds is
/// evaluated. Each arm tried is a step.
async fn match_op(
    code: &Arc<Code>,
    scrutinee: &Node,
    arms: &[MatchArm],
    info: &MatchInfo,
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let mut v = value(code, scrutinee, env, cx).await?;
    if let Some(t) = info.guard_ty.get() {
        // the scrutinee was `any`: the patterns need a value of this type
        v = force(v).await?;
        if !has_type(&v, t) {
            bail!(
                "match scrutinee is {}, but its patterns need a value of type {t}",
                short(&v)
            );
        }
    }
    // With a top-level wildcard or binding arm, a value of another kind
    // than a pattern expects falls through to the next arm.
    let lenient = arms
        .iter()
        .any(|a| matches!(a.pat.kind, PatKind::Wild | PatKind::Bind(_)));
    // one buffer for the bindings of all arms tried
    let mut vars: Vec<Option<Value>> = Vec::new();
    for arm in arms {
        cx.step()?;
        vars.clear();
        vars.resize(arm.nbinds, None);
        if !pat_match(&v, &arm.pat, &mut vars, lenient).await? {
            continue;
        }
        let arm_env = if arm.nbinds == 0 {
            env.clone()
        } else {
            let vars: Vec<Value> = vars
                .drain(..)
                .map(|x| x.ok_or_else(|| anyhow!("internal error: pattern variable not bound")))
                .collect::<Result<_>>()?;
            let depth = vars.iter().map(Value::depth).max().unwrap_or(0);
            Some(Frame::new(env.clone(), FrameKind::Arm(vars), depth)?)
        };
        if let Some(g) = &arm.guard
            && !scalar(code, g, &arm_env, cx).await?.as_bool()?
        {
            continue;
        }
        return value(code, &arm.body, &arm_env, cx).await;
    }
    bail!("no arm matched for {}", short(&v))
}

/// A value for an error message, cut off after a while.
fn short(v: &Value) -> String {
    const MAX: usize = 120;
    let s = v.to_string();
    if s.chars().count() <= MAX {
        return s;
    }
    let cut: String = s.chars().take(MAX).collect();
    format!("{cut}...")
}

/// Matches `v` against `p`, storing what the pattern binds in `vars`. A
/// value of another kind than the pattern expects (possible only where the
/// static type was `any`) is an error, not a mismatch.
fn pat_match<'a>(
    v: &'a Value,
    p: &'a MatchPat,
    vars: &'a mut [Option<Value>],
    lenient: bool,
) -> BoxFut<'a, bool> {
    Box::pin(async move {
        match &p.kind {
            PatKind::Wild => return Ok(true),
            PatKind::Bind(i) => {
                let slot = vars
                    .get_mut(*i as usize)
                    .ok_or_else(|| anyhow!("internal error: pattern variable not found"))?;
                *slot = Some(v.clone());
                return Ok(true);
            }
            _ => {}
        }
        let fv = force(v.clone()).await?;
        let mismatch = |want: &str| {
            if lenient {
                Ok(false)
            } else {
                Err(anyhow!("cannot match {} against {want}", short(&fv)))
            }
        };
        match (&p.kind, &fv) {
            (PatKind::Int(i), Value::Integer(x)) => Ok(i == x),
            (PatKind::Bool(b), Value::Boolean(x)) => Ok(b == x),
            (PatKind::Str(s), Value::String(x)) => Ok(**s == **x),
            (PatKind::None, Value::Variant(var)) if var.is_option() => {
                Ok(var.tag() != OPTION_SOME_TAG)
            }
            (PatKind::Some(sub), Value::Variant(var)) if var.is_option() => {
                match (var.tag() == OPTION_SOME_TAG, var.payload()) {
                    (true, Some(payload)) => pat_match(payload, sub, vars, false).await,
                    _ => Ok(false),
                }
            }
            (
                PatKind::Variant {
                    enum_def,
                    tag,
                    payload,
                },
                Value::Variant(var),
            ) if var.enum_id() == enum_def.id => {
                if var.tag() != *tag {
                    return Ok(false);
                }
                match (payload, var.payload()) {
                    (Some(sub), Some(x)) => pat_match(x, sub, vars, false).await,
                    _ => Ok(true),
                }
            }
            (PatKind::Tuple(ps), Value::Tuple(items)) if ps.len() == items.len() => {
                for (sub, x) in ps.iter().zip(items.iter()) {
                    if !pat_match(x, sub, vars, false).await? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            (PatKind::Record { fields, .. }, Value::Record(r)) => {
                for (k, sub) in fields {
                    let Some(x) = r.get(k) else {
                        bail!("record has no field `{k}`");
                    };
                    if !pat_match(x, sub, vars, false).await? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            (PatKind::Int(_), _) => mismatch("an integer pattern"),
            (PatKind::Bool(_), _) => mismatch("a boolean pattern"),
            (PatKind::Str(_), _) => mismatch("a string pattern"),
            (PatKind::None | PatKind::Some(_), _) => mismatch("an option pattern"),
            (PatKind::Variant { enum_def, .. }, _) => {
                mismatch(&format!("a pattern of enum {}", enum_def.name))
            }
            (PatKind::Tuple(ps), _) => mismatch(&format!("a tuple pattern of {}", ps.len())),
            (PatKind::Record { .. }, _) => mismatch("a record pattern"),
            (PatKind::Wild | PatKind::Bind(_), _) => Ok(true),
        }
    })
}

async fn option_some(code: &Arc<Code>, a: &Node, env: &Env, cx: &mut Cx<'_>) -> Result<Value> {
    let v = value(code, a, env, cx).await?;
    let r = Value::option_some(v);
    check_value_limits(r.depth(), r.size())?;
    Ok(r)
}

async fn slot(code: &Arc<Code>, up: u32, idx: u32, env: &Env, cx: &mut Cx<'_>) -> Result<Value> {
    let frame = frame_at(env, up)?.clone();
    read_slot(code, &frame, idx as usize, cx).await
}

async fn array(
    code: &Arc<Code>,
    items: &[Node],
    tuple: bool,
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let s = seq(code, items, env, cx).await?;
    Ok(if tuple {
        Value::Tuple(s)
    } else {
        Value::Array(s)
    })
}

async fn template(code: &Arc<Code>, parts: &[Node], env: &Env, cx: &mut Cx<'_>) -> Result<Value> {
    let mut out = String::new();
    for p in parts {
        let v = value(code, p, env, cx).await?;
        push_str(&mut out, v.as_str()?)?;
    }
    Ok(out.into())
}

/// Converts an interpolated value to text (see `NodeKind::Text`). The
/// type checker rejects everything but strings, integers, booleans and
/// objects with such a value unless the operand is `any`.
async fn text(code: &Arc<Code>, a: &Node, env: &Env, cx: &mut Cx<'_>) -> Result<Value> {
    let mut v = value(code, a, env, cx).await?;
    // An object's value may be an object again; give up after a few.
    for _ in 0..8 {
        let hint = match v {
            Value::String(_) => return Ok(v),
            Value::Integer(i) => return Ok(i.to_string().into()),
            Value::Boolean(b) => return Ok(b.to_string().into()),
            Value::Object(o) => {
                v = o.value().await.map_err(|e| {
                    if e.is::<NoValue>() {
                        anyhow!(
                            "cannot interpolate object into a template: the object has no value"
                        )
                    } else {
                        e
                    }
                })?;
                continue;
            }
            Value::Array(_) => "use join(...) or to_string(...)",
            Value::Tuple(_) | Value::Record(_) | Value::Variant(_) => "use to_string(...)",
            Value::Function(_) => "call the function",
        };
        bail!("cannot interpolate {} into a template; {hint}", v.kind());
    }
    bail!("cannot interpolate object into a template: its value is an object nested too deeply")
}

async fn unary(code: &Arc<Code>, op: UnOp, a: &Node, env: &Env, cx: &mut Cx<'_>) -> Result<Value> {
    let a = scalar(code, a, env, cx).await?;
    unary_op(op, &a)
}

async fn like(
    code: &Arc<Code>,
    negate: bool,
    subject: &Node,
    pattern: &Pattern,
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let s = scalar(code, subject, env, cx).await?;
    let s = s.as_str()?;
    let matched = match pattern {
        Pattern::Static(re) => re.is_match(s),
        Pattern::Dynamic(p) => {
            let p = scalar(code, p, env, cx).await?;
            code.regex_cache
                .get(p.as_str()?)
                .context("failed to compile regex")?
                .is_match(s)
        }
    };
    Ok((matched != negate).into())
}

async fn index_op(
    code: &Arc<Code>,
    a: &Node,
    i: &Node,
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let i = scalar(code, i, env, cx).await?;
    let i = i
        .as_i64()
        .map_err(|_| anyhow!("Index not a integer type"))?;
    let a = scalar(code, a, env, cx).await?;
    match &a {
        Value::Array(items) => index(items, i),
        _ => bail!("type mismatch, expected array, got {}", a.kind()),
    }
}

async fn field(
    code: &Arc<Code>,
    a: &Node,
    name: &str,
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    match value(code, a, env, cx).await? {
        Value::Object(o) => o.get(name).await,
        Value::Record(r) => match r.get(name) {
            Some(v) => Ok(v.clone()),
            None => bail!("record has no field `{name}`"),
        },
        v => bail!("cannot access field `{name}` of {}", v.kind()),
    }
}

async fn tuple_get(
    code: &Arc<Code>,
    a: &Node,
    i: i64,
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let t = scalar(code, a, env, cx).await?;
    match &t {
        Value::Tuple(items) => usize::try_from(i)
            .ok()
            .and_then(|i| items.get(i))
            .cloned()
            .ok_or_else(|| anyhow!("index out of bounds: {i}")),
        _ => bail!("Can not access type: {} - expected a Tuple", t.kind()),
    }
}

async fn call(
    code: &Arc<Code>,
    f: &Node,
    args: &[Node],
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let f = value(code, f, env, cx).await?;
    let args = values(code, args, env, cx).await?;
    call_value(&f, args, &code.regex_cache, cx).await
}

async fn call_local(
    code: &Arc<Code>,
    up: u32,
    fn_id: usize,
    args: &[Node],
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let frame = frame_at(env, up)?.clone();
    let args = values(code, args, env, cx).await?;
    call_closure(code, fn_id, Some(frame), args, cx).await
}

async fn call_builtin(
    code: &Arc<Code>,
    builtin: Builtin,
    args: &[Node],
    regex: Option<&Arc<Regex>>,
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let args = values(code, args, env, cx).await?;
    builtins::call(builtin, args, regex, &code.regex_cache, cx).await
}

async fn call_host_node(
    code: &Arc<Code>,
    idx: u32,
    args: &[Node],
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let args = values(code, args, env, cx).await?;
    call_host(&code.host_fns[idx as usize], args, cx).await
}

async fn if_op(
    code: &Arc<Code>,
    c: &Node,
    a: &Node,
    b: &Node,
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let c = scalar(code, c, env, cx).await?;
    if c.as_bool()? {
        value(code, a, env, cx).await
    } else {
        value(code, b, env, cx).await
    }
}

async fn let_op(
    code: &Arc<Code>,
    let_id: usize,
    body: &Node,
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let def = &code.lets[let_id];
    let slots = (0..def.values.len())
        .map(|_| Mutex::new(SlotState::Pending))
        .collect();
    let kind = FrameKind::Let {
        let_id,
        slots,
        closed: AtomicBool::new(false),
    };
    let frame = Frame::new(env.clone(), kind, 0)?;
    let guard = CloseOnDrop(frame.clone());
    let r = value(code, body, &Some(frame), cx).await;
    drop(guard);
    r
}

/// Lazily evaluates and memoizes value binding `idx` of a `let` frame.
async fn read_slot(
    code: &Arc<Code>,
    frame: &Arc<Frame>,
    idx: usize,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let FrameKind::Let {
        let_id,
        slots,
        closed,
    } = &frame.kind
    else {
        bail!("internal error: not a let frame");
    };
    let def = &code.lets[*let_id];
    let slot = slots
        .get(idx)
        .ok_or_else(|| anyhow!("internal error: binding not found"))?;
    {
        let mut st = lock(slot);
        match &*st {
            SlotState::Done(v) => return Ok(v.clone()),
            // Rejected at compile time; kept as a safety net.
            SlotState::Busy => bail!("cyclic binding: {}", def.names[idx]),
            SlotState::Pending => *st = SlotState::Busy,
        }
    }
    let env = Some(frame.clone());
    let r = value(code, &def.values[idx], &env, cx).await;
    let mut st = lock(slot);
    match &r {
        Ok(v) if !closed.load(Ordering::Relaxed) => *st = SlotState::Done(v.clone()),
        _ => *st = SlotState::Pending,
    }
    r
}

async fn values(
    code: &Arc<Code>,
    nodes: &[Node],
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(nodes.len());
    for n in nodes {
        out.push(value(code, n, env, cx).await?);
    }
    Ok(out)
}

async fn seq(code: &Arc<Code>, nodes: &[Node], env: &Env, cx: &mut Cx<'_>) -> Result<Seq> {
    new_seq(values(code, nodes, env, cx).await?)
}

/// Builds an array or tuple, enforcing [`MAX_VALUE_DEPTH`] and
/// [`MAX_VALUE_SIZE`].
pub(crate) fn new_seq(items: Vec<Value>) -> Result<Seq> {
    let s = Seq::new(items);
    if s.depth() > MAX_VALUE_DEPTH {
        bail!("value nested too deeply (limit {MAX_VALUE_DEPTH})");
    }
    if s.size() > MAX_VALUE_SIZE {
        bail!("value too large (limit {MAX_VALUE_SIZE})");
    }
    Ok(s)
}

/// Prints `v` like `to_string` does, enforcing [`MAX_STRING_LEN`] while
/// printing (shared parts of a value are printed every time they occur).
pub(crate) fn print(v: &Value) -> Result<String> {
    struct Bounded(String);
    impl fmt::Write for Bounded {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            if self.0.len() + s.len() > MAX_STRING_LEN {
                return Err(fmt::Error);
            }
            self.0.push_str(s);
            Ok(())
        }
    }
    let mut out = Bounded(String::new());
    if write!(out, "{v}").is_err() {
        bail!("string too long (limit {MAX_STRING_LEN} bytes)");
    }
    Ok(out.0)
}

/// Appends to a string built by the program, enforcing [`MAX_STRING_LEN`].
pub(crate) fn push_str(out: &mut String, s: &str) -> Result<()> {
    if out.len() + s.len() > MAX_STRING_LEN {
        bail!("string too long (limit {MAX_STRING_LEN} bytes)");
    }
    out.push_str(s);
    Ok(())
}

/// `a[i]` with Python-style negative indices.
fn index(items: &[Value], i: i64) -> Result<Value> {
    let len = items.len();
    let idx = if i >= 0 {
        usize::try_from(i).unwrap_or(usize::MAX)
    } else {
        if len == 0 {
            bail!("index out of bounds: array is empty, len is 0, index was {i}");
        }
        match i.checked_neg().and_then(|n| usize::try_from(n).ok()) {
            Some(off) if off <= len => len - off,
            Some(_) => {
                bail!("index out of bounds: negative index {i} is too large for array of len {len}")
            }
            None => bail!("index out of bounds: invalid negative index {i}"),
        }
    };
    items
        .get(idx)
        .cloned()
        .ok_or_else(|| anyhow!("index out of bounds: {i}"))
}

fn unary_op(op: UnOp, a: &Value) -> Result<Value> {
    Ok(match op {
        UnOp::Not => (!a.as_bool()?).into(),
        UnOp::BitNot => (!a.as_i64()?).into(),
        UnOp::Neg => {
            let a = a.as_i64()?;
            match a.checked_neg() {
                Some(v) => v.into(),
                None => bail!("integer overflow in Negative: -({a})"),
            }
        }
    })
}

fn shift_amount(name: &str, b: i64) -> Result<u32> {
    if !(0..64).contains(&b) {
        bail!("Shift amount for {name} must be between 0 and 63, got {b}");
    }
    Ok(b as u32)
}

fn check_divisor(b: i64) -> Result<()> {
    if b == 0 {
        bail!("division by zero");
    }
    Ok(())
}

/// Checked integer operators; `None` from the operation is an overflow.
fn int_op(op: BinOp, a: i64, b: i64) -> Result<i64> {
    let (name, r) = match op {
        BinOp::Plus => ("Plus", a.checked_add(b)),
        BinOp::Minus => ("Minus", a.checked_sub(b)),
        BinOp::Mul => ("Multiply", a.checked_mul(b)),
        BinOp::Div => {
            check_divisor(b)?;
            ("Divide", a.checked_div(b))
        }
        BinOp::Mod => {
            check_divisor(b)?;
            ("Mod", a.checked_rem(b))
        }
        BinOp::Shl => ("ShiftLeft", a.checked_shl(shift_amount("ShiftLeft", b)?)),
        BinOp::Shr => ("ShiftRight", a.checked_shr(shift_amount("ShiftRight", b)?)),
        BinOp::Shru => {
            let s = shift_amount("ShiftRightUnsigned", b)?;
            return Ok(((a as u64) >> s) as i64);
        }
        BinOp::BitAnd => return Ok(a & b),
        BinOp::BitOr => return Ok(a | b),
        BinOp::BitXor => return Ok(a ^ b),
        _ => bail!("internal error: {} is not an integer operator", op.symbol()),
    };
    r.ok_or_else(|| anyhow!("integer overflow in {name}: {a} {} {b}", op.symbol()))
}

async fn binary(
    code: &Arc<Code>,
    op: BinOp,
    a: &Node,
    b: &Node,
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    match op {
        BinOp::Eq | BinOp::Ne => {
            let a = value(code, a, env, cx).await?;
            let b = value(code, b, env, cx).await?;
            Ok((values_equal(&a, &b, cx).await? == (op == BinOp::Eq)).into())
        }
        BinOp::MemberOf => {
            let x = value(code, a, env, cx).await?;
            let arr = scalar(code, b, env, cx).await?;
            for item in arr.as_seq()?.iter() {
                if values_equal(item, &x, cx).await? {
                    return Ok(true.into());
                }
            }
            Ok(false.into())
        }
        BinOp::Gt | BinOp::Ge | BinOp::Lt | BinOp::Le => {
            let a = scalar(code, a, env, cx).await?;
            let b = scalar(code, b, env, cx).await?;
            compare(op, &a, &b)
        }
        _ => {
            let a = scalar(code, a, env, cx).await?.as_i64()?;
            let b = scalar(code, b, env, cx).await?.as_i64()?;
            Ok(int_op(op, a, b)?.into())
        }
    }
}

fn compare(op: BinOp, a: &Value, b: &Value) -> Result<Value> {
    let ord = match (a, b) {
        (Value::Integer(x), Value::Integer(y)) => x.cmp(y),
        (Value::String(x), Value::String(y)) => x.cmp(y),
        (Value::Boolean(x), Value::Boolean(y)) => x.cmp(y),
        _ => bail!(
            "Comparison not implemented for these types: {} and {}",
            a.kind(),
            b.kind()
        ),
    };
    Ok(match op {
        BinOp::Gt => ord == O::Greater,
        BinOp::Ge => ord != O::Less,
        BinOp::Lt => ord == O::Less,
        _ => ord != O::Greater,
    }
    .into())
}

async fn chain(
    code: &Arc<Code>,
    op: BinOp,
    items: &[Node],
    env: &Env,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    match op {
        BinOp::And | BinOp::Or => {
            let stop = op == BinOp::Or;
            for item in items {
                if scalar(code, item, env, cx).await?.as_bool()? == stop {
                    return Ok(stop.into());
                }
            }
            Ok((!stop).into())
        }
        BinOp::Xor => {
            let mut acc = false;
            for item in items {
                acc ^= scalar(code, item, env, cx).await?.as_bool()?;
            }
            Ok(acc.into())
        }
        _ => {
            let mut iter = items.iter();
            let Some(first) = iter.next() else {
                bail!("internal error: empty chain");
            };
            let mut acc = scalar(code, first, env, cx).await?.as_i64()?;
            for item in iter {
                let b = scalar(code, item, env, cx).await?.as_i64()?;
                acc = int_op(op, acc, b)?;
            }
            Ok(acc.into())
        }
    }
}

/// Calls a function value.
pub(crate) async fn call_value(
    f: &Value,
    args: Vec<Value>,
    cache: &RegexCache,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    match f {
        // Each call costs a step even when the body is a leaf, so that
        // higher-order builtins (`map`, `filter`, ...) calling a trivial
        // function many times stay within the budget.
        Value::Function(Function::Closure(c)) => {
            cx.step()?;
            call_closure(&c.code, c.fn_id, c.env.clone(), args, cx).await
        }
        Value::Function(Function::Builtin(b)) => {
            builtins::check_arity(*b, args.len())?;
            cx.enter()?;
            let r = builtins::call(*b, args, None, cache, cx).await;
            cx.leave();
            r
        }
        Value::Function(Function::Host(h)) => {
            cx.step()?;
            call_host(h, args, cx).await
        }
        v => bail!("{} is not a callable function", v.kind()),
    }
}

/// Calls a host function: checks the number and types of the arguments
/// against its declaration (a call through an `any` value is not checked
/// at compile time), replacing host objects by their values where the
/// declared parameter type is not an object type or `any`.
async fn call_host(h: &HostFn, args: Vec<Value>, cx: &mut Cx<'_>) -> Result<Value> {
    if args.len() != h.params.len() {
        bail!(
            "`{}` expects {} arguments, got {}",
            h.name,
            h.params.len(),
            args.len()
        );
    }
    let mut passed = Vec::with_capacity(args.len());
    for (i, (a, t)) in args.into_iter().zip(&h.params).enumerate() {
        let a = conform(a, t, true, cx).await?;
        if !has_type(&a, t) {
            bail!(
                "argument {} of `{}`: expected {t}, got {}",
                i + 1,
                h.name,
                a.kind()
            );
        }
        passed.push(a);
    }
    h.imp.call(passed).await
}

/// Calls user function `fn_id` defined in frame `env`.
pub(crate) fn call_closure<'a>(
    code: &'a Arc<Code>,
    fn_id: usize,
    env: Env,
    args: Vec<Value>,
    cx: &'a mut Cx<'_>,
) -> BoxFut<'a, Value> {
    Box::pin(async move {
        let def = &code.fns[fn_id];
        if args.len() != def.arity {
            bail!(
                "`{}` expects {} arguments, got {}",
                def.name,
                def.arity,
                args.len()
            );
        }
        let data_depth = args.iter().map(Value::depth).max().unwrap_or(0);
        let frame = Frame::new(env, FrameKind::Call(args), data_depth)?;
        // Not a frame of its own: every path that calls a function is
        // already inside one (the call node or the calling builtin), and a
        // compound body enters its own.
        value(code, &def.body, &Some(frame), cx).await
    })
}

/// Structural equality used by `==`, `!=`, `_:` and the array search
/// functions: integers, strings and booleans by value, arrays and tuples
/// element-wise (an array never equals a tuple), host objects that declare
/// a value by that value, functions by identity. Values of different types
/// compare unequal. Each comparison of compound values is one evaluation
/// step and frame.
pub(crate) fn values_equal<'a>(a: &'a Value, b: &'a Value, cx: &'a mut Cx<'_>) -> BoxFut<'a, bool> {
    Box::pin(async move {
        if let Some(r) = scalar_eq(a, b) {
            return Ok(r);
        }
        // a step per compared array or tuple: shared parts are compared
        // every time they occur
        cx.step()?;
        cx.enter()?;
        let r = values_equal_inner(a, b, cx).await;
        cx.leave();
        r
    })
}

/// Equality without recursion or host calls, if that decides it.
fn scalar_eq(a: &Value, b: &Value) -> Option<bool> {
    Some(match (a, b) {
        (Value::Integer(x), Value::Integer(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Boolean(x), Value::Boolean(y)) => x == y,
        (Value::Object(x), Value::Object(y)) if ptr::addr_eq(Arc::as_ptr(x), Arc::as_ptr(y)) => {
            true
        }
        (Value::Array(x), Value::Array(y)) | (Value::Tuple(x), Value::Tuple(y)) => {
            if Seq::ptr_eq(x, y) {
                true
            } else if x.len() != y.len() {
                false
            } else {
                return None;
            }
        }
        (Value::Record(x), Value::Record(y)) => {
            if RecordVal::ptr_eq(x, y) {
                true
            } else if x.len() != y.len()
                || x.fields().iter().zip(y.fields()).any(|(p, q)| p.0 != q.0)
            {
                false
            } else {
                return None;
            }
        }
        (Value::Variant(x), Value::Variant(y)) => {
            if VariantVal::ptr_eq(x, y) {
                true
            } else if x.enum_id() != y.enum_id()
                || x.tag() != y.tag()
                || x.payload().is_some() != y.payload().is_some()
            {
                false
            } else if x.payload().is_none() {
                true
            } else {
                return None;
            }
        }
        (Value::Object(_), _) | (_, Value::Object(_)) => return None,
        (Value::Function(_), Value::Function(_)) => a == b,
        _ => false,
    })
}

async fn values_equal_inner(a: &Value, b: &Value, cx: &mut Cx<'_>) -> Result<bool> {
    match (a, b) {
        (Value::Array(xs), Value::Array(ys)) | (Value::Tuple(xs), Value::Tuple(ys)) => {
            for (x, y) in xs.iter().zip(ys.iter()) {
                if !values_equal(x, y, cx).await? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (Value::Record(xs), Value::Record(ys)) => {
            for ((_, x), (_, y)) in xs.fields().iter().zip(ys.fields()) {
                if !values_equal(x, y, cx).await? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (Value::Variant(xs), Value::Variant(ys)) => match (xs.payload(), ys.payload()) {
            (Some(x), Some(y)) => values_equal(x, y, cx).await,
            _ => Ok(true),
        },
        (Value::Object(_), _) | (_, Value::Object(_)) => {
            let a = force_valued(a.clone()).await?;
            let b = force_valued(b.clone()).await?;
            if matches!(a, Value::Object(_)) || matches!(b, Value::Object(_)) {
                return Ok(a == b);
            }
            values_equal(&a, &b, cx).await
        }
        _ => Ok(false),
    }
}

/// Small LRU cache of compiled regexes for patterns only known at run time.
#[derive(Default)]
pub(crate) struct RegexCache {
    entries: Mutex<Vec<(String, Arc<Regex>)>>,
}

/// Number of dynamic patterns a [`RegexCache`] keeps.
const REGEX_CACHE_SIZE: usize = 16;

impl RegexCache {
    pub fn get(&self, pattern: &str) -> Result<Arc<Regex>> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = entries.iter().position(|(p, _)| p == pattern) {
            let e = entries.remove(pos);
            let re = e.1.clone();
            entries.push(e);
            return Ok(re);
        }
        let re = Arc::new(Regex::new(pattern)?);
        if entries.len() >= REGEX_CACHE_SIZE {
            entries.remove(0);
        }
        entries.push((pattern.to_string(), re.clone()));
        Ok(re)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}
