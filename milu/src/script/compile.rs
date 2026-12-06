//! The compiler: turns source text into a [`Program`].
//!
//! 1. Parse ([`crate::parser`]).
//! 2. Lower the syntax tree: resolve every identifier to a function
//!    parameter, a `let` binding, a host global or function, or a builtin
//!    (unknown names are errors), compile literal regex patterns, and record
//!    which bindings depend on which.
//! 3. Reject cyclic value bindings (`let a = b; b = a in a`). A binding that
//!    refers to a function depends on everything the function refers to,
//!    so `let x = f(1); f(n) = x in x` is a cycle too. Recursive functions
//!    are fine.
//! 4. Type check. User functions have no type annotations; a call is
//!    checked by checking the function body with the argument types of that
//!    call (memoized per function, argument types and captured scope).
//!    Recursive calls are solved by fixpoint iteration starting from
//!    `never`. Functions that are never called are checked with `any`
//!    arguments. The type of the whole program is known afterwards
//!    ([`Program::output_type`]).

use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Result, bail};
use regex::Regex;

use super::builtins::{self, Builtin};
use super::env::Env;
use super::eval::{self, Code, Cx, EvalLimits, RegexCache};
use super::ir::{FnDef, LetDef, Node, NodeKind, Pattern};
use super::types::{FnKind, FunctionType, Type};
use super::value::Value;
use crate::parser::{
    AccessKey, BinOp, Binding, Expr, ExprKind, Span, SyntaxError, UnOp, line_col, parse,
};

/// Maximum nesting of the type checker's recursion (expression nesting
/// plus nested function instantiations), keeping it stack-safe.
pub const MAX_CHECK_DEPTH: usize = 512;

/// Maximum nesting of function instantiations while type checking (a call
/// in a function body checked for new argument types, and so on). Each
/// level costs much more stack than an expression level.
const MAX_INSTANTIATION_DEPTH: usize = 64;

/// Source of the ids that tie function types to their compilation.
static NEXT_PROGRAM: AtomicU64 = AtomicU64::new(0);

/// Maximum number of function instantiations type checked per program.
pub const MAX_INSTANTIATIONS: usize = 4096;

/// Rounds of fixpoint iteration for the return type of a recursive function.
const MAX_FIXPOINT_ROUNDS: usize = 8;

/// Maximum size of the type of any expression, in nodes (an array, a
/// tuple, a scalar; an object or function type counts as one). Checking,
/// comparing and printing types is linear in their size.
pub const MAX_TYPE_SIZE: usize = 1024;

/// An error found while compiling, with its 1-based line and column.
///
/// Displays as `SyntaxError at 1:7: ...` for syntax errors and
/// `CompileError at 1:7: ...` for everything else.
#[derive(Clone, PartialEq, Eq)]
pub struct CompileError {
    line: usize,
    column: usize,
    msg: String,
    syntax: bool,
}

impl CompileError {
    fn at(src: &str, span: Span, msg: impl Into<String>) -> Self {
        let (line, column) = line_col(src, span.start);
        CompileError {
            line,
            column,
            msg: msg.into(),
            syntax: false,
        }
    }

    pub fn line(&self) -> usize {
        self.line
    }

    pub fn column(&self) -> usize {
        self.column
    }

    /// The message without the position prefix.
    pub fn message(&self) -> &str {
        &self.msg
    }

    pub fn is_syntax_error(&self) -> bool {
        self.syntax
    }
}

impl From<SyntaxError> for CompileError {
    fn from(e: SyntaxError) -> Self {
        CompileError {
            line: e.line(),
            column: e.column(),
            msg: e.message().to_string(),
            syntax: true,
        }
    }
}

impl Error for CompileError {}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = if self.syntax {
            "SyntaxError"
        } else {
            "CompileError"
        };
        write!(f, "{kind} at {}:{}: {}", self.line, self.column, self.msg)
    }
}

impl fmt::Debug for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A compiled program. Compile once (e.g. at configuration load), evaluate
/// many times; evaluations are independent and may run concurrently.
pub struct Program {
    code: Arc<Code>,
    output_type: Type,
    globals: usize,
}

impl fmt::Debug for Program {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Program")
            .field("output_type", &self.output_type)
            .finish_non_exhaustive()
    }
}

impl Program {
    /// The type of the values [`Program::eval`] returns. Host objects that
    /// declare a value are returned as that value, so this never names
    /// such an object type.
    pub fn output_type(&self) -> &Type {
        &self.output_type
    }

    /// Evaluates the program with the default [`EvalLimits`]. `globals`
    /// holds the values of the globals declared in the [`Env`], in
    /// declaration order.
    pub async fn eval(&self, globals: &[Value]) -> Result<Value> {
        self.eval_with_limits(globals, EvalLimits::default()).await
    }

    /// Evaluates the program under the given limits.
    pub async fn eval_with_limits(&self, globals: &[Value], limits: EvalLimits) -> Result<Value> {
        if globals.len() != self.globals {
            bail!(
                "expected {} global values, got {}",
                self.globals,
                globals.len()
            );
        }
        let mut cx = Cx::new(limits, globals);
        let v = eval::eval_root(&self.code, &mut cx).await?;
        eval::conform(v, &self.output_type, false).await
    }

    /// Like [`Program::eval_with_limits`], also returning the number of
    /// steps the evaluation took.
    #[cfg(test)]
    pub(crate) async fn eval_counting(
        &self,
        globals: &[Value],
        limits: EvalLimits,
    ) -> (Result<Value>, u64) {
        let mut cx = Cx::new(limits, globals);
        let v = eval::eval_root(&self.code, &mut cx).await;
        (v, cx.steps())
    }

    /// Number of dynamic regex patterns currently cached.
    #[cfg(test)]
    pub(crate) fn regex_cache_len(&self) -> usize {
        self.code.regex_cache.len()
    }
}

/// Compiles `src` against the host declarations in `env`.
pub fn compile(src: &str, env: &Env) -> Result<Program, CompileError> {
    let expr = parse(src)?;
    compile_expr(&expr, src, env)
}

/// Compiles an already parsed expression; `src` is the text it was parsed
/// from (used for error positions).
pub fn compile_expr(expr: &Expr, src: &str, env: &Env) -> Result<Program, CompileError> {
    let mut lw = Lowerer {
        src,
        env,
        scopes: Vec::new(),
        fns: Vec::new(),
        lets: Vec::new(),
        slot_base: Vec::new(),
        slots: Vec::new(),
        slot_fns: Vec::new(),
        fn_stack: Vec::new(),
        edges: HashMap::new(),
        owners: Vec::new(),
    };
    let root = lw.lower(expr)?;
    lw.check_cycles()?;
    let fns: Vec<FnDef> = lw.fns.into_iter().flatten().collect();
    let lets: Vec<LetDef> = lw.lets.into_iter().flatten().collect();

    let mut ck = Checker {
        program: NEXT_PROGRAM.fetch_add(1, Ordering::Relaxed),
        src,
        env,
        fns: &fns,
        lets: &lets,
        slot_types: HashMap::new(),
        insts: HashMap::new(),
        journal: Vec::new(),
        instantiated: vec![false; fns.len()],
        defined_in: Vec::new(),
        depth: 0,
        inst_depth: 0,
        inst_count: 0,
    };
    let ty = ck.check(&root, &None)?;
    ck.check_uncalled()?;

    let output_type = ty.coerced();
    let code = Code {
        fns,
        lets,
        root,
        host_fns: env.functions.iter().map(|f| f.imp.clone()).collect(),
        regex_cache: RegexCache::default(),
    };
    Ok(Program {
        code: Arc::new(code),
        output_type,
        globals: env.globals.len(),
    })
}

// ---------------------------------------------------------------------------
// Lowering and name resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum GNode {
    /// A value binding, by global slot number.
    Slot(usize),
    Fn(usize),
}

enum Entry {
    Slot(u32),
    Fn(usize),
}

enum Scope {
    Let {
        let_id: usize,
        names: Vec<(String, Entry)>,
    },
    Fn {
        params: Vec<String>,
    },
}

enum Resolved {
    Arg { up: u32, idx: u32 },
    Slot { up: u32, idx: u32 },
    LocalFn { up: u32, fn_id: usize },
    Global(u32),
    HostFn(u32),
    Builtin(Builtin),
}

struct Lowerer<'a> {
    src: &'a str,
    env: &'a Env,
    scopes: Vec<Scope>,
    fns: Vec<Option<FnDef>>,
    lets: Vec<Option<LetDef>>,
    /// Global number of the first slot of each `let`.
    slot_base: Vec<usize>,
    /// Name and span of every value binding, by global slot number.
    slots: Vec<(String, Span)>,
    /// The functions whose bodies contain each value binding (outermost
    /// first), by global slot number.
    slot_fns: Vec<Vec<usize>>,
    /// The functions whose bodies are being lowered, innermost last.
    fn_stack: Vec<usize>,
    /// Dependencies between bindings, for cycle detection.
    edges: HashMap<GNode, Vec<GNode>>,
    /// The bindings whose definitions are being lowered, innermost last.
    owners: Vec<GNode>,
}

impl Lowerer<'_> {
    fn err(&self, span: Span, msg: impl Into<String>) -> CompileError {
        CompileError::at(self.src, span, msg)
    }

    fn depend(&mut self, target: GNode) {
        if let Some(owner) = self.owners.last() {
            self.edges.entry(*owner).or_default().push(target);
        }
    }

    fn resolve(&mut self, name: &str, span: Span) -> Result<Resolved, CompileError> {
        let mut found = None;
        for (up, scope) in self.scopes.iter().rev().enumerate() {
            let up = up as u32;
            match scope {
                Scope::Fn { params } => {
                    if let Some(idx) = params.iter().rposition(|p| p == name) {
                        found = Some(Resolved::Arg {
                            up,
                            idx: idx as u32,
                        });
                        break;
                    }
                }
                Scope::Let { let_id, names } => {
                    if let Some((_, e)) = names.iter().rev().find(|(n, _)| n == name) {
                        found = Some(match e {
                            Entry::Slot(idx) => Resolved::Slot { up, idx: *idx },
                            Entry::Fn(fn_id) => Resolved::LocalFn { up, fn_id: *fn_id },
                        });
                        let target = match e {
                            Entry::Slot(idx) => {
                                GNode::Slot(self.slot_base[*let_id] + *idx as usize)
                            }
                            Entry::Fn(fn_id) => GNode::Fn(*fn_id),
                        };
                        self.depend(target);
                        break;
                    }
                }
            }
        }
        if let Some(r) = found {
            return Ok(r);
        }
        if let Some(i) = self.env.global(name) {
            return Ok(Resolved::Global(i as u32));
        }
        if let Some(i) = self.env.function(name) {
            return Ok(Resolved::HostFn(i as u32));
        }
        if let Some(b) = Builtin::lookup(name) {
            return Ok(Resolved::Builtin(b));
        }
        Err(self.err(span, format!("\"{name}\" is undefined")))
    }

    fn lower_all(&mut self, exprs: &[Expr]) -> Result<Vec<Node>, CompileError> {
        exprs.iter().map(|e| self.lower(e)).collect()
    }

    fn boxed(&mut self, e: &Expr) -> Result<Box<Node>, CompileError> {
        Ok(Box::new(self.lower(e)?))
    }

    fn regex(&self, e: &Expr) -> Result<Option<Arc<Regex>>, CompileError> {
        match &e.kind {
            ExprKind::String(p) => Regex::new(p)
                .map(|r| Some(Arc::new(r)))
                .map_err(|err| self.err(e.span, format!("invalid regex: {err}"))),
            _ => Ok(None),
        }
    }

    // Functions on the recursion path keep small frames: each kind of
    // expression is lowered by its own function, so that the frames of
    // unoptimized builds only hold what that kind needs.

    fn lower(&mut self, e: &Expr) -> Result<Node, CompileError> {
        let span = e.span;
        let kind = match &e.kind {
            ExprKind::Integer(i) => NodeKind::Const(Value::Integer(*i)),
            ExprKind::Boolean(b) => NodeKind::Const(Value::Boolean(*b)),
            ExprKind::String(s) => NodeKind::Const(Value::from(s.as_str())),
            ExprKind::Ident(name) => self.lower_ident(name, span)?,
            ExprKind::Array(items) => NodeKind::Array(self.lower_all(items)?),
            ExprKind::Tuple(items) => NodeKind::Tuple(self.lower_all(items)?),
            ExprKind::Template(parts) => self.lower_template(parts)?,
            ExprKind::Unary(op, a) => NodeKind::Unary(*op, self.boxed(a)?),
            ExprKind::Binary(op, a, b) => self.lower_binary(*op, a, b)?,
            ExprKind::Chain(op, items) => NodeKind::Chain(*op, self.lower_all(items)?),
            ExprKind::Index(a, i) => self.lower_index(a, i)?,
            ExprKind::Access(a, key) => self.lower_access(a, key)?,
            ExprKind::Call(f, args) => self.lower_call(f, args, span)?,
            ExprKind::If(c, a, b) => self.lower_if(c, a, b)?,
            ExprKind::Let(bindings, body) => self.lower_let(bindings, body)?,
            ExprKind::Binding(b) => return Err(self.stray_binding(b)),
        };
        Ok(Node::new(kind, span))
    }

    /// Wraps every part that is not a string constant in a
    /// [`NodeKind::Text`] conversion.
    #[inline(never)]
    fn lower_template(&mut self, parts: &[Expr]) -> Result<NodeKind, CompileError> {
        let mut out = Vec::with_capacity(parts.len());
        for p in parts {
            let n = self.lower(p)?;
            out.push(match n.kind {
                NodeKind::Const(Value::String(_)) => n,
                _ => {
                    let span = n.span;
                    Node::new(NodeKind::Text(Box::new(n)), span)
                }
            });
        }
        Ok(NodeKind::Template(out))
    }

    #[inline(never)]
    fn stray_binding(&self, b: &Binding) -> CompileError {
        self.err(
            b.span,
            format!(
                "binding `{}` is only allowed between `let` and `in`",
                b.name
            ),
        )
    }

    #[inline(never)]
    fn lower_ident(&mut self, name: &str, span: Span) -> Result<NodeKind, CompileError> {
        Ok(match self.resolve(name, span)? {
            Resolved::Arg { up, idx } => NodeKind::Arg { up, idx },
            Resolved::Slot { up, idx } => NodeKind::Slot { up, idx },
            Resolved::LocalFn { up, fn_id } => NodeKind::LocalFn { up, fn_id },
            Resolved::Global(i) => NodeKind::Global(i),
            Resolved::HostFn(i) => NodeKind::HostFn(i),
            Resolved::Builtin(b) => NodeKind::Builtin(b),
        })
    }

    #[inline(never)]
    fn lower_binary(&mut self, op: BinOp, a: &Expr, b: &Expr) -> Result<NodeKind, CompileError> {
        let a = self.boxed(a)?;
        if matches!(op, BinOp::Like | BinOp::NotLike) {
            let pattern = match self.regex(b)? {
                Some(r) => Pattern::Static(r),
                None => Pattern::Dynamic(self.boxed(b)?),
            };
            return Ok(NodeKind::Like {
                negate: op == BinOp::NotLike,
                subject: a,
                pattern,
            });
        }
        Ok(NodeKind::Binary(op, a, self.boxed(b)?))
    }

    #[inline(never)]
    fn lower_index(&mut self, a: &Expr, i: &Expr) -> Result<NodeKind, CompileError> {
        Ok(NodeKind::Index(self.boxed(a)?, self.boxed(i)?))
    }

    #[inline(never)]
    fn lower_access(&mut self, a: &Expr, key: &AccessKey) -> Result<NodeKind, CompileError> {
        let a = self.boxed(a)?;
        Ok(match key {
            AccessKey::Name(n) => NodeKind::Field(a, Arc::from(n.as_str())),
            AccessKey::Index(i) => NodeKind::TupleGet(a, *i),
        })
    }

    #[inline(never)]
    fn lower_if(&mut self, c: &Expr, a: &Expr, b: &Expr) -> Result<NodeKind, CompileError> {
        Ok(NodeKind::If(self.boxed(c)?, self.boxed(a)?, self.boxed(b)?))
    }

    #[inline(never)]
    fn lower_call(
        &mut self,
        f: &Expr,
        args: &[Expr],
        span: Span,
    ) -> Result<NodeKind, CompileError> {
        let ExprKind::Ident(name) = &f.kind else {
            return Ok(NodeKind::Call(self.boxed(f)?, self.lower_all(args)?));
        };
        let callee = match self.resolve(name, f.span)? {
            Resolved::LocalFn { up, fn_id } => {
                return Ok(NodeKind::CallLocal {
                    up,
                    fn_id,
                    args: self.lower_all(args)?,
                });
            }
            Resolved::HostFn(idx) => {
                return Ok(NodeKind::CallHost {
                    idx,
                    args: self.lower_all(args)?,
                });
            }
            Resolved::Builtin(builtin) => {
                builtins::check_arity(builtin, args.len())
                    .map_err(|e| self.err(span, e.to_string()))?;
                let regex = match builtin.regex_arg() {
                    Some(i) => self.regex(&args[i])?,
                    None => None,
                };
                return Ok(NodeKind::CallBuiltin {
                    builtin,
                    args: self.lower_all(args)?,
                    regex,
                });
            }
            Resolved::Arg { up, idx } => NodeKind::Arg { up, idx },
            Resolved::Slot { up, idx } => NodeKind::Slot { up, idx },
            Resolved::Global(i) => NodeKind::Global(i),
        };
        Ok(NodeKind::Call(
            Box::new(Node::new(callee, f.span)),
            self.lower_all(args)?,
        ))
    }

    #[inline(never)]
    fn lower_let(&mut self, bindings: &[Binding], body: &Expr) -> Result<NodeKind, CompileError> {
        let let_id = self.lets.len();
        self.lets.push(None);
        let base = self.slots.len();
        self.slot_base.push(base);
        let mut names = Vec::with_capacity(bindings.len());
        let mut slot_names = Vec::new();
        let mut fn_ids = Vec::new();
        for b in bindings {
            if b.params.is_some() {
                let fn_id = self.fns.len();
                self.fns.push(None);
                fn_ids.push(fn_id);
                names.push((b.name.clone(), Entry::Fn(fn_id)));
            } else {
                let idx = slot_names.len() as u32;
                slot_names.push(b.name.clone());
                self.slots.push((b.name.clone(), b.span));
                self.slot_fns.push(self.fn_stack.clone());
                names.push((b.name.clone(), Entry::Slot(idx)));
            }
        }
        self.scopes.push(Scope::Let { let_id, names });
        let mut values = Vec::with_capacity(slot_names.len());
        let (mut next_fn, mut next_slot) = (0, base);
        for b in bindings {
            match &b.params {
                Some(params) => {
                    let fn_id = fn_ids[next_fn];
                    next_fn += 1;
                    self.owners.push(GNode::Fn(fn_id));
                    self.fn_stack.push(fn_id);
                    self.scopes.push(Scope::Fn {
                        params: params.clone(),
                    });
                    let body = self.lower(&b.value);
                    self.scopes.pop();
                    self.fn_stack.pop();
                    self.owners.pop();
                    self.fns[fn_id] = Some(FnDef {
                        name: Arc::from(b.name.as_str()),
                        arity: params.len(),
                        body: body?,
                    });
                }
                None => {
                    self.owners.push(GNode::Slot(next_slot));
                    next_slot += 1;
                    let v = self.lower(&b.value);
                    self.owners.pop();
                    values.push(v?);
                }
            }
        }
        let body = self.lower(body);
        self.scopes.pop();
        let body = body?;
        self.lets[let_id] = Some(LetDef {
            names: slot_names,
            values,
            fns: fn_ids,
        });
        Ok(NodeKind::Let {
            let_id,
            body: Box::new(body),
        })
    }

    /// Rejects value bindings that (may) depend on themselves.
    ///
    /// A binding inside a function body exists once per call of that
    /// function, so a dependency path from the binding back to itself that
    /// calls a function enclosing it reaches a *new* instance of the
    /// binding: that is recursion (bounded at run time), not a cycle. So
    /// for each binding the search ignores the functions that enclose it.
    /// Paths through other functions (siblings in the same `let`, or
    /// functions defined further out) stay within the same instance.
    fn check_cycles(&self) -> Result<(), CompileError> {
        let nodes: Vec<GNode> = (0..self.slots.len())
            .map(GNode::Slot)
            .chain((0..self.fns.len()).map(GNode::Fn))
            .collect();
        let index: HashMap<GNode, usize> = nodes.iter().enumerate().map(|(i, n)| (*n, i)).collect();
        let succ: Vec<Vec<usize>> = nodes
            .iter()
            .map(|n| {
                self.edges
                    .get(n)
                    .map(|es| es.iter().filter_map(|e| index.get(e).copied()).collect())
                    .unwrap_or_default()
            })
            .collect();
        // Bindings grouped by the functions enclosing them; each group is
        // checked on the graph without those functions.
        let mut groups: HashMap<&[usize], Vec<usize>> = HashMap::new();
        for (slot, fns) in self.slot_fns.iter().enumerate() {
            if self.edges.contains_key(&GNode::Slot(slot)) {
                groups.entry(fns.as_slice()).or_default().push(slot);
            }
        }
        let mut worst: Option<(usize, Vec<usize>)> = None;
        for (fns, slots) in groups {
            let blocked: Vec<bool> = nodes
                .iter()
                .map(|n| matches!(n, GNode::Fn(f) if fns.contains(f)))
                .collect();
            let filtered: Vec<Vec<usize>> = succ
                .iter()
                .enumerate()
                .map(|(u, vs)| {
                    if blocked[u] {
                        Vec::new()
                    } else {
                        vs.iter().copied().filter(|v| !blocked[*v]).collect()
                    }
                })
                .collect();
            let comp = tarjan(&filtered);
            let mut size: HashMap<usize, usize> = HashMap::new();
            for c in &comp {
                *size.entry(*c).or_default() += 1;
            }
            for s in slots {
                if worst.as_ref().is_some_and(|(w, _)| *w < s) {
                    continue;
                }
                let i = index[&GNode::Slot(s)];
                if size[&comp[i]] > 1 || filtered[i].contains(&i) {
                    worst = Some((s, cycle_path(&filtered, &comp, i)));
                }
            }
        }
        let Some((start, path)) = worst else {
            return Ok(());
        };
        let names: Vec<&str> = path
            .iter()
            .filter_map(|i| match nodes[*i] {
                GNode::Slot(s) => Some(self.slots[s].0.as_str()),
                GNode::Fn(_) => None,
            })
            .collect();
        Err(self.err(
            self.slots[start].1,
            format!("cyclic binding: {}", names.join(" -> ")),
        ))
    }
}

/// Shortest path from node `si` back to itself within its strongly
/// connected component, as node indices starting and ending with `si`.
fn cycle_path(succ: &[Vec<usize>], comp: &[usize], si: usize) -> Vec<usize> {
    let c = comp[si];
    let mut prev: Vec<Option<usize>> = vec![None; succ.len()];
    let mut queue = VecDeque::from([si]);
    let mut seen = vec![false; succ.len()];
    let mut last = None;
    'bfs: while let Some(u) = queue.pop_front() {
        for &v in &succ[u] {
            if comp[v] != c {
                continue;
            }
            if v == si {
                last = Some(u);
                break 'bfs;
            }
            if !seen[v] {
                seen[v] = true;
                prev[v] = Some(u);
                queue.push_back(v);
            }
        }
    }
    let mut path = vec![si];
    let mut cur = last;
    while let Some(u) = cur {
        if u == si {
            break;
        }
        path.push(u);
        cur = prev[u];
    }
    path.push(si);
    let n = path.len();
    path[1..n - 1].reverse();
    path
}

/// Strongly connected components (iterative Tarjan); returns the component
/// number of every node.
fn tarjan(succ: &[Vec<usize>]) -> Vec<usize> {
    let n = succ.len();
    let mut index = vec![usize::MAX; n];
    let mut low = vec![0; n];
    let mut on_stack = vec![false; n];
    let mut stack = Vec::new();
    let mut comp = vec![usize::MAX; n];
    let mut next_index = 0;
    let mut next_comp = 0;
    for root in 0..n {
        if index[root] != usize::MAX {
            continue;
        }
        let mut call: Vec<(usize, usize)> = vec![(root, 0)];
        index[root] = next_index;
        low[root] = next_index;
        next_index += 1;
        stack.push(root);
        on_stack[root] = true;
        while let Some(&mut (v, ref mut i)) = call.last_mut() {
            if *i < succ[v].len() {
                let w = succ[v][*i];
                *i += 1;
                if index[w] == usize::MAX {
                    index[w] = next_index;
                    low[w] = next_index;
                    next_index += 1;
                    stack.push(w);
                    on_stack[w] = true;
                    call.push((w, 0));
                } else if on_stack[w] {
                    low[v] = low[v].min(index[w]);
                }
            } else {
                call.pop();
                if let Some(&(p, _)) = call.last() {
                    low[p] = low[p].min(low[v]);
                }
                if low[v] == index[v] {
                    while let Some(w) = stack.pop() {
                        on_stack[w] = false;
                        comp[w] = next_comp;
                        if w == v {
                            break;
                        }
                    }
                    next_comp += 1;
                }
            }
        }
    }
    comp
}

// ---------------------------------------------------------------------------
// Type checking
// ---------------------------------------------------------------------------

/// The types of one scope instance during type checking: a call of a user
/// function with given argument types, or a `let` in such a scope. Closure
/// types refer to the frame they capture.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct TFrame {
    parent: Option<Arc<TFrame>>,
    kind: TFrameKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum TFrameKind {
    Call { fn_id: usize, args: Vec<Type> },
    Let { let_id: usize },
}

type TEnv = Option<Arc<TFrame>>;

/// A type error: either a message to be located at the expression being
/// checked, or an error already located elsewhere (inside a function body).
pub(crate) enum TyErr {
    Msg(String),
    Located(CompileError),
}

impl From<CompileError> for TyErr {
    fn from(e: CompileError) -> Self {
        TyErr::Located(e)
    }
}

/// Computes the result type of calling a function value; used by the type
/// rules of higher-order builtins.
pub(crate) trait Typer {
    fn call_type(&mut self, f: &Type, args: Vec<Type>) -> Result<Type, TyErr>;
}

/// True if a value of type `t` can be used where `want` is expected:
/// equal types, `never` and `any` (checked at run time), and host objects
/// whose value has a compatible type.
pub(crate) fn compatible(t: &Type, want: &Type) -> bool {
    match (t, want) {
        (Type::Never | Type::Any, _) | (_, Type::Any) => true,
        (Type::Object(o), _) if !matches!(want, Type::Object(_)) => {
            o.value().is_some_and(|v| compatible(v, want))
        }
        (Type::Array(a), Type::Array(b)) => compatible(a, b),
        (Type::Tuple(a), Type::Tuple(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| compatible(x, y))
        }
        _ => t == want,
    }
}

/// The common type of two values that may end up in the same place
/// (branches of `if`, elements of an array), if any.
pub(crate) fn join(a: &Type, b: &Type) -> Option<Type> {
    if a == b {
        return Some(a.clone());
    }
    match (a, b) {
        (Type::Never, x) | (x, Type::Never) => Some(x.clone()),
        (Type::Any, _) | (_, Type::Any) => Some(Type::Any),
        (Type::Object(o), x) | (x, Type::Object(o)) if !matches!(x, Type::Object(_)) => {
            o.value().and_then(|v| join(v, x))
        }
        (Type::Object(x), Type::Object(y)) => match (x.value(), y.value()) {
            (Some(vx), Some(vy)) => join(vx, vy),
            _ => None,
        },
        (Type::Array(x), Type::Array(y)) => join(x, y).map(Type::array_of),
        (Type::Tuple(x), Type::Tuple(y)) if x.len() == y.len() => x
            .iter()
            .zip(y)
            .map(|(a, b)| join(a, b))
            .collect::<Option<Vec<_>>>()
            .map(Type::Tuple),
        _ => None,
    }
}

/// A host object type replaced by its value type, one level deep.
fn shallow(t: &Type) -> Type {
    match t {
        Type::Object(o) => o.value().cloned().unwrap_or_else(|| t.clone()),
        _ => t.clone(),
    }
}

type InstKey = (usize, Vec<Type>, TEnv);

enum InstState {
    /// Being checked; the assumed result type and whether a recursive call
    /// used it.
    Busy(Type, bool),
    Done(Type),
}

enum Journal {
    Slot((Arc<TFrame>, u32)),
    Inst(InstKey),
}

struct Checker<'a> {
    /// Identifies this compilation in the function types it creates.
    program: u64,
    src: &'a str,
    env: &'a Env,
    fns: &'a [FnDef],
    lets: &'a [LetDef],
    slot_types: HashMap<(Arc<TFrame>, u32), Option<Type>>,
    insts: HashMap<InstKey, InstState>,
    /// Entries added to the maps above, so that a fixpoint round can be
    /// undone.
    journal: Vec<Journal>,
    instantiated: Vec<bool>,
    /// Scopes in which user functions were defined.
    defined_in: Vec<(usize, TEnv)>,
    depth: usize,
    inst_depth: usize,
    inst_count: usize,
}

impl Typer for Checker<'_> {
    fn call_type(&mut self, f: &Type, args: Vec<Type>) -> Result<Type, TyErr> {
        // The recursion path (closure calls) is kept free of formatting so
        // that its frame stays small; errors are built in cold helpers.
        match f {
            Type::Function(ft) => match &ft.0 {
                FnKind::Signature { params, ret } => signature_call(params, ret, &args),
                FnKind::Builtin(b) => builtin_call(*b, &args, self),
                FnKind::Closure {
                    program,
                    fn_id,
                    arity,
                    env,
                    name,
                } => {
                    if *program != self.program {
                        return Err(foreign_function(name));
                    }
                    if args.len() != *arity {
                        return Err(arity_error(*arity, args.len()));
                    }
                    Ok(self.instantiate(*fn_id, args, env.clone())?)
                }
            },
            Type::Any => Ok(Type::Any),
            Type::Never => Ok(Type::Never),
            t => Err(not_callable(t)),
        }
    }
}

#[inline(never)]
fn signature_call(params: &[Type], ret: &Type, args: &[Type]) -> Result<Type, TyErr> {
    if args.len() != params.len() {
        return Err(arity_error(params.len(), args.len()));
    }
    for (i, (a, p)) in args.iter().zip(params).enumerate() {
        if !compatible(a, p) {
            return Err(TyErr::Msg(format!(
                "argument {} type mismatch, required: {p} provided: {a}",
                i + 1
            )));
        }
    }
    Ok(ret.clone())
}

#[inline(never)]
fn builtin_call(b: Builtin, args: &[Type], typer: &mut dyn Typer) -> Result<Type, TyErr> {
    builtins::check_arity(b, args.len()).map_err(|e| TyErr::Msg(e.to_string()))?;
    builtins::type_of(b, args, typer)
}

fn builtin_type(b: Builtin) -> Type {
    Type::Function(Arc::new(FunctionType(FnKind::Builtin(b))))
}

#[cold]
#[inline(never)]
fn arity_error(want: usize, got: usize) -> TyErr {
    TyErr::Msg(format!("expected {want} arguments, got {got}"))
}

#[cold]
#[inline(never)]
fn foreign_function(name: &str) -> TyErr {
    TyErr::Msg(format!(
        "function `{name}` belongs to another program and cannot be called here"
    ))
}

#[cold]
#[inline(never)]
fn not_callable(t: &Type) -> TyErr {
    TyErr::Msg(format!("{t} is not callable"))
}

/// Why a value of type `t` cannot be interpolated into a template, or
/// `None` if it can (see [`NodeKind::Text`]).
fn interpolation_error(t: &Type) -> Option<String> {
    match t {
        Type::String | Type::Integer | Type::Boolean | Type::Any | Type::Never => None,
        Type::Object(o) => match o.value() {
            Some(v) => interpolation_error(v),
            None => Some(format!(
                "cannot interpolate {} into a template: the object has no value",
                o.name()
            )),
        },
        Type::Array(_) => Some(format!(
            "cannot interpolate {t} into a template; use join(...) or to_string(...)"
        )),
        Type::Tuple(_) => Some(format!(
            "cannot interpolate {t} into a template; use to_string(...)"
        )),
        Type::Function(_) => Some(format!(
            "cannot interpolate {t} into a template; call the function"
        )),
    }
}

fn frame_at(env: &TEnv, up: u32) -> Option<&Arc<TFrame>> {
    let mut f = env.as_ref();
    for _ in 0..up {
        f = f.and_then(|f| f.parent.as_ref());
    }
    f
}

impl Checker<'_> {
    fn err(&self, span: Span, msg: impl Into<String>) -> CompileError {
        CompileError::at(self.src, span, msg)
    }

    fn locate(&self, span: Span, e: TyErr) -> CompileError {
        match e {
            TyErr::Msg(m) => self.err(span, m),
            TyErr::Located(e) => e,
        }
    }

    fn internal(&self, span: Span) -> CompileError {
        self.err(span, "internal error: unresolved scope")
    }

    fn check(&mut self, node: &Node, env: &TEnv) -> Result<Type, CompileError> {
        if self.depth >= MAX_CHECK_DEPTH {
            return Err(self.too_deep(node.span));
        }
        self.depth += 1;
        let r = self.check_inner(node, env);
        self.depth -= 1;
        r
    }

    /// Types are trees: without a bound, sharing in the program (a pair of
    /// pairs of pairs...) makes them exponentially large. Only tuples and
    /// arrays build types from the types of several expressions, so they
    /// check the size.
    fn bounded(&self, t: Type, span: Span) -> Result<Type, CompileError> {
        if t.exceeds_size(MAX_TYPE_SIZE) {
            return Err(self.too_large(span));
        }
        Ok(t)
    }

    #[cold]
    #[inline(never)]
    fn too_large(&self, span: Span) -> CompileError {
        self.err(
            span,
            format!("type too large (more than {MAX_TYPE_SIZE} parts)"),
        )
    }

    #[cold]
    #[inline(never)]
    fn too_deep(&self, span: Span) -> CompileError {
        self.err(
            span,
            format!("program too complex to type check (nesting limit {MAX_CHECK_DEPTH})"),
        )
    }

    fn check_all(&mut self, nodes: &[Node], env: &TEnv) -> Result<Vec<Type>, CompileError> {
        nodes.iter().map(|n| self.check(n, env)).collect()
    }

    fn expect(&self, node: &Node, t: &Type, want: &Type, what: &str) -> Result<(), CompileError> {
        if compatible(t, want) {
            Ok(())
        } else {
            Err(self.err(node.span, format!("{what}: expected {want}, got {t}")))
        }
    }

    // As in lowering, every kind of node is checked by its own function to
    // keep the frames on the recursion path small.

    #[inline(never)]
    fn check_inner(&mut self, node: &Node, env: &TEnv) -> Result<Type, CompileError> {
        let span = node.span;
        match &node.kind {
            NodeKind::Const(Value::Integer(_)) => Ok(Type::Integer),
            NodeKind::Const(Value::Boolean(_)) => Ok(Type::Boolean),
            NodeKind::Const(_) => Ok(Type::String),
            NodeKind::Arg { up, idx } => self.arg_type(*up, *idx, env, span),
            NodeKind::Slot { up, idx } => self.check_slot(*up, *idx, env, span),
            NodeKind::LocalFn { up, fn_id } => self.check_local_fn(*up, *fn_id, env, span),
            NodeKind::Global(i) => Ok(self.env.globals[*i as usize].1.clone()),
            NodeKind::HostFn(i) => Ok(self.host_fn_type(*i)),
            NodeKind::Builtin(b) => Ok(builtin_type(*b)),
            NodeKind::Array(items) => self.check_array(items, env),
            NodeKind::Tuple(items) => self.check_tuple(items, env, span),
            NodeKind::Template(parts) => self.check_template(parts, env),
            NodeKind::Text(a) => self.check_text(a, env),
            NodeKind::Unary(op, a) => self.check_unary(*op, a, env),
            NodeKind::Binary(op, a, b) => self.check_binary(*op, a, b, env),
            NodeKind::Like {
                subject, pattern, ..
            } => self.check_like(subject, pattern, env),
            NodeKind::Chain(op, items) => self.check_chain(*op, items, env),
            NodeKind::Index(a, i) => self.check_index(a, i, env, span),
            NodeKind::Field(a, name) => self.check_field(a, name, env, span),
            NodeKind::TupleGet(a, i) => self.check_tuple_get(a, *i, env, span),
            NodeKind::Call(f, args) => self.check_call_value(f, args, env, span),
            NodeKind::CallLocal { up, fn_id, args } => {
                self.check_call_local(*up, *fn_id, args, env, span)
            }
            NodeKind::CallBuiltin { builtin, args, .. } => {
                self.check_call_builtin(*builtin, args, env, span)
            }
            NodeKind::CallHost { idx, args } => self.check_call_host(*idx, args, env, span),
            NodeKind::If(c, a, b) => self.check_if(c, a, b, env, span),
            NodeKind::Let { let_id, body } => self.check_let(*let_id, body, env),
        }
    }

    #[inline(never)]
    fn check_slot(
        &mut self,
        up: u32,
        idx: u32,
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        let frame = self.frame(env, up, span)?;
        self.slot_type(&frame, idx, span)
    }

    #[inline(never)]
    fn check_local_fn(
        &mut self,
        up: u32,
        fn_id: usize,
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        let frame = self.frame(env, up, span)?;
        Ok(self.closure_type(fn_id, Some(frame)))
    }

    #[inline(never)]
    fn check_call_value(
        &mut self,
        f: &Node,
        args: &[Node],
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        let ft = self.check(f, env)?;
        self.check_call(ft, args, env, span)
    }

    #[inline(never)]
    fn check_call_local(
        &mut self,
        up: u32,
        fn_id: usize,
        args: &[Node],
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        let frame = self.frame(env, up, span)?;
        let ft = self.closure_type(fn_id, Some(frame));
        self.check_call(ft, args, env, span)
    }

    #[inline(never)]
    fn check_call_host(
        &mut self,
        idx: u32,
        args: &[Node],
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        let ft = self.host_fn_type(idx);
        self.check_call(ft, args, env, span)
    }

    fn frame(&self, env: &TEnv, up: u32, span: Span) -> Result<Arc<TFrame>, CompileError> {
        frame_at(env, up)
            .cloned()
            .ok_or_else(|| self.internal(span))
    }

    fn arg_type(&self, up: u32, idx: u32, env: &TEnv, span: Span) -> Result<Type, CompileError> {
        match frame_at(env, up).map(|f| &f.kind) {
            Some(TFrameKind::Call { args, .. }) => args
                .get(idx as usize)
                .cloned()
                .ok_or_else(|| self.internal(span)),
            _ => Err(self.internal(span)),
        }
    }

    fn host_fn_type(&self, idx: u32) -> Type {
        let f = &self.env.functions[idx as usize];
        Type::function(f.params.clone(), f.ret.clone())
    }

    #[inline(never)]
    fn check_tuple(
        &mut self,
        items: &[Node],
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        let t = Type::Tuple(self.check_all(items, env)?);
        self.bounded(t, span)
    }

    #[inline(never)]
    fn check_array(&mut self, items: &[Node], env: &TEnv) -> Result<Type, CompileError> {
        let mut t = Type::Never;
        for item in items {
            let it = self.check(item, env)?;
            t = match join(&t, &it) {
                Some(j) => j,
                None => {
                    return Err(self.err(
                        item.span,
                        format!(
                            "array member must have same type: required type={t}, mismatch type={it}"
                        ),
                    ));
                }
            };
        }
        Ok(Type::array_of(t))
    }

    #[inline(never)]
    fn check_template(&mut self, parts: &[Node], env: &TEnv) -> Result<Type, CompileError> {
        for p in parts {
            let t = self.check(p, env)?;
            self.expect(p, &t, &Type::String, "template part")?;
        }
        Ok(Type::String)
    }

    #[inline(never)]
    fn check_text(&mut self, a: &Node, env: &TEnv) -> Result<Type, CompileError> {
        let t = self.check(a, env)?;
        match interpolation_error(&t) {
            None => Ok(Type::String),
            Some(msg) => Err(self.err(a.span, msg)),
        }
    }

    #[inline(never)]
    fn check_unary(&mut self, op: UnOp, a: &Node, env: &TEnv) -> Result<Type, CompileError> {
        let t = self.check(a, env)?;
        let want = match op {
            UnOp::Not => Type::Boolean,
            UnOp::BitNot | UnOp::Neg => Type::Integer,
        };
        self.expect(a, &t, &want, &format!("operand of `{}`", op.symbol()))?;
        Ok(want)
    }

    #[inline(never)]
    fn check_like(
        &mut self,
        subject: &Node,
        pattern: &Pattern,
        env: &TEnv,
    ) -> Result<Type, CompileError> {
        let t = self.check(subject, env)?;
        self.expect(subject, &t, &Type::String, "subject of `=~`")?;
        if let Pattern::Dynamic(p) = pattern {
            let t = self.check(p, env)?;
            self.expect(p, &t, &Type::String, "pattern of `=~`")?;
        }
        Ok(Type::Boolean)
    }

    #[inline(never)]
    fn check_chain(&mut self, op: BinOp, items: &[Node], env: &TEnv) -> Result<Type, CompileError> {
        let want = match op {
            BinOp::And | BinOp::Or | BinOp::Xor => Type::Boolean,
            _ => Type::Integer,
        };
        let what = format!("operand of `{}`", op.symbol());
        for item in items {
            let t = self.check(item, env)?;
            self.expect(item, &t, &want, &what)?;
        }
        Ok(want)
    }

    #[inline(never)]
    fn check_index(
        &mut self,
        a: &Node,
        i: &Node,
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        let ti = self.check(i, env)?;
        if !compatible(&ti, &Type::Integer) {
            return Err(self.err(i.span, "Index not a integer type"));
        }
        match shallow(&self.check(a, env)?) {
            Type::Array(t) => Ok(*t),
            t @ (Type::Any | Type::Never) => Ok(t),
            t => Err(self.err(span, format!("Object does not implement Indexable: {t}"))),
        }
    }

    #[inline(never)]
    fn check_field(
        &mut self,
        a: &Node,
        name: &str,
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        match self.check(a, env)? {
            Type::Object(o) => match o.field(name) {
                Some(t) => Ok(t.clone()),
                None => Err(self.err(span, format!("{} has no field `{name}`", o.name()))),
            },
            t @ (Type::Any | Type::Never) => Ok(t),
            Type::Tuple(_) => Err(self.err(span, format!("Can not access a tuple with: {name}"))),
            t => Err(self.err(
                span,
                format!("Object of type {t} is not Tuple nor Accessible"),
            )),
        }
    }

    #[inline(never)]
    fn check_tuple_get(
        &mut self,
        a: &Node,
        i: i64,
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        match shallow(&self.check(a, env)?) {
            Type::Tuple(ts) => usize::try_from(i)
                .ok()
                .and_then(|i| ts.get(i))
                .cloned()
                .ok_or_else(|| self.err(span, format!("Tuple index out of bounds: {i}"))),
            t @ (Type::Any | Type::Never) => Ok(t),
            t => Err(self.err(span, format!("Can not access {t} with: {i}"))),
        }
    }

    #[inline(never)]
    fn check_call(
        &mut self,
        ft: Type,
        args: &[Node],
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        let at = self.check_all(args, env)?;
        self.call_type(&ft, at).map_err(|e| self.locate(span, e))
    }

    #[inline(never)]
    fn check_call_builtin(
        &mut self,
        builtin: Builtin,
        args: &[Node],
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        let at = self.check_all(args, env)?;
        builtins::type_of(builtin, &at, self).map_err(|e| self.locate(span, e))
    }

    #[inline(never)]
    fn check_if(
        &mut self,
        c: &Node,
        a: &Node,
        b: &Node,
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        let tc = self.check(c, env)?;
        if !compatible(&tc, &Type::Boolean) {
            return Err(self.err(c.span, format!("Condition type {tc} is not a Boolean")));
        }
        let ta = self.check(a, env)?;
        let tb = self.check(b, env)?;
        join(&ta, &tb).ok_or_else(|| {
            self.err(
                span,
                format!("Condition return type must be same: {ta} {tb}"),
            )
        })
    }

    #[inline(never)]
    fn check_let(&mut self, let_id: usize, body: &Node, env: &TEnv) -> Result<Type, CompileError> {
        let frame = Arc::new(TFrame {
            parent: env.clone(),
            kind: TFrameKind::Let { let_id },
        });
        let lets = self.lets;
        let def = &lets[let_id];
        for (i, v) in def.values.iter().enumerate() {
            self.slot_type(&frame, i as u32, v.span)?;
        }
        for &fn_id in &def.fns {
            self.defined_in.push((fn_id, Some(frame.clone())));
        }
        self.check(body, &Some(frame))
    }

    #[inline(never)]
    fn check_binary(
        &mut self,
        op: BinOp,
        a: &Node,
        b: &Node,
        env: &TEnv,
    ) -> Result<Type, CompileError> {
        let ta = self.check(a, env)?;
        let tb = self.check(b, env)?;
        match op {
            BinOp::Eq | BinOp::Ne => {
                // An object without a value equals only itself, so comparing
                // it with anything but an object is a mistake.
                let (x, y) = (shallow(&ta), shallow(&tb));
                let plain = |t: &Type| !matches!(t, Type::Object(_) | Type::Any | Type::Never);
                if matches!(x, Type::Object(_)) && plain(&y)
                    || matches!(y, Type::Object(_)) && plain(&x)
                {
                    return Err(self.err(
                        a.span,
                        format!("Comparison not implemented for these types: {x} and {y}"),
                    ));
                }
            }
            BinOp::MemberOf => match shallow(&tb) {
                Type::Array(t) => {
                    if join(&ta, &t).is_none() {
                        return Err(self.err(
                            a.span,
                            format!(
                                "subject must have on same type with array: subj={ta} array_member_type={t}"
                            ),
                        ));
                    }
                }
                Type::Any | Type::Never => {}
                t => return Err(self.err(b.span, format!("argument type {t} is not an Array"))),
            },
            BinOp::Gt | BinOp::Ge | BinOp::Lt | BinOp::Le => {
                let (x, y) = (shallow(&ta), shallow(&tb));
                let ok = match (&x, &y) {
                    (Type::Any | Type::Never, _) | (_, Type::Any | Type::Never) => true,
                    _ => x == y && matches!(x, Type::Integer | Type::String | Type::Boolean),
                };
                if !ok {
                    return Err(self.err(
                        a.span,
                        format!("Comparison not implemented for these types: {x} and {y}"),
                    ));
                }
            }
            _ => {
                let what = format!("operand of `{}`", op.symbol());
                self.expect(a, &ta, &Type::Integer, &what)?;
                self.expect(b, &tb, &Type::Integer, &what)?;
                return Ok(Type::Integer);
            }
        }
        Ok(Type::Boolean)
    }

    fn closure_type(&self, fn_id: usize, env: TEnv) -> Type {
        let def = &self.fns[fn_id];
        Type::Function(Arc::new(FunctionType(FnKind::Closure {
            program: self.program,
            fn_id,
            name: def.name.clone(),
            arity: def.arity,
            env,
        })))
    }

    fn slot_type(
        &mut self,
        frame: &Arc<TFrame>,
        idx: u32,
        span: Span,
    ) -> Result<Type, CompileError> {
        let key = (frame.clone(), idx);
        match self.slot_types.get(&key) {
            Some(Some(t)) => return Ok(t.clone()),
            // Excluded by the cycle check; kept as a safety net.
            Some(None) => return Err(self.err(span, "cyclic binding")),
            None => {}
        }
        let TFrameKind::Let { let_id } = frame.kind else {
            return Err(self.internal(span));
        };
        self.slot_types.insert(key.clone(), None);
        self.journal.push(Journal::Slot(key.clone()));
        let lets = self.lets;
        let t = self.check(&lets[let_id].values[idx as usize], &Some(frame.clone()))?;
        self.slot_types.insert(key, Some(t.clone()));
        Ok(t)
    }

    /// Type checks the body of `fn_id` for arguments of types `args`.
    fn instantiate(
        &mut self,
        fn_id: usize,
        args: Vec<Type>,
        env: TEnv,
    ) -> Result<Type, CompileError> {
        let key: InstKey = (fn_id, args, env);
        match self.insts.get_mut(&key) {
            Some(InstState::Done(t)) => Ok(t.clone()),
            Some(InstState::Busy(assumed, used)) => {
                *used = true;
                Ok(assumed.clone())
            }
            None => self.instantiate_new(key),
        }
    }

    /// Checks a new instantiation, iterating to a fixpoint if it is
    /// recursive.
    #[inline(never)]
    fn instantiate_new(&mut self, key: InstKey) -> Result<Type, CompileError> {
        let fn_id = key.0;
        self.inst_count += 1;
        if self.inst_count > MAX_INSTANTIATIONS || self.inst_depth >= MAX_INSTANTIATION_DEPTH {
            return Err(self.too_many_instantiations(fn_id));
        }
        self.inst_depth += 1;
        let r = self.instantiate_body(key);
        self.inst_depth -= 1;
        r
    }

    fn instantiate_body(&mut self, key: InstKey) -> Result<Type, CompileError> {
        let fn_id = key.0;
        self.instantiated[fn_id] = true;
        self.journal.push(Journal::Inst(key.clone()));
        let frame = Some(Arc::new(TFrame {
            parent: key.2.clone(),
            kind: TFrameKind::Call {
                fn_id,
                args: key.1.clone(),
            },
        }));
        let fns = self.fns;
        let body = &fns[fn_id].body;
        let mut assumed = Type::Never;
        for _ in 0..MAX_FIXPOINT_ROUNDS {
            self.insts
                .insert(key.clone(), InstState::Busy(assumed.clone(), false));
            let mark = self.journal.len();
            let t = self.check(body, &frame)?;
            let used = matches!(self.insts.get(&key), Some(InstState::Busy(_, true)));
            if !used || t == assumed {
                self.insts.insert(key, InstState::Done(t.clone()));
                return Ok(t);
            }
            assumed = match join(&assumed, &t) {
                Some(j) => j,
                None => return Err(self.mixed_returns(fn_id, &assumed, &t)),
            };
            self.rollback(mark);
        }
        Err(self.no_fixpoint(fn_id, &assumed))
    }

    #[cold]
    #[inline(never)]
    fn too_many_instantiations(&self, fn_id: usize) -> CompileError {
        let msg = if self.inst_depth >= MAX_INSTANTIATION_DEPTH {
            format!(
                "program too complex to type check (function calls nested more than {MAX_INSTANTIATION_DEPTH} deep)"
            )
        } else {
            format!(
                "program too complex to type check (more than {MAX_INSTANTIATIONS} function instantiations)"
            )
        };
        self.err(self.fns[fn_id].body.span, msg)
    }

    #[cold]
    #[inline(never)]
    fn mixed_returns(&self, fn_id: usize, a: &Type, b: &Type) -> CompileError {
        let def = &self.fns[fn_id];
        self.err(
            def.body.span,
            format!("recursive function `{}` returns both {a} and {b}", def.name),
        )
    }

    #[cold]
    #[inline(never)]
    fn no_fixpoint(&self, fn_id: usize, last: &Type) -> CompileError {
        let def = &self.fns[fn_id];
        self.err(
            def.body.span,
            format!(
                "cannot infer the return type of recursive function `{}` (last: {last})",
                def.name
            ),
        )
    }

    /// Forgets the types computed since `mark` (they may depend on a wrong
    /// assumption about a recursive function).
    fn rollback(&mut self, mark: usize) {
        while self.journal.len() > mark {
            match self.journal.pop() {
                Some(Journal::Slot(k)) => {
                    self.slot_types.remove(&k);
                }
                Some(Journal::Inst(k)) => {
                    self.insts.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Checks the bodies of functions that are never called, with `any`
    /// arguments.
    fn check_uncalled(&mut self) -> Result<(), CompileError> {
        let mut i = 0;
        while i < self.defined_in.len() {
            let (fn_id, env) = self.defined_in[i].clone();
            if !self.instantiated[fn_id] {
                let args = vec![Type::Any; self.fns[fn_id].arity];
                self.instantiate(fn_id, args, env)?;
            }
            i += 1;
        }
        Ok(())
    }
}
