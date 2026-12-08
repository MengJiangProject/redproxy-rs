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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::error::Error;
use std::fmt;
use std::mem;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Result, bail};
use regex::Regex;

use super::builtins::{self, Builtin};
use super::env::Env;
use super::eval::{self, Code, Cx, EvalLimits, RegexCache};
use super::exhaustiveness::{self, Outcome};
use super::ir::{
    FnDef, LetDef, MatchArm, MatchInfo, MatchPat, Node, NodeKind, PatKind, Pattern, RecItem,
};
use super::typedecl;
use super::types::{EnumDef, FieldDef, FnKind, FunctionType, RecordDef, Type};
use super::value::Value;
use crate::parser::MatchArm as AstArm;
use crate::parser::MatchPat as AstPat;
use crate::parser::{
    AccessKey, BinOp, Binding, Expr, ExprKind, MatchPatKind, RecordItem, Script, Span, SyntaxError,
    UnOp, line_col, parse_script,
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
    pub(super) fn at(src: &str, span: Span, msg: impl Into<String>) -> Self {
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
    literals: BTreeMap<LiteralSlotKey, BTreeSet<Arc<str>>>,
    sites: BTreeSet<RecordSite>,
}

/// One place where a record with literal-only fields is written as the
/// argument of a variant (e.g. `Connector::Derive({ base: "t", port: 1 })`):
/// the keys written in the literal, whether it contains a `..` spread, and
/// the string literals of its literal-only fields.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecordSite {
    pub enum_name: Arc<str>,
    pub variant: Arc<str>,
    /// Keys written out in the literal (not those a spread might add).
    pub keys: BTreeSet<Arc<str>>,
    /// The literal contains a `..` spread, so `keys` may be incomplete.
    pub spread: bool,
    /// The possible string literals of each literal-only field written.
    pub literals: BTreeMap<Arc<str>, BTreeSet<Arc<str>>>,
}

/// Identifies a place that takes a string literal written in the program
/// (see [`FieldDef::literal_only`] and [`VariantDef::literal_only`]): a
/// variant argument (`field` is `None`) or a field of a record argument.
/// A field of a record nested in the argument is `outer.inner`. A record
/// that is not the argument of a variant (e.g. a host function parameter)
/// has the empty `enum_name` and its type name as `variant`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LiteralSlotKey {
    pub enum_name: Arc<str>,
    pub variant: Arc<str>,
    pub field: Option<Arc<str>>,
}

impl LiteralSlotKey {
    pub fn new(enum_name: &str, variant: &str, field: Option<&str>) -> Self {
        LiteralSlotKey {
            enum_name: enum_name.into(),
            variant: variant.into(),
            field: field.map(Into::into),
        }
    }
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

    /// The string literals the program writes at a literal-only place, from
    /// every constructor in the program, including those in functions that
    /// are never called. `None` if there are none.
    ///
    /// ```
    /// use milu::script::{Env, EnumDef, Type, compile};
    ///
    /// let c = EnumDef::new("C").with_literal_variant("Static", Type::String);
    /// let env = Env::new().with_enum(c);
    /// let p = compile(r#"C::Static("a")"#, &env).unwrap();
    /// let lits = p.referenced_literals("C", "Static", None).unwrap();
    /// assert!(lits.contains("a"));
    /// ```
    pub fn referenced_literals(
        &self,
        enum_name: &str,
        variant: &str,
        field: Option<&str>,
    ) -> Option<&BTreeSet<Arc<str>>> {
        self.literals
            .get(&LiteralSlotKey::new(enum_name, variant, field))
    }

    /// The record literals written as the argument of `enum_name::variant`
    /// whose type has literal-only fields, with the keys each one writes.
    /// Includes functions that are never called.
    pub fn record_sites<'a>(
        &'a self,
        enum_name: &'a str,
        variant: &'a str,
    ) -> impl Iterator<Item = &'a RecordSite> + 'a {
        self.sites
            .iter()
            .filter(move |s| &*s.enum_name == enum_name && &*s.variant == variant)
    }

    /// All literal-only places the program fills, with their literals.
    pub fn literal_slots(&self) -> impl Iterator<Item = (&LiteralSlotKey, &BTreeSet<Arc<str>>)> {
        self.literals.iter()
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
        eval::conform(v, &self.code.output_type, false, &mut cx).await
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

/// Compiles `src` against the host declarations in `env`. The source is
/// zero or more top-level `type` declarations followed by an expression.
pub fn compile(src: &str, env: &Env) -> Result<Program, CompileError> {
    let script = parse_script(src)?;
    compile_script_ast(&script, src, env)
}

/// Compiles an already parsed script (declarations and expression); `src`
/// is the text it was parsed from (used for error positions).
pub fn compile_script_ast(script: &Script, src: &str, env: &Env) -> Result<Program, CompileError> {
    if script.types.is_empty() {
        return compile_expr(&script.body, src, env);
    }
    let env = typedecl::lower_types(&script.types, src, env)?;
    compile_expr(&script.body, src, &env)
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
        arms: 0,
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
        literals: BTreeMap::new(),
        sites: BTreeSet::new(),
        lit_ctx: None,
        lit_path: Vec::new(),
        bare_ok: false,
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

    let literals = mem::take(&mut ck.literals);
    let sites = mem::take(&mut ck.sites);
    let output_type = ty.coerced();
    let code = Code {
        fns,
        lets,
        root,
        host_fns: env.functions.iter().map(|f| f.imp.clone()).collect(),
        regex_cache: RegexCache::default(),
        output_type: output_type.clone(),
    };
    Ok(Program {
        code: Arc::new(code),
        output_type,
        globals: env.globals.len(),
        literals,
        sites,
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
    /// The variables bound by the pattern of a `match` arm.
    Arm {
        names: Vec<String>,
    },
}

enum Resolved {
    Arg {
        up: u32,
        idx: u32,
    },
    Bind {
        up: u32,
        idx: u32,
    },
    Slot {
        up: u32,
        idx: u32,
    },
    LocalFn {
        up: u32,
        fn_id: usize,
    },
    Global(u32),
    HostFn(u32),
    Builtin(Builtin),
    /// The prelude constructors `None` and `Some`.
    OptionNone,
    OptionSome,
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
    /// Number of `match` arms lowered so far (their ids).
    arms: usize,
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
                Scope::Arm { names } => {
                    if let Some(idx) = names.iter().rposition(|p| p == name) {
                        found = Some(Resolved::Bind {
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
        match name {
            "None" => return Ok(Resolved::OptionNone),
            "Some" => return Ok(Resolved::OptionSome),
            _ => {}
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
            ExprKind::Integer(_)
            | ExprKind::Boolean(_)
            | ExprKind::String(_)
            | ExprKind::Record(_)
            | ExprKind::Variant { .. } => self.lower_adt(e)?,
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
            ExprKind::Match(scrutinee, arms) => self.lower_match(scrutinee, arms)?,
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
    fn lower_ident(&mut self, name: &str, span: Span) -> Result<NodeKind, CompileError> {
        Ok(match self.resolve(name, span)? {
            Resolved::Arg { up, idx } => NodeKind::Arg { up, idx },
            Resolved::Bind { up, idx } => NodeKind::Bind { up, idx },
            Resolved::Slot { up, idx } => NodeKind::Slot { up, idx },
            Resolved::LocalFn { up, fn_id } => NodeKind::LocalFn { up, fn_id },
            Resolved::Global(i) => NodeKind::Global(i),
            Resolved::HostFn(i) => NodeKind::HostFn(i),
            Resolved::Builtin(b) => NodeKind::Builtin(b),
            Resolved::OptionNone => NodeKind::OptionNone,
            Resolved::OptionSome => {
                return Err(self.err(
                    span,
                    "`Some` is a constructor and needs an argument: `Some(x)`",
                ));
            }
        })
    }

    #[inline(never)]
    fn lower_adt(&mut self, e: &Expr) -> Result<NodeKind, CompileError> {
        match &e.kind {
            ExprKind::Integer(i) => Ok(NodeKind::Const(Value::Integer(*i))),
            ExprKind::Boolean(b) => Ok(NodeKind::Const(Value::Boolean(*b))),
            ExprKind::String(s) => Ok(NodeKind::Const(Value::from(s.as_str()))),
            ExprKind::Record(items) => self.lower_record(items),
            ExprKind::Variant {
                enum_name,
                variant,
                arg,
            } => self.lower_variant(enum_name, variant, arg.as_deref(), e.span),
            _ => Err(self.err(e.span, "internal error: not a record or variant")),
        }
    }

    #[inline(never)]
    fn lower_record(&mut self, items: &[RecordItem]) -> Result<NodeKind, CompileError> {
        let mut seen: HashSet<&str> = HashSet::new();
        for item in items {
            if let RecordItem::Field(k, v) = item
                && !seen.insert(k.as_str())
            {
                return Err(self.err(v.span, format!("duplicate field `{k}` in record")));
            }
        }
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            match item {
                RecordItem::Field(k, v) => {
                    out.push(RecItem::Field(Arc::from(k.as_str()), self.lower(v)?));
                }
                RecordItem::Spread(v) => out.push(RecItem::Spread(self.lower(v)?)),
            }
        }
        Ok(NodeKind::Record(out))
    }

    #[inline(never)]
    fn lower_variant(
        &mut self,
        enum_name: &str,
        variant: &str,
        arg: Option<&Expr>,
        span: Span,
    ) -> Result<NodeKind, CompileError> {
        if enum_name == "Option" {
            return match (variant, arg) {
                ("None", None) => Ok(NodeKind::OptionNone),
                ("None", Some(_)) => Err(self.err(span, "`Option::None` takes no argument")),
                ("Some", Some(a)) => Ok(NodeKind::OptionSome(self.boxed(a)?)),
                ("Some", None) => {
                    Err(self.err(span, "`Option::Some` needs an argument: `Option::Some(x)`"))
                }
                _ => Err(self.err(
                    span,
                    format!("enum `Option` has no variant `{variant}` (it has `None` and `Some`)"),
                )),
            };
        }
        let Some(def) = self.env.enum_def(enum_name) else {
            return Err(self.err(span, format!("unknown enum `{enum_name}`")));
        };
        let Some(tag) = def.variant_index(variant) else {
            let names: Vec<&str> = def.variants.iter().map(|v| &*v.name).collect();
            return Err(self.err(
                span,
                format!(
                    "enum `{enum_name}` has no variant `{variant}` (variants: {})",
                    names.join(", ")
                ),
            ));
        };
        let def = def.clone();
        let vd = &def.variants[tag];
        let payload = match (&vd.payload, arg) {
            (Some(_), Some(a)) => Some(self.boxed(a)?),
            (None, None) => None,
            (Some(t), None) => {
                return Err(self.err(
                    span,
                    format!("`{enum_name}::{variant}` needs an argument of type {t}"),
                ));
            }
            (None, Some(_)) => {
                return Err(self.err(span, format!("`{enum_name}::{variant}` takes no argument")));
            }
        };
        Ok(NodeKind::Variant {
            enum_def: def,
            tag: tag as u16,
            payload,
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
            Resolved::Bind { up, idx } => NodeKind::Bind { up, idx },
            Resolved::Slot { up, idx } => NodeKind::Slot { up, idx },
            Resolved::Global(i) => NodeKind::Global(i),
            Resolved::OptionSome => {
                if args.len() != 1 {
                    return Err(self.err(span, "`Some` takes exactly one argument: `Some(x)`"));
                }
                return Ok(NodeKind::OptionSome(Box::new(self.lower(&args[0])?)));
            }
            Resolved::OptionNone => NodeKind::OptionNone,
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

    #[inline(never)]
    fn lower_match(&mut self, scrutinee: &Expr, arms: &[AstArm]) -> Result<NodeKind, CompileError> {
        let scrutinee = self.boxed(scrutinee)?;
        let mut out = Vec::with_capacity(arms.len());
        for arm in arms {
            out.push(self.lower_arm(arm)?);
        }
        Ok(NodeKind::Match {
            scrutinee,
            arms: out,
            info: Box::default(),
        })
    }

    /// One arm: its pattern and, in a scope holding the variables the
    /// pattern binds, the guard and the body.
    fn lower_arm(&mut self, arm: &AstArm) -> Result<MatchArm, CompileError> {
        let mut names = Vec::new();
        let pat = self.lower_pat(&arm.pat, &mut names)?;
        let id = self.arms;
        self.arms += 1;
        let nbinds = names.len();
        if nbinds > 0 {
            self.scopes.push(Scope::Arm { names });
        }
        let guard = arm.guard.as_ref().map(|g| self.lower(g)).transpose();
        let body = self.lower(&arm.body);
        if nbinds > 0 {
            self.scopes.pop();
        }
        Ok(MatchArm {
            id,
            pat,
            nbinds,
            guard: guard?,
            body: body?,
        })
    }

    fn lower_pat(&mut self, p: &AstPat, names: &mut Vec<String>) -> Result<MatchPat, CompileError> {
        let span = p.span;
        let kind = match &p.kind {
            MatchPatKind::Wild => PatKind::Wild,
            MatchPatKind::Integer(i) => PatKind::Int(*i),
            MatchPatKind::Boolean(b) => PatKind::Bool(*b),
            MatchPatKind::String(s) => PatKind::Str(Arc::from(s.as_str())),
            MatchPatKind::Ident(n) => match n.as_str() {
                "None" => PatKind::None,
                "Some" => {
                    return Err(self.err(
                        span,
                        "`Some` is a constructor and needs an argument: `Some(p)`",
                    ));
                }
                _ => {
                    if names.contains(n) {
                        return Err(self.err(
                            span,
                            format!("variable `{n}` is bound more than once in the same pattern"),
                        ));
                    }
                    names.push(n.clone());
                    PatKind::Bind(names.len() as u32 - 1)
                }
            },
            MatchPatKind::Ctor(n, arg) => match n.as_str() {
                "Some" => PatKind::Some(Box::new(self.lower_pat(arg, names)?)),
                "None" => return Err(self.err(span, "`None` takes no argument")),
                _ => {
                    return Err(self.err(
                        span,
                        format!(
                            "unknown constructor `{n}` in a pattern; \
                             write `Some(p)` or `Enum::Variant(p)`"
                        ),
                    ));
                }
            },
            MatchPatKind::Variant {
                enum_name,
                variant,
                arg,
            } => self.lower_variant_pat(enum_name, variant, arg.as_deref(), span, names)?,
            MatchPatKind::Record { fields, rest } => {
                let mut out = Vec::with_capacity(fields.len());
                for (k, fp) in fields {
                    out.push((Arc::from(k.as_str()), self.lower_pat(fp, names)?));
                }
                PatKind::Record {
                    fields: out,
                    rest: *rest,
                }
            }
            MatchPatKind::Tuple(items) => PatKind::Tuple(
                items
                    .iter()
                    .map(|i| self.lower_pat(i, names))
                    .collect::<Result<_, _>>()?,
            ),
        };
        Ok(MatchPat { kind, span })
    }

    #[inline(never)]
    fn lower_variant_pat(
        &mut self,
        enum_name: &str,
        variant: &str,
        arg: Option<&AstPat>,
        span: Span,
        names: &mut Vec<String>,
    ) -> Result<PatKind, CompileError> {
        if enum_name == "Option" {
            return match (variant, arg) {
                ("None", None) => Ok(PatKind::None),
                ("None", Some(_)) => Err(self.err(span, "`Option::None` takes no argument")),
                ("Some", Some(a)) => Ok(PatKind::Some(Box::new(self.lower_pat(a, names)?))),
                ("Some", None) => {
                    Err(self.err(span, "`Option::Some` needs an argument: `Option::Some(p)`"))
                }
                _ => Err(self.err(
                    span,
                    format!("enum `Option` has no variant `{variant}` (it has `None` and `Some`)"),
                )),
            };
        }
        let Some(def) = self.env.enum_def(enum_name) else {
            return Err(self.err(span, format!("unknown enum `{enum_name}`")));
        };
        let Some(tag) = def.variant_index(variant) else {
            let vs: Vec<&str> = def.variants.iter().map(|v| &*v.name).collect();
            return Err(self.err(
                span,
                format!(
                    "enum `{enum_name}` has no variant `{variant}` (variants: {})",
                    vs.join(", ")
                ),
            ));
        };
        let def = def.clone();
        let payload = match (&def.variants[tag].payload, arg) {
            (Some(_), Some(a)) => Some(Box::new(self.lower_pat(a, names)?)),
            (None, None) => None,
            (Some(t), None) => {
                return Err(self.err(
                    span,
                    format!(
                        "`{enum_name}::{variant}` has a payload of type {t}; \
                         write `{enum_name}::{variant}(p)`"
                    ),
                ));
            }
            (None, Some(_)) => {
                return Err(self.err(span, format!("`{enum_name}::{variant}` takes no payload")));
            }
        };
        Ok(PatKind::Variant {
            enum_def: def,
            tag: tag as u16,
            payload,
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

/// State of one walk of `literal_strings`: slots already visited and a
/// node budget.
#[derive(Default)]
struct LitWalk {
    seen: std::collections::HashSet<(usize, u32)>,
    budget: usize,
}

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
    Call {
        fn_id: usize,
        args: Vec<Type>,
    },
    Let {
        let_id: usize,
    },
    /// The variables bound by the pattern of `match` arm `arm_id`.
    Arm {
        arm_id: usize,
        types: Vec<Type>,
    },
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
///
/// Options are compatible if their contents are (`None` is `Option<never>`).
/// Enums are compatible if they are the same enum. A record is compatible
/// with a record type if it has all the required fields with compatible
/// types and no field the target does not declare (unless it allows them);
/// an optional field may be omitted, or hold a bare value or an option. A
/// record type with `literal_only` fields accepts only a record literal
/// written where it is expected (see [`Checker::check_record`]), so no
/// other record type is compatible with it.
///
/// Allocation free; [`explain_mismatch`] says why this returns false.
pub(crate) fn compatible(t: &Type, want: &Type) -> bool {
    compatible_with(t, want, false)
}

/// `compatible`; with `allow_literal`, a target with `literal_only` fields
/// is accepted (the caller has checked that the value is a record literal
/// written in place, see [`inline_literal`]).
fn compatible_with(t: &Type, want: &Type, allow_literal: bool) -> bool {
    match (t, want) {
        (Type::Never | Type::Any, _) | (_, Type::Any) => true,
        (Type::Object(o), _) if !matches!(want, Type::Object(_)) => o
            .value()
            .is_some_and(|v| compatible_with(v, want, allow_literal)),
        (Type::Array(a), Type::Array(b)) => compatible_with(a, b, allow_literal),
        (Type::Tuple(a), Type::Tuple(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|(x, y)| compatible_with(x, y, allow_literal))
        }
        (Type::Option(a), Type::Option(b)) => compatible_with(a, b, allow_literal),
        (Type::Record(a), Type::Record(b)) => {
            // equal types are no proof of a literal: the value may be a
            // field copied out of another variant
            if !allow_literal && b.has_literal_field() {
                return false;
            }
            Arc::ptr_eq(a, b)
                || (a.fingerprint == b.fingerprint && a == b)
                || compatible_record(a, b, allow_literal)
        }
        (Type::Enum(a), Type::Enum(b)) => a.id == b.id,
        _ => t == want,
    }
}

/// Whether `node` builds its value from record literals written in place
/// (through `if`, `let`, `match`, options, arrays and tuples), not from a
/// binding, a function result or a variant payload that happens to have
/// the same type.
fn inline_literal(node: &Node) -> bool {
    match &node.kind {
        NodeKind::Record(_) | NodeKind::OptionNone => true,
        NodeKind::OptionSome(a) => inline_literal(a),
        NodeKind::Let { body, .. } => inline_literal(body),
        NodeKind::If(_, a, b) => inline_literal(a) && inline_literal(b),
        NodeKind::Array(items) | NodeKind::Tuple(items) => items.iter().all(inline_literal),
        NodeKind::Match { arms, .. } => arms.iter().all(|a| inline_literal(&a.body)),
        _ => false,
    }
}

/// `compatible` for records; `allow_literal` accepts a target with
/// `literal_only` fields (the caller has checked those fields).
fn compatible_record(a: &RecordDef, b: &RecordDef, allow_literal: bool) -> bool {
    if !allow_literal && b.has_literal_field() {
        return false;
    }
    for (k, f) in &b.fields {
        match a.fields.get(k) {
            Some(af) => {
                let ok = compatible_with(&af.ty, &f.ty, allow_literal)
                    || matches!(&f.ty, Type::Option(inner) if f.optional && compatible_with(&af.ty, inner, allow_literal));
                if !ok {
                    return false;
                }
            }
            None if f.optional => {}
            None => return false,
        }
    }
    b.allow_unknown || a.fields.keys().all(|k| b.fields.contains_key(k))
}

/// Why `compatible(actual, want)` is false, e.g. `field 'auth.username':
/// expected string, got integer` or `missing field 'port'`. Only for error
/// messages (it allocates); `""` if the types are compatible.
pub(crate) fn explain_mismatch(actual: &Type, want: &Type) -> String {
    explain(actual, want, &mut Vec::new(), false)
}

fn explain(actual: &Type, want: &Type, path: &mut Vec<Arc<str>>, allow_literal: bool) -> String {
    let at = |msg: String, path: &[Arc<str>]| {
        if path.is_empty() {
            msg
        } else {
            format!("field '{}': {msg}", path.join("."))
        }
    };
    match (actual, want) {
        _ if compatible(actual, want) => String::new(),
        (Type::Option(a), Type::Option(b)) => explain(a, b, path, false),
        (Type::Array(a), Type::Array(b)) => explain(a, b, path, false),
        (Type::Record(a), Type::Record(b)) => {
            if !allow_literal && b.has_literal_field() {
                let names: Vec<&str> = b
                    .fields
                    .iter()
                    .filter(|(_, f)| f.literal_only)
                    .map(|(k, _)| &**k)
                    .collect();
                return at(
                    format!(
                        "{want} can only be built by a record literal written in the constructor \
                         (fields {} must be string literals); it cannot come from a binding, \
                         a function result or a spread",
                        names.join(", ")
                    ),
                    path,
                );
            }
            for (k, f) in &b.fields {
                match a.fields.get(k) {
                    Some(af) => {
                        path.push(k.clone());
                        let m = if f.optional
                            && let Type::Option(inner) = &f.ty
                            && !compatible(&af.ty, &f.ty)
                        {
                            explain(&af.ty, inner, path, false)
                        } else {
                            explain(&af.ty, &f.ty, path, false)
                        };
                        path.pop();
                        if !m.is_empty() {
                            return m;
                        }
                    }
                    None if f.optional => {}
                    None => {
                        let full: Vec<&str> = path
                            .iter()
                            .map(|p| &**p)
                            .chain(std::iter::once(&**k))
                            .collect();
                        return format!("missing field '{}'", full.join("."));
                    }
                }
            }
            if !b.allow_unknown {
                for k in a.fields.keys() {
                    if !b.fields.contains_key(k) {
                        let full: Vec<&str> = path
                            .iter()
                            .map(|p| &**p)
                            .chain(std::iter::once(&**k))
                            .collect();
                        return format!("unknown field '{}'", full.join("."));
                    }
                }
            }
            at(format!("expected {want}, got {actual}"), path)
        }
        _ => at(format!("expected {want}, got {actual}"), path),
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
        (Type::Option(x), Type::Option(y)) => join(x, y).map(Type::option_of),
        (Type::Enum(x), Type::Enum(y)) if x.id == y.id => Some(a.clone()),
        (Type::Record(x), Type::Record(y)) => join_records(x, y, a),
        _ => None,
    }
}

/// Join of two record types: the same definition stays as it is (keeping
/// its name and optional fields); two anonymous records with the same
/// fields join field by field.
fn join_records(x: &Arc<RecordDef>, y: &Arc<RecordDef>, a: &Type) -> Option<Type> {
    if Arc::ptr_eq(x, y) || x == y {
        return Some(a.clone());
    }
    let anon = |d: &RecordDef| {
        d.name.is_none()
            && !d.allow_unknown
            && d.fields.values().all(|f| !f.optional && !f.literal_only)
    };
    if !anon(x) || !anon(y) || x.fields.len() != y.fields.len() {
        return None;
    }
    let mut fields = BTreeMap::new();
    for (k, fx) in &x.fields {
        let fy = y.fields.get(k)?;
        let ty = join(&fx.ty, &fy.ty)?;
        fields.insert(
            k.clone(),
            FieldDef {
                ty,
                optional: false,
                literal_only: false,
            },
        );
    }
    Some(Type::Record(Arc::new(RecordDef::from_parts(
        None, fields, false,
    ))))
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
    /// String literals found at literal-only places. Not journaled: a
    /// fixpoint round or a repeated instantiation adds the same literals
    /// again, and a set union is idempotent.
    literals: BTreeMap<LiteralSlotKey, BTreeSet<Arc<str>>>,
    /// Record literals with literal-only fields written as variant
    /// arguments; a set, so repeated instantiations add nothing.
    sites: BTreeSet<RecordSite>,
    /// The variant (or record type) whose argument is being checked, for
    /// the keys of `literals`.
    lit_ctx: Option<(Arc<str>, Arc<str>)>,
    /// Field names from the argument down to the record being checked.
    lit_path: Vec<Arc<str>>,
    /// The expression being checked is the value of an optional record
    /// field, so a bare value is as good as an option there.
    bare_ok: bool,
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
            return Err(TyErr::Msg(mismatch_message(i, a, p)));
        }
    }
    Ok(ret.clone())
}

#[cold]
#[inline(never)]
fn mismatch_message(i: usize, a: &Type, p: &Type) -> String {
    let mut msg = format!(
        "argument {} type mismatch, required: {p} provided: {a}",
        i + 1
    );
    // records say which field does not fit
    let why = explain_mismatch(a, p);
    if !why.is_empty() && !why.starts_with("expected ") {
        msg.push_str(&format!(" ({why})"));
    }
    msg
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
        Type::Record(_) | Type::Enum(_) | Type::Option(_) => Some(format!(
            "cannot interpolate {t} into a template; use to_string(...)"
        )),
    }
}

/// The type of a constant (only literals occur, but every value has one).
fn const_type(v: &Value) -> Type {
    fn items(s: &[Value]) -> Vec<Type> {
        s.iter().map(const_type).collect()
    }
    match v {
        Value::Integer(_) => Type::Integer,
        Value::Boolean(_) => Type::Boolean,
        Value::String(_) => Type::String,
        Value::Array(s) => Type::array_of(
            items(s)
                .iter()
                .try_fold(Type::Never, |acc, t| join(&acc, t))
                .unwrap_or(Type::Any),
        ),
        Value::Tuple(s) => Type::Tuple(items(s)),
        Value::Record(r) => {
            let fields = r
                .fields()
                .iter()
                .map(|(k, x)| {
                    let f = FieldDef {
                        ty: const_type(x),
                        optional: false,
                        literal_only: false,
                    };
                    (k.clone(), f)
                })
                .collect();
            Type::Record(Arc::new(RecordDef::from_parts(None, fields, false)))
        }
        Value::Variant(var) if var.is_option() => {
            Type::option_of(var.payload().map_or(Type::Never, const_type))
        }
        // only produced by the host, not by literals
        Value::Variant(_) | Value::Object(_) | Value::Function(_) => Type::Any,
    }
}

/// The reason a value of type `t` does not fit `want`, for messages.
fn mismatch_text(t: &Type, want: &Type) -> String {
    let why = explain_mismatch(t, want);
    if why.starts_with("expected ") {
        why
    } else {
        format!("expected {want}, got {t}: {why}")
    }
}

/// Like `mismatch_text` for a record literal checked against a record type
/// with literal-only fields (those were already checked).
fn mismatch_text_lit(t: &Type, want: &Type) -> String {
    let (Type::Record(a), Type::Record(b)) = (t, want) else {
        return mismatch_text(t, want);
    };
    let why = explain(&Type::Record(a.clone()), want, &mut Vec::new(), true);
    let _ = b;
    if why.starts_with("expected ") {
        why
    } else {
        format!("expected {want}, got {t}: {why}")
    }
}

/// Why a value of type `t` is not accepted for `want`, which has
/// `literal_only` parts, though it is not written in place.
fn not_inline_text(t: &Type, want: &Type) -> String {
    let why = explain_mismatch(t, want);
    if why.is_empty() || why.starts_with("expected ") {
        format!(
            "{want} can only be built by a record literal written in the constructor; it \
             cannot come from a binding, a function result or a variant argument"
        )
    } else {
        format!("expected {want}, got {t}: {why}")
    }
}

/// What a node is, for "must be a literal, not ..." messages.
fn describe_node(k: &NodeKind) -> &'static str {
    match k {
        NodeKind::Arg { .. } => "a function parameter",
        NodeKind::Global(_) => "a global value",
        NodeKind::Template(_) | NodeKind::Text(_) => "a template",
        NodeKind::Call(..)
        | NodeKind::CallLocal { .. }
        | NodeKind::CallBuiltin { .. }
        | NodeKind::CallHost { .. } => "a function call",
        NodeKind::Const(_) => "a value that is not a string",
        NodeKind::Record(_) => "a record",
        _ => "another expression",
    }
}

/// `t` is the expected type itself or compatible with it.
fn fits(t: &Type, want: &Type) -> bool {
    t == want || compatible(t, want)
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

    #[inline(always)]
    fn check(&mut self, node: &Node, env: &TEnv) -> Result<Type, CompileError> {
        self.check_exp(node, env, None)
    }

    /// Checks `node`, which is used where `expected` (if any) is wanted.
    /// The expectation is only a hint passed down to the nodes that can use
    /// it (variant arguments, host function arguments, both branches of an
    /// `if`, the body of a `let`, record fields); the caller still checks
    /// that the returned type is compatible. It is not part of any cache
    /// key: a `let` binding or function instantiation is checked without
    /// it.
    fn check_exp(
        &mut self,
        node: &Node,
        env: &TEnv,
        expected: Option<&Type>,
    ) -> Result<Type, CompileError> {
        if self.depth >= MAX_CHECK_DEPTH {
            return Err(self.too_deep(node.span));
        }
        self.depth += 1;
        let r = self.check_inner(node, env, expected);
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
    /// A value for a place whose type has `literal_only` parts must be
    /// written in place: not a binding, a function result or the payload
    /// of another variant, even if its type is the same.
    fn need_inline(&self, node: &Node, t: &Type, want: &Type) -> Result<(), CompileError> {
        if want.has_literal_only() && !inline_literal(node) {
            return Err(self.err(node.span, not_inline_text(t, want)));
        }
        Ok(())
    }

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
    fn check_inner(
        &mut self,
        node: &Node,
        env: &TEnv,
        expected: Option<&Type>,
    ) -> Result<Type, CompileError> {
        let span = node.span;
        match &node.kind {
            NodeKind::Const(v) => Ok(const_type(v)),
            NodeKind::Arg { up, idx } => self.arg_type(*up, *idx, env, span),
            NodeKind::Bind { up, idx } => self.bind_type(*up, *idx, env, span),
            NodeKind::Slot { up, idx } => self.check_slot(*up, *idx, env, span),
            NodeKind::LocalFn { up, fn_id } => self.check_local_fn(*up, *fn_id, env, span),
            NodeKind::Global(i) => Ok(self.env.globals[*i as usize].1.clone()),
            NodeKind::HostFn(i) => Ok(self.host_fn_type(*i)),
            NodeKind::Builtin(b) => Ok(builtin_type(*b)),
            NodeKind::Array(items) => self.check_array(items, env, expected),
            NodeKind::Tuple(items) => self.check_tuple(items, env, span, expected),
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
            NodeKind::If(c, a, b) => self.check_if(c, a, b, env, span, expected),
            NodeKind::Let { let_id, body } => self.check_let(*let_id, body, env, expected),
            NodeKind::Match {
                scrutinee,
                arms,
                info,
            } => self.check_match(scrutinee, arms, info, env, span, expected),
            NodeKind::Record(_)
            | NodeKind::Variant { .. }
            | NodeKind::OptionNone
            | NodeKind::OptionSome(_) => self.check_adt(node, env, expected),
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

    fn bind_type(&self, up: u32, idx: u32, env: &TEnv, span: Span) -> Result<Type, CompileError> {
        match frame_at(env, up).map(|f| &f.kind) {
            Some(TFrameKind::Arm { types, .. }) => types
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
        expected: Option<&Type>,
    ) -> Result<Type, CompileError> {
        let mut ts = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            let want = match expected {
                Some(Type::Tuple(w)) if w.len() == items.len() => Some(&w[i]),
                _ => None,
            };
            let t = self.check_exp(item, env, want)?;
            if let Some(w) = want {
                self.need_inline(item, &t, w)?;
            }
            ts.push(t);
        }
        self.bounded(Type::Tuple(ts), span)
    }

    #[inline(never)]
    fn check_array(
        &mut self,
        items: &[Node],
        env: &TEnv,
        expected: Option<&Type>,
    ) -> Result<Type, CompileError> {
        let want = match expected {
            Some(Type::Array(w)) if !matches!(**w, Type::Any | Type::Never) => Some(&**w),
            _ => None,
        };
        let mut t = Type::Never;
        let mut all_fit = want.is_some();
        for item in items {
            let it = self.check_exp(item, env, want)?;
            if let Some(w) = want {
                self.need_inline(item, &it, w)?;
            }
            all_fit &= want.is_some_and(|w| fits(&it, w));
            t = match join(&t, &it) {
                Some(j) => j,
                // elements that differ in optional fields still all fit the
                // element type that is expected
                None if all_fit => {
                    return self.check_array_fit(items, env, want);
                }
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
        if let Some(w) = want
            && all_fit
            && !matches!(w, Type::Any | Type::Never)
            && t != *w
        {
            return Ok(Type::array_of(w.clone()));
        }
        Ok(Type::array_of(t))
    }

    /// The type of an array literal whose elements do not join but all fit
    /// the expected element type: the expected array type. `want` is the
    /// element type; the elements were checked against it by the caller up
    /// to the first one that did not join, so the rest are checked here.
    #[cold]
    #[inline(never)]
    fn check_array_fit(
        &mut self,
        items: &[Node],
        env: &TEnv,
        want: Option<&Type>,
    ) -> Result<Type, CompileError> {
        let Some(w) = want else {
            return Err(self.internal(Span::default()));
        };
        for item in items {
            let it = self.check_exp(item, env, want)?;
            if !fits(&it, w) {
                return Err(self.err(
                    item.span,
                    format!(
                        "array member must have same type: required type={w}, mismatch type={it}"
                    ),
                ));
            }
        }
        Ok(Type::array_of(w.clone()))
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
            Type::Record(def) => match def.fields.get(name) {
                Some(f) => Ok(f.ty.clone()),
                None if def.allow_unknown => Ok(Type::Any),
                None => {
                    let names: Vec<&str> = def.fields.keys().map(|k| &**k).collect();
                    Err(self.err(
                        span,
                        format!(
                            "{} has no field `{name}` (fields: {})",
                            Type::Record(def.clone()),
                            names.join(", ")
                        ),
                    ))
                }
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
        // host functions have declared parameter types to pass down
        let at = match &ft {
            Type::Function(f) if matches!(&f.0, FnKind::Signature { params, .. } if params.len() == args.len()) =>
            {
                let FnKind::Signature { params, .. } = &f.0 else {
                    return Err(self.internal(span));
                };
                // literals are only collected for the arguments of a variant
                let saved = (self.lit_ctx.take(), mem::take(&mut self.lit_path));
                let bare = mem::replace(&mut self.bare_ok, false);
                let r = args
                    .iter()
                    .zip(params)
                    .enumerate()
                    .map(|(i, (a, p))| {
                        let t = self.check_exp(a, env, Some(p))?;
                        if p.has_literal_only() {
                            // written in place, and then it must fit
                            if !inline_literal(a) || !compatible_with(&t, p, true) {
                                return Err(self.err(a.span, mismatch_message(i, &t, p)));
                            }
                            return Ok(Type::Never);
                        }
                        Ok(t)
                    })
                    .collect::<Result<Vec<_>, CompileError>>();
                self.bare_ok = bare;
                (self.lit_ctx, self.lit_path) = saved;
                r?
            }
            _ => self.check_all(args, env)?,
        };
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
        expected: Option<&Type>,
    ) -> Result<Type, CompileError> {
        let tc = self.check(c, env)?;
        if !compatible(&tc, &Type::Boolean) {
            return Err(self.err(c.span, format!("Condition type {tc} is not a Boolean")));
        }
        let ta = self.check_exp(a, env, expected)?;
        let tb = self.check_exp(b, env, expected)?;
        // When both branches fit the expected type it is the type of the
        // `if`, even if the branches differ (one omits an optional field)
        // or the expected type only accepts a literal written in place.
        if let Some(e) = expected
            && !matches!(e, Type::Any | Type::Never)
            && (e.has_literal_only() || join(&ta, &tb).is_none())
            && self.fits_here(&ta, e)
            && self.fits_here(&tb, e)
        {
            return Ok(e.clone());
        }
        join(&ta, &tb).ok_or_else(|| {
            self.err(
                span,
                format!("Condition return type must be same: {ta} {tb}"),
            )
        })
    }

    #[inline(never)]
    /// `fits`, also accepting a bare value for an expected option where
    /// that is allowed (the value of an optional field).
    fn fits_here(&self, t: &Type, want: &Type) -> bool {
        fits(t, want) || (self.bare_ok && matches!(want, Type::Option(inner) if fits(t, inner)))
    }

    /// `match`: checks each pattern against the scrutinee type, then the
    /// guards and bodies in the scope of the pattern variables, then
    /// exhaustiveness and reachability.
    #[inline(never)]
    fn check_match(
        &mut self,
        scrutinee: &Node,
        arms: &[MatchArm],
        info: &MatchInfo,
        env: &TEnv,
        span: Span,
        expected: Option<&Type>,
    ) -> Result<Type, CompileError> {
        // bindings keep the type of the scrutinee (a host object stays one)
        let ts = self.check(scrutinee, env)?;
        let mut tys: Vec<(Span, Type)> = Vec::with_capacity(arms.len());
        for arm in arms {
            let frame = self.arm_frame(&ts, arm, env)?;
            if let Some(g) = &arm.guard {
                let tg = self.check(g, &frame)?;
                if !compatible(&tg, &Type::Boolean) {
                    return Err(self.err(g.span, format!("match guard type {tg} is not a Boolean")));
                }
            }
            let tb = self.check_exp(&arm.body, &frame, expected)?;
            tys.push((arm.body.span, tb));
        }
        self.check_arms(&shallow(&ts), arms, info, span)?;
        self.join_arms(tys, expected)
    }

    /// The type of the whole `match`: the arms' types joined; if they do
    /// not join but all fit the expected type, that type.
    fn join_arms(
        &self,
        tys: Vec<(Span, Type)>,
        expected: Option<&Type>,
    ) -> Result<Type, CompileError> {
        let joined = tys
            .iter()
            .try_fold(Type::Never, |acc, (_, t)| join(&acc, t));
        if let Some(e) = expected
            && !matches!(e, Type::Any | Type::Never)
            && (e.has_literal_only() || joined.is_none())
            && tys.iter().all(|(_, t)| self.fits_here(t, e))
        {
            return Ok(e.clone());
        }
        if let Some(j) = joined {
            return Ok(j);
        }
        let mut acc = Type::Never;
        for (sp, t) in &tys {
            match join(&acc, t) {
                Some(j) => acc = j,
                None => {
                    return Err(self.err(
                        *sp,
                        format!("match arms must have the same type: {acc} and {t}"),
                    ));
                }
            }
        }
        Err(self.internal(Span::default()))
    }

    /// Exhaustiveness and reachability of `arms` for a scrutinee of type
    /// `ts`, and the run-time guard for a scrutinee that is `any`.
    fn check_arms(
        &self,
        ts: &Type,
        arms: &[MatchArm],
        info: &MatchInfo,
        span: Span,
    ) -> Result<(), CompileError> {
        if matches!(ts, Type::Never) {
            return Ok(());
        }
        let open_top = matches!(ts, Type::Any);
        let slot = if open_top {
            &info.any_analysis
        } else {
            &info.analysis
        };
        let outcome = slot.get_or_init(|| {
            let list: Vec<(&MatchPat, bool)> =
                arms.iter().map(|a| (&a.pat, a.guard.is_some())).collect();
            exhaustiveness::analyze(&list, open_top)
        });
        match outcome {
            Outcome::Exhaustive => {}
            Outcome::Unreachable(i) => {
                return Err(self.err(
                    arms[*i].pat.span,
                    "unreachable match arm: the earlier arms already match every value this \
                     pattern matches",
                ));
            }
            Outcome::NonExhaustive(w) => {
                return Err(self.err(span, format!("non-exhaustive match, missing: {w}")));
            }
            Outcome::Incompatible => {
                return Err(self.err(span, "match patterns have incompatible types"));
            }
            Outcome::TooComplex => {
                return Err(self.err(
                    span,
                    "match pattern too deeply nested or too wide: exhaustiveness could not be \
                     checked",
                ));
            }
        }
        // With a top-level wildcard or binding arm, a value of another type
        // is not an error: it falls through to that arm.
        if matches!(ts, Type::Any)
            && !arms
                .iter()
                .any(|a| matches!(a.pat.kind, PatKind::Wild | PatKind::Bind(_)))
        {
            let pats: Vec<&MatchPat> = arms.iter().map(|a| &a.pat).collect();
            if let Some(t) = exhaustiveness::infer_type(&pats) {
                let _ = info.guard_ty.set(t);
            }
        }
        Ok(())
    }

    /// The scope of the variables bound by the pattern of `arm` matching a
    /// value of type `ts` (`env` itself if it binds none).
    fn arm_frame(&self, ts: &Type, arm: &MatchArm, env: &TEnv) -> Result<TEnv, CompileError> {
        let mut types = vec![Type::Never; arm.nbinds];
        self.check_pat(&arm.pat, ts, &mut types)?;
        if types.is_empty() {
            return Ok(env.clone());
        }
        Ok(Some(Arc::new(TFrame {
            parent: env.clone(),
            kind: TFrameKind::Arm {
                arm_id: arm.id,
                types,
            },
        })))
    }

    /// Checks that `p` can match a value of type `ty` and records the
    /// types of the variables it binds.
    fn check_pat(&self, p: &MatchPat, ty: &Type, binds: &mut [Type]) -> Result<(), CompileError> {
        let t = shallow(ty);
        let open = matches!(t, Type::Any | Type::Never);
        let bad = |what: &str| self.err(p.span, format!("{what} cannot match a value of type {t}"));
        match &p.kind {
            PatKind::Wild => Ok(()),
            PatKind::Bind(i) => {
                binds[*i as usize] = ty.clone();
                Ok(())
            }
            PatKind::Int(_) if open || t == Type::Integer => Ok(()),
            PatKind::Int(_) => Err(bad("an integer pattern")),
            PatKind::Bool(_) if open || t == Type::Boolean => Ok(()),
            PatKind::Bool(_) => Err(bad("a boolean pattern")),
            PatKind::Str(_) if open || t == Type::String => Ok(()),
            PatKind::Str(_) => Err(bad("a string pattern")),
            PatKind::None if open || matches!(t, Type::Option(_)) => Ok(()),
            PatKind::None => Err(bad("`None`")),
            PatKind::Some(sub) => match &t {
                Type::Option(inner) => self.check_pat(sub, inner, binds),
                Type::Any | Type::Never => self.check_pat(sub, &t, binds),
                _ => Err(bad("`Some(..)`")),
            },
            PatKind::Variant {
                enum_def,
                tag,
                payload,
            } => {
                let ok = open || matches!(&t, Type::Enum(d) if d.id == enum_def.id);
                if !ok {
                    return Err(bad(&format!("a pattern of enum `{}`", enum_def.name)));
                }
                match (payload, &enum_def.variants[*tag as usize].payload) {
                    (Some(sub), Some(pt)) => self.check_pat(sub, pt, binds),
                    _ => Ok(()),
                }
            }
            PatKind::Tuple(items) => match &t {
                Type::Tuple(ts) if ts.len() == items.len() => {
                    for (i, it) in items.iter().zip(ts) {
                        self.check_pat(i, it, binds)?;
                    }
                    Ok(())
                }
                Type::Any | Type::Never => {
                    for i in items {
                        self.check_pat(i, &t, binds)?;
                    }
                    Ok(())
                }
                _ => Err(bad(&format!("a tuple pattern of {} elements", items.len()))),
            },
            PatKind::Record { fields, rest } => match &t {
                Type::Record(def) => {
                    for (k, fp) in fields {
                        match def.fields.get(k) {
                            Some(fd) => self.check_pat(fp, &fd.ty, binds)?,
                            None if def.allow_unknown => self.check_pat(fp, &Type::Any, binds)?,
                            None => {
                                let names: Vec<&str> = def.fields.keys().map(|k| &**k).collect();
                                return Err(self.err(
                                    fp.span,
                                    format!(
                                        "{t} has no field `{k}` (fields: {})",
                                        names.join(", ")
                                    ),
                                ));
                            }
                        }
                    }
                    if !rest {
                        let missing: Vec<&str> = def
                            .fields
                            .keys()
                            .filter(|k| !fields.iter().any(|(n, _)| n == *k))
                            .map(|k| &**k)
                            .collect();
                        if !missing.is_empty() {
                            return Err(self.err(
                                p.span,
                                format!(
                                    "the pattern does not list the fields {}; \
                                     list them or end the pattern with `..`",
                                    missing.join(", ")
                                ),
                            ));
                        }
                    }
                    Ok(())
                }
                Type::Any | Type::Never => {
                    for (_, fp) in fields {
                        self.check_pat(fp, &t, binds)?;
                    }
                    Ok(())
                }
                _ => Err(bad("a record pattern")),
            },
        }
    }

    fn check_let(
        &mut self,
        let_id: usize,
        body: &Node,
        env: &TEnv,
        expected: Option<&Type>,
    ) -> Result<Type, CompileError> {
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
        self.check_exp(body, &Some(frame), expected)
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

    #[inline(never)]
    fn check_adt(
        &mut self,
        node: &Node,
        env: &TEnv,
        expected: Option<&Type>,
    ) -> Result<Type, CompileError> {
        let span = node.span;
        match &node.kind {
            NodeKind::Record(items) => self.check_record(items, env, span, expected),
            NodeKind::Variant {
                enum_def,
                tag,
                payload,
            } => self.check_variant(enum_def, *tag, payload.as_deref(), env, span),
            NodeKind::OptionNone => Ok(Type::option_of(Type::Never)),
            NodeKind::OptionSome(a) => self.check_option_some(a, env, span, expected),
            _ => Err(self.internal(span)),
        }
    }

    #[inline(never)]
    fn check_option_some(
        &mut self,
        a: &Node,
        env: &TEnv,
        span: Span,
        expected: Option<&Type>,
    ) -> Result<Type, CompileError> {
        let inner = match expected {
            Some(Type::Option(t)) => Some(&**t),
            _ => None,
        };
        let ta = self.check_exp(a, env, inner)?;
        if let Some(w) = inner {
            self.need_inline(a, &ta, w)?;
        }
        self.bounded(Type::option_of(ta), span)
    }

    /// `Enum::Variant(arg)`: the argument is checked against the declared
    /// payload type (which is passed down as the expectation).
    #[inline(never)]
    fn check_variant(
        &mut self,
        def: &Arc<EnumDef>,
        tag: u16,
        payload: Option<&Node>,
        env: &TEnv,
        span: Span,
    ) -> Result<Type, CompileError> {
        let vd = &def.variants[tag as usize];
        if let (Some(arg), Some(want)) = (payload, &vd.payload) {
            let key = (def.name.clone(), vd.name.clone());
            let saved = (self.lit_ctx.replace(key), mem::take(&mut self.lit_path));
            let bare = mem::replace(&mut self.bare_ok, false);
            let r = self.check_variant_arg(def, vd, arg, want, env, span);
            self.bare_ok = bare;
            (self.lit_ctx, self.lit_path) = saved;
            r?;
        }
        Ok(Type::Enum(def.clone()))
    }

    fn check_variant_arg(
        &mut self,
        def: &EnumDef,
        vd: &super::types::VariantDef,
        arg: &Node,
        want: &Type,
        env: &TEnv,
        span: Span,
    ) -> Result<(), CompileError> {
        let _ = span;
        let ta = self.check_exp(arg, env, Some(want))?;
        let what = format!("{}::{}", def.name, vd.name);
        let literal = want.has_literal_only();
        if !compatible_with(&ta, want, literal) {
            return Err(self.err(
                arg.span,
                format!("argument of {what}: {}", mismatch_text(&ta, want)),
            ));
        }
        if literal && !inline_literal(arg) {
            return Err(self.err(
                arg.span,
                format!("argument of {what}: {}", not_inline_text(&ta, want)),
            ));
        }
        if vd.literal_only {
            match want {
                Type::Record(_) => {
                    if !matches!(arg.kind, NodeKind::Record(_)) {
                        return Err(self.err(
                            arg.span,
                            format!(
                                "the argument of {what} must be a record written in the constructor"
                            ),
                        ));
                    }
                }
                _ if literal => {}
                _ => {
                    let key = LiteralSlotKey {
                        enum_name: def.name.clone(),
                        variant: vd.name.clone(),
                        field: None,
                    };
                    let place = format!("the argument of {what}");
                    self.collect_literals(arg, env, key, &place, 0)?;
                }
            }
        }
        Ok(())
    }

    /// Checks that `node` is a string literal, or built from literals only
    /// by `if` and `let` bindings, and records them under `key`.
    /// `place` names the checked place in the error message.
    fn collect_literals(
        &mut self,
        node: &Node,
        env: &TEnv,
        key: LiteralSlotKey,
        place: &str,
        depth: usize,
    ) -> Result<Vec<Arc<str>>, CompileError> {
        let mut found = Vec::new();
        let mut walk = LitWalk::default();
        self.literal_strings(node, env, place, depth, &mut walk, &mut found)?;
        self.literals
            .entry(key)
            .or_default()
            .extend(found.iter().cloned());
        Ok(found)
    }

    fn literal_strings(
        &mut self,
        node: &Node,
        env: &TEnv,
        place: &str,
        depth: usize,
        walk: &mut LitWalk,
        out: &mut Vec<Arc<str>>,
    ) -> Result<(), CompileError> {
        if depth >= MAX_CHECK_DEPTH {
            return Err(self.too_deep(node.span));
        }
        walk.budget += 1;
        if walk.budget > MAX_INSTANTIATIONS {
            return Err(self.err(
                node.span,
                "program too complex to type check (too many literal paths)",
            ));
        }
        match &node.kind {
            NodeKind::Const(Value::String(s)) => out.push(s.clone()),
            NodeKind::If(_, a, b) => {
                self.literal_strings(a, env, place, depth + 1, walk, out)?;
                self.literal_strings(b, env, place, depth + 1, walk, out)?;
            }
            NodeKind::OptionSome(a) => self.literal_strings(a, env, place, depth + 1, walk, out)?,
            NodeKind::OptionNone => {}
            NodeKind::Let { let_id, body } => {
                let frame = Some(Arc::new(TFrame {
                    parent: env.clone(),
                    kind: TFrameKind::Let { let_id: *let_id },
                }));
                self.literal_strings(body, &frame, place, depth + 1, walk, out)?;
            }
            NodeKind::Slot { up, idx } => {
                let frame = self.frame(env, *up, node.span)?;
                let TFrameKind::Let { let_id } = frame.kind else {
                    return Err(self.internal(node.span));
                };
                // The union of literals is idempotent: visit each slot once.
                if !walk.seen.insert((Arc::as_ptr(&frame) as usize, *idx)) {
                    return Ok(());
                }
                let lets = self.lets;
                let value = &lets[let_id].values[*idx as usize];
                self.literal_strings(value, &Some(frame), place, depth + 1, walk, out)?;
            }
            NodeKind::Match {
                scrutinee, arms, ..
            } => {
                let ts = self.check(scrutinee, env)?;
                for arm in arms {
                    let frame = self.arm_frame(&ts, arm, env)?;
                    self.literal_strings(&arm.body, &frame, place, depth + 1, walk, out)?;
                }
            }
            _ => {
                return Err(self.err(
                    node.span,
                    format!(
                        "{place} must be a string literal written in the constructor \
                         (a literal, or `if`/`let` over literals), not {}",
                        describe_node(&node.kind)
                    ),
                ));
            }
        }
        Ok(())
    }

    /// A record literal. With a record type expected, each field is checked
    /// with the declared type of the field as its expectation, so e.g. both
    /// branches of an `if` in a field are checked against it.
    #[inline(never)]
    fn check_record(
        &mut self,
        items: &[RecItem],
        env: &TEnv,
        span: Span,
        expected: Option<&Type>,
    ) -> Result<Type, CompileError> {
        let def: Option<Arc<RecordDef>> = match expected {
            Some(Type::Record(d)) => Some(d.clone()),
            Some(Type::Option(inner)) => match &**inner {
                Type::Record(d) => Some(d.clone()),
                _ => None,
            },
            _ => None,
        };
        let literal_def = def.as_ref().filter(|d| d.has_literal_field());
        let saved_ctx = if let Some(d) = literal_def
            && self.lit_ctx.is_none()
        {
            let name = d.name.clone().unwrap_or_else(|| Arc::from(""));
            Some(self.lit_ctx.replace((Arc::from(""), name)))
        } else {
            None
        };
        let r = self.check_record_items(items, env, span, def.as_deref());
        let r = match (r, literal_def) {
            (Ok((ty, explicit)), Some(d)) => self
                .check_literal_fields(d, &ty, &explicit, env, span)
                .map(|found| {
                    self.record_site(items, found);
                    Type::Record(d.clone())
                }),
            (Ok((ty, _)), None) => Ok(ty),
            (Err(e), _) => Err(e),
        };
        if let Some(c) = saved_ctx {
            self.lit_ctx = c;
        }
        r
    }

    /// Types of the record literal (as an anonymous record) and the nodes
    /// of the fields written out in the literal (not copied by a spread).
    fn check_record_items<'n>(
        &mut self,
        items: &'n [RecItem],
        env: &TEnv,
        span: Span,
        def: Option<&RecordDef>,
    ) -> Result<(Type, BTreeMap<Arc<str>, &'n Node>), CompileError> {
        let mut fields: BTreeMap<Arc<str>, FieldDef> = BTreeMap::new();
        let mut explicit: BTreeMap<Arc<str>, &Node> = BTreeMap::new();
        for item in items {
            match item {
                RecItem::Field(k, n) => {
                    let fd = def.and_then(|d| d.fields.get(k));
                    let want = fd.map(|f| &f.ty);
                    self.lit_path.push(k.clone());
                    let outer = mem::replace(&mut self.bare_ok, fd.is_some_and(|f| f.optional));
                    let t = self.check_exp(n, env, want);
                    self.bare_ok = outer;
                    self.lit_path.pop();
                    if let (Some(w), Ok(t)) = (want, &t) {
                        self.need_inline(n, t, w)?;
                    }
                    fields.insert(
                        k.clone(),
                        FieldDef {
                            ty: t?,
                            optional: false,
                            literal_only: false,
                        },
                    );
                    explicit.insert(k.clone(), n);
                }
                RecItem::Spread(n) => match self.check(n, env)? {
                    Type::Record(src)
                        if src.name.is_none()
                            && src.fields.values().all(|f| !f.optional && !f.literal_only) =>
                    {
                        for (k, f) in &src.fields {
                            fields.insert(k.clone(), f.clone());
                            explicit.remove(k);
                        }
                    }
                    Type::Never => {}
                    t @ Type::Record(_) => {
                        return Err(self.err(
                            n.span,
                            format!(
                                "cannot spread {t}: only records written as literals (without \
                                 optional fields) can be spread"
                            ),
                        ));
                    }
                    t => return Err(self.err(n.span, format!("cannot spread {t} into a record"))),
                },
            }
        }
        let t = Type::Record(Arc::new(RecordDef::from_parts(None, fields, false)));
        Ok((self.bounded(t, span)?, explicit))
    }

    /// Remembers the keys of a record literal that is the argument of a
    /// variant (see [`RecordSite`]).
    fn record_site(&mut self, items: &[RecItem], found: BTreeMap<Arc<str>, Vec<Arc<str>>>) {
        if !self.lit_path.is_empty() {
            return;
        }
        let Some((enum_name, variant)) = self.lit_ctx.clone() else {
            return;
        };
        let literals = found
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        let spread = items.iter().any(|i| matches!(i, RecItem::Spread(_)));
        let keys = items
            .iter()
            .filter_map(|i| match i {
                RecItem::Field(k, _) => Some(k.clone()),
                RecItem::Spread(_) => None,
            })
            .collect();
        self.sites.insert(RecordSite {
            enum_name,
            variant,
            keys,
            spread,
            literals,
        });
    }

    /// The literal-only fields of the record literal against `def` must be
    /// written in the literal as string literals; then the literal must fit
    /// `def` otherwise.
    fn check_literal_fields(
        &mut self,
        def: &RecordDef,
        ty: &Type,
        explicit: &BTreeMap<Arc<str>, &Node>,
        env: &TEnv,
        span: Span,
    ) -> Result<BTreeMap<Arc<str>, Vec<Arc<str>>>, CompileError> {
        let Type::Record(actual) = ty else {
            return Err(self.internal(span));
        };
        if !compatible_record(actual, def, true) {
            let want = Type::Record(Arc::new(def.clone()));
            return Err(self.err(span, mismatch_text_lit(ty, &want)));
        }
        let (enum_name, variant) = self
            .lit_ctx
            .clone()
            .unwrap_or_else(|| (Arc::from(""), Arc::from("")));
        let mut collected = BTreeMap::new();
        for (k, f) in def.fields.iter().filter(|(_, f)| f.literal_only) {
            let mut path = self.lit_path.clone();
            path.push(k.clone());
            let joined = path.join(".");
            let place = format!(
                "field '{k}' of {}",
                if enum_name.is_empty() {
                    def.name.as_deref().unwrap_or("the record").to_string()
                } else {
                    format!("{enum_name}::{variant}")
                }
            );
            match explicit.get(k) {
                Some(n) => {
                    let key = LiteralSlotKey {
                        enum_name: enum_name.clone(),
                        variant: variant.clone(),
                        field: Some(Arc::from(joined.as_str())),
                    };
                    let found = self.collect_literals(n, env, key, &place, 0)?;
                    collected.insert(k.clone(), found);
                }
                None if actual.fields.contains_key(k) => {
                    return Err(self.err(
                        span,
                        format!(
                            "{place} must be a string literal written in the constructor, \
                             not copied by `..`"
                        ),
                    ));
                }
                None => {
                    let _ = f;
                }
            }
        }
        Ok(collected)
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
