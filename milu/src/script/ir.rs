//! Compiled form of a program: an expression tree with resolved names.

use std::sync::{Arc, OnceLock};

use regex::Regex;

use super::builtins::Builtin;
use super::exhaustiveness::Outcome;
use super::types::{EnumDef, Type};
use super::value::Value;
use crate::parser::{BinOp, Span, UnOp};

/// One compiled expression.
pub(crate) struct Node {
    pub kind: NodeKind,
    pub span: Span,
}

impl Node {
    pub fn new(kind: NodeKind, span: Span) -> Self {
        Node { kind, span }
    }
}

pub(crate) enum NodeKind {
    Const(Value),
    /// Parameter `idx` of the function whose frame is `up` frames out.
    Arg {
        up: u32,
        idx: u32,
    },
    /// Value binding `idx` of the `let` whose frame is `up` frames out.
    Slot {
        up: u32,
        idx: u32,
    },
    /// Function `fn_id` bound by the `let` whose frame is `up` frames out,
    /// used as a value (a closure over that frame).
    LocalFn {
        up: u32,
        fn_id: usize,
    },
    Global(u32),
    Builtin(Builtin),
    HostFn(u32),
    Array(Vec<Node>),
    Tuple(Vec<Node>),
    /// A template: the parts are string constants and [`NodeKind::Text`]
    /// conversions, so each evaluates to a string.
    Template(Vec<Node>),
    /// An interpolated `${...}` operand converted to text: a string as is,
    /// an integer in decimal, a boolean as `true`/`false`, a host object as
    /// its value. Other values are rejected by the type checker, or at run
    /// time when the operand is `any`.
    Text(Box<Node>),
    Unary(UnOp, Box<Node>),
    /// A non-associative binary operator other than `=~`/`!~`.
    Binary(BinOp, Box<Node>, Box<Node>),
    /// `=~` (`negate = false`) and `!~`.
    Like {
        negate: bool,
        subject: Box<Node>,
        pattern: Pattern,
    },
    /// An associative operator over two or more operands, evaluated left to
    /// right; `&&` and `||` short-circuit.
    Chain(BinOp, Vec<Node>),
    Index(Box<Node>, Box<Node>),
    Field(Box<Node>, Arc<str>),
    TupleGet(Box<Node>, i64),
    /// Call of a computed function value.
    Call(Box<Node>, Vec<Node>),
    /// Direct call of a `let`-bound function.
    CallLocal {
        up: u32,
        fn_id: usize,
        args: Vec<Node>,
    },
    CallBuiltin {
        builtin: Builtin,
        args: Vec<Node>,
        /// The regex argument, compiled at load time if it is a literal.
        regex: Option<Arc<Regex>>,
    },
    CallHost {
        idx: u32,
        args: Vec<Node>,
    },
    If(Box<Node>, Box<Node>, Box<Node>),
    /// A record literal; items are applied in order, so a later field or
    /// spread overrides an earlier one.
    Record(Vec<RecItem>),
    /// `Enum::Variant` or `Enum::Variant(payload)` of a host enum. The
    /// payload is conformed to the declared payload type.
    Variant {
        enum_def: Arc<EnumDef>,
        tag: u16,
        payload: Option<Box<Node>>,
    },
    /// `None` / `Option::None`.
    OptionNone,
    /// `Some(x)` / `Option::Some(x)`.
    OptionSome(Box<Node>),
    Let {
        let_id: usize,
        body: Box<Node>,
    },
    /// Binding `idx` of the `match` arm whose frame is `up` frames out.
    Bind {
        up: u32,
        idx: u32,
    },
    /// `match scrutinee { arms }`.
    Match {
        scrutinee: Box<Node>,
        arms: Vec<MatchArm>,
        info: Box<MatchInfo>,
    },
}

/// What the checker learns about a `match`, kept with the node because the
/// node is shared by all instantiations of the function it is in.
#[derive(Default)]
pub(crate) struct MatchInfo {
    /// The type the patterns require, set when the scrutinee was `any`
    /// somewhere: the value is checked against it at run time.
    pub guard_ty: OnceLock<Type>,
    /// The result of the usefulness analysis for a concrete (closed) scrutinee
    /// type.
    pub analysis: OnceLock<Outcome>,
    /// The result of the usefulness analysis when the scrutinee is `any`
    /// (open type universe, where values outside a single constructor family
    /// can still reach a trailing wildcard/binding arm).
    pub any_analysis: OnceLock<Outcome>,
}

/// One arm of a `match`. When the pattern binds variables, the guard and
/// the body run in a frame holding them.
pub(crate) struct MatchArm {
    /// Unique among the arms of the program.
    pub id: usize,
    pub pat: MatchPat,
    /// Number of variables the pattern binds.
    pub nbinds: usize,
    pub guard: Option<Node>,
    pub body: Node,
}

/// A compiled pattern (not to be confused with the regex [`Pattern`]).
pub(crate) struct MatchPat {
    pub kind: PatKind,
    pub span: Span,
}

pub(crate) enum PatKind {
    Wild,
    /// Binds the value to variable `idx` of the arm.
    Bind(u32),
    Int(i64),
    Bool(bool),
    Str(Arc<str>),
    /// `None` / `Option::None`.
    None,
    /// `Some(p)` / `Option::Some(p)`.
    Some(Box<MatchPat>),
    Variant {
        enum_def: Arc<EnumDef>,
        tag: u16,
        payload: Option<Box<MatchPat>>,
    },
    /// Fields by name; `rest` is true if the pattern ends in `..`.
    Record {
        fields: Vec<(Arc<str>, MatchPat)>,
        rest: bool,
    },
    Tuple(Vec<MatchPat>),
}

/// One item of a record literal.
pub(crate) enum RecItem {
    Field(Arc<str>, Node),
    Spread(Node),
}

/// A regex operand: compiled at load time when it is a literal.
pub(crate) enum Pattern {
    Static(Arc<Regex>),
    Dynamic(Box<Node>),
}

/// A user function.
pub(crate) struct FnDef {
    pub name: Arc<str>,
    pub arity: usize,
    pub body: Node,
}

/// The bindings of one `let`.
pub(crate) struct LetDef {
    /// Names of the value bindings, by slot.
    pub names: Vec<String>,
    /// Expressions of the value bindings, by slot.
    pub values: Vec<Node>,
    /// Functions defined by this `let`.
    pub fns: Vec<usize>,
}
