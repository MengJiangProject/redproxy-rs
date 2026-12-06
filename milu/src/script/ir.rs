//! Compiled form of a program: an expression tree with resolved names.

use std::sync::Arc;

use regex::Regex;

use super::builtins::Builtin;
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
    Let {
        let_id: usize,
        body: Box<Node>,
    },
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
