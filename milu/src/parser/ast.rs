//! Syntax tree produced by the parser.
//!
//! Every node carries the byte range of the source it was parsed from
//! ([`Span`]); the compiler turns spans into `line:column` positions for its
//! error messages. Equality of [`Expr`] ignores spans, so trees parsed from
//! differently formatted sources compare equal.
//!
//! Chains of an associative operator (`a || b || c`, `1 + 2 + 3`) are one
//! [`ExprKind::Chain`] node holding all operands in source order instead of a
//! left-nested tree, so a long chain does not make the tree deep.

use std::fmt;

/// Byte range `start..end` of a node in the source text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Self {
        Span { start, end }
    }
}

/// An expression with its source span.
#[derive(Debug, Clone)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

impl Expr {
    pub fn new(kind: ExprKind, span: Span) -> Self {
        Expr { kind, span }
    }
}

impl PartialEq for Expr {
    /// Structural equality; spans are not compared.
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
    }
}

impl Eq for Expr {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprKind {
    Integer(i64),
    Boolean(bool),
    String(String),
    Ident(String),
    /// `[a, b, ...]`
    Array(Vec<Expr>),
    /// `()`, `(a,)`, `(a, b, ...)`
    Tuple(Vec<Expr>),
    /// `` `text ${expr} text` ``: the literal runs (each escape sequence and
    /// lone `$` is its own part) and interpolated expressions, in order.
    Template(Vec<Expr>),
    Unary(UnOp, Box<Expr>),
    /// A non-associative binary operator.
    Binary(BinOp, Box<Expr>, Box<Expr>),
    /// Two or more operands of one associative operator
    /// ([`BinOp::is_associative`]), evaluated left to right.
    Chain(BinOp, Vec<Expr>),
    /// `a[i]`
    Index(Box<Expr>, Box<Expr>),
    /// `a.name` or `a.0`
    Access(Box<Expr>, AccessKey),
    /// `f(args)`
    Call(Box<Expr>, Vec<Expr>),
    /// `if c then a else b` and `c ? a : b`
    If(Box<Expr>, Box<Expr>, Box<Expr>),
    /// `let bindings in body`
    Let(Vec<Binding>, Box<Expr>),
    /// `{ a: 1, b, ..base }`: record literal, items in source order.
    Record(Vec<RecordItem>),
    /// `Enum::Variant` or `Enum::Variant(arg)`: qualified variant
    /// construction (`Option::Some(1)`, `Connector::Deny`).
    Variant {
        enum_name: String,
        variant: String,
        arg: Option<Box<Expr>>,
    },
    /// `match scrutinee { arm, ... }`
    Match(Box<Expr>, Vec<MatchArm>),
}

/// One arm `pattern if guard => body` of a `match`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchArm {
    pub pat: MatchPat,
    pub guard: Option<Expr>,
    pub body: Expr,
}

/// A pattern of a `match` arm with its source span. Equality ignores spans.
#[derive(Debug, Clone)]
pub struct MatchPat {
    pub kind: MatchPatKind,
    pub span: Span,
}

impl PartialEq for MatchPat {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
    }
}

impl Eq for MatchPat {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchPatKind {
    /// `_`
    Wild,
    Integer(i64),
    Boolean(bool),
    String(String),
    /// A bare identifier: the prelude constructor `None`, otherwise a
    /// variable binding (decided by the compiler).
    Ident(String),
    /// `Some(pat)`-style prelude constructor with one argument.
    Ctor(String, Box<MatchPat>),
    /// `Enum::Variant` or `Enum::Variant(pat)`.
    Variant {
        enum_name: String,
        variant: String,
        arg: Option<Box<MatchPat>>,
    },
    /// `{ a: pat, b, .. }`; `rest` is true if `..` is present. The
    /// shorthand `b` is stored as `b: b` (an `Ident` pattern).
    Record {
        fields: Vec<(String, MatchPat)>,
        rest: bool,
    },
    /// `()`, `(pat,)`, `(p1, p2, ...)`
    Tuple(Vec<MatchPat>),
}

/// A whole program: top-level type declarations and the expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub types: Vec<TypeDecl>,
    pub body: Expr,
}

/// `type Name = ...;`
#[derive(Debug, Clone)]
pub struct TypeDecl {
    pub name: String,
    pub name_span: Span,
    pub kind: TypeDeclKind,
    pub span: Span,
}

impl PartialEq for TypeDecl {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.kind == other.kind
    }
}

impl Eq for TypeDecl {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeDeclKind {
    /// `type T = type_expr;`
    Alias(TypeExpr),
    /// `type T = | A | B(type_expr);`
    Enum(Vec<VariantDecl>),
}

#[derive(Debug, Clone)]
pub struct VariantDecl {
    pub name: String,
    pub payload: Option<TypeExpr>,
    pub span: Span,
}

impl PartialEq for VariantDecl {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.payload == other.payload
    }
}

impl Eq for VariantDecl {}

/// A type written in a declaration. Equality ignores spans.
#[derive(Debug, Clone)]
pub struct TypeExpr {
    pub kind: TypeExprKind,
    pub span: Span,
}

impl PartialEq for TypeExpr {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
    }
}

impl Eq for TypeExpr {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeExprKind {
    String,
    Integer,
    Boolean,
    /// `Option<T>`
    Option(Box<TypeExpr>),
    /// `[T]`
    Array(Box<TypeExpr>),
    /// `()`, `(T,)`, `(T1, T2, ...)`; `(T)` is just `T`.
    Tuple(Vec<TypeExpr>),
    Record(Vec<TypeField>),
    /// A host type or an earlier declaration.
    Named(String),
}

/// `name: T` or `name?: T`.
#[derive(Debug, Clone)]
pub struct TypeField {
    pub name: String,
    pub optional: bool,
    pub ty: TypeExpr,
    pub span: Span,
}

impl PartialEq for TypeField {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.optional == other.optional && self.ty == other.ty
    }
}

impl Eq for TypeField {}

/// One item of a record literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordItem {
    /// `..expr`: copies the fields of a record; later items override.
    Spread(Expr),
    /// `name: expr`, or the shorthand `name` (which is `name: name`).
    Field(String, Expr),
}

/// The key after `.` in a member access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessKey {
    /// `x.name` (reserved words allowed: `x.in`)
    Name(String),
    /// `t.0`, `t.-1`
    Index(i64),
}

/// One `name = value` or `name(params) = body` binding.
#[derive(Debug, Clone)]
pub struct Binding {
    pub name: String,
    /// `Some` for a function definition, with its parameter names.
    pub params: Option<Vec<String>>,
    pub value: Expr,
    pub span: Span,
}

impl PartialEq for Binding {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.params == other.params && self.value == other.value
    }
}

impl Eq for Binding {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnOp {
    /// `!`
    Not,
    /// `~`
    BitNot,
    /// `-`
    Neg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinOp {
    Mul,
    Div,
    Mod,
    Plus,
    Minus,
    Shl,
    Shr,
    Shru,
    Gt,
    Ge,
    Lt,
    Le,
    Eq,
    Ne,
    /// `=~`
    Like,
    /// `!~`
    NotLike,
    /// `_:`
    MemberOf,
    BitAnd,
    BitXor,
    BitOr,
    /// `&&`, `and`
    And,
    /// `^^`, `xor`
    Xor,
    /// `||`, `or`
    Or,
}

impl BinOp {
    /// Binding strength; higher binds tighter. All binary operators are
    /// left-associative.
    pub fn precedence(self) -> u8 {
        use BinOp::*;
        match self {
            Or => 1,
            Xor => 2,
            And => 3,
            BitOr => 4,
            BitXor => 5,
            BitAnd => 6,
            Eq | Ne | Like | NotLike | MemberOf => 7,
            Gt | Ge | Lt | Le => 8,
            Shl | Shr | Shru => 9,
            Plus | Minus => 10,
            Mul | Div | Mod => 11,
        }
    }

    /// Operators whose chains are flattened into [`ExprKind::Chain`].
    /// Chains are still evaluated left to right, so flattening does not
    /// change results (including which overflow is reported).
    pub fn is_associative(self) -> bool {
        use BinOp::*;
        matches!(self, And | Or | Xor | Plus | Mul | BitAnd | BitOr | BitXor)
    }

    pub fn symbol(self) -> &'static str {
        use BinOp::*;
        match self {
            Mul => "*",
            Div => "/",
            Mod => "%",
            Plus => "+",
            Minus => "-",
            Shl => "<<",
            Shr => ">>",
            Shru => ">>>",
            Gt => ">",
            Ge => ">=",
            Lt => "<",
            Le => "<=",
            Eq => "==",
            Ne => "!=",
            Like => "=~",
            NotLike => "!~",
            MemberOf => "_:",
            BitAnd => "&",
            BitXor => "^",
            BitOr => "|",
            And => "&&",
            Xor => "^^",
            Or => "||",
        }
    }
}

impl UnOp {
    pub fn symbol(self) -> &'static str {
        match self {
            UnOp::Not => "!",
            UnOp::BitNot => "~",
            UnOp::Neg => "-",
        }
    }
}

fn write_list(f: &mut fmt::Formatter<'_>, items: &[Expr]) -> fmt::Result {
    for (i, e) in items.iter().enumerate() {
        if i > 0 {
            write!(f, " ")?;
        }
        write!(f, "{e}")?;
    }
    Ok(())
}

/// S-expression form, e.g. `(+ 1 (* 2 x))`; mainly for tests and debugging.
impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ExprKind::Integer(i) => write!(f, "{i}"),
            ExprKind::Boolean(b) => write!(f, "{b}"),
            ExprKind::String(s) => write!(f, "{s:?}"),
            ExprKind::Ident(s) => write!(f, "{s}"),
            ExprKind::Array(items) => {
                write!(f, "[")?;
                write_list(f, items)?;
                write!(f, "]")
            }
            ExprKind::Tuple(items) => {
                write!(f, "(tuple")?;
                for e in items {
                    write!(f, " {e}")?;
                }
                write!(f, ")")
            }
            ExprKind::Template(parts) => {
                write!(f, "(template")?;
                for e in parts {
                    write!(f, " {e}")?;
                }
                write!(f, ")")
            }
            ExprKind::Unary(op, e) => write!(f, "({} {e})", op.symbol()),
            ExprKind::Binary(op, a, b) => write!(f, "({} {a} {b})", op.symbol()),
            ExprKind::Chain(op, items) => {
                write!(f, "({}", op.symbol())?;
                for e in items {
                    write!(f, " {e}")?;
                }
                write!(f, ")")
            }
            ExprKind::Index(a, i) => write!(f, "(index {a} {i})"),
            ExprKind::Access(a, AccessKey::Name(n)) => write!(f, "(. {a} {n})"),
            ExprKind::Access(a, AccessKey::Index(i)) => write!(f, "(. {a} {i})"),
            ExprKind::Call(func, args) => {
                write!(f, "(call {func}")?;
                for e in args {
                    write!(f, " {e}")?;
                }
                write!(f, ")")
            }
            ExprKind::If(c, a, b) => write!(f, "(if {c} {a} {b})"),
            ExprKind::Record(items) => {
                write!(f, "(record")?;
                for item in items {
                    match item {
                        RecordItem::Spread(e) => write!(f, " (.. {e})")?,
                        RecordItem::Field(k, v) => write!(f, " ({k} {v})")?,
                    }
                }
                write!(f, ")")
            }
            ExprKind::Variant {
                enum_name,
                variant,
                arg,
            } => match arg {
                Some(a) => write!(f, "(variant {enum_name}::{variant} {a})"),
                None => write!(f, "(variant {enum_name}::{variant})"),
            },
            ExprKind::Match(scrutinee, arms) => {
                write!(f, "(match {scrutinee}")?;
                for arm in arms {
                    write!(f, " ({}", arm.pat)?;
                    if let Some(g) = &arm.guard {
                        write!(f, " if {g}")?;
                    }
                    write!(f, " => {})", arm.body)?;
                }
                write!(f, ")")
            }
            ExprKind::Let(bindings, body) => {
                write!(f, "(let (")?;
                for (i, b) in bindings.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "{b}")?;
                }
                write!(f, ") {body})")
            }
        }
    }
}

impl fmt::Display for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.params {
            Some(params) => write!(f, "({}({}) {})", self.name, params.join(" "), self.value),
            None => write!(f, "({} {})", self.name, self.value),
        }
    }
}

/// S-expression form of a pattern, for tests and debugging.
impl fmt::Display for MatchPat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            MatchPatKind::Wild => write!(f, "_"),
            MatchPatKind::Integer(i) => write!(f, "{i}"),
            MatchPatKind::Boolean(b) => write!(f, "{b}"),
            MatchPatKind::String(s) => write!(f, "{s:?}"),
            MatchPatKind::Ident(n) => write!(f, "{n}"),
            MatchPatKind::Ctor(n, a) => write!(f, "({n} {a})"),
            MatchPatKind::Variant {
                enum_name,
                variant,
                arg,
            } => match arg {
                Some(a) => write!(f, "({enum_name}::{variant} {a})"),
                None => write!(f, "{enum_name}::{variant}"),
            },
            MatchPatKind::Record { fields, rest } => {
                write!(f, "(record")?;
                for (k, p) in fields {
                    write!(f, " ({k} {p})")?;
                }
                if *rest {
                    write!(f, " ..")?;
                }
                write!(f, ")")
            }
            MatchPatKind::Tuple(items) => {
                write!(f, "(tuple")?;
                for p in items {
                    write!(f, " {p}")?;
                }
                write!(f, ")")
            }
        }
    }
}

/// Source-like form of a type, for tests and debugging.
impl fmt::Display for TypeExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            TypeExprKind::String => write!(f, "string"),
            TypeExprKind::Integer => write!(f, "integer"),
            TypeExprKind::Boolean => write!(f, "boolean"),
            TypeExprKind::Option(t) => write!(f, "Option<{t}>"),
            TypeExprKind::Array(t) => write!(f, "[{t}]"),
            TypeExprKind::Tuple(ts) => {
                write!(f, "(")?;
                for (i, t) in ts.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{t}")?;
                }
                if ts.len() == 1 {
                    write!(f, ",")?;
                }
                write!(f, ")")
            }
            TypeExprKind::Record(fields) => {
                write!(f, "{{")?;
                for (i, fd) in fields.iter().enumerate() {
                    if i > 0 {
                        write!(f, ",")?;
                    }
                    write!(
                        f,
                        " {}{}: {}",
                        fd.name,
                        if fd.optional { "?" } else { "" },
                        fd.ty
                    )?;
                }
                write!(f, " }}")
            }
            TypeExprKind::Named(n) => write!(f, "{n}"),
        }
    }
}
