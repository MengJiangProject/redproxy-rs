//! Milu parser: a hand-written scanner ([`lexer`]) and Pratt parser
//! ([`pratt`]) producing an [`Expr`] syntax tree. Parsing is linear in the
//! input size and nesting is capped at [`MAX_DEPTH`].
//!
//! The parser only checks syntax; names, types and the like are checked by
//! [`crate::script::compile`].

use std::error::Error;
use std::fmt;

pub mod ast;
mod lexer;
mod pratt;

pub use ast::{
    AccessKey, BinOp, Binding, Expr, ExprKind, MatchArm, MatchPat, MatchPatKind, RecordItem,
    Script, Span, TypeDecl, TypeDeclKind, TypeExpr, TypeExprKind, TypeField, UnOp, VariantDecl,
};
pub use lexer::{is_reserved_word, line_col};
pub use pratt::{MAX_AST_DEPTH, MAX_DEPTH};

/// Parses a Milu expression into its syntax tree.
pub fn parse(input: &str) -> Result<Expr, SyntaxError> {
    pratt::parse(input)
}

/// Parses a whole Milu program: top-level `type` declarations followed by
/// the expression (`type_decl* expr`).
pub fn parse_script(input: &str) -> Result<Script, SyntaxError> {
    pratt::parse_script(input)
}

/// A parse error with its 1-based line and column (in characters).
///
/// Displays as `SyntaxError at 1:7: expected expression, found ')'`.
#[derive(Clone, PartialEq, Eq)]
pub struct SyntaxError {
    line: usize,
    column: usize,
    msg: String,
}

impl SyntaxError {
    fn new(line: usize, column: usize, msg: String) -> Self {
        SyntaxError { line, column, msg }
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
}

impl Error for SyntaxError {}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SyntaxError at {}:{}: {}",
            self.line, self.column, self.msg
        )
    }
}

impl fmt::Debug for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests;
