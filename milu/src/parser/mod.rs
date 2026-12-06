//! Milu parser: a hand-written scanner ([`lexer`]) and Pratt parser
//! ([`pratt`]). Parsing is linear in the input size and nesting is capped at
//! [`MAX_DEPTH`].

use std::fmt;

use super::script::Value;

mod lexer;
mod pratt;
#[macro_use]
mod test_utils;

#[cfg(test)]
mod diff_tests;
#[cfg(test)]
mod legacy;
#[cfg(test)]
mod tests;

pub use lexer::is_reserved_word;
pub use pratt::MAX_DEPTH;

/// Parses a Milu expression.
pub fn parse(input: &str) -> Result<Value, SyntaxError> {
    pratt::parse(input)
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

impl std::error::Error for SyntaxError {}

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
