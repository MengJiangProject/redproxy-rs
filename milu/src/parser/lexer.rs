//! Character-level scanning for the Milu parser.
//!
//! Milu's tokens depend on where the parser is: `_:` is an operator after an
//! operand but `_` is an identifier where an operand is expected, `!~` is one
//! operator between operands but two unary operators in front of one, and the
//! text inside strings and templates is not tokenized at all. Instead of a
//! separate token stream, [`Cursor`] is a byte position plus the scanning
//! helpers the parser calls for whatever it expects next. Every helper looks
//! at a bounded amount of input (or consumes what it scans), so parsing stays
//! linear.

use super::SyntaxError;

/// Boxed so that results passed up the recursive descent stay small (stack
/// use per nesting level matters in unoptimized builds).
pub(super) type PErr = Box<SyntaxError>;
pub(super) type PResult<T> = Result<T, PErr>;

/// Words that cannot be used as identifiers.
///
/// `if`, `then`, `else`, `let`, `in`, `match`, `with`, `end`, `true` and `false` are case-sensitive.
/// The operator words `and`, `or` and `xor` are matched case-insensitively
/// (`AND`, `Or`, ...), so every casing of them is reserved as well.
const RESERVED_WORDS: &[&str] = &[
    "if", "then", "else", "let", "in", "true", "false", "match", "with", "end",
];
const RESERVED_WORDS_NO_CASE: &[&str] = &["and", "or", "xor"];

pub fn is_reserved_word(s: &str) -> bool {
    RESERVED_WORDS.contains(&s)
        || RESERVED_WORDS_NO_CASE
            .iter()
            .any(|k| k.eq_ignore_ascii_case(s))
}

/// Characters that may start an identifier.
pub(super) fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

/// Characters that may continue an identifier.
pub(super) fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whitespace accepted between tokens and after `\` in string escapes.
pub(super) fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Operators shown verbatim in "found ..." error messages, longest first.
const OPERATORS: &[&str] = &[
    ">>>", ";;", "${", "&&", "||", "^^", "==", "!=", "=~", "!~", ">=", "<=", "<<", ">>", "_:",
    "::", "..", "->", "=>",
];

pub(super) struct Cursor<'a> {
    pub src: &'a str,
    pub pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(src: &'a str) -> Self {
        Cursor { src, pos: 0 }
    }

    pub fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    pub fn at_end(&self) -> bool {
        self.pos >= self.src.len()
    }

    /// Byte at `pos + off`, if any.
    pub fn byte(&self, off: usize) -> Option<u8> {
        self.src.as_bytes().get(self.pos + off).copied()
    }

    pub fn starts_with(&self, s: &str) -> bool {
        self.rest().starts_with(s)
    }

    /// Consumes `b` if it is the next byte.
    pub fn eat(&mut self, b: u8) -> bool {
        if self.byte(0) == Some(b) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// Skips whitespace, `# ...` line comments and `/* ... */` block
    /// comments. An unterminated block comment is an error at its `/*`.
    pub fn skip_blank(&mut self) -> PResult<()> {
        let bytes = self.src.as_bytes();
        while let Some(&b) = bytes.get(self.pos) {
            match b {
                b if is_space(b) => self.pos += 1,
                b'#' => {
                    while let Some(&c) = bytes.get(self.pos) {
                        if c == b'\n' || c == b'\r' {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                b'/' if bytes.get(self.pos + 1) == Some(&b'*') => {
                    match self.src[self.pos + 2..].find("*/") {
                        Some(end) => self.pos += 2 + end + 2,
                        None => return Err(self.error_at(self.pos, "unterminated comment")),
                    }
                }
                _ => break,
            }
        }
        Ok(())
    }

    /// Identifier-shaped word (`[A-Za-z_][A-Za-z0-9_]*`) at the cursor,
    /// including reserved words; empty if there is none.
    pub fn peek_word(&self) -> &'a str {
        word_at(self.src, self.pos)
    }

    #[cold]
    #[inline(never)]
    pub fn error_at(&self, pos: usize, msg: impl Into<String>) -> PErr {
        let (line, column) = line_col(self.src, pos);
        Box::new(SyntaxError::new(line, column, msg.into()))
    }

    /// Short description of the input at `pos` for "found ..." messages.
    pub fn describe(&self, pos: usize) -> String {
        let rest = &self.src[pos.min(self.src.len())..];
        let Some(c) = rest.chars().next() else {
            return "end of input".into();
        };
        let word = word_at(self.src, pos);
        if !word.is_empty() {
            return if is_reserved_word(word) {
                format!("keyword '{word}'")
            } else {
                format!("'{word}'")
            };
        }
        if c.is_ascii_digit() {
            let len = rest
                .bytes()
                .position(|b| !is_ident_char(b))
                .unwrap_or(rest.len());
            return format!("'{}'", &rest[..len]);
        }
        match c {
            '"' => return "string literal".into(),
            '`' => return "template literal".into(),
            _ => {}
        }
        if let Some(op) = OPERATORS.iter().find(|op| rest.starts_with(**op)) {
            return format!("'{op}'");
        }
        format!("'{}'", c.escape_debug())
    }
}

fn word_at(src: &str, pos: usize) -> &str {
    let bytes = src.as_bytes();
    match bytes.get(pos) {
        Some(&b) if is_ident_start(b) => {}
        _ => return "",
    }
    let len = bytes[pos..]
        .iter()
        .position(|&b| !is_ident_char(b))
        .unwrap_or(bytes.len() - pos);
    &src[pos..pos + len]
}

/// 1-based line and column (in characters) of byte offset `pos`.
pub fn line_col(src: &str, pos: usize) -> (usize, usize) {
    let before = &src[..pos.min(src.len())];
    let line = before.matches('\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let column = before[line_start..].chars().count() + 1;
    (line, column)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_col_counts_chars() {
        assert_eq!(line_col("abc", 0), (1, 1));
        assert_eq!(line_col("abc", 3), (1, 4));
        assert_eq!(line_col("a\nbc", 3), (2, 2));
        assert_eq!(line_col("\"é\" x", 5), (1, 5));
    }

    #[test]
    fn skip_blank_handles_comments() {
        let mut c = Cursor::new(" # x\n /* y */\tz");
        c.skip_blank().unwrap();
        assert_eq!(c.rest(), "z");
        let mut c = Cursor::new("  /* never closed");
        let e = c.skip_blank().unwrap_err();
        assert_eq!(e.to_string(), "SyntaxError at 1:3: unterminated comment");
    }

    #[test]
    fn describe_input() {
        let c = Cursor::new("foo then 12ab >>> \"s\" é");
        assert_eq!(c.describe(0), "'foo'");
        assert_eq!(c.describe(4), "keyword 'then'");
        assert_eq!(c.describe(9), "'12ab'");
        assert_eq!(c.describe(14), "'>>>'");
        assert_eq!(c.describe(18), "string literal");
        assert_eq!(c.describe(22), "'é'");
        assert_eq!(c.describe(100), "end of input");
        let c = Cursor::new(":: .. -> => =");
        assert_eq!(c.describe(0), "'::'");
        assert_eq!(c.describe(3), "'..'");
        assert_eq!(c.describe(6), "'->'");
        assert_eq!(c.describe(9), "'=>'");
        assert_eq!(c.describe(12), "'='");
    }
}
