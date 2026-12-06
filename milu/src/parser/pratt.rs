//! Hand-written recursive-descent / Pratt parser for Milu.
//!
//! Grammar, lowest precedence first (all binary operators are
//! left-associative):
//!
//! ```text
//! root    := expr ";;"? EOF
//! expr    := "if" expr "then" expr "else" expr
//!          | "let" (assign (";" assign)*)? ";"? "in" expr
//!          | assign
//!          | binary ("?" expr ":" expr)?
//! assign  := IDENT "(" (IDENT ("," IDENT)*)? ")" "=" expr     -- function
//!          | IDENT "=" expr                                    -- (name, value)
//! binary  := unary (BINOP unary)*      -- precedence table in `BinOp::prec`
//! unary   := ("!" | "~" | "-")* postfix
//! postfix := primary ("[" expr "]" | "." (IDENT | "-"? DIGITS) | "(" args ")")*
//! primary := "(" ")" | "(" expr ")" | "(" expr "," (expr ("," expr)*)? ","? ")"
//!          | "[" ","? "]" | "[" expr ("," expr)* ","? "]"
//!          | STRING | TEMPLATE | INTEGER | "true" | "false" | IDENT
//! ```
//!
//! Every construct is decided by bounded lookahead, so each byte is scanned
//! a constant number of times. The only recursion is through [`Parser::expr`]
//! (brackets, template `${}`, `if`/`let`/ternary/assignment operands), which
//! is capped at [`MAX_DEPTH`] because the process aborts on stack overflow.
//! Unary operators, postfix chains and binary operators are loops.
//!
//! The produced `Value` tree is the same one the previous nom parser built.

use std::sync::Arc;

use super::SyntaxError;
use super::lexer::{Cursor, PErr, PResult, is_ident_start, is_reserved_word, is_space};
use crate::script::stdlib::{
    Access, And, BitAnd, BitNot, BitOr, BitXor, Divide, Equal, Greater, GreaterOrEqual, If, Index,
    IsMemberOf, Lesser, LesserOrEqual, Like, Minus, Mod, Multiply, Negative, Not, NotEqual,
    NotLike, Or, Plus, Scope, ShiftLeft, ShiftRight, ShiftRightUnsigned, StringConcat, Xor,
};
use crate::script::{Call, ParsedFunction, Value};

/// Maximum nesting of brackets, `${}`, `if`/`let`/ternary/assignment
/// operands and unary operators.
pub const MAX_DEPTH: usize = 256;

pub fn parse(src: &str) -> Result<Value, SyntaxError> {
    parse_with(src, false)
}

/// Rejects the two things the previous nom parser rejected although they are
/// harmless: blanks after the final `;;` and blanks before the `}` closing a
/// template `${...}`. Only used by the differential test, so it can require
/// exact agreement with the old parser.
#[cfg(test)]
pub fn parse_strict(src: &str) -> Result<Value, SyntaxError> {
    parse_with(src, true)
}

fn parse_with(src: &str, strict: bool) -> Result<Value, SyntaxError> {
    parse_boxed(src, strict).map_err(|e| *e)
}

fn parse_boxed(src: &str, strict: bool) -> PResult<Value> {
    let mut p = Parser {
        cur: Cursor::new(src),
        depth: 0,
        open: Vec::new(),
        strict,
    };
    let value = p.expr()?;
    p.cur.skip_blank()?;
    let mut what = "operator or end of input";
    if p.cur.starts_with(";;") {
        p.cur.pos += 2;
        what = "end of input";
        if !p.strict {
            p.cur.skip_blank()?;
        }
    }
    if !p.cur.at_end() {
        return Err(p.expected(what));
    }
    Ok(value)
}

#[derive(Clone, Copy)]
enum BinOp {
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
    Like,
    NotLike,
    MemberOf,
    BitAnd,
    BitXor,
    BitOr,
    And,
    Xor,
    Or,
}

impl BinOp {
    fn prec(self) -> u8 {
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

    fn make(self, a: Value, b: Value) -> Value {
        match self {
            BinOp::Mul => Multiply::make_call(a, b).into(),
            BinOp::Div => Divide::make_call(a, b).into(),
            BinOp::Mod => Mod::make_call(a, b).into(),
            BinOp::Plus => Plus::make_call(a, b).into(),
            BinOp::Minus => Minus::make_call(a, b).into(),
            BinOp::Shl => ShiftLeft::make_call(a, b).into(),
            BinOp::Shr => ShiftRight::make_call(a, b).into(),
            BinOp::Shru => ShiftRightUnsigned::make_call(a, b).into(),
            BinOp::Gt => Greater::make_call(a, b).into(),
            BinOp::Ge => GreaterOrEqual::make_call(a, b).into(),
            BinOp::Lt => Lesser::make_call(a, b).into(),
            BinOp::Le => LesserOrEqual::make_call(a, b).into(),
            BinOp::Eq => Equal::make_call(a, b).into(),
            BinOp::Ne => NotEqual::make_call(a, b).into(),
            BinOp::Like => Like::make_call(a, b).into(),
            BinOp::NotLike => NotLike::make_call(a, b).into(),
            BinOp::MemberOf => IsMemberOf::make_call(a, b).into(),
            BinOp::BitAnd => BitAnd::make_call(a, b).into(),
            BinOp::BitXor => BitXor::make_call(a, b).into(),
            BinOp::BitOr => BitOr::make_call(a, b).into(),
            BinOp::And => And::make_call(a, b).into(),
            BinOp::Xor => Xor::make_call(a, b).into(),
            BinOp::Or => Or::make_call(a, b).into(),
        }
    }
}

#[derive(Clone, Copy)]
enum UnOp {
    Not,
    BitNot,
    Neg,
}

impl UnOp {
    fn make(self, a: Value) -> Value {
        match self {
            UnOp::Not => Not::make_call(a).into(),
            UnOp::BitNot => BitNot::make_call(a).into(),
            UnOp::Neg => Negative::make_call(a).into(),
        }
    }
}

struct Parser<'a> {
    cur: Cursor<'a>,
    depth: usize,
    /// Currently open brackets (byte offset, opening text), innermost last.
    /// Hitting end of input inside one is reported at the opener.
    open: Vec<(usize, &'static str)>,
    /// See [`parse_strict`].
    strict: bool,
}

impl<'a> Parser<'a> {
    /// "expected `what`, found ..." at the cursor (blank already skipped).
    fn expected(&self, what: &str) -> PErr {
        let pos = self.cur.pos;
        if self.cur.at_end()
            && let Some(&(at, opener)) = self.open.last()
        {
            return self.cur.error_at(
                at,
                format!("unclosed '{opener}': expected {what}, found end of input"),
            );
        }
        self.cur.error_at(
            pos,
            format!("expected {what}, found {}", self.cur.describe(pos)),
        )
    }

    #[cold]
    #[inline(never)]
    fn too_deep(&self) -> PErr {
        self.cur.error_at(
            self.cur.pos,
            format!("expression nested too deeply (limit {MAX_DEPTH})"),
        )
    }

    fn expect_keyword(&mut self, kw: &str) -> PResult<()> {
        self.cur.skip_blank()?;
        if self.cur.peek_word() == kw {
            self.cur.pos += kw.len();
            Ok(())
        } else {
            Err(self.expected_keyword(kw))
        }
    }

    #[cold]
    #[inline(never)]
    fn expected_keyword(&self, kw: &str) -> PErr {
        self.expected(&format!("'{kw}'"))
    }

    fn expect_byte(&mut self, b: u8, what: &str) -> PResult<()> {
        self.cur.skip_blank()?;
        if self.cur.eat(b) {
            Ok(())
        } else {
            Err(self.expected(what))
        }
    }

    fn open(&mut self, opener: &'static str) {
        self.open.push((self.cur.pos, opener));
        self.cur.pos += opener.len();
    }

    fn close(&mut self) {
        self.open.pop();
    }

    // ---- expr -------------------------------------------------------------
    //
    // Functions on the recursion path (expr -> binary -> unary -> postfix ->
    // primary -> paren/array/... -> expr) keep their frames small, with
    // error formatting and rarely taken branches in separate functions:
    // unoptimized builds give every local and temporary its own stack slot.

    fn expr(&mut self) -> PResult<Value> {
        if self.depth + 1 >= MAX_DEPTH {
            return Err(self.too_deep());
        }
        self.depth += 1;
        let r = self.expr_inner();
        self.depth -= 1;
        r
    }

    fn expr_inner(&mut self) -> PResult<Value> {
        self.cur.skip_blank()?;
        match self.cur.peek_word() {
            "if" => return self.if_expr(),
            "let" => return self.let_expr(),
            _ => {}
        }
        if let Some(v) = self.try_assign()? {
            return Ok(v);
        }
        let cond = self.binary()?;
        self.cur.skip_blank()?;
        if self.cur.byte(0) == Some(b'?') {
            return self.ternary(cond);
        }
        Ok(cond)
    }

    /// `if c then a else b`
    fn if_expr(&mut self) -> PResult<Value> {
        self.cur.pos += 2;
        let cond = self.expr()?;
        self.expect_keyword("then")?;
        let yes = self.expr()?;
        self.expect_keyword("else")?;
        let no = self.expr()?;
        Ok(If::make_call(cond, yes, no).into())
    }

    /// `c ? a : b`, cursor on `?`.
    fn ternary(&mut self, cond: Value) -> PResult<Value> {
        self.cur.pos += 1;
        let yes = self.expr()?;
        self.expect_byte(b':', "':'")?;
        let no = self.expr()?;
        Ok(If::make_call(cond, yes, no).into())
    }

    /// `let (assign (";" assign)*)? ";"? in expr`
    fn let_expr(&mut self) -> PResult<Value> {
        self.cur.pos += 3;
        let mut vars = Vec::new();
        loop {
            match self.try_assign()? {
                Some(v) => {
                    vars.push(v);
                    self.cur.skip_blank()?;
                    if !self.cur.eat(b';') {
                        break;
                    }
                }
                None => {
                    if vars.is_empty() {
                        self.cur.skip_blank()?;
                        self.cur.eat(b';');
                    }
                    break;
                }
            }
        }
        self.cur.skip_blank()?;
        if self.cur.peek_word() != "in" {
            let what = if vars.is_empty() {
                "assignment or 'in'"
            } else {
                "';' or 'in'"
            };
            return Err(self.expected(what));
        }
        self.cur.pos += 2;
        let body = self.expr()?;
        Ok(Scope::make_call(vars.into(), body).into())
    }

    /// `name(args) = body` or `name = value`, decided by lookahead over the
    /// name, the identifier-only argument list and the `=`. Returns `None`
    /// with the cursor unchanged if the input is not an assignment.
    fn try_assign(&mut self) -> PResult<Option<Value>> {
        self.cur.skip_blank()?;
        let start = self.cur.pos;
        let name = self.cur.peek_word();
        if name.is_empty() || is_reserved_word(name) {
            return Ok(None);
        }
        self.cur.pos += name.len();
        if let Some(arg_idents) = self.lookahead_func_def() {
            return self.func_def(name, arg_idents).map(Some);
        }
        self.cur.pos = start + name.len();
        if self.lookahead_assign_eq() {
            return self.binding(name).map(Some);
        }
        self.cur.pos = start;
        Ok(None)
    }

    fn func_def(&mut self, name: &str, arg_idents: Vec<Value>) -> PResult<Value> {
        let name_ident = Value::Identifier(name.to_string());
        let body = self.expr()?;
        Ok(Value::ParsedFunction(Arc::new(ParsedFunction {
            name_ident,
            arg_idents,
            body,
        })))
    }

    fn binding(&mut self, name: &str) -> PResult<Value> {
        let name_ident = Value::Identifier(name.to_string());
        let value = self.expr()?;
        Ok(Value::Tuple(Arc::new(vec![name_ident, value])))
    }

    /// `"(" (IDENT ("," IDENT)*)? ")" "="`; leaves the cursor after `=` on
    /// success. Blank-skipping errors just fail the lookahead; the regular
    /// parse reports them.
    fn lookahead_func_def(&mut self) -> Option<Vec<Value>> {
        self.cur.skip_blank().ok()?;
        if !self.cur.eat(b'(') {
            return None;
        }
        let mut args = Vec::new();
        self.cur.skip_blank().ok()?;
        if !self.cur.eat(b')') {
            loop {
                self.cur.skip_blank().ok()?;
                let arg = self.cur.peek_word();
                if arg.is_empty() || is_reserved_word(arg) {
                    return None;
                }
                self.cur.pos += arg.len();
                args.push(Value::Identifier(arg.to_string()));
                self.cur.skip_blank().ok()?;
                if self.cur.eat(b')') {
                    break;
                }
                if !self.cur.eat(b',') {
                    return None;
                }
            }
        }
        self.lookahead_assign_eq().then_some(args)
    }

    /// A single `=` that does not start `==` or `=~`; consumed on success.
    fn lookahead_assign_eq(&mut self) -> bool {
        if self.cur.skip_blank().is_err() {
            return false;
        }
        if self.cur.byte(0) == Some(b'=') && !matches!(self.cur.byte(1), Some(b'=' | b'~')) {
            self.cur.pos += 1;
            true
        } else {
            false
        }
    }

    // ---- operators --------------------------------------------------------

    /// Binary operators by operator-precedence with explicit stacks, so long
    /// chains do not recurse.
    fn binary(&mut self) -> PResult<Value> {
        let mut operands = vec![self.unary()?];
        let mut ops: Vec<BinOp> = Vec::new();
        while let Some((op, len)) = self.peek_binop()? {
            self.cur.pos += len;
            reduce_while(&mut operands, &mut ops, op.prec());
            ops.push(op);
            operands.push(self.unary()?);
        }
        reduce_while(&mut operands, &mut ops, 0);
        Ok(operands.pop().unwrap_or(Value::Boolean(false)))
    }

    fn peek_binop(&mut self) -> PResult<Option<(BinOp, usize)>> {
        use BinOp::*;
        self.cur.skip_blank()?;
        let Some(b0) = self.cur.byte(0) else {
            return Ok(None);
        };
        let b1 = self.cur.byte(1);
        let op = match (b0, b1) {
            (b'*', _) => (Mul, 1),
            (b'/', _) => (Div, 1),
            (b'%', _) => (Mod, 1),
            (b'+', _) => (Plus, 1),
            (b'-', _) => (Minus, 1),
            (b'<', Some(b'<')) => (Shl, 2),
            (b'<', Some(b'=')) => (Le, 2),
            (b'<', _) => (Lt, 1),
            (b'>', Some(b'>')) if self.cur.byte(2) == Some(b'>') => (Shru, 3),
            (b'>', Some(b'>')) => (Shr, 2),
            (b'>', Some(b'=')) => (Ge, 2),
            (b'>', _) => (Gt, 1),
            (b'=', Some(b'=')) => (Eq, 2),
            (b'=', Some(b'~')) => (Like, 2),
            (b'!', Some(b'=')) => (Ne, 2),
            (b'!', Some(b'~')) => (NotLike, 2),
            (b'_', Some(b':')) => (MemberOf, 2),
            (b'&', Some(b'&')) => (And, 2),
            (b'&', _) => (BitAnd, 1),
            (b'^', Some(b'^')) => (Xor, 2),
            (b'^', _) => (BitXor, 1),
            (b'|', Some(b'|')) => (Or, 2),
            (b'|', _) => (BitOr, 1),
            _ => {
                let word = self.cur.peek_word();
                if word.eq_ignore_ascii_case("and") {
                    (And, 3)
                } else if word.eq_ignore_ascii_case("or") {
                    (Or, 2)
                } else if word.eq_ignore_ascii_case("xor") {
                    (Xor, 3)
                } else {
                    return Ok(None);
                }
            }
        };
        Ok(Some(op))
    }

    /// Prefix operators are collected in a loop and applied innermost-first;
    /// each counts as one nesting level.
    fn unary(&mut self) -> PResult<Value> {
        let ops = self.prefix_ops()?;
        self.depth += ops.len();
        let r = self.postfix();
        self.depth -= ops.len();
        let mut v = r?;
        for op in ops.into_iter().rev() {
            v = op.make(v);
        }
        Ok(v)
    }

    fn prefix_ops(&mut self) -> PResult<Vec<UnOp>> {
        let mut ops = Vec::new();
        loop {
            self.cur.skip_blank()?;
            let op = match self.cur.byte(0) {
                Some(b'!') => UnOp::Not,
                Some(b'~') => UnOp::BitNot,
                Some(b'-') => UnOp::Neg,
                _ => return Ok(ops),
            };
            if self.depth + ops.len() + 1 >= MAX_DEPTH {
                return Err(self.too_deep());
            }
            ops.push(op);
            self.cur.pos += 1;
        }
    }

    fn postfix(&mut self) -> PResult<Value> {
        let mut v = self.primary()?;
        loop {
            self.cur.skip_blank()?;
            v = match self.cur.byte(0) {
                Some(b'[') => self.index_suffix(v)?,
                Some(b'.') => self.access_suffix(v)?,
                Some(b'(') => self.call_suffix(v)?,
                _ => return Ok(v),
            };
        }
    }

    /// `v[expr]`, cursor on `[`.
    fn index_suffix(&mut self, v: Value) -> PResult<Value> {
        self.open("[");
        let idx = self.expr()?;
        self.expect_byte(b']', "']'")?;
        self.close();
        Ok(Index::make_call(v, idx).into())
    }

    /// `v.name` or `v.-1`, cursor on `.`.
    fn access_suffix(&mut self, v: Value) -> PResult<Value> {
        self.cur.pos += 1;
        let key = self.access_key()?;
        Ok(Access::make_call(v, key).into())
    }

    /// `v(args)`, cursor on `(`. No trailing comma.
    fn call_suffix(&mut self, v: Value) -> PResult<Value> {
        self.open("(");
        let mut args = vec![v];
        self.cur.skip_blank()?;
        if !self.cur.eat(b')') {
            loop {
                args.push(self.expr()?);
                self.cur.skip_blank()?;
                if self.cur.eat(b')') {
                    break;
                }
                if !self.cur.eat(b',') {
                    return Err(self.expected("',' or ')'"));
                }
            }
        }
        self.close();
        Ok(Call::new(args).into())
    }

    /// After `.`: any identifier-shaped word (reserved words included, e.g.
    /// `x.in`) or a signed decimal tuple index (`t.0`, `t.-1`).
    fn access_key(&mut self) -> PResult<Value> {
        self.cur.skip_blank()?;
        let word = self.cur.peek_word();
        if !word.is_empty() {
            self.cur.pos += word.len();
            return Ok(Value::Identifier(word.to_string()));
        }
        let start = self.cur.pos;
        self.cur.eat(b'-');
        if !self.cur.byte(0).is_some_and(|b| b.is_ascii_digit()) {
            self.cur.pos = start;
            return Err(self.expected("field name or index after '.'"));
        }
        self.scan_decimal();
        let text = &self.cur.src[start..self.cur.pos];
        text.parse::<i64>()
            .map(Value::Integer)
            .map_err(|_| self.cur.error_at(start, format!("invalid index '{text}'")))
    }

    // ---- primary ----------------------------------------------------------

    fn primary(&mut self) -> PResult<Value> {
        self.cur.skip_blank()?;
        match self.cur.byte(0) {
            Some(b'(') => self.paren(),
            Some(b'[') => self.array(),
            Some(b'`') => self.template(),
            _ => self.atom(),
        }
    }

    /// Literals and identifiers: everything that cannot contain an `expr`.
    fn atom(&mut self) -> PResult<Value> {
        match self.cur.byte(0) {
            Some(b'"') => self.string(),
            Some(b'0'..=b'9') => self.integer(),
            Some(b) if is_ident_start(b) => {
                let word = self.cur.peek_word();
                let v = match word {
                    "true" => Value::Boolean(true),
                    "false" => Value::Boolean(false),
                    w if is_reserved_word(w) => return Err(self.expected("expression")),
                    w => Value::Identifier(w.to_string()),
                };
                self.cur.pos += word.len();
                Ok(v)
            }
            _ => Err(self.expected("expression")),
        }
    }

    /// `()` and `(a, ...)` are tuples, `(a)` is grouping.
    fn paren(&mut self) -> PResult<Value> {
        self.open("(");
        self.cur.skip_blank()?;
        if self.cur.eat(b')') {
            self.close();
            return Ok(Value::Tuple(Arc::new(Vec::new())));
        }
        let first = self.expr()?;
        self.cur.skip_blank()?;
        if self.cur.eat(b')') {
            self.close();
            return Ok(first);
        }
        if !self.cur.eat(b',') {
            return Err(self.expected("',' or ')'"));
        }
        self.tuple_rest(first)
    }

    /// Tuple elements after `(first,`.
    fn tuple_rest(&mut self, first: Value) -> PResult<Value> {
        let mut items = vec![first];
        loop {
            self.cur.skip_blank()?;
            if self.cur.eat(b')') {
                break;
            }
            items.push(self.expr()?);
            self.cur.skip_blank()?;
            if self.cur.eat(b')') {
                break;
            }
            if !self.cur.eat(b',') {
                return Err(self.expected("',' or ')'"));
            }
        }
        self.close();
        Ok(Value::Tuple(Arc::new(items)))
    }

    /// `[a, b]` with an optional trailing comma; `[]` and `[,]` are empty.
    fn array(&mut self) -> PResult<Value> {
        self.open("[");
        let mut items = Vec::new();
        self.cur.skip_blank()?;
        if self.cur.eat(b',') {
            self.expect_byte(b']', "']'")?;
        } else if !self.cur.eat(b']') {
            loop {
                items.push(self.expr()?);
                self.cur.skip_blank()?;
                if self.cur.eat(b']') {
                    break;
                }
                if !self.cur.eat(b',') {
                    return Err(self.expected("',' or ']'"));
                }
                self.cur.skip_blank()?;
                if self.cur.eat(b']') {
                    break;
                }
            }
        }
        self.close();
        Ok(items.into())
    }

    /// Decimal digits with `_` separators between digit groups.
    fn scan_decimal(&mut self) {
        loop {
            while self.cur.byte(0).is_some_and(|b| b.is_ascii_digit()) {
                self.cur.pos += 1;
            }
            if self.cur.byte(0) == Some(b'_')
                && self.cur.byte(1).is_some_and(|b| b.is_ascii_digit())
            {
                self.cur.pos += 1;
            } else {
                break;
            }
        }
    }

    /// `0x`/`0o`/`0b` (any case) with `_` after any digit, or decimal with
    /// `_` between digit groups. No word boundary is required after the
    /// literal (`1or 2` is `1 || 2`), matching the previous parser.
    fn integer(&mut self) -> PResult<Value> {
        let start = self.cur.pos;
        let radix = match (self.cur.byte(0), self.cur.byte(1), self.cur.byte(2)) {
            (Some(b'0'), Some(b'b' | b'B'), Some(b'0' | b'1')) => 2,
            (Some(b'0'), Some(b'o' | b'O'), Some(b'0'..=b'7')) => 8,
            (Some(b'0'), Some(b'x' | b'X'), Some(c)) if c.is_ascii_hexdigit() => 16,
            _ => 10,
        };
        let digits_start = if radix == 10 {
            self.scan_decimal();
            start
        } else {
            self.cur.pos += 2;
            let is_digit = |b: u8| (b as char).is_digit(radix);
            while self.cur.byte(0).is_some_and(|b| is_digit(b) || b == b'_') {
                self.cur.pos += 1;
            }
            start + 2
        };
        let digits = self.cur.src[digits_start..self.cur.pos].replace('_', "");
        i64::from_str_radix(&digits, radix)
            .map(Value::Integer)
            .map_err(|_| {
                self.cur.error_at(
                    start,
                    format!(
                        "integer literal '{}' out of range",
                        &self.cur.src[start..self.cur.pos]
                    ),
                )
            })
    }

    /// `"..."` with `\b \f \n \r \t \" \\ \/ \u{X..}` escapes; a `\`
    /// followed by whitespace skips all of that whitespace.
    fn string(&mut self) -> PResult<Value> {
        let start = self.cur.pos;
        self.cur.pos += 1;
        let mut out = String::new();
        loop {
            let Some(c) = self.cur.rest().chars().next() else {
                return Err(self.cur.error_at(start, "unterminated string literal"));
            };
            match c {
                '"' => {
                    self.cur.pos += 1;
                    return Ok(Value::String(out));
                }
                '\\' => {
                    let esc = self.cur.pos;
                    self.cur.pos += 1;
                    match self.cur.byte(0) {
                        None => {
                            return Err(self.cur.error_at(start, "unterminated string literal"));
                        }
                        Some(b) if is_space(b) => self.skip_spaces(),
                        Some(_) => match self.escape(esc, b"\"")? {
                            Some(ch) => out.push(ch),
                            None => return Err(self.invalid_escape(esc)),
                        },
                    }
                }
                c => {
                    out.push(c);
                    self.cur.pos += c.len_utf8();
                }
            }
        }
    }

    /// `` `text ${expr} text` ``. Each literal run, escape, lone `$` and
    /// `${}` becomes its own element of the `StringConcat` array, as before.
    fn template(&mut self) -> PResult<Value> {
        let start = self.cur.pos;
        self.cur.pos += 1;
        let mut parts: Vec<Value> = Vec::new();
        loop {
            let Some(b) = self.cur.byte(0) else {
                return Err(self.cur.error_at(start, "unterminated template literal"));
            };
            match b {
                b'`' => {
                    self.cur.pos += 1;
                    return Ok(StringConcat::make_call(parts.into()).into());
                }
                b'\\' => {
                    let esc = self.cur.pos;
                    self.cur.pos += 1;
                    match self.cur.byte(0) {
                        None => {
                            return Err(self.cur.error_at(start, "unterminated template literal"));
                        }
                        Some(b) if is_space(b) => self.skip_spaces(),
                        Some(_) => match self.escape(esc, b"\"$`")? {
                            Some(ch) => parts.push(Value::String(ch.to_string())),
                            None => return Err(self.invalid_escape(esc)),
                        },
                    }
                }
                b'$' if self.cur.byte(1) == Some(b'{') => parts.push(self.interpolation()?),
                b'$' => {
                    self.cur.pos += 1;
                    parts.push(Value::String("$".into()));
                }
                _ => {
                    let rest = self.cur.rest();
                    let len = rest
                        .bytes()
                        .position(|b| matches!(b, b'`' | b'$' | b'\\'))
                        .unwrap_or(rest.len());
                    parts.push(Value::String(rest[..len].to_string()));
                    self.cur.pos += len;
                }
            }
        }
    }

    /// `${expr}` inside a template, cursor on `$`.
    fn interpolation(&mut self) -> PResult<Value> {
        self.open("${");
        let v = self.expr()?;
        if self.strict && self.blank_before_cursor() {
            return Err(self.expected("'}'"));
        }
        self.expect_byte(b'}', "'}'")?;
        self.close();
        Ok(v)
    }

    /// Whether blanks were skipped right before the cursor (no token ends
    /// in whitespace or `*/`).
    fn blank_before_cursor(&self) -> bool {
        let before = &self.cur.src[..self.cur.pos];
        before.ends_with("*/") || before.bytes().last().is_some_and(is_space)
    }

    fn skip_spaces(&mut self) {
        while self.cur.byte(0).is_some_and(is_space) {
            self.cur.pos += 1;
        }
    }

    fn invalid_escape(&self, esc: usize) -> PErr {
        let seq: String = self.cur.src[esc..].chars().take(2).collect();
        self.cur
            .error_at(esc, format!("invalid escape sequence '{seq}'"))
    }

    /// The character after `\` (cursor on it). `extra` lists the quote-like
    /// characters this literal may escape besides `\ / b f n r t u`.
    /// Returns `None` for an unknown escape.
    fn escape(&mut self, esc: usize, extra: &[u8]) -> PResult<Option<char>> {
        let Some(b) = self.cur.byte(0) else {
            return Ok(None);
        };
        let ch = match b {
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'b' => '\u{08}',
            b'f' => '\u{0C}',
            b'\\' => '\\',
            b'/' => '/',
            b'u' => return self.unicode_escape(esc).map(Some),
            b if extra.contains(&b) => b as char,
            _ => return Ok(None),
        };
        self.cur.pos += 1;
        Ok(Some(ch))
    }

    /// `u{X}` with 1 to 6 hex digits naming a Unicode scalar value.
    fn unicode_escape(&mut self, esc: usize) -> PResult<char> {
        let bad = |p: &Self| {
            p.cur
                .error_at(esc, "invalid unicode escape, expected '\\u{XXXX}'")
        };
        self.cur.pos += 1; // 'u'
        if !self.cur.eat(b'{') {
            return Err(bad(self));
        }
        let hex_start = self.cur.pos;
        while self.cur.pos - hex_start < 6
            && self.cur.byte(0).is_some_and(|b| b.is_ascii_hexdigit())
        {
            self.cur.pos += 1;
        }
        let hex = &self.cur.src[hex_start..self.cur.pos];
        if hex.is_empty() || !self.cur.eat(b'}') {
            return Err(bad(self));
        }
        u32::from_str_radix(hex, 16)
            .ok()
            .and_then(char::from_u32)
            .ok_or_else(|| {
                self.cur
                    .error_at(esc, format!("invalid unicode code point '{hex}'"))
            })
    }
}

/// Combines the top operators while their precedence is at least `prec`
/// (all operators are left-associative).
fn reduce_while(operands: &mut Vec<Value>, ops: &mut Vec<BinOp>, prec: u8) {
    while let Some(&op) = ops.last() {
        if op.prec() < prec {
            return;
        }
        ops.pop();
        // `binary` pushes one operand per operator plus the first one
        let (Some(b), Some(a)) = (operands.pop(), operands.pop()) else {
            return;
        };
        operands.push(op.make(a, b));
    }
}
