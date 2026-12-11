//! Hand-written recursive-descent / Pratt parser for Milu.
//!
//! Grammar, lowest precedence first (all binary operators are
//! left-associative):
//!
//! ```text
//! root    := type_decl* expr ";;"? EOF        -- type_decl: see `decl.rs`
//! expr    := "if" expr "then" expr "else" expr
//!          | "let" (assign (";" assign)*)? ";"? "in" expr
//!          | "match" expr "with" ("|"? arm ("|" arm)*)? "end"   -- see `matching.rs`
//!          | binary ("?" expr ":" expr)?
//! assign  := IDENT "(" (IDENT ("," IDENT)*)? ")" "=" expr     -- function
//!          | IDENT "=" expr                                    -- (name, value)
//! binary  := unary (BINOP unary)*      -- precedence table in `BinOp::prec`
//! unary   := ("!" | "~" | "-")* postfix
//! postfix := primary ("[" expr "]" | "." (IDENT | "-"? DIGITS) | "(" args ")")*
//! primary := "(" ")" | "(" expr ")" | "(" expr "," (expr ("," expr)*)? ","? ")"
//!          | "[" ","? "]" | "[" expr ("," expr)* ","? "]"
//!          | STRING | TEMPLATE | INTEGER | "true" | "false" | IDENT
//!          | "{" (record_item ("," record_item)* ","?)? "}"
//!          | IDENT "::" IDENT ("(" expr ")")?
//! record_item := ".." expr | field_key ":" expr | IDENT   -- IDENT: shorthand
//! field_key   := IDENT | RESERVED_WORD
//! ```
//!
//! `Name { ... }` (a named record literal) is deliberately not part of the
//! grammar.
//!
//! Every construct is decided by bounded lookahead, so each byte is scanned
//! a constant number of times. The only recursion is through [`Parser::expr`]
//! (brackets, template `${}`, `if`/`let`/ternary/binding operands), which
//! is capped at [`MAX_DEPTH`] because the process aborts on stack overflow.
//! Unary operators, postfix chains and binary operators are loops.
//! The depth of the produced tree is capped separately at [`MAX_AST_DEPTH`],
//! because operator chains build deep trees without any nesting.
//!
//! An assignment outside `let ... in` (`x = 1`, `f(a) = a`) is a syntax
//! error that points to `let`.
//!
//! Chains of an associative operator become one [`ExprKind::Chain`] node
//! (BEA-24), so `a || b || ... || z` stays one level deep however long it is.

use super::SyntaxError;
use super::ast::{AccessKey, BinOp, Binding, Expr, ExprKind, RecordItem, Script, Span, UnOp};
use super::lexer::{Cursor, PErr, PResult, is_ident_start, is_reserved_word, is_space};

/// Maximum nesting of brackets, `${}`, `if`/`let`/ternary/assignment
/// operands and unary operators.
pub const MAX_DEPTH: usize = 256;

/// Maximum depth of the produced [`Expr`] tree. Non-associative operator
/// chains (`1-1-...-1`) build a left-nested spine one level per operator
/// without any bracket nesting, and dropping, formatting or compiling an
/// `Expr` recurses once per level, so a deep enough tree would overflow the
/// stack after parsing succeeded. Associative chains (`||`, `&&`, `+`, ...)
/// are flat and do not count against this limit. The evaluator rejects
/// anything deeper than 256 frames anyway.
pub const MAX_AST_DEPTH: usize = 320;

mod decl;
mod matching;

/// A parsed expression and the depth of its tree (a leaf is 1).
struct Node {
    e: Expr,
    d: usize,
}

pub fn parse(src: &str) -> Result<Expr, SyntaxError> {
    parse_boxed(src).map_err(|e| *e)
}

pub fn parse_script(src: &str) -> Result<Script, SyntaxError> {
    parse_script_boxed(src).map_err(|e| *e)
}

fn parser(src: &str) -> Parser<'_> {
    Parser {
        cur: Cursor::new(src),
        depth: 0,
        open: Vec::new(),
        stop_at_bar: false,
    }
}

fn parse_boxed(src: &str) -> PResult<Expr> {
    parser(src).root_expr()
}

fn parse_script_boxed(src: &str) -> PResult<Script> {
    let mut p = parser(src);
    let mut types = Vec::new();
    while let Some(decl) = p.type_decl()? {
        types.push(decl);
    }
    let body = p.root_expr()?;
    Ok(Script { types, body })
}

impl Parser<'_> {
    /// `expr ";;"? EOF`
    fn root_expr(&mut self) -> PResult<Expr> {
        let p = self;
        let value = p.expr()?.e;
        p.cur.skip_blank()?;
        let mut what = "operator or end of input";
        if p.cur.starts_with(";;") {
            p.cur.pos += 2;
            what = "end of input";
            p.cur.skip_blank()?;
        }
        if !p.cur.at_end() {
            return Err(p.expected(what));
        }
        Ok(value)
    }
}

struct Parser<'a> {
    cur: Cursor<'a>,
    depth: usize,
    /// Currently open brackets and `match` blocks: `(byte offset, opening text, previous stop_at_bar)`,
    /// innermost last. Hitting end of input inside one is reported at the opener.
    open: Vec<(usize, &'static str, bool)>,
    /// True at the top level of a `match` arm body (outside brackets), where a single `|`
    /// starts the next arm instead of bitwise OR.
    stop_at_bar: bool,
}

impl<'a> Parser<'a> {
    /// "expected `what`, found ..." at the cursor (blank already skipped).
    fn expected(&self, what: &str) -> PErr {
        let pos = self.cur.pos;
        if self.cur.at_end()
            && let Some(&(at, opener, _)) = self.open.last()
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

    /// Wraps `kind`, spanning `start` to the cursor and built from children
    /// of depth at most `child_depth`, rejecting it (at byte offset `pos`) if
    /// the tree gets too deep.
    fn node(&self, kind: ExprKind, start: usize, child_depth: usize, pos: usize) -> PResult<Node> {
        let d = child_depth + 1;
        if d > MAX_AST_DEPTH {
            return Err(self.tree_too_deep(pos));
        }
        Ok(Node {
            e: Expr::new(kind, Span::new(start, self.cur.pos)),
            d,
        })
    }

    fn leaf(&self, kind: ExprKind, start: usize) -> Node {
        Node {
            e: Expr::new(kind, Span::new(start, self.cur.pos)),
            d: 1,
        }
    }

    #[cold]
    #[inline(never)]
    fn tree_too_deep(&self, pos: usize) -> PErr {
        self.cur.error_at(
            pos,
            format!(
                "expression nested too deeply (limit {MAX_AST_DEPTH}); for long alternatives use `x _: [...]`"
            ),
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
        self.open.push((self.cur.pos, opener, self.stop_at_bar));
        self.stop_at_bar = false;
        self.cur.pos += opener.len();
    }

    fn close(&mut self) {
        if let Some((_, _, saved)) = self.open.pop() {
            self.stop_at_bar = saved;
        }
    }

    // ---- expr -------------------------------------------------------------
    //
    // Functions on the recursion path (expr -> binary -> unary -> postfix ->
    // primary -> paren/array/... -> expr) keep their frames small, with
    // error formatting and rarely taken branches in separate functions:
    // unoptimized builds give every local and temporary its own stack slot.

    fn expr(&mut self) -> PResult<Node> {
        if self.depth + 1 >= MAX_DEPTH {
            return Err(self.too_deep());
        }
        self.depth += 1;
        let r = self.expr_inner();
        self.depth -= 1;
        r
    }

    fn expr_inner(&mut self) -> PResult<Node> {
        self.cur.skip_blank()?;
        match self.cur.peek_word() {
            "if" => return self.if_expr(),
            "let" => return self.let_expr(),
            "match" => return self.match_expr(),
            _ => {}
        }
        if let Some(e) = self.stray_assignment() {
            return Err(e);
        }
        let cond = self.binary()?;
        self.cur.skip_blank()?;
        if self.cur.byte(0) == Some(b'?') {
            return self.ternary(cond);
        }
        Ok(cond)
    }

    /// `if c then a else b`
    fn if_expr(&mut self) -> PResult<Node> {
        let start = self.cur.pos;
        self.cur.pos += 2;
        let saved = self.stop_at_bar;
        self.stop_at_bar = false;
        let cond = match self.expr() {
            Ok(c) => c,
            Err(e) => {
                self.stop_at_bar = saved;
                return Err(e);
            }
        };
        if let Err(e) = self.expect_keyword("then") {
            self.stop_at_bar = saved;
            return Err(e);
        }
        let yes = self.expr();
        self.stop_at_bar = saved;
        let yes = yes?;
        self.expect_keyword("else")?;
        let no = self.expr()?;
        let d = cond.d.max(yes.d).max(no.d);
        let kind = ExprKind::If(Box::new(cond.e), Box::new(yes.e), Box::new(no.e));
        self.node(kind, start, d, start)
    }

    /// `c ? a : b`, cursor on `?`.
    fn ternary(&mut self, cond: Node) -> PResult<Node> {
        let pos = self.cur.pos;
        let start = cond.e.span.start;
        self.cur.pos += 1;
        let saved = self.stop_at_bar;
        self.stop_at_bar = false;
        let yes = self.expr();
        self.stop_at_bar = saved;
        let yes = yes?;
        self.expect_byte(b':', "':'")?;
        let no = self.expr()?;
        let d = cond.d.max(yes.d).max(no.d);
        let kind = ExprKind::If(Box::new(cond.e), Box::new(yes.e), Box::new(no.e));
        self.node(kind, start, d, pos)
    }

    /// `let (assign (";" assign)*)? ";"? in expr`
    fn let_expr(&mut self) -> PResult<Node> {
        let start = self.cur.pos;
        self.cur.pos += 3;
        let mut vars = Vec::new();
        let mut vars_d = 0;
        loop {
            match self.try_assign()? {
                Some((binding, d)) => {
                    vars_d = vars_d.max(d);
                    vars.push(binding);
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
        let d = vars_d.max(body.d);
        self.node(ExprKind::Let(vars, Box::new(body.e)), start, d, start)
    }

    /// The error for an assignment where an expression is expected
    /// (outside `let`), or `None` with the cursor unchanged if the input
    /// does not start with one. The cursor is on a non-blank.
    fn stray_assignment(&mut self) -> Option<PErr> {
        let start = self.cur.pos;
        let name = self.cur.peek_word();
        if name.is_empty() || is_reserved_word(name) {
            return None;
        }
        let name = name.to_string();
        self.cur.pos = start + name.len();
        let head = match self.lookahead_func_def() {
            Some(params) => Some(format!("{name}({})", params.join(", "))),
            None => {
                self.cur.pos = start + name.len();
                self.lookahead_assign_eq().then(|| name.clone())
            }
        };
        self.cur.pos = start;
        let head = head?;
        Some(self.cur.error_at(
            start,
            format!(
                "unexpected assignment `{head} = ...`: bindings are only allowed between \
                 `let` and `in`, as in `let {head} = ... in ...`"
            ),
        ))
    }

    /// `name(args) = body` or `name = value`, decided by lookahead over the
    /// name, the identifier-only argument list and the `=`. Returns `None`
    /// with the cursor unchanged if the input is not an assignment.
    /// Otherwise returns the binding and its tree depth.
    fn try_assign(&mut self) -> PResult<Option<(Binding, usize)>> {
        self.cur.skip_blank()?;
        let start = self.cur.pos;
        let name = self.cur.peek_word();
        if name.is_empty() || is_reserved_word(name) {
            return Ok(None);
        }
        self.cur.pos += name.len();
        if let Some(params) = self.lookahead_func_def() {
            return self.binding(name, Some(params), start).map(Some);
        }
        self.cur.pos = start + name.len();
        if self.lookahead_assign_eq() {
            return self.binding(name, None, start).map(Some);
        }
        self.cur.pos = start;
        Ok(None)
    }

    fn binding(
        &mut self,
        name: &str,
        params: Option<Vec<String>>,
        start: usize,
    ) -> PResult<(Binding, usize)> {
        let saved = self.stop_at_bar;
        self.stop_at_bar = false;
        let value = self.expr();
        self.stop_at_bar = saved;
        let value = value?;
        let d = value.d + 1;
        if d > MAX_AST_DEPTH {
            return Err(self.tree_too_deep(start));
        }
        let binding = Binding {
            name: name.to_string(),
            params,
            value: value.e,
            span: Span::new(start, self.cur.pos),
        };
        Ok((binding, d))
    }

    /// `"(" (IDENT ("," IDENT)*)? ")" "="`; leaves the cursor after `=` on
    /// success. Blank-skipping errors just fail the lookahead; the regular
    /// parse reports them.
    fn lookahead_func_def(&mut self) -> Option<Vec<String>> {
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
                args.push(arg.to_string());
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

    /// A single `=` that does not start `==`, `=~` or `=>`; consumed on success.
    fn lookahead_assign_eq(&mut self) -> bool {
        if self.cur.skip_blank().is_err() {
            return false;
        }
        if self.cur.byte(0) == Some(b'=') && !matches!(self.cur.byte(1), Some(b'=' | b'~' | b'>')) {
            self.cur.pos += 1;
            true
        } else {
            false
        }
    }

    // ---- operators --------------------------------------------------------

    /// Binary operators by operator-precedence with explicit stacks, so long
    /// chains do not recurse. Operators are combined as soon as precedence
    /// allows, so a too-deep tree is rejected at the operator that would
    /// exceed [`MAX_AST_DEPTH`].
    fn binary(&mut self) -> PResult<Node> {
        let first = self.unary()?;
        let mut operands = vec![first];
        let mut ops: Vec<(BinOp, usize)> = Vec::new();
        while let Some((op, len)) = self.peek_binop()? {
            let pos = self.cur.pos;
            self.cur.pos += len;
            self.reduce_while(&mut operands, &mut ops, op.precedence())?;
            ops.push((op, pos));
            operands.push(self.unary()?);
        }
        self.reduce_while(&mut operands, &mut ops, 0)?;
        match operands.pop() {
            Some(n) => Ok(n),
            None => Err(self.expected("expression")),
        }
    }

    /// Combines the top operators while their precedence is at least `prec`
    /// (all operators are left-associative). An associative operator whose
    /// left operand is a chain of the same operator extends that chain.
    fn reduce_while(
        &self,
        operands: &mut Vec<Node>,
        ops: &mut Vec<(BinOp, usize)>,
        prec: u8,
    ) -> PResult<()> {
        while let Some(&(op, pos)) = ops.last() {
            if op.precedence() < prec {
                break;
            }
            ops.pop();
            // `binary` pushes one operand per operator plus the first one
            let (Some(b), Some(mut a)) = (operands.pop(), operands.pop()) else {
                break;
            };
            let start = a.e.span.start;
            let end = b.e.span.end;
            if op.is_associative() {
                if let ExprKind::Chain(a_op, items) = &mut a.e.kind
                    && *a_op == op
                {
                    let d = a.d.max(b.d + 1);
                    if d > MAX_AST_DEPTH {
                        return Err(self.tree_too_deep(pos));
                    }
                    items.push(b.e);
                    a.e.span.end = end;
                    a.d = d;
                    operands.push(a);
                    continue;
                }
                let d = a.d.max(b.d);
                let mut n = self.node(ExprKind::Chain(op, vec![a.e, b.e]), start, d, pos)?;
                n.e.span.end = end;
                operands.push(n);
            } else {
                let d = a.d.max(b.d);
                let kind = ExprKind::Binary(op, Box::new(a.e), Box::new(b.e));
                let mut n = self.node(kind, start, d, pos)?;
                n.e.span.end = end;
                operands.push(n);
            }
        }
        Ok(())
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
            (b'-', Some(b'>')) => return Ok(None),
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
            (b'|', _) if self.stop_at_bar => return Ok(None),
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
    fn unary(&mut self) -> PResult<Node> {
        let ops = self.prefix_ops()?;
        self.depth += ops.len();
        let r = self.postfix();
        self.depth -= ops.len();
        let mut n = r?;
        for (op, pos) in ops.into_iter().rev() {
            let d = n.d;
            n = self.node(ExprKind::Unary(op, Box::new(n.e)), pos, d, pos)?;
        }
        Ok(n)
    }

    fn prefix_ops(&mut self) -> PResult<Vec<(UnOp, usize)>> {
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
            ops.push((op, self.cur.pos));
            self.cur.pos += 1;
        }
    }

    fn postfix(&mut self) -> PResult<Node> {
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
    fn index_suffix(&mut self, v: Node) -> PResult<Node> {
        let pos = self.cur.pos;
        let start = v.e.span.start;
        self.open("[");
        let idx = self.expr()?;
        self.expect_byte(b']', "']'")?;
        self.close();
        let d = v.d.max(idx.d);
        self.node(
            ExprKind::Index(Box::new(v.e), Box::new(idx.e)),
            start,
            d,
            pos,
        )
    }

    /// `v.name` or `v.-1`, cursor on `.`.
    fn access_suffix(&mut self, v: Node) -> PResult<Node> {
        let pos = self.cur.pos;
        let start = v.e.span.start;
        self.cur.pos += 1;
        let key = self.access_key()?;
        let d = v.d;
        self.node(ExprKind::Access(Box::new(v.e), key), start, d, pos)
    }

    /// `v(args)`, cursor on `(`. No trailing comma.
    fn call_suffix(&mut self, v: Node) -> PResult<Node> {
        let pos = self.cur.pos;
        let start = v.e.span.start;
        self.open("(");
        let mut d = v.d;
        let mut args = Vec::new();
        self.cur.skip_blank()?;
        if !self.cur.eat(b')') {
            loop {
                let arg = self.expr()?;
                d = d.max(arg.d);
                args.push(arg.e);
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
        self.node(ExprKind::Call(Box::new(v.e), args), start, d, pos)
    }

    /// After `.`: any identifier-shaped word (reserved words included, e.g.
    /// `x.in`) or a signed decimal tuple index (`t.0`, `t.-1`).
    fn access_key(&mut self) -> PResult<AccessKey> {
        self.cur.skip_blank()?;
        let word = self.cur.peek_word();
        if !word.is_empty() {
            self.cur.pos += word.len();
            return Ok(AccessKey::Name(word.to_string()));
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
            .map(AccessKey::Index)
            .map_err(|_| self.cur.error_at(start, format!("invalid index '{text}'")))
    }

    // ---- primary ----------------------------------------------------------

    fn primary(&mut self) -> PResult<Node> {
        self.cur.skip_blank()?;
        match self.cur.byte(0) {
            Some(b'(') => self.paren(),
            Some(b'[') => self.array(),
            Some(b'{') => self.record(),
            Some(b'`') => self.template(),
            _ if self.at_variant() => self.variant(),
            _ => self.primary_atom(),
        }
    }

    /// A literal or identifier.
    #[inline(never)]
    fn primary_atom(&mut self) -> PResult<Node> {
        let start = self.cur.pos;
        let kind = self.atom()?;
        Ok(self.leaf(kind, start))
    }

    /// True at `IDENT "::"`.
    fn at_variant(&self) -> bool {
        let w = self.cur.peek_word();
        !w.is_empty()
            && !is_reserved_word(w)
            && self.cur.src[self.cur.pos + w.len()..].starts_with("::")
    }

    /// `Enum::Variant` and `Enum::Variant(arg)`, cursor on the enum name.
    fn variant(&mut self) -> PResult<Node> {
        let start = self.cur.pos;
        let enum_len = self.cur.peek_word().len();
        self.cur.pos += enum_len + 2;
        let name_start = self.cur.pos;
        let name = self.cur.peek_word();
        if name.is_empty() || is_reserved_word(name) {
            return Err(self.expected("variant name after '::'"));
        }
        self.cur.pos += name.len();
        let name_end = self.cur.pos;
        self.cur.skip_blank()?;
        let mut arg = None;
        let mut d = 1;
        if self.cur.byte(0) == Some(b'(') {
            self.open("(");
            let a = self.expr()?;
            d = a.d;
            self.cur.skip_blank()?;
            if self.cur.byte(0) == Some(b',') {
                return Err(self.variant_arity_error(start, name_end));
            }
            if !self.cur.eat(b')') {
                return Err(self.expected("')'"));
            }
            self.close();
            arg = Some(Box::new(a.e));
        } else {
            self.cur.pos = name_end;
        }
        let kind = ExprKind::Variant {
            enum_name: self.cur.src[start..start + enum_len].to_string(),
            variant: self.cur.src[name_start..name_end].to_string(),
            arg,
        };
        self.node(kind, start, d, start)
    }

    #[cold]
    #[inline(never)]
    fn variant_arity_error(&self, start: usize, name_end: usize) -> PErr {
        let name = &self.cur.src[start..name_end];
        self.cur.error_at(
            self.cur.pos,
            format!("a variant takes a single argument; write `{name}((a, b))` to pass a tuple"),
        )
    }

    /// `{ record_item, ... }`, cursor on `{`.
    fn record(&mut self) -> PResult<Node> {
        let start = self.cur.pos;
        self.open("{");
        let mut items = Vec::new();
        let mut d = 0;
        loop {
            self.cur.skip_blank()?;
            if self.cur.eat(b'}') {
                break;
            }
            self.record_item(&mut items, &mut d)?;
            self.cur.skip_blank()?;
            if self.cur.eat(b'}') {
                break;
            }
            if !self.cur.eat(b',') {
                return Err(self.expected("',' or '}'"));
            }
        }
        self.close();
        self.node(ExprKind::Record(items), start, d, start)
    }

    /// One item of a record literal; `d` is the depth of the items so far.
    /// (A thin dispatcher: each kind of item has its own function, so that
    /// the frames on the recursion path stay small.)
    fn record_item(&mut self, items: &mut Vec<RecordItem>, d: &mut usize) -> PResult<()> {
        if self.cur.starts_with("..") {
            self.cur.pos += 2;
            return self.record_spread(items, d);
        }
        let start = self.cur.pos;
        let len = self.cur.peek_word().len();
        if len == 0 {
            return Err(self.expected("field name, '..' or '}'"));
        }
        self.cur.pos += len;
        let end = self.cur.pos;
        self.cur.skip_blank()?;
        if self.cur.byte(0) == Some(b':') && self.cur.byte(1) != Some(b':') {
            self.cur.pos += 1;
            return self.record_field(items, d, start, end);
        }
        self.cur.pos = end;
        self.record_shorthand(items, d, start)
    }

    #[inline(never)]
    fn record_spread(&mut self, items: &mut Vec<RecordItem>, d: &mut usize) -> PResult<()> {
        let e = self.expr()?;
        *d = (*d).max(e.d);
        items.push(RecordItem::Spread(e.e));
        Ok(())
    }

    /// `name: expr`, the key at `start..end` and the `:` consumed.
    #[inline(never)]
    fn record_field(
        &mut self,
        items: &mut Vec<RecordItem>,
        d: &mut usize,
        start: usize,
        end: usize,
    ) -> PResult<()> {
        let value = self.expr()?;
        *d = (*d).max(value.d);
        items.push(RecordItem::Field(
            self.cur.src[start..end].to_string(),
            value.e,
        ));
        Ok(())
    }

    /// The shorthand `name` for `name: name`, the word at `start` scanned.
    #[inline(never)]
    fn record_shorthand(
        &mut self,
        items: &mut Vec<RecordItem>,
        d: &mut usize,
        start: usize,
    ) -> PResult<()> {
        let name = &self.cur.src[start..self.cur.pos];
        if is_reserved_word(name) {
            return Err(self.cur.error_at(
                start,
                format!(
                    "reserved word '{name}' cannot be used as a shorthand field; write `{name}: value`"
                ),
            ));
        }
        let value = self.leaf(ExprKind::Ident(name.to_string()), start);
        *d = (*d).max(1);
        items.push(RecordItem::Field(name.to_string(), value.e));
        Ok(())
    }

    /// Literals and identifiers: everything that cannot contain an `expr`.
    fn atom(&mut self) -> PResult<ExprKind> {
        match self.cur.byte(0) {
            Some(b'"') => self.string().map(ExprKind::String),
            Some(b'0'..=b'9') => self.integer(),
            Some(b) if is_ident_start(b) => {
                let word = self.cur.peek_word();
                let v = match word {
                    "true" => ExprKind::Boolean(true),
                    "false" => ExprKind::Boolean(false),
                    w if is_reserved_word(w) => return Err(self.expected("expression")),
                    w => ExprKind::Ident(w.to_string()),
                };
                self.cur.pos += word.len();
                Ok(v)
            }
            _ => Err(self.expected("expression")),
        }
    }

    /// `()` and `(a, ...)` are tuples, `(a)` is grouping.
    fn paren(&mut self) -> PResult<Node> {
        let start = self.cur.pos;
        self.open("(");
        self.cur.skip_blank()?;
        if self.cur.eat(b')') {
            self.close();
            return Ok(self.leaf(ExprKind::Tuple(Vec::new()), start));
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
        self.tuple_rest(first, start)
    }

    /// Tuple elements after `(first,`.
    fn tuple_rest(&mut self, first: Node, start: usize) -> PResult<Node> {
        let pos = self.cur.pos;
        let mut d = first.d;
        let mut items = vec![first.e];
        loop {
            self.cur.skip_blank()?;
            if self.cur.eat(b')') {
                break;
            }
            let item = self.expr()?;
            d = d.max(item.d);
            items.push(item.e);
            self.cur.skip_blank()?;
            if self.cur.eat(b')') {
                break;
            }
            if !self.cur.eat(b',') {
                return Err(self.expected("',' or ')'"));
            }
        }
        self.close();
        self.node(ExprKind::Tuple(items), start, d, pos)
    }

    /// `[a, b]` with an optional trailing comma; `[]` and `[,]` are empty.
    fn array(&mut self) -> PResult<Node> {
        let start = self.cur.pos;
        self.open("[");
        let mut items = Vec::new();
        let mut d = 0;
        self.cur.skip_blank()?;
        if self.cur.eat(b',') {
            self.expect_byte(b']', "']'")?;
        } else if !self.cur.eat(b']') {
            loop {
                let item = self.expr()?;
                d = d.max(item.d);
                items.push(item.e);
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
        self.node(ExprKind::Array(items), start, d, start)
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
    fn integer(&mut self) -> PResult<ExprKind> {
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
            .map(ExprKind::Integer)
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
    fn string(&mut self) -> PResult<String> {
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
                    return Ok(out);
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
    /// `${}` becomes its own part, as before.
    fn template(&mut self) -> PResult<Node> {
        let start = self.cur.pos;
        self.cur.pos += 1;
        let mut parts: Vec<Expr> = Vec::new();
        let mut d = 1;
        loop {
            let Some(b) = self.cur.byte(0) else {
                return Err(self.cur.error_at(start, "unterminated template literal"));
            };
            let part_start = self.cur.pos;
            match b {
                b'`' => {
                    self.cur.pos += 1;
                    return self.node(ExprKind::Template(parts), start, d, start);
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
                            Some(ch) => {
                                let kind = ExprKind::String(ch.to_string());
                                parts.push(self.leaf(kind, part_start).e);
                            }
                            None => return Err(self.invalid_escape(esc)),
                        },
                    }
                }
                b'$' if self.cur.byte(1) == Some(b'{') => {
                    let part = self.interpolation()?;
                    d = d.max(part.d);
                    parts.push(part.e);
                }
                b'$' => {
                    self.cur.pos += 1;
                    parts.push(self.leaf(ExprKind::String("$".into()), part_start).e);
                }
                _ => {
                    let rest = self.cur.rest();
                    let len = rest
                        .bytes()
                        .position(|b| matches!(b, b'`' | b'$' | b'\\'))
                        .unwrap_or(rest.len());
                    let text = rest[..len].to_string();
                    self.cur.pos += len;
                    parts.push(self.leaf(ExprKind::String(text), part_start).e);
                }
            }
        }
    }

    /// `${expr}` inside a template, cursor on `$`.
    fn interpolation(&mut self) -> PResult<Node> {
        self.open("${");
        let v = self.expr()?;
        self.expect_byte(b'}', "'}'")?;
        self.close();
        Ok(v)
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
