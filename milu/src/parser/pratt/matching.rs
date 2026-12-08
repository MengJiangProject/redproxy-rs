//! `match` expressions and their patterns.
//!
//! ```text
//! match   := "match" expr "with" ("|"? arm ("|" arm)*)? "end"
//! arm     := pat ("if" expr)? "->" expr
//! pat     := "_" | "-"? INTEGER | "true" | "false" | STRING
//!          | IDENT                            -- None, or a binding
//!          | IDENT "(" pat ")"                -- Some(p)
//!          | IDENT "::" IDENT ("(" pat ")")?
//!          | "{" (pat_field ("," pat_field)* ","?)? "}"
//!          | "(" ")" | "(" pat ")" | "(" pat "," (pat ("," pat)*)? ","? ")"
//! pat_field := ".." | field_key ":" pat | IDENT
//! ```

use std::collections::HashSet;

use super::super::ast::{ExprKind, MatchArm, MatchPat, MatchPatKind, Span};
use super::super::lexer::{PErr, PResult, is_reserved_word};
use super::{MAX_AST_DEPTH, MAX_DEPTH, Node, Parser};

impl Parser<'_> {
    /// `match expr with ("|"? arm ("|" arm)*)? end`, cursor on `match`.
    pub(super) fn match_expr(&mut self) -> PResult<Node> {
        let start = self.cur.pos;
        self.open("match");
        let scrutinee = self.expr()?;
        self.expect_keyword("with")?;
        let mut d = scrutinee.d;
        let mut arms = Vec::new();
        self.cur.skip_blank()?;
        if self.cur.peek_word() == "end" {
            self.cur.pos += 3;
        } else {
            if self.cur.byte(0) == Some(b'|') && self.cur.byte(1) != Some(b'|') {
                self.cur.pos += 1;
            }
            loop {
                arms.push(self.match_arm(&mut d)?);
                self.cur.skip_blank()?;
                if self.cur.peek_word() == "end" {
                    self.cur.pos += 3;
                    break;
                }
                if self.cur.byte(0) == Some(b'|') && self.cur.byte(1) != Some(b'|') {
                    self.cur.pos += 1;
                } else {
                    return Err(self.expected("'|' or 'end'"));
                }
            }
        }
        self.close();
        let kind = ExprKind::Match(Box::new(scrutinee.e), arms);
        self.node(kind, start, d, start)
    }

    /// One arm; `d` is raised to the depth of its parts.
    fn match_arm(&mut self, d: &mut usize) -> PResult<MatchArm> {
        let (pat, pd) = self.match_pat()?;
        *d = (*d).max(pd);
        self.cur.skip_blank()?;
        let mut guard = None;
        if self.cur.peek_word() == "if" {
            self.cur.pos += 2;
            self.stop_at_bar = false;
            let g = self.expr()?;
            *d = (*d).max(g.d);
            guard = Some(g.e);
            self.cur.skip_blank()?;
        }
        if !self.cur.starts_with("->") {
            return Err(self.expected(if guard.is_some() {
                "'->'"
            } else {
                "'if' or '->'"
            }));
        }
        self.cur.pos += 2;
        self.stop_at_bar = true;
        let body = self.expr();
        self.stop_at_bar = false;
        let body = body?;
        *d = (*d).max(body.d);
        Ok(MatchArm {
            pat,
            guard,
            body: body.e,
        })
    }

    /// A pattern and the depth of its tree.
    fn match_pat(&mut self) -> PResult<(MatchPat, usize)> {
        if self.depth + 1 >= MAX_DEPTH {
            return Err(self.too_deep());
        }
        self.depth += 1;
        let r = self.match_pat_inner();
        self.depth -= 1;
        r
    }

    fn pat_node(&self, kind: MatchPatKind, start: usize, d: usize) -> PResult<(MatchPat, usize)> {
        if d > MAX_AST_DEPTH {
            return Err(self.tree_too_deep(start));
        }
        Ok((
            MatchPat {
                kind,
                span: Span::new(start, self.cur.pos),
            },
            d,
        ))
    }

    fn match_pat_inner(&mut self) -> PResult<(MatchPat, usize)> {
        self.cur.skip_blank()?;
        let start = self.cur.pos;
        match self.cur.byte(0) {
            Some(b'(') => self.pat_paren(),
            Some(b'{') => self.pat_record(),
            Some(b'"') => {
                let s = self.string()?;
                self.pat_node(MatchPatKind::String(s), start, 1)
            }
            Some(b'-') => {
                self.cur.pos += 1;
                if !self.cur.byte(0).is_some_and(|b| b.is_ascii_digit()) {
                    self.cur.pos = start;
                    return Err(self.expected("pattern"));
                }
                let ExprKind::Integer(i) = self.integer()? else {
                    return Err(self.expected("integer"));
                };
                self.pat_node(MatchPatKind::Integer(-i), start, 1)
            }
            Some(b'0'..=b'9') => {
                let ExprKind::Integer(i) = self.integer()? else {
                    return Err(self.expected("integer"));
                };
                self.pat_node(MatchPatKind::Integer(i), start, 1)
            }
            _ => self.pat_word(start),
        }
    }

    /// `_`, `true`, `false`, `IDENT`, `IDENT(pat)` and `Enum::Variant`.
    fn pat_word(&mut self, start: usize) -> PResult<(MatchPat, usize)> {
        let word = self.cur.peek_word();
        match word {
            "" => return Err(self.expected("pattern")),
            "true" | "false" => {
                self.cur.pos += word.len();
                return self.pat_node(MatchPatKind::Boolean(word == "true"), start, 1);
            }
            w if is_reserved_word(w) => return Err(self.expected("pattern")),
            "_" => {
                self.cur.pos += 1;
                return self.pat_node(MatchPatKind::Wild, start, 1);
            }
            _ => {}
        }
        let name = word.to_string();
        self.cur.pos += name.len();
        if self.cur.starts_with("::") {
            return self.pat_variant(start, name);
        }
        let after = self.cur.pos;
        self.cur.skip_blank()?;
        if self.cur.byte(0) == Some(b'(') {
            self.open("(");
            let (arg, d) = self.match_pat()?;
            self.cur.skip_blank()?;
            if self.cur.byte(0) == Some(b',') {
                return Err(self.pat_arity_error(&name));
            }
            if !self.cur.eat(b')') {
                return Err(self.expected("')'"));
            }
            self.close();
            return self.pat_node(MatchPatKind::Ctor(name, Box::new(arg)), start, d + 1);
        }
        self.cur.pos = after;
        self.pat_node(MatchPatKind::Ident(name), start, 1)
    }

    /// `Enum::Variant` and `Enum::Variant(pat)`, cursor on `::`.
    fn pat_variant(&mut self, start: usize, enum_name: String) -> PResult<(MatchPat, usize)> {
        self.cur.pos += 2;
        let vname = self.cur.peek_word();
        if vname.is_empty() || is_reserved_word(vname) {
            return Err(self.expected("variant name after '::'"));
        }
        let variant = vname.to_string();
        self.cur.pos += variant.len();
        let name_end = self.cur.pos;
        self.cur.skip_blank()?;
        let mut arg = None;
        let mut d = 0;
        if self.cur.byte(0) == Some(b'(') {
            self.open("(");
            let (a, ad) = self.match_pat()?;
            d = ad;
            self.cur.skip_blank()?;
            if self.cur.byte(0) == Some(b',') {
                return Err(self.pat_arity_error(&format!("{enum_name}::{variant}")));
            }
            if !self.cur.eat(b')') {
                return Err(self.expected("')'"));
            }
            self.close();
            arg = Some(Box::new(a));
        } else {
            self.cur.pos = name_end;
        }
        let kind = MatchPatKind::Variant {
            enum_name,
            variant,
            arg,
        };
        self.pat_node(kind, start, d + 1)
    }

    #[cold]
    #[inline(never)]
    fn pat_arity_error(&self, name: &str) -> PErr {
        self.cur.error_at(
            self.cur.pos,
            format!(
                "a variant pattern takes a single pattern; write `{name}((a, b))` to match a tuple"
            ),
        )
    }

    /// `()`, `(pat)`, `(pat,)`, `(p1, p2, ...)`; cursor on `(`.
    fn pat_paren(&mut self) -> PResult<(MatchPat, usize)> {
        let start = self.cur.pos;
        self.open("(");
        self.cur.skip_blank()?;
        if self.cur.eat(b')') {
            self.close();
            return self.pat_node(MatchPatKind::Tuple(Vec::new()), start, 1);
        }
        let (first, mut d) = self.match_pat()?;
        self.cur.skip_blank()?;
        if self.cur.eat(b')') {
            self.close();
            return Ok((first, d));
        }
        if !self.cur.eat(b',') {
            return Err(self.expected("',' or ')'"));
        }
        let mut items = vec![first];
        loop {
            self.cur.skip_blank()?;
            if self.cur.eat(b')') {
                break;
            }
            let (p, pd) = self.match_pat()?;
            d = d.max(pd);
            items.push(p);
            self.cur.skip_blank()?;
            if self.cur.eat(b')') {
                break;
            }
            if !self.cur.eat(b',') {
                return Err(self.expected("',' or ')'"));
            }
        }
        self.close();
        self.pat_node(MatchPatKind::Tuple(items), start, d + 1)
    }

    /// `{ a: pat, b, .. }`; cursor on `{`.
    fn pat_record(&mut self) -> PResult<(MatchPat, usize)> {
        let start = self.cur.pos;
        self.open("{");
        let mut fields: Vec<(String, MatchPat)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut rest = false;
        let mut d = 0;
        loop {
            self.cur.skip_blank()?;
            if self.cur.eat(b'}') {
                break;
            }
            self.pat_field(&mut fields, &mut seen, &mut rest, &mut d)?;
            self.cur.skip_blank()?;
            if self.cur.eat(b'}') {
                break;
            }
            if !self.cur.eat(b',') {
                return Err(self.expected("',' or '}'"));
            }
        }
        self.close();
        self.pat_node(MatchPatKind::Record { fields, rest }, start, d + 1)
    }

    #[inline(never)]
    fn pat_field(
        &mut self,
        fields: &mut Vec<(String, MatchPat)>,
        seen: &mut HashSet<String>,
        rest: &mut bool,
        d: &mut usize,
    ) -> PResult<()> {
        let start = self.cur.pos;
        if self.cur.starts_with("..") {
            if *rest {
                return Err(self
                    .cur
                    .error_at(start, "`..` can only appear once in a pattern"));
            }
            self.cur.pos += 2;
            *rest = true;
            return Ok(());
        }
        let word = self.cur.peek_word();
        if word.is_empty() {
            return Err(self.expected("field name, '..' or '}'"));
        }
        let name = word.to_string();
        self.cur.pos += name.len();
        let end = self.cur.pos;
        self.cur.skip_blank()?;
        let pat = if self.cur.byte(0) == Some(b':') && self.cur.byte(1) != Some(b':') {
            self.cur.pos += 1;
            let (p, pd) = self.match_pat()?;
            *d = (*d).max(pd);
            p
        } else {
            self.cur.pos = end;
            if is_reserved_word(&name) || name == "_" || name == "None" {
                return Err(self.cur.error_at(
                    start,
                    format!(
                        "`{name}` cannot be used as a shorthand field pattern; write `{name}: pattern`"
                    ),
                ));
            }
            *d = (*d).max(1);
            MatchPat {
                kind: MatchPatKind::Ident(name.clone()),
                span: Span::new(start, end),
            }
        };
        if !seen.insert(name.clone()) {
            return Err(self
                .cur
                .error_at(start, format!("duplicate field `{name}` in pattern")));
        }
        fields.push((name, pat));
        Ok(())
    }
}
