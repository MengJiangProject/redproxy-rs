//! Top-level `type` declarations and the type expressions they contain.
//!
//! ```text
//! type_decl    := "type" IDENT "=" type_rhs ";"
//! type_rhs     := "|" variant_decl ("|" variant_decl)*          -- enum
//!               | IDENT variant_payload? "|" ...                -- enum
//!               | type_expr                                     -- alias
//! variant_decl := IDENT ("(" type_expr ")")?
//! type_expr    := "string" | "integer" | "boolean"
//!               | "Option" "<" type_expr ">"
//!               | "[" type_expr "]"
//!               | "(" ")" | "(" type_expr ")" | "(" type_expr "," (type_expr ("," type_expr)*)? ","? ")"
//!               | "{" (type_field ("," type_field)* ","?)? "}"
//!               | IDENT
//! type_field   := field_key "?"? ":" type_expr
//! ```
//!
//! `type` is not a reserved word: a declaration is recognized only at the
//! start of the program, by the three tokens `type IDENT =` (a lone `=`).
//! The closing `>` of `Option<...>` is consumed one byte at a time, so
//! `Option<Option<string>>` needs no special casing of `>>`.

use std::collections::HashSet;

use super::super::ast::{
    Span, TypeDecl, TypeDeclKind, TypeExpr, TypeExprKind, TypeField, VariantDecl,
};
use super::super::lexer::{PErr, PResult, is_reserved_word};
use super::{MAX_DEPTH, Parser};

/// Names a variant must not have: they are types, and `type T = string |
/// integer;` must not read as a union.
const TYPE_WORDS: &[&str] = &["string", "integer", "boolean", "Option"];

fn is_type_word(w: &str) -> bool {
    TYPE_WORDS.contains(&w)
}

impl Parser<'_> {
    /// A declaration at the cursor, or `None` (cursor unchanged) if the
    /// input does not start with `type IDENT =`.
    pub(super) fn type_decl(&mut self) -> PResult<Option<TypeDecl>> {
        self.cur.skip_blank()?;
        let start = self.cur.pos;
        let Some((name, name_span)) = self.lookahead_type_head() else {
            self.cur.pos = start;
            return Ok(None);
        };
        let kind = self.type_rhs()?;
        self.cur.skip_blank()?;
        if !self.cur.eat(b';') {
            return Err(self.expected("';' after type declaration"));
        }
        Ok(Some(TypeDecl {
            name,
            name_span,
            kind,
            span: Span::new(start, self.cur.pos),
        }))
    }

    /// `"type" IDENT "="` where `=` is not the start of `==`, `=~`, `=>`.
    /// Consumes through the `=` on success.
    fn lookahead_type_head(&mut self) -> Option<(String, Span)> {
        if self.cur.peek_word() != "type" {
            return None;
        }
        self.cur.pos += 4;
        self.cur.skip_blank().ok()?;
        let name = self.cur.peek_word();
        if name.is_empty() || is_reserved_word(name) {
            return None;
        }
        let span = Span::new(self.cur.pos, self.cur.pos + name.len());
        self.cur.pos += name.len();
        self.cur.skip_blank().ok()?;
        if self.cur.byte(0) == Some(b'=') && !matches!(self.cur.byte(1), Some(b'=' | b'~' | b'>')) {
            self.cur.pos += 1;
            Some((name.to_string(), span))
        } else {
            None
        }
    }

    fn type_rhs(&mut self) -> PResult<TypeDeclKind> {
        self.cur.skip_blank()?;
        if self.cur.byte(0) == Some(b'|') {
            return self.enum_variants(None);
        }
        let word = self.cur.peek_word();
        if !word.is_empty() && !is_reserved_word(word) && !is_type_word(word) {
            let start = self.cur.pos;
            let first = self.variant_decl()?;
            self.cur.skip_blank()?;
            if self.at_bar() {
                return self.enum_variants(Some(first));
            }
            if first.payload.is_some() {
                return Err(self.cur.error_at(
                    start,
                    "single-variant enum needs a leading '|': write `type T = | V(...);`",
                ));
            }
            if self.cur.byte(0) == Some(b';') {
                let kind = TypeExprKind::Named(first.name);
                return Ok(TypeDeclKind::Alias(TypeExpr {
                    kind,
                    span: first.span,
                }));
            }
            return Err(self.expected("';' or '|'"));
        }
        let start = self.cur.pos;
        if is_type_word(word) {
            // `string | A` reads as an enum whose first variant is a type name
            let len = word.len();
            self.cur.pos += len;
            self.cur.skip_blank()?;
            let bar = self.at_bar();
            self.cur.pos = start;
            if bar {
                return Err(self.cur.error_at(
                    start,
                    format!(
                        "`{}` cannot be used as a variant name; it is a type name",
                        &self.cur.src[start..start + len]
                    ),
                ));
            }
        }
        let t = self.type_expr()?;
        self.cur.skip_blank()?;
        if self.at_bar() {
            return Err(self.cur.error_at(
                start,
                "`|` is not a type operator: an enum is written `| A | B(type)`, and a variant \
                 cannot be named `string`, `integer`, `boolean` or `Option`",
            ));
        }
        Ok(TypeDeclKind::Alias(t))
    }

    /// A `|` that is not part of `||`.
    fn at_bar(&self) -> bool {
        self.cur.byte(0) == Some(b'|') && self.cur.byte(1) != Some(b'|')
    }

    /// `("|" variant_decl)+` with the first variant possibly already read.
    fn enum_variants(&mut self, first: Option<VariantDecl>) -> PResult<TypeDeclKind> {
        let mut variants: Vec<VariantDecl> = first.into_iter().collect();
        loop {
            self.cur.skip_blank()?;
            if !self.at_bar() {
                break;
            }
            self.cur.pos += 1;
            variants.push(self.variant_decl()?);
        }
        if variants.is_empty() {
            return Err(self.expected("'|'"));
        }
        Ok(TypeDeclKind::Enum(variants))
    }

    /// `IDENT ("(" type_expr ")")?`
    fn variant_decl(&mut self) -> PResult<VariantDecl> {
        self.cur.skip_blank()?;
        let start = self.cur.pos;
        let name = self.cur.peek_word();
        if name.is_empty() || is_reserved_word(name) {
            return Err(self.expected("variant name"));
        }
        if is_type_word(name) {
            return Err(self.cur.error_at(
                start,
                format!("`{name}` cannot be used as a variant name; it is a type name"),
            ));
        }
        let name = name.to_string();
        self.cur.pos += name.len();
        let mut payload = None;
        self.cur.skip_blank()?;
        if self.cur.byte(0) == Some(b'(') {
            self.open("(");
            let t = self.type_expr()?;
            self.cur.skip_blank()?;
            if self.cur.byte(0) == Some(b',') {
                return Err(self.cur.error_at(
                    self.cur.pos,
                    format!(
                        "a variant takes a single payload; write `{name}((a, b))` to pass a tuple"
                    ),
                ));
            }
            if !self.cur.eat(b')') {
                return Err(self.expected("')'"));
            }
            self.close();
            payload = Some(t);
        }
        Ok(VariantDecl {
            name,
            payload,
            span: Span::new(start, self.cur.pos),
        })
    }

    pub(super) fn type_expr(&mut self) -> PResult<TypeExpr> {
        if self.depth + 1 >= MAX_DEPTH {
            return Err(self.too_deep());
        }
        self.depth += 1;
        let r = self.type_expr_inner();
        self.depth -= 1;
        r
    }

    fn type_expr_inner(&mut self) -> PResult<TypeExpr> {
        self.cur.skip_blank()?;
        let start = self.cur.pos;
        let kind = match self.cur.byte(0) {
            Some(b'[') => {
                self.open("[");
                let t = self.type_expr()?;
                self.expect_byte(b']', "']'")?;
                self.close();
                TypeExprKind::Array(Box::new(t))
            }
            Some(b'(') => return self.type_paren(),
            Some(b'{') => self.type_record()?,
            _ => self.type_word()?,
        };
        Ok(TypeExpr {
            kind,
            span: Span::new(start, self.cur.pos),
        })
    }

    /// `string`, `integer`, `boolean`, `Option<T>` or a named type.
    fn type_word(&mut self) -> PResult<TypeExprKind> {
        let word = self.cur.peek_word();
        if word.is_empty() || is_reserved_word(word) {
            return Err(self.expected("type"));
        }
        let word = word.to_string();
        self.cur.pos += word.len();
        Ok(match word.as_str() {
            "string" => TypeExprKind::String,
            "integer" => TypeExprKind::Integer,
            "boolean" => TypeExprKind::Boolean,
            "Option" => {
                self.cur.skip_blank()?;
                if self.cur.byte(0) != Some(b'<') {
                    return Err(self.expected("'<' after Option"));
                }
                self.open("<");
                let t = self.type_expr()?;
                // one byte: `>>` closes two nested options
                self.expect_byte(b'>', "'>'")?;
                self.close();
                TypeExprKind::Option(Box::new(t))
            }
            _ => TypeExprKind::Named(word),
        })
    }

    /// `()`, `(T)`, `(T,)`, `(T1, T2, ...)`; cursor on `(`.
    fn type_paren(&mut self) -> PResult<TypeExpr> {
        let start = self.cur.pos;
        self.open("(");
        self.cur.skip_blank()?;
        if self.cur.eat(b')') {
            self.close();
            return Ok(TypeExpr {
                kind: TypeExprKind::Tuple(Vec::new()),
                span: Span::new(start, self.cur.pos),
            });
        }
        let first = self.type_expr()?;
        self.cur.skip_blank()?;
        if self.cur.eat(b')') {
            self.close();
            return Ok(first);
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
            items.push(self.type_expr()?);
            self.cur.skip_blank()?;
            if self.cur.eat(b')') {
                break;
            }
            if !self.cur.eat(b',') {
                return Err(self.expected("',' or ')'"));
            }
        }
        self.close();
        Ok(TypeExpr {
            kind: TypeExprKind::Tuple(items),
            span: Span::new(start, self.cur.pos),
        })
    }

    /// `{ name: T, other?: U }`; cursor on `{`.
    fn type_record(&mut self) -> PResult<TypeExprKind> {
        self.open("{");
        let mut fields: Vec<TypeField> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        loop {
            self.cur.skip_blank()?;
            if self.cur.eat(b'}') {
                break;
            }
            let field = self.type_field()?;
            if !seen.insert(field.name.clone()) {
                return Err(self.cur.error_at(
                    field.span.start,
                    format!("duplicate field `{}` in type", field.name),
                ));
            }
            fields.push(field);
            self.cur.skip_blank()?;
            if self.cur.eat(b'}') {
                break;
            }
            if !self.cur.eat(b',') {
                return Err(self.expected("',' or '}'"));
            }
        }
        self.close();
        Ok(TypeExprKind::Record(fields))
    }

    fn type_field(&mut self) -> PResult<TypeField> {
        let start = self.cur.pos;
        let name = self.cur.peek_word();
        if name.is_empty() {
            return Err(self.expected("field name or '}'"));
        }
        let name = name.to_string();
        self.cur.pos += name.len();
        self.cur.skip_blank()?;
        let optional = self.cur.eat(b'?');
        self.cur.skip_blank()?;
        if !self.cur.eat(b':') {
            return Err(self.expected(if optional { "':'" } else { "':' or '?:'" }));
        }
        let ty = self.type_expr()?;
        if optional && matches!(ty.kind, TypeExprKind::Option(_)) {
            return Err(self.already_optional(&name, ty.span));
        }
        Ok(TypeField {
            name,
            optional,
            ty,
            span: Span::new(start, self.cur.pos),
        })
    }

    #[cold]
    #[inline(never)]
    fn already_optional(&self, name: &str, at: Span) -> PErr {
        self.cur.error_at(
            at.start,
            format!(
                "field is already optional: `{name}?: Option<T>` would nest two options; \
                 write `{name}?: T`, or `{name}: Option<T>` for a required field that may be None"
            ),
        )
    }
}
