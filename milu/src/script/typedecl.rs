//! Lowering of the top-level `type` declarations of a script.
//!
//! Each declaration becomes the same kind of definition a host registers:
//! a record type is an [`Arc<RecordDef>`] and an enum an [`Arc<EnumDef>`]
//! (registered in a copy of the [`Env`], so `Name::Variant` works like a
//! host enum). Declarations are lowered in order and may only refer to
//! host enums and to earlier declarations, so there are no recursive or
//! forward references. After each declaration the size of its type is
//! checked, so types shared through names cannot grow exponentially.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use super::compile::{CompileError, MAX_TYPE_SIZE};
use super::env::Env;
use super::types::{EnumDef, FieldDef, RecordDef, Type};
use crate::parser::{Span, TypeDecl, TypeDeclKind, TypeExpr, TypeExprKind};

/// A record type whose fields are `any` and which allows further fields:
/// what a record pattern requires of a value that is only known to be a
/// record at run time.
pub(super) fn any_record(names: impl Iterator<Item = Arc<str>>) -> Type {
    let fields = names
        .map(|k| {
            let f = FieldDef {
                ty: Type::Any,
                optional: false,
                literal_only: false,
            };
            (k, f)
        })
        .collect();
    Type::Record(Arc::new(RecordDef::from_parts(None, fields, true)))
}

/// Names that cannot be declared because they are builtin types.
const BUILTIN_TYPES: &[&str] = &["string", "integer", "boolean", "Option"];

/// Lowers `decls`, returning `env` plus the declared enums.
pub(super) fn lower_types(decls: &[TypeDecl], src: &str, env: &Env) -> Result<Env, CompileError> {
    let mut lw = TypeLowerer {
        src,
        env: env.clone(),
        known: HashMap::new(),
        later: decls.iter().map(|d| d.name.as_str()).collect(),
        current: "",
    };
    for d in decls {
        lw.declare(d)?;
    }
    Ok(lw.env)
}

struct TypeLowerer<'a> {
    src: &'a str,
    env: Env,
    /// Types declared so far.
    known: HashMap<String, Type>,
    /// Names of all declarations, to explain a forward reference.
    later: HashSet<&'a str>,
    current: &'a str,
}

impl<'a> TypeLowerer<'a> {
    fn err(&self, span: Span, msg: impl Into<String>) -> CompileError {
        CompileError::at(self.src, span, msg)
    }

    fn declare(&mut self, d: &'a TypeDecl) -> Result<(), CompileError> {
        let name = d.name.as_str();
        if BUILTIN_TYPES.contains(&name) {
            return Err(self.err(
                d.name_span,
                format!("cannot declare type `{name}`: it is a builtin type"),
            ));
        }
        if self.known.contains_key(name) {
            return Err(self.err(d.name_span, format!("type `{name}` is declared twice")));
        }
        if self.env.enum_def(name).is_some() {
            return Err(self.err(
                d.name_span,
                format!(
                    "cannot declare type `{name}`: the host already registers a type of that name"
                ),
            ));
        }
        self.current = name;
        let ty = match &d.kind {
            TypeDeclKind::Alias(t) => {
                let ty = self.lower(t, Some(name))?;
                if matches!(ty, Type::Enum(_)) {
                    return Err(self.err(
                        t.span,
                        format!(
                            "`type {name} = {ty};` would alias an enum; \
                             use `{ty}` itself (enum constructors are always written `{ty}::Variant`)"
                        ),
                    ));
                }
                ty
            }
            TypeDeclKind::Enum(variants) => {
                if variants.len() >= u16::MAX as usize {
                    return Err(self.err(d.span, format!("enum `{name}` has too many variants")));
                }
                let mut seen = HashSet::new();
                let mut def = EnumDef::new(name);
                for v in variants {
                    if !seen.insert(v.name.as_str()) {
                        return Err(self.err(
                            v.span,
                            format!("duplicate variant `{}` in enum `{name}`", v.name),
                        ));
                    }
                    def = match &v.payload {
                        Some(t) => {
                            let ty = self.lower(t, None)?;
                            def.with_variant(v.name.as_str(), ty)
                        }
                        None => def.with_unit_variant(v.name.as_str()),
                    };
                }
                let def = Arc::new(def);
                self.env.enums.push(def.clone());
                Type::Enum(def)
            }
        };
        let too_large = match &ty {
            Type::Enum(def) => def.variants.iter().any(|v| {
                v.payload
                    .as_ref()
                    .is_some_and(|t| t.exceeds_size(MAX_TYPE_SIZE))
            }),
            t => t.exceeds_size(MAX_TYPE_SIZE),
        };
        if too_large {
            return Err(self.err(
                d.span,
                format!("type `{name}` too large (more than {MAX_TYPE_SIZE} parts)"),
            ));
        }
        self.known.insert(name.to_string(), ty);
        Ok(())
    }

    /// Lowers a type expression; a record written directly gets the name
    /// `record_name`.
    fn lower(&self, t: &TypeExpr, record_name: Option<&str>) -> Result<Type, CompileError> {
        Ok(match &t.kind {
            TypeExprKind::String => Type::String,
            TypeExprKind::Integer => Type::Integer,
            TypeExprKind::Boolean => Type::Boolean,
            TypeExprKind::Option(inner) => Type::option_of(self.lower(inner, None)?),
            TypeExprKind::Array(inner) => Type::array_of(self.lower(inner, None)?),
            TypeExprKind::Tuple(items) => Type::Tuple(
                items
                    .iter()
                    .map(|i| self.lower(i, None))
                    .collect::<Result<_, _>>()?,
            ),
            TypeExprKind::Record(fields) => {
                let mut out = BTreeMap::new();
                for f in fields {
                    let ty = self.lower(&f.ty, None)?;
                    let fd = if f.optional {
                        if matches!(ty, Type::Option(_)) {
                            return Err(self.err(
                                f.ty.span,
                                format!(
                                    "field is already optional: `{}?` takes the type {ty} \
                                     which is an Option; write `{}?: T` or `{}: {ty}`",
                                    f.name, f.name, f.name
                                ),
                            ));
                        }
                        FieldDef {
                            ty: Type::option_of(ty),
                            optional: true,
                            literal_only: false,
                        }
                    } else {
                        FieldDef {
                            ty,
                            optional: false,
                            literal_only: false,
                        }
                    };
                    if out.insert(Arc::from(f.name.as_str()), fd).is_some() {
                        return Err(
                            self.err(f.span, format!("duplicate field `{}` in type", f.name))
                        );
                    }
                }
                Type::Record(Arc::new(RecordDef::from_parts(
                    record_name.map(Arc::from),
                    out,
                    false,
                )))
            }
            TypeExprKind::Named(n) => self.named(n, t.span)?,
        })
    }

    fn named(&self, n: &str, span: Span) -> Result<Type, CompileError> {
        if let Some(t) = self.known.get(n) {
            return Ok(t.clone());
        }
        if let Some(def) = self.env.enum_def(n) {
            return Ok(Type::Enum(def.clone()));
        }
        if n == self.current {
            return Err(self.err(
                span,
                format!("type `{n}` refers to itself; recursive types are not supported"),
            ));
        }
        if self.later.contains(n) {
            return Err(self.err(
                span,
                format!("type `{n}` is declared later; declare it before it is used"),
            ));
        }
        Err(self.err(span, format!("unknown type `{n}`")))
    }
}
