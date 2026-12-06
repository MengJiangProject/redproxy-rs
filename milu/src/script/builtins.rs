//! The standard library: a static table of builtin functions with their
//! type rules and implementations. Builtins are resolved by name at compile
//! time; nothing is set up per evaluation.

use std::future::Future;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow, bail};
use regex::{Regex, escape};

use super::compile::{TyErr, Typer, compatible, join};
use super::eval::{
    Cx, RegexCache, call_value, force, force_deep, new_seq, print, push_str, values_equal,
};
use super::types::Type;
use super::value::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Builtin {
    ToString,
    ToInteger,
    Split,
    Strcat,
    Like,
    NotLike,
    CharAt,
    CharCodeAt,
    EndsWith,
    Includes,
    IndexOf,
    MatchStr,
    Replace,
    ReplaceRegex,
    Slice,
    StartsWith,
    Substring,
    LowerCase,
    UpperCase,
    Trim,
    Map,
    Reduce,
    Filter,
    Find,
    FindIndex,
    ForEach,
    ArrayIndexOf,
    ArrayIncludes,
    Join,
    ArraySlice,
}

/// Parameter kinds of builtins with a fixed signature.
#[derive(Clone, Copy)]
enum P {
    S,
    I,
    Any,
    ArrS,
    Arr,
    Func,
}

use Builtin as B;

/// A builtin with its name and its parameters' names and kinds.
type Entry = (Builtin, &'static str, &'static [(&'static str, P)]);

/// Every builtin.
const TABLE: &[Entry] = &[
    (B::ToString, "to_string", &[("s", P::Any)]),
    (B::ToInteger, "to_integer", &[("s", P::S)]),
    (B::Split, "split", &[("a", P::S), ("b", P::S)]),
    (B::Strcat, "strcat", &[("a", P::ArrS)]),
    (B::Like, "like", &[("a", P::S), ("b", P::S)]),
    (B::NotLike, "not_like", &[("a", P::S), ("b", P::S)]),
    (B::CharAt, "char_at", &[("text", P::S), ("index", P::I)]),
    (
        B::CharCodeAt,
        "char_code_at",
        &[("text", P::S), ("index", P::I)],
    ),
    (
        B::EndsWith,
        "ends_with",
        &[("text", P::S), ("search_string", P::S), ("length", P::I)],
    ),
    (
        B::Includes,
        "includes",
        &[("text", P::S), ("search_string", P::S), ("position", P::I)],
    ),
    (
        B::IndexOf,
        "index_of",
        &[("text", P::S), ("search_value", P::S), ("from_index", P::I)],
    ),
    (
        B::MatchStr,
        "match_str",
        &[("text", P::S), ("regexp_str", P::S)],
    ),
    (
        B::Replace,
        "replace",
        &[("text", P::S), ("pattern", P::S), ("replacement", P::S)],
    ),
    (
        B::ReplaceRegex,
        "replace_regex",
        &[
            ("text", P::S),
            ("regexp_pattern", P::S),
            ("replacement", P::S),
        ],
    ),
    (
        B::Slice,
        "slice",
        &[("text", P::S), ("begin_index", P::I), ("end_index", P::I)],
    ),
    (
        B::StartsWith,
        "starts_with",
        &[("text", P::S), ("search_string", P::S), ("position", P::I)],
    ),
    (
        B::Substring,
        "substring",
        &[("text", P::S), ("index_start", P::I), ("index_end", P::I)],
    ),
    (B::LowerCase, "lower_case", &[("text", P::S)]),
    (B::UpperCase, "upper_case", &[("text", P::S)]),
    (B::Trim, "trim", &[("text", P::S)]),
    (B::Map, "map", &[("array", P::Arr), ("func", P::Func)]),
    (
        B::Reduce,
        "reduce",
        &[
            ("array", P::Arr),
            ("initial_value", P::Any),
            ("func", P::Func),
        ],
    ),
    (B::Filter, "filter", &[("array", P::Arr), ("func", P::Func)]),
    (B::Find, "find", &[("array", P::Arr), ("func", P::Func)]),
    (
        B::FindIndex,
        "find_index",
        &[("array", P::Arr), ("func", P::Func)],
    ),
    (
        B::ForEach,
        "for_each",
        &[("array", P::Arr), ("func", P::Func)],
    ),
    (
        B::ArrayIndexOf,
        "array_index_of",
        &[
            ("array", P::Arr),
            ("search_element", P::Any),
            ("from_index", P::I),
        ],
    ),
    (
        B::ArrayIncludes,
        "array_includes",
        &[
            ("array", P::Arr),
            ("value_to_find", P::Any),
            ("from_index", P::I),
        ],
    ),
    (B::Join, "join", &[("array", P::Arr), ("separator", P::S)]),
    (
        B::ArraySlice,
        "array_slice",
        &[
            ("array", P::Arr),
            ("begin_index", P::I),
            ("end_index", P::I),
        ],
    ),
];

impl Builtin {
    pub fn lookup(name: &str) -> Option<Builtin> {
        TABLE
            .iter()
            .find(|(_, n, _)| *n == name)
            .map(|(b, _, _)| *b)
    }

    fn entry(self) -> &'static Entry {
        TABLE
            .iter()
            .find(|(b, _, _)| *b == self)
            .unwrap_or(&TABLE[0])
    }

    pub fn name(self) -> &'static str {
        self.entry().1
    }

    pub fn arity(self) -> usize {
        self.entry().2.len()
    }

    /// Names of all builtins.
    pub fn names() -> impl Iterator<Item = &'static str> {
        TABLE.iter().map(|(_, n, _)| *n)
    }

    /// Index of the argument that is a regex pattern, if any; a literal
    /// there is compiled at load time.
    pub fn regex_arg(self) -> Option<usize> {
        match self {
            B::Like | B::NotLike | B::MatchStr | B::ReplaceRegex => Some(1),
            _ => None,
        }
    }
}

/// Checks the number of arguments of a call of `b`.
pub fn check_arity(b: Builtin, n: usize) -> Result<()> {
    let params = b.entry().2;
    if n < params.len() {
        bail!("missing argument: {}", params[n].0);
    }
    if n > params.len() {
        bail!(
            "too many arguments for `{}`: expected {}, got {n}",
            b.name(),
            params.len()
        );
    }
    Ok(())
}

fn msg<T>(s: String) -> Result<T, TyErr> {
    Err(TyErr::Msg(s))
}

fn param_type(p: P) -> Type {
    match p {
        P::S => Type::String,
        P::I => Type::Integer,
        P::ArrS => Type::array_of(Type::String),
        P::Arr => Type::array_of(Type::Never),
        P::Any | P::Func => Type::Any,
    }
}

/// Element type of an array argument. Only an object standing for the
/// array itself is replaced by its value (as `force` does at run time);
/// elements are passed to callbacks and returned unchanged, so they keep
/// their own (object) types.
fn elem(name: &str, t: &Type) -> Result<Type, TyErr> {
    let t = match t {
        Type::Object(o) => o.value().unwrap_or(t),
        t => t,
    };
    match t {
        Type::Array(e) => Ok((**e).clone()),
        Type::Any => Ok(Type::Any),
        Type::Never => Ok(Type::Never),
        t => msg(format!(
            "argument {name} type mismatch, required: array provided: {t}"
        )),
    }
}

fn expect_bool(what: &str, t: &Type) -> Result<(), TyErr> {
    if !compatible(t, &Type::Boolean) {
        return msg(format!("{what} function must return a boolean, got {t}"));
    }
    Ok(())
}

/// Result type of calling `b` with arguments of types `args` (arity
/// already checked).
pub fn type_of(b: Builtin, args: &[Type], typer: &mut dyn Typer) -> Result<Type, TyErr> {
    let params = b.entry().2;
    for ((name, p), t) in params.iter().zip(args) {
        if matches!(p, P::Any | P::Func | P::Arr) {
            continue;
        }
        if !compatible(t, &param_type(*p)) {
            return msg(format!(
                "argument {name} type mismatch, required: {} provided: {t}",
                param_type(*p)
            ));
        }
    }
    Ok(match b {
        B::ToString => Type::String,
        B::ToInteger => Type::Integer,
        B::Split | B::MatchStr => Type::array_of(Type::String),
        B::Strcat
        | B::CharAt
        | B::Replace
        | B::ReplaceRegex
        | B::Slice
        | B::Substring
        | B::LowerCase
        | B::UpperCase
        | B::Trim => Type::String,
        B::Join => {
            elem("array", &args[0])?;
            Type::String
        }
        B::Like | B::NotLike | B::EndsWith | B::Includes | B::StartsWith => Type::Boolean,
        B::CharCodeAt | B::IndexOf => Type::Integer,
        B::Map => {
            let e = elem("array", &args[0])?;
            let r = typer.call_type(&args[1], vec![e])?;
            Type::array_of(r)
        }
        B::Filter => {
            let e = elem("array", &args[0])?;
            let r = typer.call_type(&args[1], vec![e.clone()])?;
            expect_bool("filter", &r)?;
            Type::array_of(e)
        }
        B::Find => {
            let e = elem("array", &args[0])?;
            let r = typer.call_type(&args[1], vec![e.clone()])?;
            expect_bool("find", &r)?;
            // the element, or `false` when none matches
            if e == Type::Boolean {
                Type::Boolean
            } else {
                Type::Any
            }
        }
        B::FindIndex => {
            let e = elem("array", &args[0])?;
            let r = typer.call_type(&args[1], vec![e])?;
            expect_bool("find_index", &r)?;
            Type::Integer
        }
        B::ForEach => {
            let e = elem("array", &args[0])?;
            typer.call_type(&args[1], vec![e])?;
            Type::Boolean
        }
        B::ArrayIndexOf => {
            elem("array", &args[0])?;
            Type::Integer
        }
        B::ArrayIncludes => {
            elem("array", &args[0])?;
            Type::Boolean
        }
        B::ArraySlice => Type::array_of(elem("array", &args[0])?),
        B::Reduce => {
            let e = elem("array", &args[0])?;
            let mut acc = args[1].clone();
            for _ in 0..8 {
                let r = typer.call_type(&args[2], vec![acc.clone(), e.clone()])?;
                let Some(j) = join(&acc, &r) else {
                    return msg(format!(
                        "reduce function returns {r}, but the accumulator is {acc}"
                    ));
                };
                if j == acc {
                    return Ok(acc);
                }
                acc = j;
            }
            return msg(format!(
                "cannot infer the accumulator type of reduce (last: {acc})"
            ));
        }
    })
}

fn int(v: &Value) -> Result<i64> {
    v.as_i64()
}

/// Calls builtin `b`; `regex` is the precompiled pattern argument, if any.
pub fn call<'a>(
    b: Builtin,
    args: Vec<Value>,
    regex: Option<&'a Arc<Regex>>,
    cache: &'a RegexCache,
    cx: &'a mut Cx<'_>,
) -> Pin<Box<dyn Future<Output = Result<Value>> + Send + 'a>> {
    Box::pin(call_inner(b, args, regex, cache, cx))
}

async fn call_inner(
    b: Builtin,
    args: Vec<Value>,
    regex: Option<&Arc<Regex>>,
    cache: &RegexCache,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let params = b.entry().2;
    check_arity(b, args.len())?;
    let mut a = Vec::with_capacity(args.len());
    for (v, (_, p)) in args.into_iter().zip(params.iter()) {
        a.push(match p {
            // `to_string` prints nested values too
            P::Any if b == B::ToString => force_deep(v).await?,
            // typed as given: a `reduce` accumulator keeps its fields, and
            // searched values are compared like `==` does
            P::Func | P::Any => v,
            _ => force(v).await?,
        });
    }
    let re = |i: usize| -> Result<Arc<Regex>> {
        match regex {
            Some(r) => Ok(r.clone()),
            None => cache.get(a[i].as_str()?),
        }
    };
    Ok(match b {
        B::ToString => {
            cx.charge(a[0].size())?;
            print(&a[0])?.into()
        }
        B::ToInteger => {
            let s = a[0].as_str()?;
            s.parse::<i64>()
                .with_context(|| format!("failed to parse integer: {s}"))?
                .into()
        }
        B::Split => {
            let parts = a[0]
                .as_str()?
                .split(a[1].as_str()?)
                .map(Value::from)
                .collect();
            Value::Array(new_seq(parts)?)
        }
        B::Strcat => {
            let mut out = String::new();
            for v in a[0].as_seq()?.iter() {
                let v = force(v.clone()).await?;
                push_str(&mut out, v.as_str()?)?;
            }
            out.into()
        }
        B::Like | B::NotLike => {
            let s = a[0].as_str()?;
            let m = match regex {
                Some(r) => r.is_match(s),
                None => cache
                    .get(a[1].as_str()?)
                    .context("failed to compile regex")?
                    .is_match(s),
            };
            (m == (b == B::Like)).into()
        }
        B::CharAt | B::CharCodeAt => {
            let s = a[0].as_str()?;
            let idx = int(&a[1])?;
            if idx < 0 {
                bail!("Index out of bounds: index cannot be negative, got {idx}");
            }
            let ch = usize::try_from(idx).ok().and_then(|i| s.chars().nth(i));
            match (b, ch) {
                (B::CharAt, Some(c)) => c.to_string().into(),
                (B::CharAt, None) => "".into(),
                (_, Some(c)) => Value::Integer(c as i64),
                (_, None) => Value::Integer(-1),
            }
        }
        B::EndsWith => {
            let s = a[0].as_str()?;
            let search = a[1].as_str()?;
            let len = int(&a[2])?;
            let n = s.chars().count();
            let effective = (len.max(0) as usize).min(n);
            let sub: String = s.chars().take(effective).collect();
            sub.ends_with(search).into()
        }
        B::Includes => {
            let s = a[0].as_str()?;
            let search = a[1].as_str()?;
            let start = clamp_start(int(&a[2])?, s.chars().count());
            let sub: String = s.chars().skip(start).collect();
            sub.contains(search).into()
        }
        B::IndexOf => {
            let s = a[0].as_str()?;
            let search = a[1].as_str()?;
            let n = s.chars().count();
            let start = clamp_start(int(&a[2])?, n);
            if search.is_empty() {
                return Ok(Value::Integer(start.min(n) as i64));
            }
            if start >= n {
                return Ok(Value::Integer(-1));
            }
            let sub: String = s.chars().skip(start).collect();
            match sub.find(search) {
                Some(byte) => Value::Integer((start + sub[..byte].chars().count()) as i64),
                None => Value::Integer(-1),
            }
        }
        B::MatchStr => {
            let s = a[0].as_str()?;
            let pattern = a[1].as_str()?;
            let r = re(1).map_err(|e| anyhow!("Invalid regex pattern: {pattern} - Error: {e}"))?;
            let items = match r.captures(s) {
                Some(caps) => caps
                    .iter()
                    .map(|c| Value::from(c.map_or("", |m| m.as_str())))
                    .collect(),
                None => Vec::new(),
            };
            Value::Array(new_seq(items)?)
        }
        B::Replace => {
            let s = a[0].as_str()?;
            let p = a[1].as_str()?;
            if p.is_empty() {
                return Ok(a[0].clone());
            }
            let r = cache.get(&escape(p))?;
            let out = r.replacen(s, 1, a[2].as_str()?);
            limit(out.into_owned())?
        }
        B::ReplaceRegex => {
            let s = a[0].as_str()?;
            let pattern = a[1].as_str()?;
            let r = re(1).map_err(|e| {
                anyhow!("Invalid regex pattern for StringReplaceRegex: {pattern} - Error: {e}")
            })?;
            let out = r.replace_all(s, a[2].as_str()?);
            limit(out.into_owned())?
        }
        B::Slice => {
            let chars: Vec<char> = a[0].as_str()?.chars().collect();
            let (start, end) = slice_bounds(int(&a[1])?, int(&a[2])?, chars.len());
            chars[start..end.max(start)]
                .iter()
                .collect::<String>()
                .into()
        }
        B::StartsWith => {
            let s = a[0].as_str()?;
            let search = a[1].as_str()?;
            let start = clamp_start(int(&a[2])?, s.chars().count());
            let mut main = s.chars().skip(start);
            search.chars().all(|c| main.next() == Some(c)).into()
        }
        B::Substring => {
            let chars: Vec<char> = a[0].as_str()?.chars().collect();
            let len = chars.len();
            let mut start = (int(&a[1])?.max(0) as usize).min(len);
            let mut end = (int(&a[2])?.max(0) as usize).min(len);
            if start > end {
                mem::swap(&mut start, &mut end);
            }
            chars[start..end].iter().collect::<String>().into()
        }
        B::LowerCase => a[0].as_str()?.to_lowercase().into(),
        B::UpperCase => a[0].as_str()?.to_uppercase().into(),
        B::Trim => a[0].as_str()?.trim().into(),
        B::Map => {
            let items = a[0].as_seq()?.clone();
            let mut out = Vec::with_capacity(items.len());
            for item in items.iter() {
                out.push(call_value(&a[1], vec![item.clone()], cache, cx).await?);
            }
            Value::Array(new_seq(out)?)
        }
        B::Filter => {
            let items = a[0].as_seq()?.clone();
            let mut out = Vec::new();
            for item in items.iter() {
                if predicate("Filter", &a[1], item, cache, cx).await? {
                    out.push(item.clone());
                }
            }
            Value::Array(new_seq(out)?)
        }
        B::Find => {
            let items = a[0].as_seq()?.clone();
            for item in items.iter() {
                if predicate("Find", &a[1], item, cache, cx).await? {
                    return Ok(item.clone());
                }
            }
            false.into()
        }
        B::FindIndex => {
            let items = a[0].as_seq()?.clone();
            for (i, item) in items.iter().enumerate() {
                if predicate("FindIndex", &a[1], item, cache, cx).await? {
                    return Ok(Value::Integer(i as i64));
                }
            }
            Value::Integer(-1)
        }
        B::ForEach => {
            let items = a[0].as_seq()?.clone();
            for item in items.iter() {
                call_value(&a[1], vec![item.clone()], cache, cx).await?;
            }
            true.into()
        }
        B::ArrayIndexOf | B::ArrayIncludes => {
            let items = a[0].as_seq()?.clone();
            let len = items.len();
            let from = int(&a[2])?;
            let start = if from >= len as i64 {
                len
            } else if from < 0 {
                (len as i64 + from).max(0) as usize
            } else {
                from as usize
            };
            let mut found = None;
            for (i, item) in items.iter().enumerate().skip(start) {
                if values_equal(item, &a[1], cx).await? {
                    found = Some(i);
                    break;
                }
            }
            if b == B::ArrayIncludes {
                found.is_some().into()
            } else {
                Value::Integer(found.map_or(-1, |i| i as i64))
            }
        }
        B::Join => {
            let items = a[0].as_seq()?.clone();
            cx.charge(items.size())?;
            let sep = a[1].as_str()?;
            let mut out = String::new();
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    push_str(&mut out, sep)?;
                }
                match force(item.clone()).await? {
                    Value::String(s) => push_str(&mut out, &s)?,
                    other => push_str(&mut out, &print(&other)?)?,
                }
            }
            out.into()
        }
        B::ArraySlice => {
            let items = a[0].as_seq()?;
            let (start, end) = slice_bounds(int(&a[1])?, int(&a[2])?, items.len());
            Value::Array(new_seq(items[start..end.max(start)].to_vec())?)
        }
        B::Reduce => {
            let items = a[0].as_seq()?.clone();
            let mut acc = a[1].clone();
            for item in items.iter() {
                acc = call_value(&a[2], vec![acc, item.clone()], cache, cx).await?;
            }
            acc
        }
    })
}

fn limit(s: String) -> Result<Value> {
    let mut out = String::new();
    push_str(&mut out, &s)?;
    Ok(out.into())
}

/// Start position for `includes`/`index_of`/`starts_with`: negative is 0,
/// past the end is the end.
fn clamp_start(pos: i64, len: usize) -> usize {
    if pos < 0 {
        0
    } else {
        usize::try_from(pos).unwrap_or(usize::MAX).min(len)
    }
}

/// `slice` bounds: negative counts from the end, then clamped to `0..=len`.
fn slice_bounds(begin: i64, end: i64, len: usize) -> (usize, usize) {
    let fix = |i: i64| {
        let i = if i < 0 {
            i.saturating_add(len as i64)
        } else {
            i
        };
        i.clamp(0, len as i64) as usize
    };
    (fix(begin), fix(end))
}

async fn predicate(
    name: &str,
    f: &Value,
    item: &Value,
    cache: &RegexCache,
    cx: &mut Cx<'_>,
) -> Result<bool> {
    let r = call_value(f, vec![item.clone()], cache, cx).await?;
    match force(r).await? {
        Value::Boolean(b) => Ok(b),
        other => bail!("{name} function must return a Boolean, got {other:?}"),
    }
}
