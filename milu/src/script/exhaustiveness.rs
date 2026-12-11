//! Exhaustiveness and reachability of `match` arms (Maranget's
//! usefulness algorithm, "Warnings for pattern matching", 2007).
//!
//! The analysis looks at the patterns only: the set of constructors that
//! occur in a column decides whether that column is "complete" (both
//! `true` and `false`, `None` and `Some`, all variants of an enum, the one
//! constructor of a tuple or record). Integers and strings are never
//! complete, so they need a wildcard. This works unchanged where the
//! scrutinee is `any`, with one addition: constructors of different
//! families in one column (`Some(1)` and `"x"`) are an error.
//!
//! * `useful(P, q)`: is there a value matched by the pattern vector `q`
//!   that no row of the matrix `P` matches? An arm is unreachable if its
//!   pattern is not useful w.r.t. the unguarded arms before it.
//! * `witness(P, n)`: a vector of `n` patterns not matched by any row, if
//!   there is one. The match is exhaustive if there is none.
//!
//! Work is bounded: the usefulness algorithm is exponential in the worst
//! case, so it gives up after [`MAX_STEPS`] calls.

use std::sync::Arc;

use super::ir::{MatchPat, PatKind};
use super::typedecl::any_record;
use super::types::{EnumDef, Type};

/// Calls of the algorithm after which the analysis gives up.
const MAX_STEPS: usize = 200_000;

/// Deepest recursion of the algorithm (the pattern vector gets wider with
/// every tuple, so a very wide pattern recurses deeply).
const MAX_DEPTH: usize = 256;

/// Pattern cells (rows times columns, summed over all calls) after which
/// the analysis gives up.
const MAX_CELLS: usize = 5_000_000;

/// The result of analysing the arms of a `match`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    Exhaustive,
    /// The arm (by index) can never be chosen.
    Unreachable(usize),
    /// Some value is matched by no arm; the text is such a pattern.
    NonExhaustive(String),
    /// The patterns belong to different types.
    Incompatible,
    /// The analysis exceeded its limits.
    TooComplex,
}

#[derive(Clone, Debug)]
enum Pat {
    Wild,
    Ctor(Ctor, Vec<Pat>),
    /// Fields sorted by name.
    Record(Vec<(Arc<str>, Pat)>),
}

#[derive(Clone, Debug)]
enum Ctor {
    Bool(bool),
    Int(i64),
    Str(Arc<str>),
    None,
    Some,
    Variant(Arc<EnumDef>, u16),
    Tuple(usize),
}

impl PartialEq for Ctor {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Ctor::Bool(a), Ctor::Bool(b)) => a == b,
            (Ctor::Int(a), Ctor::Int(b)) => a == b,
            (Ctor::Str(a), Ctor::Str(b)) => a == b,
            (Ctor::None, Ctor::None) | (Ctor::Some, Ctor::Some) => true,
            (Ctor::Variant(a, x), Ctor::Variant(b, y)) => a.id == b.id && x == y,
            (Ctor::Tuple(a), Ctor::Tuple(b)) => a == b,
            _ => false,
        }
    }
}

impl Ctor {
    fn arity(&self) -> usize {
        match self {
            Ctor::Some => 1,
            Ctor::Variant(def, tag) => usize::from(def.variants[*tag as usize].payload.is_some()),
            Ctor::Tuple(n) => *n,
            _ => 0,
        }
    }

    /// Whether two constructors can occur in the same column.
    fn same_family(&self, other: &Ctor) -> bool {
        match (self, other) {
            (Ctor::Bool(_), Ctor::Bool(_))
            | (Ctor::Int(_), Ctor::Int(_))
            | (Ctor::Str(_), Ctor::Str(_))
            | (Ctor::None | Ctor::Some, Ctor::None | Ctor::Some) => true,
            (Ctor::Variant(a, _), Ctor::Variant(b, _)) => a.id == b.id,
            (Ctor::Tuple(a), Ctor::Tuple(b)) => a == b,
            _ => false,
        }
    }

    /// All constructors of the family if it is finite.
    fn signature(&self) -> Option<Vec<Ctor>> {
        match self {
            Ctor::Bool(_) => Some(vec![Ctor::Bool(true), Ctor::Bool(false)]),
            Ctor::None | Ctor::Some => Some(vec![Ctor::None, Ctor::Some]),
            Ctor::Variant(def, _) => Some(
                (0..def.variants.len())
                    .map(|t| Ctor::Variant(def.clone(), t as u16))
                    .collect(),
            ),
            Ctor::Tuple(n) => Some(vec![Ctor::Tuple(*n)]),
            Ctor::Int(_) | Ctor::Str(_) => None,
        }
    }
}

fn to_pat(p: &MatchPat) -> Pat {
    match &p.kind {
        PatKind::Wild | PatKind::Bind(_) => Pat::Wild,
        PatKind::Int(i) => Pat::Ctor(Ctor::Int(*i), Vec::new()),
        PatKind::Bool(b) => Pat::Ctor(Ctor::Bool(*b), Vec::new()),
        PatKind::Str(s) => Pat::Ctor(Ctor::Str(s.clone()), Vec::new()),
        PatKind::None => Pat::Ctor(Ctor::None, Vec::new()),
        PatKind::Some(a) => Pat::Ctor(Ctor::Some, vec![to_pat(a)]),
        PatKind::Variant {
            enum_def,
            tag,
            payload,
        } => Pat::Ctor(
            Ctor::Variant(enum_def.clone(), *tag),
            payload.iter().map(|p| to_pat(p)).collect(),
        ),
        PatKind::Tuple(ps) => Pat::Ctor(Ctor::Tuple(ps.len()), ps.iter().map(to_pat).collect()),
        PatKind::Record { fields, .. } => {
            let mut fs: Vec<(Arc<str>, Pat)> =
                fields.iter().map(|(k, p)| (k.clone(), to_pat(p))).collect();
            fs.sort_by(|a, b| a.0.cmp(&b.0));
            Pat::Record(fs)
        }
    }
}

/// The type all arms agree on at the top level, for a scrutinee that is
/// `any`: used to check the value at run time. `None` if every pattern is
/// a wildcard or binding.
pub(crate) fn infer_type(pats: &[&MatchPat]) -> Option<Type> {
    pats.iter().find_map(|p| match &p.kind {
        PatKind::Wild | PatKind::Bind(_) => None,
        PatKind::Int(_) => Some(Type::Integer),
        PatKind::Bool(_) => Some(Type::Boolean),
        PatKind::Str(_) => Some(Type::String),
        PatKind::None | PatKind::Some(_) => Some(Type::option_of(Type::Any)),
        PatKind::Variant { enum_def, .. } => Some(Type::Enum(enum_def.clone())),
        PatKind::Tuple(ps) => Some(Type::Tuple(vec![Type::Any; ps.len()])),
        PatKind::Record { fields, .. } => Some(any_record(fields.iter().map(|(k, _)| k.clone()))),
    })
}

/// Analyses the arms of a `match`: each pattern, whether the arm has a
/// guard (a guarded arm may fail, so it does not count as covering), and
/// whether the scrutinee is `any` (`open_top`: values of other types exist
/// outside any constructor family, so a top-level wildcard/binding arm stays
/// reachable until an earlier unguarded top-level wildcard covers everything).
pub(crate) fn analyze(arms: &[(&MatchPat, bool)], open_top: bool) -> Outcome {
    let mut a = Analyzer { steps: 0, cells: 0 };
    match a.run(arms, open_top) {
        Ok(o) => o,
        Err(Fail::Incompatible) => Outcome::Incompatible,
        Err(Fail::TooComplex) => Outcome::TooComplex,
    }
}

enum Fail {
    Incompatible,
    TooComplex,
}

type Rows = Vec<Vec<Pat>>;

/// The constructors in the first column of a matrix.
struct Column {
    ctors: Vec<Ctor>,
    /// The union of the field names of the record patterns, if any.
    fields: Option<Vec<Arc<str>>>,
}

struct Analyzer {
    steps: usize,
    cells: usize,
}

impl Analyzer {
    fn run(&mut self, arms: &[(&MatchPat, bool)], open_top: bool) -> Result<Outcome, Fail> {
        let pats: Vec<Pat> = arms.iter().map(|(p, _)| to_pat(p)).collect();
        // all arms, guarded or not, must agree on the family
        let all: Rows = pats.iter().map(|p| vec![p.clone()]).collect();
        self.column(&all, None)?;
        let mut rows: Rows = Vec::new();
        for (i, ((_, guarded), pat)) in arms.iter().zip(&pats).enumerate() {
            let reachable = if open_top && matches!(pat, Pat::Wild) {
                !rows.iter().any(|r| matches!(r[0], Pat::Wild))
            } else {
                self.useful(&rows, std::slice::from_ref(pat), 0)?
            };
            if !reachable {
                return Ok(Outcome::Unreachable(i));
            }
            if !guarded {
                rows.push(vec![pat.clone()]);
            }
        }
        Ok(match self.witness(&rows, 1, 0)? {
            Some(w) => Outcome::NonExhaustive(w.first().map_or("_".into(), show)),
            None => Outcome::Exhaustive,
        })
    }

    /// Charges one call on a matrix of `rows` rows and `width` columns.
    fn tick(&mut self, depth: usize, rows: usize, width: usize) -> Result<(), Fail> {
        self.steps += 1;
        self.cells = self
            .cells
            .saturating_add(rows.saturating_add(1).saturating_mul(width.max(1)));
        if self.steps > MAX_STEPS || self.cells > MAX_CELLS || depth > MAX_DEPTH {
            return Err(Fail::TooComplex);
        }
        Ok(())
    }

    /// The constructors in column 0 of `rows` and of `q`, checking that
    /// they belong together.
    fn column(&self, rows: &[Vec<Pat>], q: Option<&Pat>) -> Result<Column, Fail> {
        let mut ctors: Vec<Ctor> = Vec::new();
        let mut fields: Option<Vec<Arc<str>>> = None;
        for p in rows.iter().filter_map(|r| r.first()).chain(q) {
            match p {
                Pat::Wild => {}
                Pat::Ctor(c, _) => {
                    if fields.is_some() || ctors.first().is_some_and(|f| !f.same_family(c)) {
                        return Err(Fail::Incompatible);
                    }
                    // integers and strings are never a complete signature, so
                    // one of them is enough to know the family (and listing
                    // thousands of distinct literals would be quadratic)
                    let infinite = matches!(c, Ctor::Int(_) | Ctor::Str(_));
                    if (!infinite || ctors.is_empty()) && !ctors.contains(c) {
                        ctors.push(c.clone());
                    }
                }
                Pat::Record(fs) => {
                    if !ctors.is_empty() {
                        return Err(Fail::Incompatible);
                    }
                    let all = fields.get_or_insert_with(Vec::new);
                    for (k, _) in fs {
                        if !all.contains(k) {
                            all.push(k.clone());
                        }
                    }
                }
            }
        }
        if let Some(fs) = &mut fields {
            fs.sort();
        }
        Ok(Column { ctors, fields })
    }

    /// The rows that match constructor `c`, with its arguments in front.
    fn specialize(rows: &[Vec<Pat>], c: &Ctor) -> Rows {
        let arity = c.arity();
        let mut out = Vec::new();
        for row in rows {
            match &row[0] {
                Pat::Wild => {
                    let mut r = vec![Pat::Wild; arity];
                    r.extend_from_slice(&row[1..]);
                    out.push(r);
                }
                Pat::Ctor(c2, args) if c2 == c => {
                    let mut r = args.clone();
                    r.extend_from_slice(&row[1..]);
                    out.push(r);
                }
                _ => {}
            }
        }
        out
    }

    /// Like `specialize` for the record with fields `fl`.
    fn specialize_record(rows: &[Vec<Pat>], fl: &[Arc<str>]) -> Rows {
        rows.iter()
            .filter_map(|row| {
                let mut r = match &row[0] {
                    Pat::Wild => vec![Pat::Wild; fl.len()],
                    Pat::Record(fs) => record_args(fs, fl),
                    Pat::Ctor(..) => return None,
                };
                r.extend_from_slice(&row[1..]);
                Some(r)
            })
            .collect()
    }

    /// The rows whose first pattern is a wildcard, without it.
    fn default_rows(rows: &[Vec<Pat>]) -> Rows {
        rows.iter()
            .filter(|r| matches!(r[0], Pat::Wild))
            .map(|r| r[1..].to_vec())
            .collect()
    }

    /// Whether some value matched by `q` is matched by no row.
    fn useful(&mut self, rows: &[Vec<Pat>], q: &[Pat], depth: usize) -> Result<bool, Fail> {
        self.tick(depth, rows.len(), q.len())?;
        let Some((head, tail)) = q.split_first() else {
            return Ok(rows.is_empty());
        };
        let col = self.column(rows, Some(head))?;
        if let Some(fl) = &col.fields {
            let mut q2 = match head {
                Pat::Record(fs) => record_args(fs, fl),
                _ => vec![Pat::Wild; fl.len()],
            };
            q2.extend_from_slice(tail);
            let rows2 = Self::specialize_record(rows, fl);
            return self.useful(&rows2, &q2, depth + 1);
        }
        match head {
            Pat::Ctor(c, args) => {
                let mut q2 = args.clone();
                q2.extend_from_slice(tail);
                let rows2 = Self::specialize(rows, c);
                self.useful(&rows2, &q2, depth + 1)
            }
            Pat::Record(_) => Err(Fail::Incompatible),
            Pat::Wild => match complete_signature(&col.ctors) {
                Some(sig) => {
                    for c in &sig {
                        let mut q2 = vec![Pat::Wild; c.arity()];
                        q2.extend_from_slice(tail);
                        let rows2 = Self::specialize(rows, c);
                        if self.useful(&rows2, &q2, depth + 1)? {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                }
                None => self.useful(&Self::default_rows(rows), tail, depth + 1),
            },
        }
    }

    /// `n` patterns that match a value no row matches, if there is one.
    fn witness(
        &mut self,
        rows: &[Vec<Pat>],
        n: usize,
        depth: usize,
    ) -> Result<Option<Vec<Pat>>, Fail> {
        self.tick(depth, rows.len(), n)?;
        if n == 0 {
            return Ok(rows.is_empty().then(Vec::new));
        }
        let col = self.column(rows, None)?;
        if let Some(fl) = &col.fields {
            let rows2 = Self::specialize_record(rows, fl);
            let Some(mut w) = self.witness(&rows2, fl.len() + n - 1, depth + 1)? else {
                return Ok(None);
            };
            let rest = w.split_off(fl.len());
            let rec = Pat::Record(fl.iter().cloned().zip(w).collect());
            return Ok(Some(std::iter::once(rec).chain(rest).collect()));
        }
        match complete_signature(&col.ctors) {
            Some(sig) => {
                for c in sig {
                    let a = c.arity();
                    let rows2 = Self::specialize(rows, &c);
                    if let Some(mut w) = self.witness(&rows2, a + n - 1, depth + 1)? {
                        let rest = w.split_off(a);
                        let head = Pat::Ctor(c, w);
                        return Ok(Some(std::iter::once(head).chain(rest).collect()));
                    }
                }
                Ok(None)
            }
            None => {
                let Some(w) = self.witness(&Self::default_rows(rows), n - 1, depth + 1)? else {
                    return Ok(None);
                };
                let head = match col.ctors.first().and_then(Ctor::signature) {
                    Some(sig) => {
                        let missing = sig.into_iter().find(|c| !col.ctors.contains(c));
                        match missing {
                            Some(c) => {
                                let args = vec![Pat::Wild; c.arity()];
                                Pat::Ctor(c, args)
                            }
                            None => Pat::Wild,
                        }
                    }
                    None => Pat::Wild,
                };
                Ok(Some(std::iter::once(head).chain(w).collect()))
            }
        }
    }
}

/// The constructors of the family if `present` covers all of them.
fn complete_signature(present: &[Ctor]) -> Option<Vec<Ctor>> {
    let sig = present.first()?.signature()?;
    sig.iter().all(|c| present.contains(c)).then_some(sig)
}

/// The patterns for the fields `fl` of a record pattern with fields `fs`.
fn record_args(fs: &[(Arc<str>, Pat)], fl: &[Arc<str>]) -> Vec<Pat> {
    fl.iter()
        .map(|k| {
            fs.iter()
                .find(|(n, _)| n == k)
                .map_or(Pat::Wild, |(_, p)| p.clone())
        })
        .collect()
}

/// Source-like text of a witness pattern.
fn show(p: &Pat) -> String {
    match p {
        Pat::Wild => "_".into(),
        Pat::Ctor(c, args) => {
            let list = |args: &[Pat]| args.iter().map(show).collect::<Vec<_>>().join(", ");
            match c {
                Ctor::Bool(b) => b.to_string(),
                Ctor::Int(i) => i.to_string(),
                Ctor::Str(s) => format!("{s:?}"),
                Ctor::None => "None".into(),
                Ctor::Some => format!("Some({})", list(args)),
                Ctor::Variant(def, tag) => {
                    let v = &def.variants[*tag as usize].name;
                    if args.is_empty() {
                        format!("{}::{v}", def.name)
                    } else {
                        format!("{}::{v}({})", def.name, list(args))
                    }
                }
                Ctor::Tuple(1) => format!("({},)", list(args)),
                Ctor::Tuple(_) => format!("({})", list(args)),
            }
        }
        Pat::Record(fs) => {
            let shown: Vec<String> = fs
                .iter()
                .filter(|(_, p)| !matches!(p, Pat::Wild))
                .map(|(k, p)| format!("{k}: {}", show(p)))
                .collect();
            if shown.is_empty() {
                "{ .. }".into()
            } else if shown.len() == fs.len() {
                format!("{{ {} }}", shown.join(", "))
            } else {
                format!("{{ {}, .. }}", shown.join(", "))
            }
        }
    }
}
