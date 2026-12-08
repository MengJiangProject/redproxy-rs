//! Static types of Milu expressions.

use std::collections::BTreeMap;
use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::builtins::Builtin;
use super::compile::TFrame;

/// The static type of an expression, computed by [`compile`](super::compile).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Type {
    String,
    Integer,
    Boolean,
    Array(Box<Type>),
    Tuple(Vec<Type>),
    /// The built-in optional type: `Some(x)` or `None`. At run time it is a
    /// [`Value::Variant`](super::Value::Variant) of the enum
    /// [`OPTION_ENUM_ID`].
    Option(Box<Type>),
    /// A record: the type of a `{ a: 1, b: "x" }` literal (anonymous) or a
    /// schema declared by the host; see [`RecordDef`].
    Record(Arc<RecordDef>),
    /// A tagged enum declared by the host; see [`EnumDef`].
    Enum(Arc<EnumDef>),
    /// A host object; see [`ObjectType`].
    Object(Arc<ObjectType>),
    /// A function value: a builtin, a host function or a user function.
    Function(Arc<FunctionType>),
    /// Statically unknown; checked when the program runs. Only produced by
    /// host declarations, by `find` (which returns an element or `false`)
    /// and by calls on `any`. An `any` result never satisfies a host's
    /// "the program must return a boolean" check
    /// ([`Program::output_type`](super::Program::output_type) is `any`).
    Any,
    /// The type of an expression that never produces a value, e.g. the
    /// element type of `[]` or a function that only recurses. It is
    /// compatible with every other type.
    Never,
}

impl Type {
    pub fn array_of(t: Self) -> Self {
        Self::Array(Box::new(t))
    }

    pub fn tuple_of(t: Vec<Self>) -> Self {
        Self::Tuple(t)
    }

    pub fn object(t: ObjectType) -> Self {
        Self::Object(Arc::new(t))
    }

    /// `Option<t>`.
    pub fn option_of(t: Self) -> Self {
        Self::Option(Box::new(t))
    }

    /// A record type.
    pub fn record(def: impl Into<Arc<RecordDef>>) -> Self {
        Self::Record(def.into())
    }

    /// An enum type.
    pub fn enum_of(def: impl Into<Arc<EnumDef>>) -> Self {
        Self::Enum(def.into())
    }

    /// The type of a host function taking `params` and returning `ret`.
    pub fn function(params: Vec<Type>, ret: Type) -> Self {
        Self::Function(Arc::new(FunctionType(FnKind::Signature {
            params,
            ret: Box::new(ret),
        })))
    }

    /// The type a value of this type has once host objects that declare a
    /// value ([`ObjectType::with_value`]) are replaced by that value. This
    /// is what an evaluation returns to the host.
    pub fn coerced(&self) -> Type {
        match self {
            Type::Object(o) => match &o.value {
                Some(v) => v.coerced(),
                None => self.clone(),
            },
            Type::Array(t) => Type::array_of(t.coerced()),
            Type::Tuple(ts) => Type::Tuple(ts.iter().map(Type::coerced).collect()),
            Type::Option(t) => Type::option_of(t.coerced()),
            Type::Record(def) if self.mentions_objects() => {
                let fields = def
                    .fields
                    .iter()
                    .map(|(k, f)| {
                        let ty = f.ty.coerced();
                        (k.clone(), FieldDef { ty, ..f.clone() })
                    })
                    .collect();
                Type::Record(Arc::new(RecordDef::from_parts(
                    def.name.clone(),
                    fields,
                    def.allow_unknown,
                )))
            }
            _ => self.clone(),
        }
    }

    /// True if values of this type may contain host objects: it mentions
    /// an object type or `any`.
    pub(crate) fn mentions_objects(&self) -> bool {
        self.scan().objects
    }

    /// True if a value of this type must be normalized where it crosses a
    /// boundary (see `conform`): it may contain host objects, or it
    /// contains a record with an optional field (omitted fields are filled
    /// with `None`, bare values wrapped in `Some`).
    pub(crate) fn needs_conform(&self) -> bool {
        let s = self.scan();
        s.objects || s.optional_field
    }

    /// True if the type contains an `Option` anywhere (an optional field
    /// has an option type). Values of such a type may need wrapping in
    /// `Some`, which `conform` does.
    pub(crate) fn has_option(&self) -> bool {
        self.scan().option
    }

    /// The flags of the type. A record carries its own, computed when it
    /// is built, so this walks only the array, option and tuple nesting.
    fn scan(&self) -> Scan {
        match self {
            Type::Object(_) | Type::Any => Scan {
                objects: true,
                ..Scan::default()
            },
            Type::Array(t) => t.scan(),
            Type::Option(t) => Scan {
                option: true,
                ..t.scan()
            },
            Type::Tuple(ts) => ts.iter().fold(Scan::default(), |acc, t| acc.or(t.scan())),
            Type::Record(def) => def.scan,
            _ => Scan::default(),
        }
    }

    /// True if this type contains a `literal_only` record field or enum
    /// payload somewhere in its own fields (not through enums).
    pub(crate) fn has_literal_only(&self) -> bool {
        self.scan().literal_only
    }
}

/// Facts about a type that are cached in [`RecordDef`].
#[derive(Default, Clone, Copy, Debug)]
struct Scan {
    objects: bool,
    optional_field: bool,
    option: bool,
    literal_only: bool,
}

impl Scan {
    fn or(self, o: Scan) -> Scan {
        Scan {
            objects: self.objects || o.objects,
            optional_field: self.optional_field || o.optional_field,
            option: self.option || o.option,
            literal_only: self.literal_only || o.literal_only,
        }
    }
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, &mut { MAX_TYPE_DISPLAY })
    }
}

/// Number of type nodes [`Type`]'s `Display` prints before eliding the
/// rest with `…`, so messages stay short.
const MAX_TYPE_DISPLAY: usize = 64;

impl Type {
    fn write(&self, f: &mut fmt::Formatter<'_>, left: &mut usize) -> fmt::Result {
        if *left == 0 {
            return write!(f, "…");
        }
        *left -= 1;
        match self {
            Self::String => write!(f, "string"),
            Self::Integer => write!(f, "integer"),
            Self::Boolean => write!(f, "boolean"),
            Self::Array(a) => {
                write!(f, "[")?;
                a.write(f, left)?;
                write!(f, "]")
            }
            Self::Tuple(t) => {
                write!(f, "(")?;
                for (i, x) in t.iter().enumerate() {
                    if i > 0 {
                        write!(f, ",")?;
                    }
                    if *left == 0 {
                        return write!(f, "…)");
                    }
                    x.write(f, left)?;
                }
                write!(f, ")")
            }
            Self::Option(t) => {
                write!(f, "Option<")?;
                t.write(f, left)?;
                write!(f, ">")
            }
            Self::Record(def) => match &def.name {
                Some(n) => write!(f, "{n}"),
                None => {
                    write!(f, "{{")?;
                    for (i, (k, fd)) in def.fields.iter().enumerate() {
                        if i > 0 {
                            write!(f, ", ")?;
                        }
                        if *left == 0 {
                            return write!(f, "…}}");
                        }
                        match (&fd.ty, fd.optional) {
                            (Type::Option(inner), true) => {
                                write!(f, "{k}?: ")?;
                                inner.write(f, left)?;
                            }
                            (ty, _) => {
                                write!(f, "{k}: ")?;
                                ty.write(f, left)?;
                            }
                        }
                    }
                    write!(f, "}}")
                }
            },
            Self::Enum(def) => write!(f, "{}", def.name),
            Self::Object(o) => write!(f, "{}", o.name),
            Self::Function(x) => x.write(f, left),
            Self::Any => write!(f, "any"),
            Self::Never => write!(f, "never"),
        }
    }

    /// True if this type has more than `limit` nodes (objects, enums and
    /// functions count as one; an option counts one plus its content, a
    /// record one plus its fields). Stops counting at the limit.
    pub(crate) fn exceeds_size(&self, limit: usize) -> bool {
        fn walk(t: &Type, left: &mut usize) -> bool {
            if *left == 0 {
                return true;
            }
            *left -= 1;
            match t {
                Type::Array(e) | Type::Option(e) => walk(e, left),
                Type::Tuple(ts) => ts.iter().any(|t| walk(t, left)),
                Type::Record(def) => def.fields.values().any(|f| walk(&f.ty, left)),
                _ => false,
            }
        }
        walk(self, &mut { limit })
    }
}

/// Id of the built-in `Option` enum in [`Value::Variant`](super::Value::Variant);
/// enums declared by the host get ids from 1 up.
pub const OPTION_ENUM_ID: u64 = 0;

/// Tag of `None` in the built-in `Option` enum.
pub const OPTION_NONE_TAG: u16 = 0;
/// Tag of `Some(x)` in the built-in `Option` enum.
pub const OPTION_SOME_TAG: u16 = 1;

static NEXT_ENUM_ID: AtomicU64 = AtomicU64::new(1);

/// One field of a [`RecordDef`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FieldDef {
    pub ty: Type,
    /// The field may be omitted. Invariant: when `optional` is true, `ty`
    /// is `Type::Option(inner)`; a value crossing a host boundary is
    /// normalized so the field is present (omitted: `None`, bare value:
    /// `Some(value)`).
    pub optional: bool,
    /// The value must be a string literal written in the constructor (see
    /// the module documentation of the compiler); used for names that are
    /// checked when the program is loaded.
    pub literal_only: bool,
}

/// A record type: named fields with their types. Used for the anonymous
/// type of a record literal and for schemas declared by the host.
#[derive(Debug, Clone)]
pub struct RecordDef {
    /// Only for messages: `None` for the type of a literal.
    pub name: Option<Arc<str>>,
    pub fields: BTreeMap<Arc<str>, FieldDef>,
    /// Whether a value may have fields that are not declared.
    pub allow_unknown: bool,
    /// Structural fingerprint computed from the field names and the
    /// fingerprints of the field types (a nested record contributes its own
    /// fingerprint, so the tree is never expanded). Equal definitions have
    /// equal fingerprints.
    pub fingerprint: u64,
    /// Flags of the fields, computed when the definition is built or
    /// changed (see [`RecordDef::refresh`]).
    scan: Scan,
    /// Some field is `literal_only` itself.
    has_literal_field: bool,
}

impl RecordDef {
    /// An empty named record schema.
    pub fn new(name: impl Into<Arc<str>>) -> Self {
        Self::from_parts(Some(name.into()), BTreeMap::new(), false)
    }

    /// An empty anonymous record type.
    pub fn anonymous() -> Self {
        Self::from_parts(None, BTreeMap::new(), false)
    }

    pub(crate) fn from_parts(
        name: Option<Arc<str>>,
        fields: BTreeMap<Arc<str>, FieldDef>,
        allow_unknown: bool,
    ) -> Self {
        let mut def = RecordDef {
            name,
            fields,
            allow_unknown,
            fingerprint: 0,
            scan: Scan::default(),
            has_literal_field: false,
        };
        def.refresh();
        def
    }

    /// Recomputes the fingerprint and the cached flags.
    fn refresh(&mut self) {
        self.fingerprint = self.compute_fingerprint();
        let mut scan = Scan::default();
        let mut has_literal_field = false;
        for f in self.fields.values() {
            let t = f.ty.scan();
            scan = scan.or(t);
            scan.optional_field |= f.optional;
            scan.literal_only |= f.literal_only;
            has_literal_field |= f.literal_only;
        }
        self.scan = scan;
        self.has_literal_field = has_literal_field;
    }

    /// Whether a field of this record is `literal_only` (not looking at
    /// nested types).
    pub(crate) fn has_literal_field(&self) -> bool {
        self.has_literal_field
    }

    fn compute_fingerprint(&self) -> u64 {
        let mut h = DefaultHasher::new();
        self.name.hash(&mut h);
        self.allow_unknown.hash(&mut h);
        self.fields.len().hash(&mut h);
        for (k, f) in &self.fields {
            k.hash(&mut h);
            f.hash(&mut h);
        }
        h.finish()
    }

    fn with(mut self, name: impl Into<Arc<str>>, f: FieldDef) -> Self {
        self.fields.insert(name.into(), f);
        self.refresh();
        self
    }

    /// Declares required field `name`.
    pub fn with_field(self, name: impl Into<Arc<str>>, ty: Type) -> Self {
        self.with(
            name,
            FieldDef {
                ty,
                optional: false,
                literal_only: false,
            },
        )
    }

    /// Declares optional field `name` whose value, when present, has type
    /// `inner`. The field's type is `Option<inner>` (an `Option` passed as
    /// `inner` is not wrapped twice).
    pub fn with_optional_field(self, name: impl Into<Arc<str>>, inner: Type) -> Self {
        let ty = match inner {
            t @ Type::Option(_) => t,
            t => Type::option_of(t),
        };
        self.with(
            name,
            FieldDef {
                ty,
                optional: true,
                literal_only: false,
            },
        )
    }

    /// Declares required string field `name` that must be a string literal
    /// written in the constructor.
    pub fn with_literal_field(self, name: impl Into<Arc<str>>) -> Self {
        self.with(
            name,
            FieldDef {
                ty: Type::String,
                optional: false,
                literal_only: true,
            },
        )
    }

    /// Like [`RecordDef::with_literal_field`], but the field may be omitted.
    pub fn with_optional_literal_field(self, name: impl Into<Arc<str>>) -> Self {
        self.with(
            name,
            FieldDef {
                ty: Type::option_of(Type::String),
                optional: true,
                literal_only: true,
            },
        )
    }

    /// Whether values may have fields beyond the declared ones.
    pub fn with_allow_unknown(mut self, allow: bool) -> Self {
        self.allow_unknown = allow;
        self.refresh();
        self
    }

    pub fn field(&self, name: &str) -> Option<&FieldDef> {
        self.fields.get(name)
    }
}

impl PartialEq for RecordDef {
    fn eq(&self, other: &Self) -> bool {
        ptr::eq(self, other)
            || (self.fingerprint == other.fingerprint
                && self.allow_unknown == other.allow_unknown
                && self.name == other.name
                && self.fields == other.fields)
    }
}

impl Eq for RecordDef {}

impl Hash for RecordDef {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.fingerprint.hash(state);
    }
}

/// One variant of an [`EnumDef`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VariantDef {
    pub name: Arc<str>,
    pub payload: Option<Type>,
    /// For a variant with one argument: the argument must be a string
    /// literal written in the constructor (for a record payload, see
    /// [`FieldDef::literal_only`]).
    pub literal_only: bool,
}

/// An enum (tagged union) declared by the host. Values are built with
/// `Enum::Variant` or `Enum::Variant(payload)`. Two enum types are equal if
/// their ids are.
#[derive(Debug, Clone)]
pub struct EnumDef {
    /// Unique per definition, from a global counter starting at 1.
    pub id: u64,
    pub name: Arc<str>,
    pub variants: Vec<VariantDef>,
}

impl EnumDef {
    /// An enum without variants, with a fresh id.
    pub fn new(name: impl Into<Arc<str>>) -> Self {
        EnumDef {
            id: NEXT_ENUM_ID.fetch_add(1, Ordering::Relaxed),
            name: name.into(),
            variants: Vec::new(),
        }
    }

    fn push(mut self, v: VariantDef) -> Self {
        assert!(self.variants.len() < u16::MAX as usize, "too many variants");
        assert!(
            self.variant_index(&v.name).is_none(),
            "duplicate variant `{}`",
            v.name
        );
        self.variants.push(v);
        self
    }

    /// Adds a variant without payload.
    pub fn with_unit_variant(self, name: impl Into<Arc<str>>) -> Self {
        self.push(VariantDef {
            name: name.into(),
            payload: None,
            literal_only: false,
        })
    }

    /// Adds a variant with one payload of type `payload`.
    pub fn with_variant(self, name: impl Into<Arc<str>>, payload: Type) -> Self {
        self.push(VariantDef {
            name: name.into(),
            payload: Some(payload),
            literal_only: false,
        })
    }

    /// Adds a variant with one `payload` that must be a string literal
    /// written in the constructor (`payload` is `string`), or a record with
    /// [`RecordDef::with_literal_field`] fields.
    pub fn with_literal_variant(self, name: impl Into<Arc<str>>, payload: Type) -> Self {
        self.push(VariantDef {
            name: name.into(),
            payload: Some(payload),
            literal_only: true,
        })
    }

    /// The tag of the variant called `name`.
    pub fn variant_index(&self, name: &str) -> Option<usize> {
        self.variants.iter().position(|v| &*v.name == name)
    }
}

impl PartialEq for EnumDef {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for EnumDef {}

impl Hash for EnumDef {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

/// The declared shape of a host object: its fields and, optionally, the
/// value the object stands for where a plain value is needed.
///
/// For example redproxy's `request.target` is an object with the fields
/// `host`, `port` and `type` and the value `string` (`"host:port"`), so both
/// `request.target.host` and `request.target == "example.com:443"` work.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ObjectType {
    name: String,
    fields: Vec<(String, Type)>,
    value: Option<Type>,
}

impl ObjectType {
    /// An object type without fields; `name` is used in messages.
    pub fn new(name: impl Into<String>) -> Self {
        ObjectType {
            name: name.into(),
            fields: Vec::new(),
            value: None,
        }
    }

    /// Declares field `name` of type `ty`.
    pub fn with_field(mut self, name: impl Into<String>, ty: Type) -> Self {
        self.fields.push((name.into(), ty));
        self
    }

    /// Declares that the object can be used as a value of type `ty`
    /// (obtained with [`HostObject::value`](super::HostObject::value)).
    pub fn with_value(mut self, ty: Type) -> Self {
        self.value = Some(ty);
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn field(&self, name: &str) -> Option<&Type> {
        self.fields.iter().find(|(n, _)| n == name).map(|(_, t)| t)
    }

    pub fn fields(&self) -> impl Iterator<Item = (&str, &Type)> {
        self.fields.iter().map(|(n, t)| (n.as_str(), t))
    }

    pub fn value(&self) -> Option<&Type> {
        self.value.as_ref()
    }
}

/// The type of a function value.
///
/// Builtins and user functions are generic: the result type of a call is
/// computed from the argument types at each call site. Host functions have
/// a fixed signature ([`Type::function`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FunctionType(pub(crate) FnKind);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum FnKind {
    Signature {
        params: Vec<Type>,
        ret: Box<Type>,
    },
    Builtin(Builtin),
    /// A user function `fn_id` together with the types of what it captures.
    Closure {
        /// The compilation the function belongs to; `fn_id` and `env` only
        /// mean something there.
        program: u64,
        fn_id: usize,
        name: Arc<str>,
        arity: usize,
        env: Option<Arc<TFrame>>,
    },
}

impl fmt::Display for FunctionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, &mut { MAX_TYPE_DISPLAY })
    }
}

impl FunctionType {
    fn write(&self, f: &mut fmt::Formatter<'_>, left: &mut usize) -> fmt::Result {
        match &self.0 {
            FnKind::Signature { params, ret } => {
                write!(f, "fn(")?;
                for (i, p) in params.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    p.write(f, left)?;
                }
                write!(f, ") -> ")?;
                ret.write(f, left)
            }
            FnKind::Builtin(b) => write!(f, "fn {}", b.name()),
            FnKind::Closure { name, arity, .. } => write!(f, "fn {name}/{arity}"),
        }
    }
}
