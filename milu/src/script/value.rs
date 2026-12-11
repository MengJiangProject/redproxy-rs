//! Runtime values and the traits host objects and functions implement.

use std::error::Error;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::ptr;
use std::sync::{Arc, LazyLock};

use anyhow::{Result, bail};
use async_trait::async_trait;

use super::builtins::Builtin;
use super::eval::{Code, Frame};
use super::types::{EnumDef, OPTION_ENUM_ID, OPTION_NONE_TAG, OPTION_SOME_TAG, Type};

/// Maximum nesting of runtime data: arrays, tuples, records and variants in
/// each other, and closures in the frames they capture. Dropping, comparing, hashing and
/// printing a value recurse once per level, so deeper data could overflow
/// the stack; building it is an error ("value nested too deeply") instead.
pub const MAX_VALUE_DEPTH: u32 = 512;

/// Maximum [size](Value::size) of an array, tuple, record or variant built
/// by a program. These share their parts, so without a limit a few steps
/// could build values whose printing, comparison or hashing never ends;
/// building a larger one is an error ("value too large").
pub const MAX_VALUE_SIZE: u64 = 1 << 20;

// Names of the built-in `Option`, shared so that building an option does
// not allocate.
static OPTION_NAME: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("Option"));
static NONE_NAME: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("None"));
static SOME_NAME: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("Some"));

/// Bytes of a string counted as one unit of [`Value::size`].
pub const STRING_SIZE_UNIT: usize = 64;

/// A runtime value.
///
/// Values are immutable; arrays, tuples and strings are reference counted,
/// so cloning a value is cheap.
#[derive(Clone)]
pub enum Value {
    Integer(i64),
    Boolean(bool),
    String(Arc<str>),
    Array(Seq),
    Tuple(Seq),
    /// A record: fields in ascending name order.
    Record(RecordVal),
    /// A value of an enum: `Enum::Variant` or `Enum::Variant(payload)`. The
    /// built-in `Option` is the enum with id [`OPTION_ENUM_ID`]: tag 0 is
    /// `None`, tag 1 is `Some(payload)`.
    Variant(VariantVal),
    /// A host object; see [`HostObject`].
    Object(Arc<dyn HostObject>),
    /// A function value: builtin, host function or user function (closure).
    Function(Function),
}

/// Fields and value of a host object, e.g. redproxy's `request`.
///
/// Its static type ([`ObjectType`](super::ObjectType)) is declared in the
/// [`Env`](super::Env); the compiler only asks for declared fields.
#[async_trait]
pub trait HostObject: Send + Sync + fmt::Debug {
    /// The value of field `name`.
    async fn get(&self, name: &str) -> Result<Value>;

    /// The value this object stands for where a plain value is needed, for
    /// objects whose type declares one
    /// ([`ObjectType::with_value`](super::ObjectType::with_value)).
    async fn value(&self) -> Result<Value> {
        Err(NoValue(format!("{self:?}")).into())
    }

    /// The name of this object's declared type
    /// ([`ObjectType::name`](super::ObjectType::name)). When it is `Some`,
    /// the object only passes where that type is expected from a program
    /// that cannot check it statically (`any`), and the check compares the
    /// names.
    fn type_name(&self) -> Option<&str> {
        None
    }

    /// The concrete object, for hosts that downcast it (the object must be
    /// `'static`). The default is `None`.
    fn as_any(&self) -> Option<&(dyn std::any::Any + Send + Sync)> {
        None
    }
}

/// The error [`HostObject::value`] returns for an object without a value
/// (the default). Such objects only equal themselves.
#[derive(Debug)]
pub struct NoValue(pub String);

impl fmt::Display for NoValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} has no value", self.0)
    }
}

impl Error for NoValue {}

/// A function provided by the host, with the signature declared in the
/// [`Env`](super::Env). Arguments are already evaluated, and host objects
/// passed where the signature expects a plain type are replaced by their
/// value.
#[async_trait]
pub trait HostFunction: Send + Sync {
    async fn call(&self, args: Vec<Value>) -> Result<Value>;
}

/// A function value.
#[derive(Clone)]
pub enum Function {
    Builtin(Builtin),
    Host(Arc<HostFn>),
    Closure(Arc<Closure>),
}

/// A host function as stored in an [`Env`](super::Env).
pub struct HostFn {
    pub(crate) name: String,
    pub(crate) imp: Box<dyn HostFunction>,
    /// Declared parameter types; arguments are checked and converted
    /// against them before the call (see [`Env::with_function`]).
    ///
    /// [`Env::with_function`]: super::Env::with_function
    pub(crate) params: Vec<Type>,
}

/// A user function together with the scope it was defined in.
pub struct Closure {
    pub(crate) code: Arc<Code>,
    pub(crate) fn_id: usize,
    pub(crate) env: Option<Arc<Frame>>,
}

impl Closure {
    pub(crate) fn depth(&self) -> u32 {
        1 + self.env.as_ref().map_or(0, |f| f.depth())
    }
}

impl Function {
    pub fn name(&self) -> &str {
        match self {
            Function::Builtin(b) => b.name(),
            Function::Host(h) => &h.name,
            Function::Closure(c) => &c.code.fns[c.fn_id].name,
        }
    }

    /// What makes two function values the same function: the builtin, the
    /// host function, or for a user function its definition together with
    /// the scope instance it closes over. So a `let`-bound function is
    /// equal to itself however often it is looked up, while the same
    /// definition in two different calls of its enclosing function gives
    /// two different functions.
    fn identity(&self) -> (usize, usize, usize) {
        match self {
            Function::Builtin(b) => (0, *b as usize, 0),
            Function::Host(h) => (1, Arc::as_ptr(h) as usize, 0),
            Function::Closure(c) => (
                Arc::as_ptr(&c.code) as usize,
                c.fn_id,
                c.env.as_ref().map_or(0, |f| Arc::as_ptr(f) as usize),
            ),
        }
    }
}

/// The elements of an array or tuple, with their nesting depth.
#[derive(Clone)]
pub struct Seq(Arc<SeqInner>);

struct SeqInner {
    items: Vec<Value>,
    depth: u32,
    size: u64,
    objects: bool,
}

impl Seq {
    pub fn new(items: Vec<Value>) -> Self {
        let depth = 1 + items.iter().map(Value::depth).max().unwrap_or(0);
        let size = items.iter().fold(1u64, |n, x| n.saturating_add(x.size()));
        let objects = items.iter().any(Value::has_objects);
        Seq(Arc::new(SeqInner {
            items,
            depth,
            size,
            objects,
        }))
    }

    /// Nesting depth: 1 for a sequence of scalars.
    pub fn depth(&self) -> u32 {
        self.0.depth
    }

    /// Size of the data as if shared parts were copied; see
    /// [`MAX_VALUE_SIZE`].
    pub fn size(&self) -> u64 {
        self.0.size
    }

    pub fn ptr_eq(a: &Seq, b: &Seq) -> bool {
        Arc::ptr_eq(&a.0, &b.0)
    }
}

impl Deref for Seq {
    type Target = [Value];
    fn deref(&self) -> &[Value] {
        &self.0.items
    }
}

impl From<Vec<Value>> for Seq {
    fn from(items: Vec<Value>) -> Self {
        Seq::new(items)
    }
}

/// The fields of a record, sorted by name, with nesting depth and size.
#[derive(Clone)]
pub struct RecordVal(Arc<RecordInner>);

struct RecordInner {
    fields: Vec<(Arc<str>, Value)>,
    depth: u32,
    size: u64,
    objects: bool,
}

impl RecordVal {
    /// Builds a record; the fields are sorted by name and, for a repeated
    /// name, the last one wins.
    pub fn new(mut fields: Vec<(Arc<str>, Value)>) -> Self {
        fields.sort_by(|a, b| a.0.cmp(&b.0));
        // `sort_by` is stable, so the last of equal names comes last
        let mut out: Vec<(Arc<str>, Value)> = Vec::with_capacity(fields.len());
        for f in fields {
            match out.last_mut() {
                Some(last) if last.0 == f.0 => *last = f,
                _ => out.push(f),
            }
        }
        let depth = 1 + out.iter().map(|(_, v)| v.depth()).max().unwrap_or(0);
        let size = out
            .iter()
            .fold(1u64, |n, (_, v)| n.saturating_add(v.size()));
        let objects = out.iter().any(|(_, v)| v.has_objects());
        RecordVal(Arc::new(RecordInner {
            fields: out,
            depth,
            size,
            objects,
        }))
    }

    /// The fields in ascending name order.
    pub fn fields(&self) -> &[(Arc<str>, Value)] {
        &self.0.fields
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        let f = &self.0.fields;
        f.binary_search_by(|(k, _)| (**k).cmp(name))
            .ok()
            .map(|i| &f[i].1)
    }

    pub fn len(&self) -> usize {
        self.0.fields.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.fields.is_empty()
    }

    /// Nesting depth: 1 for a record of scalars.
    pub fn depth(&self) -> u32 {
        self.0.depth
    }

    /// Size of the data as if shared parts were copied; see
    /// [`MAX_VALUE_SIZE`].
    pub fn size(&self) -> u64 {
        self.0.size
    }

    pub fn ptr_eq(a: &RecordVal, b: &RecordVal) -> bool {
        Arc::ptr_eq(&a.0, &b.0)
    }
}

/// A value of an enum: which enum, which variant and the payload.
#[derive(Clone)]
pub struct VariantVal(Arc<VariantInner>);

struct VariantInner {
    enum_id: u64,
    enum_name: Arc<str>,
    tag: u16,
    tag_name: Arc<str>,
    payload: Option<Value>,
    depth: u32,
    size: u64,
    objects: bool,
}

impl VariantVal {
    pub fn new(
        enum_id: u64,
        enum_name: Arc<str>,
        tag: u16,
        tag_name: Arc<str>,
        payload: Option<Value>,
    ) -> Self {
        let depth = 1 + payload.as_ref().map_or(0, Value::depth);
        let size = 1u64.saturating_add(payload.as_ref().map_or(0, Value::size));
        let objects = payload.as_ref().is_some_and(Value::has_objects);
        VariantVal(Arc::new(VariantInner {
            enum_id,
            enum_name,
            tag,
            tag_name,
            payload,
            depth,
            size,
            objects,
        }))
    }

    /// The same variant with another payload.
    pub(crate) fn with_payload(&self, payload: Option<Value>) -> Value {
        Value::variant(
            self.0.enum_id,
            self.0.enum_name.clone(),
            self.0.tag,
            self.0.tag_name.clone(),
            payload,
        )
    }

    pub fn enum_id(&self) -> u64 {
        self.0.enum_id
    }

    pub fn enum_name(&self) -> &str {
        &self.0.enum_name
    }

    pub fn tag(&self) -> u16 {
        self.0.tag
    }

    pub fn tag_name(&self) -> &str {
        &self.0.tag_name
    }

    pub fn payload(&self) -> Option<&Value> {
        self.0.payload.as_ref()
    }

    /// True for a value of the built-in `Option`.
    pub fn is_option(&self) -> bool {
        self.0.enum_id == OPTION_ENUM_ID
    }

    pub fn depth(&self) -> u32 {
        self.0.depth
    }

    pub fn size(&self) -> u64 {
        self.0.size
    }

    pub fn ptr_eq(a: &VariantVal, b: &VariantVal) -> bool {
        Arc::ptr_eq(&a.0, &b.0)
    }
}

impl Value {
    /// A record with the given fields (sorted by name; the last of a
    /// repeated name wins).
    pub fn record(fields: Vec<(Arc<str>, Value)>) -> Self {
        Value::Record(RecordVal::new(fields))
    }

    /// A variant value from its parts. Hosts usually want
    /// [`Value::variant_of`].
    pub fn variant(
        enum_id: u64,
        enum_name: Arc<str>,
        tag: u16,
        tag_name: Arc<str>,
        payload: Option<Value>,
    ) -> Self {
        Value::Variant(VariantVal::new(enum_id, enum_name, tag, tag_name, payload))
    }

    /// The value `def::variant(payload)`; fails if the enum has no such
    /// variant or the payload presence does not match its declaration. The
    /// payload's type is not checked.
    pub fn variant_of(def: &EnumDef, variant: &str, payload: Option<Value>) -> Result<Self> {
        let Some(tag) = def.variant_index(variant) else {
            bail!("enum {} has no variant `{variant}`", def.name);
        };
        let v = &def.variants[tag];
        if v.payload.is_some() != payload.is_some() {
            bail!(
                "variant {}::{variant} {} a payload",
                def.name,
                if v.payload.is_some() {
                    "requires"
                } else {
                    "does not take"
                }
            );
        }
        Ok(Value::variant(
            def.id,
            def.name.clone(),
            tag as u16,
            v.name.clone(),
            payload,
        ))
    }

    /// `None`.
    pub fn option_none() -> Self {
        Value::variant(
            OPTION_ENUM_ID,
            OPTION_NAME.clone(),
            OPTION_NONE_TAG,
            NONE_NAME.clone(),
            None,
        )
    }

    /// `Some(v)`.
    pub fn option_some(v: Value) -> Self {
        Value::variant(
            OPTION_ENUM_ID,
            OPTION_NAME.clone(),
            OPTION_SOME_TAG,
            SOME_NAME.clone(),
            Some(v),
        )
    }

    pub fn array(items: Vec<Value>) -> Self {
        Value::Array(Seq::new(items))
    }

    pub fn tuple(items: Vec<Value>) -> Self {
        Value::Tuple(Seq::new(items))
    }

    pub fn string(s: impl Into<Arc<str>>) -> Self {
        Value::String(s.into())
    }

    pub fn object(o: impl HostObject + 'static) -> Self {
        Value::Object(Arc::new(o))
    }

    /// Short name of the kind of value, for messages.
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Integer(_) => "integer",
            Value::Boolean(_) => "boolean",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Tuple(_) => "tuple",
            Value::Record(_) => "record",
            Value::Variant(v) if v.is_option() => "option",
            Value::Variant(_) => "enum",
            Value::Object(_) => "object",
            Value::Function(_) => "function",
        }
    }

    /// Size of the data with shared parts counted every time they occur:
    /// one per value, plus one per [`STRING_SIZE_UNIT`] bytes of a string.
    /// Walking a value (printing, comparing, hashing it) takes time
    /// proportional to it; see [`MAX_VALUE_SIZE`].
    pub fn size(&self) -> u64 {
        match self {
            Value::Array(s) | Value::Tuple(s) => s.size(),
            Value::Record(r) => r.size(),
            Value::Variant(v) => v.size(),
            Value::String(s) => 1 + (s.len() / STRING_SIZE_UNIT) as u64,
            _ => 1,
        }
    }

    /// True if host objects occur in the value, also inside arrays and
    /// tuples.
    pub(crate) fn has_objects(&self) -> bool {
        match self {
            Value::Object(_) => true,
            Value::Array(s) | Value::Tuple(s) => s.0.objects,
            Value::Record(r) => r.0.objects,
            Value::Variant(v) => v.0.objects,
            _ => false,
        }
    }

    /// Nesting depth of the data (0 for scalars); see [`MAX_VALUE_DEPTH`].
    pub fn depth(&self) -> u32 {
        match self {
            Value::Array(s) | Value::Tuple(s) => s.depth(),
            Value::Record(r) => r.depth(),
            Value::Variant(v) => v.depth(),
            Value::Function(Function::Closure(c)) => c.depth(),
            _ => 0,
        }
    }

    pub fn as_i64(&self) -> Result<i64> {
        match self {
            Value::Integer(i) => Ok(*i),
            _ => bail!("type mismatch: expected integer, got {}", self.kind()),
        }
    }

    pub fn as_bool(&self) -> Result<bool> {
        match self {
            Value::Boolean(b) => Ok(*b),
            _ => bail!("type mismatch: expected boolean, got {}", self.kind()),
        }
    }

    pub fn as_str(&self) -> Result<&str> {
        match self {
            Value::String(s) => Ok(s),
            _ => bail!("type mismatch: expected string, got {}", self.kind()),
        }
    }

    /// Elements of an array or tuple.
    pub fn as_seq(&self) -> Result<&Seq> {
        match self {
            Value::Array(s) | Value::Tuple(s) => Ok(s),
            _ => bail!("type mismatch: expected array, got {}", self.kind()),
        }
    }

    pub fn as_record(&self) -> Result<&RecordVal> {
        match self {
            Value::Record(r) => Ok(r),
            _ => bail!("type mismatch: expected record, got {}", self.kind()),
        }
    }

    pub fn as_variant(&self) -> Result<&VariantVal> {
        match self {
            Value::Variant(v) => Ok(v),
            _ => bail!("type mismatch: expected enum value, got {}", self.kind()),
        }
    }

    /// The content of an `Option` value: `None` for `None`, `Some(&x)` for
    /// `Some(x)`.
    pub fn as_option(&self) -> Result<Option<&Value>> {
        match self {
            Value::Variant(v) if v.is_option() => Ok(v.payload()),
            _ => bail!("type mismatch: expected option, got {}", self.kind()),
        }
    }
}

/// Equality for host code and tests: scalars by value, arrays and tuples
/// element-wise, records by fields, variants by enum, tag and payload, host objects and functions by identity. The language's
/// `==` additionally compares host objects by their value.
impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Value::Integer(a), Value::Integer(b)) => a == b,
            (Value::Boolean(a), Value::Boolean(b)) => a == b,
            (Value::String(a), Value::String(b)) => a == b,
            (Value::Array(a), Value::Array(b)) | (Value::Tuple(a), Value::Tuple(b)) => {
                Seq::ptr_eq(a, b) || a[..] == b[..]
            }
            (Value::Record(a), Value::Record(b)) => {
                RecordVal::ptr_eq(a, b) || a.fields() == b.fields()
            }
            (Value::Variant(a), Value::Variant(b)) => {
                VariantVal::ptr_eq(a, b)
                    || (a.enum_id() == b.enum_id()
                        && a.tag() == b.tag()
                        && a.payload() == b.payload())
            }
            (Value::Object(a), Value::Object(b)) => ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b)),
            (Value::Function(a), Value::Function(b)) => a.identity() == b.identity(),
            _ => false,
        }
    }
}

impl Eq for Value {}

/// Scalars hash like the Rust value they hold (a string like `str`), arrays
/// and tuples like a slice of their elements: the same hashes milu 0.2
/// produced, so hash-based load balancing keeps its assignments. Host
/// objects and functions hash by identity.
impl Hash for Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Value::Integer(i) => i.hash(state),
            Value::Boolean(b) => b.hash(state),
            Value::String(s) => s.hash(state),
            Value::Array(a) | Value::Tuple(a) => a[..].hash(state),
            Value::Record(r) => {
                for (k, v) in r.fields() {
                    k.hash(state);
                    v.hash(state);
                }
            }
            Value::Variant(v) => {
                v.enum_id().hash(state);
                v.tag().hash(state);
                v.payload().hash(state);
            }
            Value::Object(o) => (Arc::as_ptr(o) as *const () as usize).hash(state),
            Value::Function(f) => f.identity().hash(state),
        }
    }
}

fn write_seq(f: &mut fmt::Formatter<'_>, open: &str, items: &[Value], close: &str) -> fmt::Result {
    write!(f, "{open}")?;
    for (i, x) in items.iter().enumerate() {
        if i > 0 {
            write!(f, ",")?;
        }
        write!(f, "{x}")?;
    }
    write!(f, "{close}")
}

/// The text `to_string` produces: strings quoted, `[1,2]`, `(1,"a")`.
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::String(s) => write!(f, "{s:?}"),
            Value::Integer(i) => write!(f, "{i}"),
            Value::Boolean(b) => write!(f, "{b}"),
            Value::Array(x) => write_seq(f, "[", x, "]"),
            Value::Tuple(x) => write_seq(f, "(", x, ")"),
            Value::Record(r) => {
                write!(f, "{{")?;
                for (i, (k, v)) in r.fields().iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{k}: {v}")?;
                }
                write!(f, "}}")
            }
            Value::Variant(v) => {
                if !v.is_option() {
                    write!(f, "{}::", v.enum_name())?;
                }
                write!(f, "{}", v.tag_name())?;
                match v.payload() {
                    Some(p) => write!(f, "({p})"),
                    None => Ok(()),
                }
            }
            Value::Object(o) => write!(f, "{o:?}"),
            Value::Function(func) => write!(f, "fn {}", func.name()),
        }
    }
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Integer(i) => write!(f, "Integer({i})"),
            Value::Boolean(b) => write!(f, "Boolean({b})"),
            Value::String(s) => write!(f, "String({s:?})"),
            Value::Array(x) => f.debug_tuple("Array").field(&&x[..]).finish(),
            Value::Tuple(x) => f.debug_tuple("Tuple").field(&&x[..]).finish(),
            Value::Record(r) => f
                .debug_map()
                .entries(r.fields().iter().map(|(k, v)| (k, v)))
                .finish(),
            Value::Variant(_) => write!(f, "Variant({self})"),
            Value::Object(o) => write!(f, "Object({o:?})"),
            Value::Function(func) => write!(f, "Function({})", func.name()),
        }
    }
}

impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Integer(v)
    }
}

impl From<i32> for Value {
    fn from(v: i32) -> Self {
        Value::Integer(v.into())
    }
}

impl From<u32> for Value {
    fn from(v: u32) -> Self {
        Value::Integer(v.into())
    }
}

impl From<u16> for Value {
    fn from(v: u16) -> Self {
        Value::Integer(v.into())
    }
}

impl From<u8> for Value {
    fn from(v: u8) -> Self {
        Value::Integer(v.into())
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Boolean(v)
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::String(v.into())
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::String(v.into())
    }
}

impl From<Arc<str>> for Value {
    fn from(v: Arc<str>) -> Self {
        Value::String(v)
    }
}

impl From<Vec<Value>> for Value {
    fn from(v: Vec<Value>) -> Self {
        Value::array(v)
    }
}

impl TryFrom<Value> for i64 {
    type Error = anyhow::Error;
    fn try_from(v: Value) -> Result<i64> {
        v.as_i64()
    }
}

impl TryFrom<Value> for bool {
    type Error = anyhow::Error;
    fn try_from(v: Value) -> Result<bool> {
        v.as_bool()
    }
}

impl TryFrom<Value> for String {
    type Error = anyhow::Error;
    fn try_from(v: Value) -> Result<String> {
        v.as_str().map(str::to_string)
    }
}
