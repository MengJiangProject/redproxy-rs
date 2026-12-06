//! Static types of Milu expressions.

use std::fmt;
use std::sync::Arc;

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
            _ => self.clone(),
        }
    }

    /// True if values of this type may contain host objects: it mentions
    /// an object type or `any`.
    pub(crate) fn mentions_objects(&self) -> bool {
        match self {
            Type::Object(_) | Type::Any => true,
            Type::Array(t) => t.mentions_objects(),
            Type::Tuple(ts) => ts.iter().any(Type::mentions_objects),
            _ => false,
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
            Self::Object(o) => write!(f, "{}", o.name),
            Self::Function(x) => x.write(f, left),
            Self::Any => write!(f, "any"),
            Self::Never => write!(f, "never"),
        }
    }

    /// True if this type has more than `limit` nodes (objects and
    /// functions count as one). Stops counting at the limit.
    pub(crate) fn exceeds_size(&self, limit: usize) -> bool {
        fn walk(t: &Type, left: &mut usize) -> bool {
            if *left == 0 {
                return true;
            }
            *left -= 1;
            match t {
                Type::Array(e) => walk(e, left),
                Type::Tuple(ts) => ts.iter().any(|t| walk(t, left)),
                _ => false,
            }
        }
        walk(self, &mut { limit })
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
