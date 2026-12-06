//! Host declarations a program is compiled against.

use std::sync::Arc;

use super::types::Type;
use super::value::{HostFn, HostFunction};

/// What the host provides to programs: global values (supplied on every
/// evaluation, in declaration order) and functions, with their static types.
///
/// Names declared here shadow builtins of the same name; `let` bindings
/// shadow both.
///
/// ```
/// use milu::script::{Env, ObjectType, Type};
///
/// let request = ObjectType::new("request")
///     .with_field("listener", Type::String)
///     .with_field("port", Type::Integer);
/// let env = Env::new().with_global("request", Type::object(request));
/// ```
#[derive(Default, Clone)]
pub struct Env {
    pub(crate) globals: Vec<(String, Type)>,
    pub(crate) functions: Vec<HostFnDecl>,
}

#[derive(Clone)]
pub(crate) struct HostFnDecl {
    pub(crate) params: Vec<Type>,
    pub(crate) ret: Type,
    pub(crate) imp: Arc<HostFn>,
}

impl Env {
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares global `name` of type `ty`. Its value is the `n`-th element
    /// of the slice passed to [`Program::eval`](super::Program::eval), where
    /// `n` counts the globals declared before it.
    pub fn with_global(mut self, name: impl Into<String>, ty: Type) -> Self {
        self.globals.push((name.into(), ty));
        self
    }

    /// Declares host function `name` with a fixed signature.
    ///
    /// Arguments are passed as follows: for a parameter whose type mentions
    /// no object type and no `any` (e.g. `string`, `[string]`), host
    /// objects in the argument are replaced by their values; otherwise
    /// (an object type, `any`, or a compound type containing one) the
    /// argument is passed unchanged, so the function receives the object
    /// and can read its fields or call [`HostObject::value`] itself.
    ///
    /// [`HostObject::value`]: super::HostObject::value
    pub fn with_function(
        mut self,
        name: impl Into<String>,
        params: Vec<Type>,
        ret: Type,
        f: impl HostFunction + 'static,
    ) -> Self {
        let name = name.into();
        let coerce = params.iter().map(|t| !t.mentions_objects()).collect();
        self.functions.push(HostFnDecl {
            params,
            ret,
            imp: Arc::new(HostFn {
                name,
                imp: Box::new(f),
                coerce,
            }),
        });
        self
    }

    /// Names and types of the declared globals, in declaration order.
    pub fn globals(&self) -> impl Iterator<Item = (&str, &Type)> {
        self.globals.iter().map(|(n, t)| (n.as_str(), t))
    }

    pub(crate) fn global(&self, name: &str) -> Option<usize> {
        self.globals.iter().rposition(|(n, _)| n == name)
    }

    pub(crate) fn function(&self, name: &str) -> Option<usize> {
        self.functions.iter().rposition(|f| f.imp.name == name)
    }
}
