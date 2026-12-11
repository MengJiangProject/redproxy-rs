//! Host declarations a program is compiled against.

use std::sync::Arc;

use super::types::{EnumDef, Type};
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
    pub(crate) enums: Vec<Arc<EnumDef>>,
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

    /// Registers an enum whose variants programs build with
    /// `Name::Variant` / `Name::Variant(payload)`. Constructor names live in
    /// their own namespace: `let Name = 1 in Name::Variant` still works. A
    /// later registration of the same name replaces an earlier one; the
    /// built-in `Option` cannot be replaced.
    pub fn with_enum(mut self, def: impl Into<Arc<EnumDef>>) -> Self {
        self.enums.push(def.into());
        self
    }

    /// Declares host function `name` with a fixed signature.
    ///
    /// Before the implementation runs, the arguments are checked against
    /// `params` (count and types; calls through `any` values are only
    /// checked here), so it can rely on the declared signature. Host
    /// objects in an argument are replaced by their values wherever the
    /// declared type is not an object type or `any` (e.g. a `string`
    /// parameter gets the address string, `[string]` an array of them);
    /// object and `any` positions get the argument unchanged, so the
    /// function receives the object and can read its fields or call
    /// [`HostObject::value`] itself.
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
        self.functions.push(HostFnDecl {
            params: params.clone(),
            ret,
            imp: Arc::new(HostFn {
                name,
                imp: Box::new(f),
                params,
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

    pub(crate) fn enum_def(&self, name: &str) -> Option<&Arc<EnumDef>> {
        self.enums.iter().rev().find(|e| &*e.name == name)
    }

    /// The registered enums, in registration order.
    pub fn enums(&self) -> impl Iterator<Item = &Arc<EnumDef>> {
        self.enums.iter()
    }

    pub(crate) fn function(&self, name: &str) -> Option<usize> {
        self.functions.iter().rposition(|f| f.imp.name == name)
    }
}
