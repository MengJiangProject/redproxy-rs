//! Compiling and evaluating Milu programs.
//!
//! ```
//! use milu::script::{Env, Type, Value, compile};
//!
//! let env = Env::new().with_global("port", Type::Integer);
//! let program = compile("port == 443 || port == 8443", &env).unwrap();
//! assert_eq!(program.output_type(), &Type::Boolean);
//! let result = block_on(program.eval(&[Value::Integer(443)]));
//! assert_eq!(result.unwrap(), Value::Boolean(true));
//! # fn block_on<F: std::future::Future>(f: F) -> F::Output {
//! #     tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f)
//! # }
//! ```

mod builtins;
mod compile;
mod env;
mod eval;
mod exhaustiveness;
mod ir;
mod typedecl;
mod types;
mod value;

pub use compile::{
    CompileError, LiteralSlotKey, MAX_CHECK_DEPTH, MAX_INSTANTIATIONS, MAX_TYPE_SIZE, Program,
    RecordSite, compile, compile_expr, compile_script_ast,
};
pub use env::Env;
pub use eval::{DEFAULT_EVAL_STEP_BUDGET, EvalLimits, MAX_EVAL_DEPTH, MAX_STRING_LEN};
pub use types::{
    EnumDef, FieldDef, FunctionType, OPTION_ENUM_ID, OPTION_NONE_TAG, OPTION_SOME_TAG, ObjectType,
    RecordDef, Type, VariantDef,
};
pub use value::{
    Closure, Function, HostFn, HostFunction, HostObject, MAX_VALUE_DEPTH, MAX_VALUE_SIZE, NoValue,
    RecordVal, STRING_SIZE_UNIT, Seq, Value, VariantVal,
};

/// Names of the builtin functions, which every program can use.
pub fn builtin_names() -> impl Iterator<Item = &'static str> {
    builtins::Builtin::names()
}

/// The reference of the builtin functions as markdown, rendered from the
/// builtin table. It is the generated part of section 2.9 of
/// `MILU_LANG_GUIDE.md`, which a test keeps in sync.
pub fn builtin_reference_markdown() -> String {
    builtins::reference_markdown()
}

#[cfg(test)]
mod tests;
