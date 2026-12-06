//! Compiling and evaluating Milu programs.
//!
//! ```
//! use milu::script::{Env, Type, Value, compile};
//!
//! let env = Env::new().with_global("port", Type::Integer);
//! let program = compile("port == 443 || port == 8443", &env).unwrap();
//! assert_eq!(program.output_type(), &Type::Boolean);
//! let result = futures_lite_block_on(program.eval(&[Value::Integer(443)]));
//! assert_eq!(result.unwrap(), Value::Boolean(true));
//! # fn futures_lite_block_on<F: std::future::Future>(f: F) -> F::Output {
//! #     tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f)
//! # }
//! ```

mod builtins;
mod compile;
mod env;
mod eval;
mod ir;
mod types;
mod value;

pub use compile::{
    CompileError, MAX_CHECK_DEPTH, MAX_INSTANTIATIONS, MAX_TYPE_SIZE, Program, compile,
    compile_expr,
};
pub use env::Env;
pub use eval::{DEFAULT_EVAL_STEP_BUDGET, EvalLimits, MAX_EVAL_DEPTH, MAX_STRING_LEN};
pub use types::{FunctionType, ObjectType, Type};
pub use value::{
    Closure, Function, HostFn, HostFunction, HostObject, MAX_VALUE_DEPTH, MAX_VALUE_SIZE, NoValue,
    STRING_SIZE_UNIT, Seq, Value,
};

/// Names of the builtin functions, which every program can use.
pub fn builtin_names() -> impl Iterator<Item = &'static str> {
    builtins::Builtin::names()
}

#[cfg(test)]
mod tests;
