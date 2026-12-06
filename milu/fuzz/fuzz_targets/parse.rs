//! Fuzz the Milu parser and compiler (name resolution, cycle detection,
//! type checking) on arbitrary UTF-8. Errors are fine; any panic, abort or
//! stack overflow is a bug.
#![no_main]

use libfuzzer_sys::fuzz_target;
use milu::parser::parse;
use milu::script::compile_expr;

mod common;

fuzz_target!(|data: &[u8]| {
    let Some(src) = common::accept(data) else {
        return;
    };
    let Ok(expr) = parse(src) else {
        return;
    };
    let _ = compile_expr(&expr, src, &common::env());
});
