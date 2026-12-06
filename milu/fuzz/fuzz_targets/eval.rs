//! Fuzz compile + eval against a redproxy-like environment. Errors are
//! fine; any panic, abort or stack overflow is a bug.
#![no_main]

use libfuzzer_sys::fuzz_target;
use milu::script::compile;

mod common;

fuzz_target!(|data: &[u8]| {
    let Some(src) = common::accept(data) else {
        return;
    };
    let Ok(program) = compile(src, &common::env()) else {
        return;
    };
    let _ = common::block_on(program.eval(&common::globals()));
});
