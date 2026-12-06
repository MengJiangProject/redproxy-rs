//! Fuzz parse + type_of + value_of on a fresh default context. Errors are
//! fine; any panic/abort/stack overflow is a bug.
#![no_main]

use libfuzzer_sys::fuzz_target;
use milu::parser::parse;
use milu::script::ScriptContext;

mod common;

fuzz_target!(|data: &[u8]| {
    let Some(src) = common::accept(data) else {
        return;
    };
    let Ok(value) = parse(src) else {
        return;
    };
    let _ = common::block_on(value.real_type_of(ScriptContext::default().into()));
    let _ = common::block_on(value.real_value_of(ScriptContext::default().into()));
});
