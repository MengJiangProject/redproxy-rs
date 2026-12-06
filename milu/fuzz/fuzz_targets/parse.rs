//! Fuzz the Milu parser on arbitrary UTF-8. Any panic/abort is a bug.
#![no_main]

use libfuzzer_sys::fuzz_target;
use milu::parser::parse;

mod common;

fuzz_target!(|data: &[u8]| {
    if let Some(src) = common::accept(data) {
        let _ = parse(src);
    }
});
