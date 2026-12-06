//! Helpers shared by the milu fuzz targets.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

/// Inputs longer than this are ignored to keep iterations fast.
pub const MAX_LEN: usize = 512;

/// The nom parser backtracks exponentially in `(`/`[`/`{` nesting depth:
/// ~x2 per level for well-formed input and ~x6 per level when brackets are
/// left unclosed (BEA-15; depth 7 unclosed takes ~50s). Inputs nested deeper
/// than this are skipped so the fuzzer explores semantics instead of
/// re-reporting that known slowness as timeouts.
pub const MAX_NESTING: usize = 4;

/// Returns the input as `&str` if it is worth fuzzing.
pub fn accept(data: &[u8]) -> Option<&str> {
    if data.len() > MAX_LEN {
        return None;
    }
    let src = std::str::from_utf8(data).ok()?;
    let mut depth = 0usize;
    let mut max = 0usize;
    for c in src.chars() {
        match c {
            '(' | '[' | '{' => {
                depth += 1;
                max = max.max(depth);
            }
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    (max <= MAX_NESTING).then_some(src)
}

/// Minimal executor: milu evaluation never waits on I/O, so polling with a
/// no-op waker until ready is sufficient and avoids pulling in a runtime.
#[allow(dead_code)] // only used by the `eval` target
pub fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}
