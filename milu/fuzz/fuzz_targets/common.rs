//! Helpers shared by the milu fuzz targets.

use std::future::Future;
use std::pin::pin;
use std::str::from_utf8;
use std::task::{Context, Poll, Waker};

/// Inputs longer than this are ignored to keep iterations fast.
pub const MAX_LEN: usize = 512;

/// Returns the input as `&str` if it is worth fuzzing.
pub fn accept(data: &[u8]) -> Option<&str> {
    if data.len() > MAX_LEN {
        return None;
    }
    from_utf8(data).ok()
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
