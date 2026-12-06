//! Helpers shared by the milu fuzz targets.

use std::future::Future;
use std::pin::pin;
use std::str::from_utf8;
use std::task::{Context, Poll, Waker};

use anyhow::{Result, bail};
use async_trait::async_trait;
use milu::script::{Env, HostFunction, HostObject, ObjectType, Type, Value};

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

/// A redproxy-like environment: `request` with fields and address objects
/// that have a value, and a host function.
pub fn env() -> Env {
    let address = Type::object(
        ObjectType::new("address")
            .with_field("host", Type::String)
            .with_field("port", Type::Integer)
            .with_value(Type::String),
    );
    let request = ObjectType::new("request")
        .with_field("listener", Type::String)
        .with_field("source", address.clone())
        .with_field("target", address);
    Env::new()
        .with_global("request", Type::object(request))
        .with_function(
            "has_prefix",
            vec![Type::String, Type::String],
            Type::Boolean,
            HasPrefix,
        )
}

/// The global values for [`env`].
#[allow(dead_code)] // only used by the `eval` target
pub fn globals() -> [Value; 1] {
    [Value::object(Request)]
}

#[derive(Debug)]
struct Request;

#[async_trait]
impl HostObject for Request {
    async fn get(&self, name: &str) -> Result<Value> {
        Ok(match name {
            "listener" => "http".into(),
            "source" => Value::object(Addr("192.168.1.2", 51234)),
            "target" => Value::object(Addr("example.com", 443)),
            _ => bail!("no field {name}"),
        })
    }
}

#[derive(Debug)]
struct Addr(&'static str, u16);

#[async_trait]
impl HostObject for Addr {
    async fn get(&self, name: &str) -> Result<Value> {
        Ok(match name {
            "host" => self.0.into(),
            "port" => self.1.into(),
            _ => bail!("no field {name}"),
        })
    }

    async fn value(&self) -> Result<Value> {
        Ok(format!("{}:{}", self.0, self.1).into())
    }
}

struct HasPrefix;

#[async_trait]
impl HostFunction for HasPrefix {
    async fn call(&self, args: Vec<Value>) -> Result<Value> {
        Ok(args[0].as_str()?.starts_with(args[1].as_str()?).into())
    }
}
