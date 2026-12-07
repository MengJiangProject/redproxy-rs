use std::{collections::HashMap, sync::Arc};

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use serde_yaml_ng::Value;
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken;

use crate::{
    config::Timeouts,
    context::{ContextManager, ContextRef},
};

mod http;
pub mod http_forward_tests;
mod httpx;
mod reverse;
mod socks;

#[cfg(feature = "quic")]
mod quic;

#[cfg(feature = "ssh")]
pub mod ssh;

#[cfg(any(target_os = "android", target_os = "linux"))]
mod tproxy;

#[async_trait]
pub trait Listener: Send + Sync {
    async fn init(&mut self) -> Result<()> {
        Ok(())
    }
    async fn verify(&self) -> Result<()> {
        Ok(())
    }
    /// Bind and start accepting. Every task that accepts connections must stop when
    /// `shutdown` is cancelled, so the port is released and no new connection is taken.
    /// Connections already accepted are drained by the server, not by the listener.
    async fn listen(
        self: Arc<Self>,
        contexts: Arc<ContextManager>,
        timeouts: Timeouts,
        queue: Sender<ContextRef>,
        shutdown: CancellationToken,
    ) -> Result<()>;
    async fn shutdown(&self) -> Result<()> {
        Ok(())
    }
    fn name(&self) -> &str;
    /// Configured UDP bind address for QUIC/HTTP3 listeners, if any.
    #[cfg(feature = "quic")]
    fn quic_bind_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }
    /// Wait for the accept loop to stop and take back the live QUIC endpoint so a
    /// replacement listener on the same address can reconfigure it in-place without
    /// breaking established connections.
    #[cfg(feature = "quic")]
    async fn take_quic_endpoint(&self) -> Option<(std::net::SocketAddr, quinn::Endpoint)> {
        None
    }
    /// Supply an existing QUIC endpoint to reconfigure in-place on the next `listen()`.
    #[cfg(feature = "quic")]
    async fn set_reused_quic_endpoint(&self, _addr: std::net::SocketAddr, _ep: quinn::Endpoint) {}
}

pub fn from_config(cfg: &[Value]) -> Result<HashMap<String, Arc<dyn Listener>>> {
    let mut ret: HashMap<String, Arc<dyn Listener>> = Default::default();
    for val in cfg {
        let r = from_value(val)?;
        let old = ret.insert(r.name().to_owned(), r.into());
        if let Some(old) = old {
            bail!("duplicate listener name: {}", old.name());
        }
    }
    Ok(ret)
}

pub fn from_value(value: &Value) -> Result<Box<dyn Listener>> {
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing or non-string listener name"))?;
    let tname = match value.get("type") {
        Some(v) => v
            .as_str()
            .ok_or_else(|| anyhow!("listener type must be a string"))?,
        None => name,
    };
    match tname {
        "http" => http::from_value(value),
        "httpx" => httpx::from_value(value),
        "socks" => socks::from_value(value),
        "reverse" => reverse::from_value(value),

        #[cfg(feature = "quic")]
        "quic" => quic::from_value(value),

        #[cfg(feature = "ssh")]
        "ssh" => ssh::from_value(value),

        #[cfg(any(target_os = "android", target_os = "linux"))]
        "tproxy" => tproxy::from_value(value),

        name => bail!("unknown listener type: {:?}", name),
    }
}
