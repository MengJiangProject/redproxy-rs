use crate::common::tls::TlsClientConfig;
use crate::context::{ContextRef, Feature};
use anyhow::{Result, bail};
use async_trait::async_trait;
use serde_yaml_ng::Value;
use std::{collections::HashMap, sync::Arc};

pub use dynamic::SharedDynamicResources;

mod direct;
pub mod dynamic;
pub mod dynamic_pool;
pub mod http;
pub mod httpx;
pub mod loadbalance;
#[cfg(feature = "quic")]
mod quic;
pub mod script_schema;
mod socks;
#[cfg(feature = "ssh")]
pub mod ssh;

#[async_trait]
pub trait Connector: Send + Sync + std::any::Any {
    async fn init(&mut self) -> Result<()> {
        Ok(())
    }
    /// Side-effect-free validation (avoids binding fixed local ports during dry-run checks).
    async fn validate_dry_run(&mut self) -> Result<()> {
        self.init().await
    }
    async fn verify(&self) -> Result<()> {
        Ok(())
    }
    async fn connect(self: Arc<Self>, ctx: ContextRef) -> Result<()>;
    /// `shutdown()` only releases idle resources and cached handles. It must not
    /// interrupt active sessions.
    async fn shutdown(&self) -> Result<()> {
        Ok(())
    }
    /// Replaces the client TLS configuration with an initialized one (from a
    /// `tlsProfile`), so `init` reads no certificate files. Fails for a
    /// connector that does not use TLS.
    fn set_tls_config(&mut self, tls: TlsClientConfig) -> Result<()> {
        let _ = tls;
        bail!("connector {} does not use TLS", self.name())
    }
    /// Builds a connector from this one's configuration with fields overridden
    /// (`merged_yaml` is the full configuration). Connectors that hold
    /// resources that are expensive to build (DNS resolver, TLS client
    /// config, UDP port tables) reuse them. The result still needs `init`.
    fn derive_with(
        &self,
        merged_yaml: &Value,
        shared_resources: &SharedDynamicResources,
    ) -> Result<ConnectorRef> {
        let _ = shared_resources;
        from_value(merged_yaml)
    }
    fn name(&self) -> &str;
    fn features(&self) -> &[Feature] {
        &[Feature::TcpForward]
    }
    fn has_feature(&self, feature: Feature) -> bool {
        self.features().contains(&feature)
    }
}

pub type ConnectorRef = Box<dyn Connector>;
pub type ConnectorRegistry = HashMap<String, Arc<dyn Connector>>;

pub fn from_config(cfg: &[Value]) -> Result<ConnectorRegistry> {
    let mut ret: HashMap<String, Arc<dyn Connector>> = Default::default();
    for val in cfg {
        let r = from_value(val)?;
        let old = ret.insert(r.name().to_owned(), r.into());
        if let Some(old) = old {
            bail!("duplicate connector name: {}", old.name());
        }
    }
    Ok(ret)
}

pub fn from_value(value: &Value) -> Result<ConnectorRef> {
    if let Some(t) = value.get("template") {
        if !t.is_bool() {
            bail!("connector `template` must be a boolean");
        }
        return from_value(&dynamic::strip_template(value));
    }
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("missing or non-string connector name"))?;
    if name == "deny" {
        bail!("connector name \"deny\" is reserved")
    }
    let tname = match value.get("type") {
        Some(v) => v
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("connector type must be a string"))?,
        None => name,
    };
    match tname {
        "direct" => direct::from_value(value),
        "http" => http::from_value(value),
        "httpx" => httpx::from_value(value),
        "socks" => socks::from_value(value),
        "loadbalance" => loadbalance::from_value(value),
        #[cfg(feature = "quic")]
        "quic" => quic::from_value(value),
        #[cfg(feature = "ssh")]
        "ssh" => ssh::from_value(value),

        name => bail!("unknown connector type: {:?}", name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install_crypto() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    fn make(yaml: &str) -> ConnectorRef {
        from_value(&serde_yaml_ng::from_str(yaml).unwrap()).unwrap()
    }

    const CASES: &[&str] = &[
        "name: d\ntype: direct\n",
        "name: s\ntype: socks\nserver: 127.0.0.1\nport: 1080\n",
        "name: h1\ntype: httpx\nserver: 127.0.0.1\nport: 1\nprotocol:\n  type: http/1.1\ntls:\n  insecure: true\n",
        "name: h2\ntype: httpx\nserver: 127.0.0.1\nport: 1\nprotocol:\n  type: h2\ntls:\n  insecure: true\n",
    ];

    #[tokio::test]
    async fn dry_run_and_init_are_idempotent() {
        install_crypto();
        for yaml in CASES {
            let mut c = make(yaml);
            c.validate_dry_run().await.unwrap();
            c.validate_dry_run().await.unwrap();
            c.init().await.unwrap();
            c.init().await.unwrap();
            c.verify().await.unwrap();
        }
    }

    #[tokio::test]
    async fn shutdown_is_safe_before_and_after_init_and_repeatable() {
        install_crypto();
        for yaml in CASES {
            let mut c = make(yaml);
            c.shutdown().await.unwrap();
            c.init().await.unwrap();
            c.shutdown().await.unwrap();
            c.shutdown().await.unwrap();
        }
    }

    #[test]
    fn httpx_rejects_invalid_config() {
        let bad = "name: h3\ntype: httpx\nserver: 127.0.0.1\nport: 1\nprotocol:\n  type: h3\n";
        assert!(from_value(&serde_yaml_ng::from_str(bad).unwrap()).is_err());
    }
}
