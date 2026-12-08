use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use chashmap_async::CHashMap;
use quinn::{Connection, Endpoint};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    ops::{Deref, DerefMut},
    sync::Arc,
};
use tokio::sync::Mutex;
use tracing::debug;

use super::ConnectorRef;
use crate::{
    common::{
        http_proxy::{HttpProxyContextExt, http_forward_proxy_connect},
        quic::{
            QuicFrameSessions, QuicStream, create_quic_client, create_quic_frames,
            quic_frames_thread,
        },
        tls::TlsClientConfig,
    },
    context::{ContextRef, Feature, make_buffered_stream},
};

type QuicConn = (Connection, QuicFrameSessions);

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct QuicConnectorConfig {
    name: String,
    server: String,
    port: u16,
    tls: TlsClientConfig,
    #[serde(default = "default_bind_addr")]
    bind: String,
    #[serde(default = "default_bbr")]
    bbr: bool,
    #[serde(default = "default_inline_udp")]
    inline_udp: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuicConnector {
    #[serde(flatten)]
    config: QuicConnectorConfig,
    #[serde(skip)]
    endpoint: Option<Endpoint>,
    #[serde(skip)]
    connection: Arc<Mutex<Option<QuicConn>>>,
}

impl Deref for QuicConnector {
    type Target = QuicConnectorConfig;
    fn deref(&self) -> &Self::Target {
        &self.config
    }
}

impl DerefMut for QuicConnector {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.config
    }
}

fn default_bind_addr() -> String {
    "[::]:0".to_owned()
}

fn default_bbr() -> bool {
    true
}

fn default_inline_udp() -> bool {
    false
}

pub fn from_value(value: &serde_yaml_ng::Value) -> Result<ConnectorRef> {
    let config: QuicConnectorConfig =
        serde_yaml_ng::from_value(value.clone()).context("parse quic connector config")?;
    let ret = QuicConnector {
        config,
        endpoint: None,
        connection: Arc::new(Mutex::new(None)),
    };
    Ok(Box::new(ret))
}

#[async_trait]
impl super::Connector for QuicConnector {
    fn name(&self) -> &str {
        self.name.as_str()
    }

    fn set_tls_config(&mut self, tls: TlsClientConfig) -> Result<()> {
        self.config.tls = tls;
        Ok(())
    }

    fn derive_with(
        &self,
        merged_yaml: &serde_yaml_ng::Value,
        _shared: &super::SharedDynamicResources,
    ) -> Result<ConnectorRef> {
        let mut config: QuicConnectorConfig = serde_yaml_ng::from_value(merged_yaml.clone())
            .context("parse derived quic connector config")?;
        // Every dynamic endpoint takes a port of its own: the base's fixed
        // port would be taken already.
        config.bind = super::script_schema::QUIC_DYNAMIC_BIND.to_owned();
        // Reuse the TLS client config the base has built.
        config.tls.share_client_config_from(&self.config.tls);
        Ok(Box::new(QuicConnector {
            config,
            endpoint: None,
            connection: Arc::new(Mutex::new(None)),
        }))
    }

    async fn shutdown(&self) -> Result<()> {
        tracing::debug!("{}: shutting down connector", self.name);
        self.clear_connection().await;
        Ok(())
    }

    fn features(&self) -> &[Feature] {
        &[Feature::TcpForward, Feature::UdpForward, Feature::UdpBind]
    }

    async fn init(&mut self) -> Result<()> {
        self.tls.init()?;
        let cfg = create_quic_client(&self.tls, self.bbr)?;
        let bind = self.bind.parse().context("parse bind")?;
        let mut endpoint = Endpoint::client(bind).context("bind")?;
        endpoint.set_default_client_config(cfg);
        self.endpoint = Some(endpoint);
        Ok(())
    }

    async fn validate_dry_run(&mut self) -> Result<()> {
        self.tls.init()?;
        let _ = create_quic_client(&self.tls, self.bbr)?;
        let _: SocketAddr = self.bind.parse().context("parse bind")?;
        Ok(())
    }

    async fn connect(self: Arc<Self>, ctx: ContextRef) -> Result<()> {
        let (conn, sessions) = self.get_connection().await?;
        let remote = conn.remote_address();
        let local = self
            .endpoint
            .as_ref()
            .unwrap()
            .local_addr()
            .context("local_addr")?;
        let ret = self
            .clone()
            .handshake(conn, sessions, ctx.clone(), remote, local)
            .await;
        match ret {
            Ok(()) => Ok(()),
            Err(e) => {
                if e.to_string().starts_with("quic:") {
                    self.clear_connection().await;
                }
                Err(e)
            }
        }
    }
}

impl QuicConnector {
    async fn handshake(
        self: Arc<Self>,
        conn: Connection,
        sessions: QuicFrameSessions,
        ctx: ContextRef,
        remote: SocketAddr,
        local: SocketAddr,
    ) -> Result<()> {
        let server: QuicStream = conn
            .open_bi()
            .await
            .context("quic: failed to open bi-stream")?
            .into();

        let server = make_buffered_stream(server);
        let channel = if self.inline_udp {
            "inline"
        } else {
            "quic-datagrams"
        };

        // Set proxy configuration in context
        {
            let mut ctx_write = ctx.write().await;
            ctx_write
                .set_local_addr(local)
                .set_server_addr(remote)
                .set_proxy_frame_channel(channel)
                .set_proxy_force_connect(false)
                .set_proxy_udp_protocol("custom"); // QUIC always uses custom protocol
        }

        let frames = |id| create_quic_frames(conn, id, sessions);
        //TODO: Implement authentication for QUIC connectors
        http_forward_proxy_connect(server, ctx, frames).await?;
        Ok(())
    }

    async fn get_connection(self: &Arc<Self>) -> Result<QuicConn> {
        let mut c = self.connection.lock().await;
        if c.is_none() {
            *c = Some(self.create_connection().await?);
        }
        Ok(c.clone().unwrap())
    }

    async fn clear_connection(&self) {
        let mut c = self.connection.lock().await;
        *c = None;
        debug!("{}: connection cleared", self.name);
    }

    async fn create_connection(self: &Arc<Self>) -> Result<QuicConn> {
        let remote = tokio::net::lookup_host((self.server.as_str(), self.port))
            .await
            .context("resolve")?
            .next()
            .ok_or_else(|| anyhow!("unable to resolve address: {}", self.server))?;

        // if it's a insecure connection, we don't care whar domain name it is.
        // this could fixes InvalidDnsName error when connecting with a bare IP
        let server = if self.tls.insecure {
            "example.com"
        } else {
            self.server.as_str()
        };
        let conn = self
            .endpoint
            .as_ref()
            .unwrap()
            .connect(remote, server)
            .context("quic connect")?
            .await
            .context("quic connect")?;
        debug!("{}: new connection to {:?}", self.name, remote);
        let sessions = Arc::new(CHashMap::new());
        tokio::spawn(quic_frames_thread(
            self.name.to_owned(),
            sessions.clone(),
            conn.clone(),
        ));
        Ok((conn, sessions))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectors::{SharedDynamicResources, from_value as connector_from_value};

    fn yaml(s: &str) -> serde_yaml_ng::Value {
        serde_yaml_ng::from_str(s).unwrap()
    }

    fn downcast(c: &ConnectorRef) -> &QuicConnector {
        (c.as_ref() as &dyn std::any::Any)
            .downcast_ref::<QuicConnector>()
            .unwrap()
    }

    #[tokio::test]
    async fn derived_quic_reuses_tls_and_takes_its_own_port() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut base = connector_from_value(&yaml(
            "name: tpl\ntype: quic\nserver: 127.0.0.1\nport: 1\nbind: '127.0.0.1:5555'\ntls:\n  insecure: true\n",
        ))
        .unwrap();
        base.validate_dry_run().await.unwrap();
        let base_tls = downcast(&base).config.tls.clone();
        let merged = yaml(
            "name: dyn#1\ntype: quic\nserver: q.example\nport: 4433\nbind: '127.0.0.1:5555'\ntls:\n  insecure: true\n",
        );
        let mut d = base
            .derive_with(&merged, &SharedDynamicResources::new())
            .unwrap();
        let derived = downcast(&d);
        assert_eq!(
            derived.config.bind, "[::]:0",
            "the base's fixed port is not inherited"
        );
        assert_eq!(
            (derived.config.server.as_str(), derived.config.port),
            ("q.example", 4433)
        );
        assert!(derived.config.tls.shares_client_config_with(&base_tls));
        // binds its own UDP port, next to the base's fixed one
        d.init().await.unwrap();
        d.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_profile_config_is_injected_and_survives_init() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut profile: TlsClientConfig = serde_yaml_ng::from_str("insecure: true\n").unwrap();
        profile.init().unwrap();
        let mut c = connector_from_value(&yaml(
            "name: d\ntype: quic\nserver: h\nport: 2\nbind: '[::]:0'\ntls: {}\n",
        ))
        .unwrap();
        c.set_tls_config(profile.clone()).unwrap();
        c.init().await.unwrap();
        assert!(downcast(&c).config.tls.shares_client_config_with(&profile));
        c.shutdown().await.unwrap();
    }
}
