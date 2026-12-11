use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tracing::trace;

use crate::{
    common::{
        into_unspecified,
        socket_ops::{RealSocketOps, SocketOps},
        socks::{
            PasswordAuth, SOCKS_CMD_BIND, SOCKS_CMD_CONNECT, SOCKS_CMD_UDP_ASSOCIATE,
            SOCKS_REPLY_OK, SocksRequest, SocksResponse, frames::setup_udp_session,
        },
        tls::TlsClientConfig,
    },
    context::{ContextRef, ContextRefOps, ContextState, Feature, make_buffered_stream},
};

use super::ConnectorRef;

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SocksConnectorConfig {
    name: String,
    server: String,
    port: u16,
    #[serde(default = "default_socks_version")]
    version: u8,
    auth: Option<SocksAuthData>,
    tls: Option<TlsClientConfig>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SocksConnector<S = RealSocketOps>
where
    S: SocketOps,
{
    #[serde(flatten)]
    config: SocksConnectorConfig,
    #[serde(skip)]
    socket_ops: Arc<S>,
}

impl<S: SocketOps> Deref for SocksConnector<S> {
    type Target = SocksConnectorConfig;
    fn deref(&self) -> &Self::Target {
        &self.config
    }
}

impl<S: SocketOps> DerefMut for SocksConnector<S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.config
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SocksAuthData {
    username: String,
    password: String,
}

fn default_socks_version() -> u8 {
    5
}

// Production constructor (zero-cost)
impl SocksConnector<RealSocketOps> {
    pub fn new(config: SocksConnectorConfig) -> Self {
        Self {
            config,
            socket_ops: Arc::new(RealSocketOps),
        }
    }
}

// Generic constructor for testing
#[cfg(test)]
impl<S: SocketOps> SocksConnector<S> {
    pub fn with_socket_ops(config: SocksConnectorConfig, socket_ops: Arc<S>) -> Self {
        Self { config, socket_ops }
    }
}

pub fn from_value(value: &serde_yaml_ng::Value) -> Result<ConnectorRef> {
    let config: SocksConnectorConfig =
        serde_yaml_ng::from_value(value.clone()).context("parse socks connector config")?;
    let ret = SocksConnector::new(config);
    Ok(Box::new(ret))
}

#[async_trait]
impl<S: SocketOps + Send + Sync + 'static> super::Connector for SocksConnector<S> {
    fn derive_with(
        &self,
        merged_yaml: &serde_yaml_ng::Value,
        _shared: &super::SharedDynamicResources,
    ) -> Result<ConnectorRef> {
        let mut config: SocksConnectorConfig = serde_yaml_ng::from_value(merged_yaml.clone())
            .context("parse derived connector config")?;
        // Reuse the TLS client config the base has built, so nothing is
        // read from disk per request.
        if let (Some(tls), Some(base)) = (config.tls.as_mut(), self.config.tls.as_ref()) {
            tls.share_client_config_from(base);
        }
        Ok(Box::new(SocksConnector::new(config)))
    }

    fn set_tls_config(&mut self, tls: TlsClientConfig) -> Result<()> {
        self.tls = Some(tls);
        Ok(())
    }

    fn name(&self) -> &str {
        self.name.as_str()
    }

    fn features(&self) -> &[Feature] {
        if self.version == 5 {
            &[
                Feature::TcpForward,
                Feature::UdpForward,
                Feature::UdpBind,
                Feature::TcpBind,
            ]
        } else {
            // SOCKS4 supports CONNECT and BIND, but not UDP
            &[Feature::TcpForward, Feature::TcpBind]
        }
    }

    async fn init(&mut self) -> Result<()> {
        if let Some(Err(e)) = self.tls.as_mut().map(TlsClientConfig::init) {
            return Err(e);
        }
        if self.version != 4 && self.version != 5 {
            bail!("illegal socks version {}", self.version);
        }
        Ok(())
    }

    async fn connect(self: Arc<Self>, ctx: ContextRef) -> Result<()> {
        trace!(
            "{} connecting to server {}:{}",
            self.name, self.server, self.port
        );

        let addrs = self.socket_ops.resolve(&self.server).await?;
        let server_addr = addrs
            .first()
            .ok_or_else(|| anyhow::anyhow!("no address found for {}", self.server))?;
        let server_addr = std::net::SocketAddr::new(*server_addr, self.port);

        let (mut server_stream, local, remote) = self
            .socket_ops
            .tcp_connect(server_addr, None)
            .await
            .context("TCP connection failed")?;

        if let Some(tls_config) = &self.tls {
            server_stream = self
                .socket_ops
                .tls_handshake_client(server_stream, &self.server, tls_config)
                .await
                .context("TLS handshake failed")?;
        }

        self.socket_ops
            .set_keepalive(server_stream.as_ref(), true)
            .await?;
        let mut server = make_buffered_stream(server_stream);
        let feature = ctx.read().await.feature();
        let cmd = match feature {
            Feature::UdpBind | Feature::UdpForward => SOCKS_CMD_UDP_ASSOCIATE,
            Feature::TcpForward => SOCKS_CMD_CONNECT,
            Feature::TcpBind => SOCKS_CMD_BIND,
            //_ => bail!("unknown supported feature: {:?}", feature),
        };
        let auth = self
            .auth
            .to_owned()
            .map(|auth| (auth.username, auth.password));
        let req = SocksRequest {
            version: self.version,
            cmd,
            target: ctx.read().await.target(),
            auth,
        };
        req.write_to(&mut server, PasswordAuth::optional()).await?;
        let resp = SocksResponse::read_from(&mut server).await?;
        if resp.cmd != SOCKS_REPLY_OK {
            bail!("upstream server failure: {:?}", resp.cmd);
        }
        ctx.write()
            .await
            .set_server_stream(server)
            .set_local_addr(local)
            .set_server_addr(remote);
        if feature == Feature::UdpBind || feature == Feature::UdpForward {
            let mut udp_remote = resp
                .target
                .as_socket_addr()
                .ok_or_else(|| anyhow::anyhow!("bad bind address"))?;
            if udp_remote.ip().is_unspecified() {
                udp_remote = std::net::SocketAddr::new(remote.ip(), udp_remote.port());
            }
            let udp_local = into_unspecified(remote);
            let (_, frames) = setup_udp_session(udp_local, Some(udp_remote))
                .await
                .context("setup_udp_session")?;
            ctx.write().await.set_server_frames(frames);
        } else if feature == Feature::TcpBind {
            let mut bind_addr = resp
                .target
                .as_socket_addr()
                .ok_or_else(|| anyhow::anyhow!("bad bind address from SOCKS server"))?;
            if bind_addr.ip().is_unspecified() {
                bind_addr = std::net::SocketAddr::new(remote.ip(), bind_addr.port());
            }
            // Notify that BIND is ready - the server stream is already set for SOCKS protocol
            ctx.on_bind_listen(bind_addr).await;

            // Get the idle timeout from context
            let idle_timeout = ctx.read().await.idle_timeout();

            // Spawn a task to wait for second SOCKS response with timeout
            let ctx_clone = ctx.clone();
            let cancellation_token = ctx.read().await.cancellation_token().clone();

            let bind_task = tokio::spawn(async move {
                trace!(
                    "SOCKS BIND waiting for second response with timeout {:?}",
                    idle_timeout
                );

                // Take the server stream temporarily to read the second response
                let mut server_stream = ctx_clone
                    .write()
                    .await
                    .take_server_stream()
                    .ok_or_else(|| anyhow::anyhow!("server stream should be set"))?;

                // Read the second SOCKS BIND response with both timeout and cancellation support
                let resp2 = tokio::select! {
                    result = SocksResponse::read_from(&mut server_stream) => {
                        result.map_err(|e| anyhow::anyhow!("Failed to read second SOCKS BIND response: {}", e))?
                    }
                    _ = tokio::time::sleep(idle_timeout) => {
                        // Put the stream back before returning
                        ctx_clone.write().await.set_server_stream(server_stream);
                        trace!("SOCKS BIND operation timed out after {:?}", idle_timeout);
                        return Err(anyhow::anyhow!("SOCKS BIND timed out after {:?}", idle_timeout));
                    }
                    _ = cancellation_token.cancelled() => {
                        // Put the stream back before returning
                        ctx_clone.write().await.set_server_stream(server_stream);
                        trace!("SOCKS BIND operation cancelled during shutdown");
                        return Err(anyhow::anyhow!("SOCKS BIND cancelled"));
                    }
                };

                if resp2.cmd != SOCKS_REPLY_OK {
                    // Put the stream back on error
                    ctx_clone.write().await.set_server_stream(server_stream);
                    return Err(anyhow::anyhow!(
                        "SOCKS BIND second response failed: {:?}",
                        resp2.cmd
                    ));
                }

                // Extract peer address from second response
                let peer_addr = resp2.target.as_socket_addr().ok_or_else(|| {
                    anyhow::anyhow!("Invalid peer address in SOCKS BIND response")
                })?;

                trace!("SOCKS BIND accepted connection from {}", peer_addr);

                // Set the server stream back in context
                ctx_clone.write().await.set_server_stream(server_stream);

                // Trigger the bind_accept callback
                ctx_clone.on_bind_accept(peer_addr).await;

                trace!("SOCKS BIND operation completed successfully");
                Ok(())
            });

            // Set state to BindWaiting with the task handle
            ctx.write()
                .await
                .set_bind_task(bind_task)
                .set_state(ContextState::BindWaiting);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        common::socket_ops::{
            SocketOps,
            test_utils::{MockSocketOps, StreamScript},
        },
        connectors::Connector,
        context::{ContextManager, ContextState, Feature, TargetAddress},
    };
    use std::net::SocketAddr;
    use tokio_test::io::Mock;

    // SOCKS5 protocol stream builder for SocksConnector tests
    fn socks5_connect_stream(
        target_host: &str,
        target_port: u16,
        auth: Option<(&str, &str)>,
    ) -> Mock {
        let mut script = StreamScript::new();

        if let Some((username, password)) = auth {
            // SOCKS5 with username/password auth
            script = script
                .write(&[0x05, 0x02, 0x00, 0x02]) // Version 5, 2 methods, no-auth + username/password
                .read(&[0x05, 0x02]) // Version 5, username/password selected
                .write(&[0x01, username.len() as u8]) // Auth version, username length
                .write(username.as_bytes())
                .write(&[password.len() as u8])
                .write(password.as_bytes())
                .read(&[0x01, 0x00]); // Auth success
        } else {
            // SOCKS5 without auth
            script = script
                .write(&[0x05, 0x01, 0x00]) // Version 5, 1 method, no auth
                .read(&[0x05, 0x00]); // Version 5, no auth selected
        }

        // SOCKS5 CONNECT request and response
        script = script
            .write(&[0x05, 0x01, 0x00, 0x03, target_host.len() as u8]) // Version, CONNECT, reserved, domain name type, hostname length
            .write(target_host.as_bytes())
            .write(&[(target_port >> 8) as u8, (target_port & 0xFF) as u8]) // Port in network byte order
            .read(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50]); // Success response with dummy IP/port

        script.build()
    }

    // SOCKS4 protocol stream builder for SocksConnector tests
    fn socks4_connect_stream(target_ip: [u8; 4], target_port: u16) -> Mock {
        StreamScript::new()
            .write(&[0x04, 0x01]) // Version 4, CONNECT
            .write(&[(target_port >> 8) as u8, (target_port & 0xFF) as u8]) // Port
            .write(&target_ip) // IP address
            .write(&[0x00]) // Empty user ID
            .read(&[0x00, 0x5a, 0x00, 0x50, 127, 0, 0, 1]) // Success response (VN=0, CD=90 for success)
            .build()
    }

    // SOCKS5 BIND protocol stream builder for setup-only tests (first response only)
    fn socks5_bind_setup_stream(
        target_host: &str,
        target_port: u16,
        auth: Option<(&str, &str)>,
    ) -> Mock {
        let mut script = StreamScript::new();

        if let Some((username, password)) = auth {
            // SOCKS5 with username/password auth
            script = script
                .write(&[0x05, 0x02, 0x00, 0x02]) // Version 5, 2 methods, no-auth + username/password
                .read(&[0x05, 0x02]) // Version 5, username/password selected
                .write(&[0x01, username.len() as u8]) // Auth version, username length
                .write(username.as_bytes())
                .write(&[password.len() as u8])
                .write(password.as_bytes())
                .read(&[0x01, 0x00]); // Auth success
        } else {
            // SOCKS5 without auth
            script = script
                .write(&[0x05, 0x01, 0x00]) // Version 5, 1 method, no auth
                .read(&[0x05, 0x00]); // Version 5, no auth selected
        }

        // SOCKS5 BIND request and first response only
        script = script
            .write(&[0x05, 0x02, 0x00, 0x03, target_host.len() as u8]) // Version, BIND, reserved, domain name type, hostname length
            .write(target_host.as_bytes())
            .write(&[(target_port >> 8) as u8, (target_port & 0xFF) as u8]) // Port in network byte order
            .read(&[0x05, 0x00, 0x00, 0x01, 192, 168, 1, 100, 0x1F, 0x90]); // First response: bound address (192.168.1.100:8080)

        script.build()
    }

    // SOCKS5 BIND protocol stream builder for complete tests (both responses)
    fn socks5_bind_stream(target_host: &str, target_port: u16, auth: Option<(&str, &str)>) -> Mock {
        let mut script = StreamScript::new();

        if let Some((username, password)) = auth {
            // SOCKS5 with username/password auth
            script = script
                .write(&[0x05, 0x02, 0x00, 0x02]) // Version 5, 2 methods, no-auth + username/password
                .read(&[0x05, 0x02]) // Version 5, username/password selected
                .write(&[0x01, username.len() as u8]) // Auth version, username length
                .write(username.as_bytes())
                .write(&[password.len() as u8])
                .write(password.as_bytes())
                .read(&[0x01, 0x00]); // Auth success
        } else {
            // SOCKS5 without auth
            script = script
                .write(&[0x05, 0x01, 0x00]) // Version 5, 1 method, no auth
                .read(&[0x05, 0x00]); // Version 5, no auth selected
        }

        // SOCKS5 BIND request and responses
        script = script
            .write(&[0x05, 0x02, 0x00, 0x03, target_host.len() as u8]) // Version, BIND, reserved, domain name type, hostname length
            .write(target_host.as_bytes())
            .write(&[(target_port >> 8) as u8, (target_port & 0xFF) as u8]) // Port in network byte order
            .read(&[0x05, 0x00, 0x00, 0x01, 192, 168, 1, 100, 0x1F, 0x90]) // First response: bound address (192.168.1.100:8080)
            .read(&[0x05, 0x00, 0x00, 0x01, 192, 168, 1, 200, 0x27, 0x10]); // Second response: peer address (192.168.1.200:10000)

        script.build()
    }

    // SOCKS4 BIND protocol stream builder for setup-only tests (first response only)
    fn socks4_bind_setup_stream(target_ip: [u8; 4], target_port: u16) -> Mock {
        StreamScript::new()
            .write(&[0x04, 0x02]) // Version 4, BIND
            .write(&[(target_port >> 8) as u8, (target_port & 0xFF) as u8]) // Port
            .write(&target_ip) // IP address
            .write(&[0x00]) // Empty user ID
            .read(&[0x00, 0x5a, 0x1F, 0x90, 192, 168, 1, 100]) // First response: bound address
            .build()
    }

    fn create_test_connector<S: SocketOps>(
        server: String,
        port: u16,
        version: u8,
        auth: Option<SocksAuthData>,
        tls: Option<TlsClientConfig>,
        socket_ops: Arc<S>,
    ) -> SocksConnector<S> {
        SocksConnector::with_socket_ops(
            SocksConnectorConfig {
                name: "test_socks".to_string(),
                server,
                port,
                version,
                auth,
                tls,
            },
            socket_ops,
        )
    }

    async fn create_test_context(target: TargetAddress, feature: Feature) -> ContextRef {
        let manager = Arc::new(ContextManager::default());
        let source = "127.0.0.1:1234".parse::<SocketAddr>().unwrap();
        let ctx = manager.create_context("test".to_string(), source).await;

        ctx.write().await.set_target(target).set_feature(feature);
        ctx
    }

    #[tokio::test]
    async fn test_socks_connector_basic_interface() {
        let mock_ops = Arc::new(MockSocketOps::new_with_builder(|| {
            socks5_connect_stream("httpbin.org", 80, None)
        }));
        let connector =
            create_test_connector("192.0.2.10".to_string(), 1080, 5, None, None, mock_ops);

        // Test basic interface
        assert_eq!(connector.name(), "test_socks");
        assert_eq!(
            connector.features(),
            &[
                Feature::TcpForward,
                Feature::UdpForward,
                Feature::UdpBind,
                Feature::TcpBind
            ]
        );
        assert_eq!(connector.version, 5);

        // Test init
        let mut connector_copy = connector.clone();
        let result = connector_copy.init().await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_socks5_connector_connection_success() {
        let mock_ops = Arc::new(MockSocketOps::new_with_builder(|| {
            socks5_connect_stream("httpbin.org", 80, None)
        }));
        let connector = Arc::new(create_test_connector(
            "192.0.2.10".to_string(),
            1080,
            5,
            None,
            None,
            mock_ops,
        ));

        let target = TargetAddress::DomainPort("httpbin.org".to_string(), 80);
        let ctx = create_test_context(target, Feature::TcpForward).await;

        // This should succeed with mock socket ops
        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Verify context was updated correctly with mock addresses
        let context_read = ctx.read().await;
        assert_eq!(context_read.local_addr().to_string(), "127.0.0.1:12345");
        assert_eq!(context_read.server_addr().to_string(), "192.0.2.1:80");
    }

    #[tokio::test]
    async fn test_socks4_connector_connection_success() {
        let mock_ops = Arc::new(MockSocketOps::new_with_builder(|| {
            socks4_connect_stream([127, 0, 0, 1], 80)
        }));
        let connector = Arc::new(create_test_connector(
            "192.0.2.11".to_string(),
            1080,
            4,
            None,
            None,
            mock_ops,
        ));

        // SOCKS4 only supports IP addresses, not domain names
        let target = TargetAddress::SocketAddr("127.0.0.1:80".parse().unwrap());
        let ctx = create_test_context(target, Feature::TcpForward).await;

        // This should succeed with mock socket ops
        let result = connector.connect(ctx.clone()).await;
        if let Err(e) = &result {
            println!("SOCKS4 connection error: {:?}", e);
        }
        assert!(result.is_ok());

        // Verify context was updated correctly with mock addresses
        let context_read = ctx.read().await;
        assert_eq!(context_read.local_addr().to_string(), "127.0.0.1:12345");
        assert_eq!(context_read.server_addr().to_string(), "192.0.2.1:80");
    }

    #[tokio::test]
    async fn test_socks_connector_connection_failure() {
        let mock_ops = Arc::new(
            MockSocketOps::new_with_builder(|| socks5_connect_stream("example.com", 80, None))
                .with_tcp_error("Connection refused".to_string()),
        );
        let connector = Arc::new(create_test_connector(
            "192.0.2.12".to_string(),
            1080,
            5,
            None,
            None,
            mock_ops,
        ));

        let target = TargetAddress::DomainPort("example.com".to_string(), 80);
        let ctx = create_test_context(target, Feature::TcpForward).await;

        // This should fail with mock error
        let result = connector.connect(ctx).await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("TCP connection failed")
        );
    }

    #[tokio::test]
    async fn test_socks5_connector_with_auth() {
        let auth = SocksAuthData {
            username: "testuser".to_string(),
            password: "testpass".to_string(),
        };

        let mock_ops = Arc::new(MockSocketOps::new_with_builder(|| {
            socks5_connect_stream("httpbin.org", 80, Some(("testuser", "testpass")))
        }));
        let connector = Arc::new(create_test_connector(
            "192.0.2.13".to_string(),
            1080,
            5,
            Some(auth.clone()),
            None,
            mock_ops,
        ));

        // Test that auth configuration is preserved
        assert!(connector.auth.is_some());
        assert_eq!(connector.auth.as_ref().unwrap().username, "testuser");
        assert_eq!(connector.auth.as_ref().unwrap().password, "testpass");

        // Test connection with auth
        let target = TargetAddress::DomainPort("httpbin.org".to_string(), 80);
        let ctx = create_test_context(target, Feature::TcpForward).await;

        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_socks_connector_features() {
        let mock_ops = Arc::new(MockSocketOps::new_with_builder(|| {
            socks5_connect_stream("httpbin.org", 80, None)
        }));
        let connector =
            create_test_connector("192.0.2.14".to_string(), 1080, 5, None, None, mock_ops);

        // Test supported features
        let features = connector.features();
        assert!(features.contains(&Feature::TcpForward));
        assert!(features.contains(&Feature::UdpForward));
        assert!(features.contains(&Feature::UdpBind));
        assert!(features.contains(&Feature::TcpBind));
    }

    #[tokio::test]
    async fn test_default_socks_version() {
        assert_eq!(default_socks_version(), 5);
    }

    #[tokio::test]
    async fn test_socks5_bind_connection_success() {
        let mock_ops = Arc::new(MockSocketOps::new_with_builder(|| {
            socks5_bind_setup_stream("httpbin.org", 8080, None)
        }));
        let connector = Arc::new(create_test_connector(
            "192.0.2.15".to_string(),
            1080,
            5,
            None,
            None,
            mock_ops,
        ));

        let target = TargetAddress::DomainPort("httpbin.org".to_string(), 8080);
        let ctx = create_test_context(target, Feature::TcpBind).await;

        // This should succeed with mock socket ops
        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Verify context state was set to BindWaiting
        let context_read = ctx.read().await;
        assert_eq!(context_read.state(), ContextState::BindWaiting);

        // Verify context was updated correctly with mock addresses
        assert_eq!(context_read.local_addr().to_string(), "127.0.0.1:12345");
        assert_eq!(context_read.server_addr().to_string(), "192.0.2.1:80");
    }

    #[tokio::test]
    async fn test_socks4_bind_connection_success() {
        let mock_ops = Arc::new(MockSocketOps::new_with_builder(|| {
            socks4_bind_setup_stream([192, 168, 1, 100], 8080)
        }));
        let connector = Arc::new(create_test_connector(
            "192.0.2.16".to_string(),
            1080,
            4,
            None,
            None,
            mock_ops,
        ));

        // SOCKS4 supports IP addresses for BIND
        let target = TargetAddress::SocketAddr("192.168.1.100:8080".parse().unwrap());
        let ctx = create_test_context(target, Feature::TcpBind).await;

        // This should succeed with mock socket ops
        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Verify context state was set to BindWaiting
        let context_read = ctx.read().await;
        assert_eq!(context_read.state(), ContextState::BindWaiting);
    }

    #[tokio::test]
    async fn test_socks5_bind_with_auth() {
        let auth = SocksAuthData {
            username: "binduser".to_string(),
            password: "bindpass".to_string(),
        };

        let mock_ops = Arc::new(MockSocketOps::new_with_builder(|| {
            socks5_bind_setup_stream("httpbin.org", 8080, Some(("binduser", "bindpass")))
        }));
        let connector = Arc::new(create_test_connector(
            "192.0.2.17".to_string(),
            1080,
            5,
            Some(auth.clone()),
            None,
            mock_ops,
        ));

        // Test BIND with authentication
        let target = TargetAddress::DomainPort("httpbin.org".to_string(), 8080);
        let ctx = create_test_context(target, Feature::TcpBind).await;

        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Verify context state was set to BindWaiting
        let context_read = ctx.read().await;
        assert_eq!(context_read.state(), ContextState::BindWaiting);
    }

    #[tokio::test]
    async fn test_socks_connector_bind_wait() {
        let mock_ops = Arc::new(MockSocketOps::new_with_builder(|| {
            socks5_bind_stream("httpbin.org", 8080, None)
        }));
        let connector = Arc::new(create_test_connector(
            "192.0.2.18".to_string(),
            1080,
            5,
            None,
            None,
            mock_ops,
        ));

        let target = TargetAddress::DomainPort("httpbin.org".to_string(), 8080);
        let ctx = create_test_context(target, Feature::TcpBind).await;

        // Set up BIND operation
        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Wait for the spawned task to process both SOCKS responses
        // The spawned task will read the second response and signal completion
        let wait_result = ctx.wait_for_bind().await;
        assert!(wait_result.is_ok());

        // Give a moment for cleanup after the BIND completes
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[cfg(test)]
mod derive_tests {
    use super::*;
    use crate::connectors::SharedDynamicResources;

    fn yaml(s: &str) -> serde_yaml_ng::Value {
        serde_yaml_ng::from_str(s).unwrap()
    }

    fn downcast(c: &ConnectorRef) -> &SocksConnector {
        (c.as_ref() as &dyn std::any::Any)
            .downcast_ref::<SocksConnector>()
            .unwrap()
    }

    #[tokio::test]
    async fn derived_socks_reuses_the_built_tls_config() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut base: ConnectorRef = from_value(&yaml(
            "name: tpl\ntype: socks\nserver: 127.0.0.1\nport: 1\ntls:\n  insecure: true\n",
        ))
        .unwrap();
        base.validate_dry_run().await.unwrap();
        let base_tls = downcast(&base).tls.clone().unwrap();
        let shared = SharedDynamicResources::new();
        let merged = yaml(
            "name: dyn#1\ntype: socks\nserver: 10.0.0.5\nport: 1080\nauth:\n  username: u\n  password: p\ntls:\n  insecure: true\n",
        );
        let mut d = base.derive_with(&merged, &shared).unwrap();
        // shared before `init`, so `init` builds nothing
        let tls = downcast(&d).tls.as_ref().unwrap();
        assert!(tls.shares_client_config_with(&base_tls));
        d.init().await.unwrap();
        let derived = downcast(&d);
        assert!(
            derived
                .tls
                .as_ref()
                .unwrap()
                .shares_client_config_with(&base_tls)
        );
        assert_eq!(derived.server, "10.0.0.5");
        assert_eq!(derived.port, 1080);
        assert_eq!(derived.name, "dyn#1");

        // a different tls configuration is built on its own
        let changed = yaml(
            "name: dyn#2\ntype: socks\nserver: 10.0.0.5\nport: 1080\ntls:\n  insecure: false\n",
        );
        let mut c = base.derive_with(&changed, &shared).unwrap();
        assert!(
            !downcast(&c)
                .tls
                .as_ref()
                .unwrap()
                .shares_client_config_with(&base_tls)
        );
        c.init().await.unwrap();
        assert!(
            !downcast(&c)
                .tls
                .as_ref()
                .unwrap()
                .shares_client_config_with(&base_tls)
        );

        // no tls at all
        let plain: ConnectorRef =
            from_value(&yaml("name: p\ntype: socks\nserver: 127.0.0.1\nport: 1\n")).unwrap();
        let d = plain
            .derive_with(&yaml("name: d\ntype: socks\nserver: h\nport: 2\n"), &shared)
            .unwrap();
        assert!(downcast(&d).tls.is_none());
    }

    #[test]
    fn out_of_range_port_is_an_error() {
        let base: ConnectorRef =
            from_value(&yaml("name: p\ntype: socks\nserver: h\nport: 1\n")).unwrap();
        assert!(
            base.derive_with(
                &yaml("name: d\ntype: socks\nserver: h\nport: 70000\n"),
                &SharedDynamicResources::new()
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn a_profile_config_is_injected_and_survives_init() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut profile: TlsClientConfig = serde_yaml_ng::from_str("insecure: true\n").unwrap();
        profile.init().unwrap();
        let mut c: ConnectorRef =
            from_value(&yaml("name: d\ntype: socks\nserver: h\nport: 2\n")).unwrap();
        assert!(downcast(&c).tls.is_none());
        c.set_tls_config(profile.clone()).unwrap();
        c.init().await.unwrap();
        assert!(
            downcast(&c)
                .tls
                .as_ref()
                .unwrap()
                .shares_client_config_with(&profile)
        );
    }
}
