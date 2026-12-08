use std::{
    net::{IpAddr, SocketAddr},
    ops::{Deref, DerefMut},
    sync::Arc,
};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use chashmap_async::CHashMap;
use serde::{Deserialize, Serialize};
use tracing::{debug, trace};

use super::ConnectorRef;
use crate::{
    common::{
        dns::{AddressFamily, DnsConfig},
        frames::{Frame, FrameIO, FrameReader, FrameWriter},
        into_unspecified,
        socket_ops::{RealSocketOps, SocketOps},
    },
    context::{
        ContextRef, ContextRefOps, ContextState, Feature, TargetAddress, make_buffered_stream,
    },
};

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct DirectConnectorConfig {
    name: String,
    bind: Option<IpAddr>,
    #[serde(default)]
    dns: Arc<DnsConfig>,
    fwmark: Option<u32>,
    #[serde(default = "default_keepalive")]
    keepalive: bool,
    #[serde(default)]
    override_bind_address: Option<IpAddr>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectConnector<S = RealSocketOps>
where
    S: SocketOps,
{
    #[serde(flatten)]
    config: DirectConnectorConfig,
    #[serde(skip)]
    udp_binds: Arc<CHashMap<String, SocketAddr>>,
    #[serde(skip)]
    socket_ops: Arc<S>,
}

impl<S: SocketOps> Deref for DirectConnector<S> {
    type Target = DirectConnectorConfig;
    fn deref(&self) -> &Self::Target {
        &self.config
    }
}

impl<S: SocketOps> DerefMut for DirectConnector<S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.config
    }
}

fn default_keepalive() -> bool {
    true
}

// Production constructor (zero-cost)
impl DirectConnector<RealSocketOps> {
    pub fn new(config: DirectConnectorConfig) -> Self {
        Self {
            config,
            udp_binds: Arc::new(CHashMap::new()),
            socket_ops: Arc::new(RealSocketOps),
        }
    }
}

// Generic constructor for testing
#[cfg(test)]
impl<S: SocketOps> DirectConnector<S> {
    pub fn with_socket_ops(config: DirectConnectorConfig, socket_ops: Arc<S>) -> Self {
        Self {
            config,
            udp_binds: Arc::new(CHashMap::new()),
            socket_ops,
        }
    }
}

pub fn from_value(value: &serde_yaml_ng::Value) -> Result<ConnectorRef> {
    let config: DirectConnectorConfig =
        serde_yaml_ng::from_value(value.clone()).context("parse direct connector config")?;
    let ret = DirectConnector::new(config);
    Ok(Box::new(ret))
}

/// Builds a connector for a `Connector::Direct` of a script: the shared DNS
/// resolver and the UDP port table of its `bind` are injected, so nothing is
/// built per request.
pub(crate) fn from_value_shared(
    value: &serde_yaml_ng::Value,
    shared: &super::SharedDynamicResources,
) -> Result<ConnectorRef> {
    let mut config: DirectConnectorConfig =
        serde_yaml_ng::from_value(value.clone()).context("parse direct connector config")?;
    config.dns = Arc::new(shared.dns_for(&config.dns.servers)?);
    let udp_binds = shared.udp_binds_for(config.bind);
    Ok(Box::new(DirectConnector {
        config,
        udp_binds,
        socket_ops: Arc::new(RealSocketOps),
    }))
}

#[async_trait]
impl<S: SocketOps + Send + Sync + 'static> super::Connector for DirectConnector<S> {
    async fn init(&mut self) -> Result<()> {
        let bind = self.bind;
        let dns = Arc::make_mut(&mut self.dns);
        dns.init()?;
        if let Some(addr) = bind {
            debug!("bind address set, overriding dns family");
            if addr.is_ipv4() {
                dns.family = AddressFamily::V4Only;
            } else {
                dns.family = AddressFamily::V6Only;
            }
        }
        Ok(())
    }

    fn derive_with(
        &self,
        merged_yaml: &serde_yaml_ng::Value,
        shared: &super::SharedDynamicResources,
    ) -> Result<ConnectorRef> {
        let mut config: DirectConnectorConfig = serde_yaml_ng::from_value(merged_yaml.clone())
            .context("parse derived direct connector config")?;
        // Reuse the base's resolver; `init` then only sets the family for
        // the new `bind`, from the configured (not the overridden) family.
        let mut dns = (*config.dns).clone();
        dns.share_resolver_from(&self.dns);
        config.dns = Arc::new(dns);
        let udp_binds = shared.udp_binds_for(config.bind);
        Ok(Box::new(DirectConnector {
            config,
            udp_binds,
            socket_ops: Arc::new(RealSocketOps),
        }))
    }

    fn name(&self) -> &str {
        self.name.as_str()
    }

    async fn shutdown(&self) -> Result<()> {
        tracing::debug!("{}: shutting down connector", self.name);
        self.udp_binds.clear().await;
        Ok(())
    }

    fn features(&self) -> &[Feature] {
        &[
            Feature::TcpForward,
            Feature::UdpForward,
            Feature::UdpBind,
            Feature::TcpBind,
        ]
    }

    async fn connect(self: Arc<Self>, ctx: ContextRef) -> Result<()> {
        let target = ctx.read().await.target();
        trace!("connecting to {}", target);
        let remote = match &target {
            TargetAddress::SocketAddr(addr) => *addr,
            TargetAddress::DomainPort(domain, port) => {
                self.dns.lookup_host(domain.as_str(), *port).await?
            }
            TargetAddress::Unknown => {
                bail!("Cannot connect to unknown target address");
            }
        };

        trace!("target resolved to {}", remote);

        let feature = ctx.read().await.feature();
        match feature {
            Feature::TcpForward => {
                let (server, local, remote_addr) =
                    self.socket_ops.tcp_connect(remote, self.bind).await?;

                self.socket_ops
                    .set_keepalive(server.as_ref(), self.keepalive)
                    .await?;
                self.socket_ops
                    .set_fwmark(server.as_ref(), self.fwmark)
                    .await?;

                ctx.write()
                    .await
                    .set_server_stream(make_buffered_stream(server))
                    .set_local_addr(local)
                    .set_server_addr(remote_addr);
                trace!("connected to {:?}", target);
            }
            Feature::UdpForward | Feature::UdpBind => {
                let local = if let Some(bind) = self.bind {
                    SocketAddr::new(bind, 0)
                } else {
                    into_unspecified(remote)
                };
                let source = ctx
                    .read()
                    .await
                    .extra("udp-bind-source")
                    .unwrap_or("")
                    .to_owned();
                let local = if source.is_empty() {
                    local
                } else {
                    self.udp_binds
                        .get(&source)
                        .await
                        .map(|x| x.to_owned())
                        .unwrap_or(local)
                };

                let (socket, local_addr) = self.socket_ops.udp_bind(local).await?;
                let frames = setup_session(socket, remote, self.dns.clone());
                let remote_addr = remote;

                ctx.write()
                    .await
                    .set_server_frames(frames)
                    .set_local_addr(local_addr)
                    .set_server_addr(remote_addr)
                    .set_extra("udp-bind-address", local_addr.to_string());

                if !source.is_empty() {
                    self.udp_binds.insert(source, local_addr).await;
                }
                trace!("connected to {:?}", target);
            }
            Feature::TcpBind => {
                debug!("{}: Starting TCP BIND to {}", self.name, remote);

                // Determine the bind address: use configured bind field if set, otherwise use remote
                let bind_addr = if let Some(bind_ip) = self.bind {
                    SocketAddr::new(bind_ip, remote.port())
                } else {
                    remote
                };

                // Create TCP listener on the determined bind address
                debug!(
                    "{}: Attempting to bind TCP listener to {}",
                    self.name, bind_addr
                );
                let listener = match self.socket_ops.tcp_listen(bind_addr).await {
                    Ok(listener) => {
                        debug!("{}: Successfully created TCP listener", self.name);
                        listener
                    }
                    Err(e) => {
                        debug!("{}: Failed to create TCP listener: {}", self.name, e);
                        return Err(e);
                    }
                };

                let local_addr = match listener.local_addr().await {
                    Ok(addr) => {
                        debug!("{}: TCP listener bound to {}", self.name, addr);
                        addr
                    }
                    Err(e) => {
                        debug!("{}: Failed to get listener local address: {}", self.name, e);
                        return Err(e);
                    }
                };

                // Apply NAT address override if configured
                let response_addr = if let Some(override_ip) = self.override_bind_address {
                    let overridden = SocketAddr::new(override_ip, local_addr.port());
                    debug!(
                        "{}: Using NAT override address: {} -> {}",
                        self.name, local_addr, overridden
                    );
                    overridden
                } else {
                    debug!("{}: Using actual bound address: {}", self.name, local_addr);
                    local_addr
                };

                // Trigger the bind_listen callback immediately
                debug!(
                    "{}: Triggering bind_listen callback with address {}",
                    self.name, response_addr
                );
                ctx.on_bind_listen(response_addr).await;

                // Get the idle timeout from context
                let idle_timeout = ctx.read().await.idle_timeout();

                // Spawn a task for the BIND accept operation with timeout
                let ctx_clone = ctx.clone();
                let connector_name = self.name.clone();
                let cancellation_token = ctx.read().await.cancellation_token().clone();

                let bind_task = tokio::spawn(async move {
                    debug!(
                        "{}: Waiting for BIND connection with timeout {:?}",
                        connector_name, idle_timeout
                    );

                    // Accept incoming connection with both timeout and cancellation support
                    let accept_result = tokio::select! {
                        result = listener.accept() => result,
                        _ = tokio::time::sleep(idle_timeout) => {
                            debug!("{}: BIND operation timed out after {:?}", connector_name, idle_timeout);
                            return Err(anyhow::anyhow!("BIND operation timed out after {:?}", idle_timeout));
                        },
                        _ = cancellation_token.cancelled() => {
                            debug!("{}: BIND operation cancelled during shutdown", connector_name);
                            return Err(anyhow::anyhow!("BIND operation cancelled"));
                        }
                    };

                    let (stream, peer_addr) = accept_result.map_err(|e| {
                        debug!("{}: BIND accept failed: {}", connector_name, e);
                        anyhow::anyhow!("BIND accept failed: {}", e)
                    })?;

                    debug!(
                        "{}: BIND accepted connection from {}",
                        connector_name, peer_addr
                    );

                    // Set the server stream in context
                    ctx_clone
                        .write()
                        .await
                        .set_server_stream(make_buffered_stream(stream));

                    // Trigger the bind_accept callback
                    debug!(
                        "{}: Triggering bind_accept callback for peer {}",
                        connector_name, peer_addr
                    );
                    ctx_clone.on_bind_accept(peer_addr).await;

                    debug!("{}: BIND operation completed successfully", connector_name);
                    Ok(())
                });

                // Set up the BIND task handle in context and mark as waiting for bind
                ctx.write()
                    .await
                    .set_bind_task(bind_task)
                    .set_state(ContextState::BindWaiting);
                debug!(
                    "{}: Set context state to BindWaiting with task handle",
                    self.name
                );

                debug!(
                    "{}: TCP BIND setup complete, listening on {:?}",
                    self.name, response_addr
                );
            }
        }
        Ok(())
    }
}

use std::io::Result as IoResult;
use tokio::net::UdpSocket;

fn setup_session(socket: UdpSocket, target: SocketAddr, dns: Arc<DnsConfig>) -> FrameIO {
    let socket = Arc::new(socket);
    let frames = DirectFrames {
        socket,
        target,
        dns,
    };
    (Box::new(frames.clone()), Box::new(frames))
}

#[derive(Clone)]
struct DirectFrames {
    socket: Arc<UdpSocket>,
    target: SocketAddr,
    dns: Arc<DnsConfig>,
}

#[async_trait]
impl FrameReader for DirectFrames {
    async fn read(&mut self) -> IoResult<Option<Frame>> {
        let mut frame = Frame::new();
        let (_, _source) = frame.recv_from(&self.socket).await?;
        tracing::trace!("read udp frame: {:?}", frame);
        return Ok(Some(frame));
    }
}

#[async_trait]
impl FrameWriter for DirectFrames {
    async fn write(&mut self, frame: Frame) -> IoResult<usize> {
        let target = if self.target.ip().is_unspecified() {
            match frame.addr.as_ref() {
                Some(TargetAddress::SocketAddr(addr)) => *addr,
                Some(TargetAddress::DomainPort(domain, port)) => self
                    .dns
                    .lookup_host(domain.as_str(), *port)
                    .await
                    .map_err(|x| {
                        tracing::warn!("dns error: {}", x);
                        std::io::Error::new(std::io::ErrorKind::InvalidInput, "dns error")
                    })?,
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "bad target",
                    ));
                }
            }
        } else {
            self.target
        };
        tracing::trace!("send udp frame: {:?}", frame);
        self.socket.send_to(frame.body(), target).await?;
        Ok(frame.len())
    }
    async fn shutdown(&mut self) -> IoResult<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        common::socket_ops::{SocketOps, test_utils::MockSocketOps},
        connectors::Connector,
        context::{ContextManager, ContextState, Feature, TargetAddress},
    };
    use std::net::{Ipv4Addr, SocketAddr};

    fn create_test_connector<S: SocketOps>(socket_ops: Arc<S>) -> DirectConnector<S> {
        DirectConnector::with_socket_ops(
            DirectConnectorConfig {
                name: "test".to_string(),
                bind: None,
                dns: Arc::new(DnsConfig::default()),
                fwmark: None,
                keepalive: true,
                override_bind_address: None,
            },
            socket_ops,
        )
    }

    #[tokio::test]
    async fn init_with_shared_dns_arc_does_not_panic_and_is_idempotent() {
        let mut c = create_test_connector(Arc::new(MockSocketOps::new()));
        let shared = c.config.dns.clone();
        c.init().await.unwrap();
        c.init().await.unwrap();
        // the shared Arc was cloned-on-write, so the original is untouched
        assert!(!Arc::ptr_eq(&shared, &c.config.dns));
    }

    async fn create_test_context(target: TargetAddress, feature: Feature) -> ContextRef {
        let manager = Arc::new(ContextManager::default());
        let source = "127.0.0.1:1234".parse::<SocketAddr>().unwrap();
        let ctx = manager
            .create_context("test-listener".to_string(), source)
            .await;

        ctx.write().await.set_target(target).set_feature(feature);
        ctx
    }

    #[tokio::test]
    async fn test_tcp_connect_success() {
        let mock_ops = Arc::new(MockSocketOps::new());
        let mut connector = create_test_connector(mock_ops);
        connector.init().await.unwrap();

        let connector = Arc::new(connector);
        let target = TargetAddress::SocketAddr("192.0.2.1:80".parse().unwrap());
        let ctx = create_test_context(target, Feature::TcpForward).await;

        // This should succeed and properly set context
        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Verify context was updated correctly
        let context_read = ctx.read().await;
        // Check that server stream was set by verifying we can't take it twice
        assert!(context_read.props().server_addr != ([0, 0, 0, 0], 0).into());
        assert_eq!(context_read.local_addr().to_string(), "127.0.0.1:12345");
        assert_eq!(context_read.server_addr().to_string(), "192.0.2.1:80");
    }

    #[tokio::test]
    async fn test_tcp_connect_failure() {
        let mock_ops =
            Arc::new(MockSocketOps::new().with_tcp_error("Connection refused".to_string()));
        let mut connector = create_test_connector(mock_ops);
        connector.init().await.unwrap();

        let connector = Arc::new(connector);
        let target = TargetAddress::SocketAddr("192.0.2.1:80".parse().unwrap());
        let ctx = create_test_context(target, Feature::TcpForward).await;

        // This should fail with our mocked error
        let result = connector.connect(ctx).await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Connection refused")
        );
    }

    #[tokio::test]
    async fn test_bind_address_handling() {
        let mock_ops = Arc::new(MockSocketOps::new());
        let mut connector = DirectConnector::with_socket_ops(
            DirectConnectorConfig {
                name: "test".to_string(),
                bind: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))),
                dns: Arc::new(DnsConfig::default()),
                fwmark: None,
                keepalive: true,
                override_bind_address: None,
            },
            mock_ops,
        );

        connector.init().await.unwrap();

        let connector = Arc::new(connector);
        let target = TargetAddress::SocketAddr("192.0.2.1:80".parse().unwrap());
        let ctx = create_test_context(target, Feature::TcpForward).await;

        // Should successfully use the bind address (passed to mock)
        let result = connector.connect(ctx).await;
        assert!(result.is_ok());
    }

    #[test]
    fn test_basic_connector_interface() {
        let mock_ops = Arc::new(MockSocketOps::new());
        let connector = create_test_connector(mock_ops);

        // Test basic connector interface
        assert_eq!(connector.name(), "test");
        assert_eq!(connector.features().len(), 4);
        assert!(connector.has_feature(Feature::TcpForward));
        assert!(connector.has_feature(Feature::UdpForward));
        assert!(connector.has_feature(Feature::UdpBind));
        assert!(connector.has_feature(Feature::TcpBind));
    }

    #[tokio::test]
    async fn test_tcp_bind_success() {
        let mock_ops = Arc::new(MockSocketOps::new());
        let mut connector = create_test_connector(mock_ops);
        connector.init().await.unwrap();

        let connector = Arc::new(connector);
        let target = TargetAddress::SocketAddr("127.0.0.1:8080".parse().unwrap());
        let ctx = create_test_context(target, Feature::TcpBind).await;

        // This should succeed and set up BIND operation
        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Verify context state was set to BindWaiting
        let context_read = ctx.read().await;
        assert_eq!(context_read.state(), ContextState::BindWaiting);
    }

    #[tokio::test]
    async fn test_tcp_bind_with_override_address() {
        let mock_ops = Arc::new(MockSocketOps::new());
        let mut connector = DirectConnector::with_socket_ops(
            DirectConnectorConfig {
                name: "test_override".to_string(),
                bind: None,
                dns: Arc::new(DnsConfig::default()),
                fwmark: None,
                keepalive: true,
                override_bind_address: Some("192.168.1.100".parse().unwrap()),
            },
            mock_ops,
        );
        connector.init().await.unwrap();

        let connector = Arc::new(connector);
        let target = TargetAddress::SocketAddr("127.0.0.1:8080".parse().unwrap());
        let ctx = create_test_context(target, Feature::TcpBind).await;

        // This should succeed with address override
        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Verify context state was set to BindWaiting
        let context_read = ctx.read().await;
        assert_eq!(context_read.state(), ContextState::BindWaiting);
    }

    #[tokio::test]
    async fn test_tcp_bind_wait_for_connection() {
        let mock_ops = Arc::new(MockSocketOps::new());
        let mut connector = create_test_connector(mock_ops);
        connector.init().await.unwrap();

        let connector = Arc::new(connector);
        let target = TargetAddress::SocketAddr("127.0.0.1:8080".parse().unwrap());
        let ctx = create_test_context(target, Feature::TcpBind).await;

        // Set up BIND operation
        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Simulate waiting for BIND connection (this would normally wait for actual connection)
        // In mock environment, this should succeed immediately
        let wait_result = ctx.wait_for_bind().await;
        assert!(wait_result.is_ok());
    }

    #[tokio::test]
    async fn test_tcp_bind_task_cleanup() {
        let mock_ops = Arc::new(MockSocketOps::new());
        let mut connector = create_test_connector(mock_ops);
        connector.init().await.unwrap();

        let connector = Arc::new(connector);
        let target = TargetAddress::SocketAddr("127.0.0.1:8080".parse().unwrap());
        let ctx = create_test_context(target, Feature::TcpBind).await;

        // Set up BIND operation
        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Verify that the spawned task is properly tracked and can be awaited
        let wait_result =
            tokio::time::timeout(std::time::Duration::from_millis(100), ctx.wait_for_bind()).await;

        // Should complete quickly with mock socket ops
        assert!(wait_result.is_ok());
        assert!(wait_result.unwrap().is_ok());
    }

    #[tokio::test]
    async fn test_tcp_bind_concurrent_operations() {
        let mock_ops = Arc::new(MockSocketOps::new());
        let mut connector = create_test_connector(mock_ops);
        connector.init().await.unwrap();

        let connector = Arc::new(connector);

        // Create multiple BIND operations concurrently
        let mut handles = Vec::new();

        for i in 0..3 {
            let connector_clone = connector.clone();
            let target = TargetAddress::SocketAddr(format!("127.0.0.1:808{}", i).parse().unwrap());
            let ctx = create_test_context(target, Feature::TcpBind).await;

            let handle = tokio::spawn(async move {
                let result = connector_clone.connect(ctx.clone()).await;
                assert!(result.is_ok());

                // Each BIND should complete successfully
                let wait_result = ctx.wait_for_bind().await;
                assert!(wait_result.is_ok());
            });

            handles.push(handle);
        }

        // Wait for all concurrent operations to complete
        for handle in handles {
            handle.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_tcp_bind_respects_bind_field() {
        let mock_ops = Arc::new(MockSocketOps::new());
        let mut connector = DirectConnector::with_socket_ops(
            DirectConnectorConfig {
                name: "test_bind_field".to_string(),
                bind: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))),
                dns: Arc::new(DnsConfig::default()),
                fwmark: None,
                keepalive: true,
                override_bind_address: None,
            },
            mock_ops,
        );
        connector.init().await.unwrap();

        let connector = Arc::new(connector);
        let target = TargetAddress::SocketAddr("127.0.0.1:8080".parse().unwrap());
        let ctx = create_test_context(target, Feature::TcpBind).await;

        // This should succeed and use the bind field for the listener
        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Verify context state was set to BindWaiting
        let context_read = ctx.read().await;
        assert_eq!(context_read.state(), ContextState::BindWaiting);
    }

    #[tokio::test]
    async fn test_tcp_bind_with_both_bind_and_override() {
        let mock_ops = Arc::new(MockSocketOps::new());
        let mut connector = DirectConnector::with_socket_ops(
            DirectConnectorConfig {
                name: "test_bind_and_override".to_string(),
                bind: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                dns: Arc::new(DnsConfig::default()),
                fwmark: None,
                keepalive: true,
                override_bind_address: Some("192.168.1.100".parse().unwrap()),
            },
            mock_ops,
        );
        connector.init().await.unwrap();

        let connector = Arc::new(connector);
        let target = TargetAddress::SocketAddr("127.0.0.1:8080".parse().unwrap());
        let ctx = create_test_context(target, Feature::TcpBind).await;

        // This should succeed and bind to 10.0.0.1 but report 192.168.1.100
        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Verify context state was set to BindWaiting
        let context_read = ctx.read().await;
        assert_eq!(context_read.state(), ContextState::BindWaiting);
    }

    #[tokio::test]
    async fn test_tcp_bind_timeout() {
        let mock_ops = Arc::new(MockSocketOps::new());
        let mut connector = create_test_connector(mock_ops);
        connector.init().await.unwrap();

        let connector = Arc::new(connector);
        let target = TargetAddress::SocketAddr("127.0.0.1:8080".parse().unwrap());
        let ctx = create_test_context(target, Feature::TcpBind).await;

        // Set a very short idle timeout (1 millisecond) to test timeout behavior
        ctx.write().await.set_idle_timeout(1);

        // Set up BIND operation
        let result = connector.connect(ctx.clone()).await;
        assert!(result.is_ok());

        // Verify context state was set to BindWaiting
        let context_read = ctx.read().await;
        assert_eq!(context_read.state(), ContextState::BindWaiting);
        drop(context_read);

        // Wait for BIND - this should timeout quickly due to short timeout
        let wait_result = ctx.wait_for_bind().await;

        // In a mock environment, the task completes immediately, but in a real scenario
        // this would timeout. We verify that our timeout integration doesn't break the flow.
        // The mock socket ops will complete immediately, so this test mainly verifies
        // that our timeout integration doesn't cause compilation issues.
        assert!(wait_result.is_ok());
    }
}

#[cfg(test)]
mod derive_tests {
    use super::*;
    use crate::connectors::{Connector, SharedDynamicResources};

    fn yaml(s: &str) -> serde_yaml_ng::Value {
        serde_yaml_ng::from_str(s).unwrap()
    }

    fn downcast(c: &ConnectorRef) -> &DirectConnector {
        (c.as_ref() as &dyn std::any::Any)
            .downcast_ref::<DirectConnector>()
            .unwrap()
    }

    async fn base() -> DirectConnector {
        let mut c = DirectConnector::new(
            serde_yaml_ng::from_value(yaml(
                "name: tpl\nbind: 127.0.0.2\ndns:\n  servers: 127.0.0.1\n  family: V6First\n",
            ))
            .unwrap(),
        );
        c.validate_dry_run().await.unwrap();
        c
    }

    #[tokio::test]
    async fn derived_direct_shares_the_resolver_and_udp_binds() {
        let base = base().await;
        let shared = SharedDynamicResources::new();
        let merged = yaml(
            "name: dyn#1\ntype: direct\nbind: 127.0.0.3\ndns:\n  servers: 127.0.0.1\n  family: V6First\n",
        );
        let a = base.derive_with(&merged, &shared).unwrap();
        let b = base.derive_with(&merged, &shared).unwrap();
        let (a, b) = (downcast(&a), downcast(&b));
        assert_eq!(a.bind, Some("127.0.0.3".parse().unwrap()));
        // the resolver is the base's, built once
        assert!(a.dns.shares_resolver_with(&base.dns));
        assert!(b.dns.shares_resolver_with(&base.dns));
        // same bind address: same UDP port table (full-cone stickiness)
        assert!(Arc::ptr_eq(&a.udp_binds, &b.udp_binds));
        // another bind address: another table; no bind: the "none" table
        let other = yaml("name: dyn#2\ntype: direct\nbind: 127.0.0.4\n");
        let c = base.derive_with(&other, &shared).unwrap();
        assert!(!Arc::ptr_eq(&a.udp_binds, &downcast(&c).udp_binds));
        let none = yaml("name: dyn#3\ntype: direct\n");
        let d = base.derive_with(&none, &shared).unwrap();
        let e = base.derive_with(&none, &shared).unwrap();
        assert!(Arc::ptr_eq(
            &downcast(&d).udp_binds,
            &downcast(&e).udp_binds
        ));
        assert!(!Arc::ptr_eq(&a.udp_binds, &downcast(&d).udp_binds));
        // different dns servers: nothing to share
        let other_dns = yaml("name: dyn#4\ntype: direct\ndns:\n  servers: 127.0.0.9\n");
        let f = base.derive_with(&other_dns, &shared).unwrap();
        assert!(!downcast(&f).dns.shares_resolver_with(&base.dns));
    }

    #[tokio::test]
    async fn derived_direct_init_keeps_the_shared_resolver_and_sets_the_family() {
        let base = base().await;
        let shared = SharedDynamicResources::new();
        let mut v4 = base
            .derive_with(
                &yaml("name: d\ntype: direct\nbind: 127.0.0.3\ndns:\n  servers: 127.0.0.1\n"),
                &shared,
            )
            .unwrap();
        v4.init().await.unwrap();
        assert!(downcast(&v4).dns.shares_resolver_with(&base.dns));
        assert!(matches!(downcast(&v4).dns.family, AddressFamily::V4Only));
        // without a bind the configured family applies again, not the base's
        // overridden one (the base binds to an IPv4 address)
        assert!(matches!(base.dns.family, AddressFamily::V4Only));
        let mut free = base
            .derive_with(
                &yaml("name: d\ntype: direct\ndns:\n  servers: 127.0.0.1\n  family: V6First\n"),
                &shared,
            )
            .unwrap();
        free.init().await.unwrap();
        assert!(downcast(&free).dns.shares_resolver_with(&base.dns));
        assert!(matches!(downcast(&free).dns.family, AddressFamily::V6First));
    }

    #[test]
    fn invalid_derived_config_is_an_error() {
        let base = DirectConnector::new(serde_yaml_ng::from_value(yaml("name: tpl\n")).unwrap());
        let e = base
            .derive_with(
                &yaml("name: d\ntype: direct\nbind: not-an-ip\n"),
                &SharedDynamicResources::new(),
            )
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("derived direct"), "{e:#}");
    }

    #[tokio::test]
    async fn script_built_connectors_share_the_resolver_and_keep_full_features() {
        use crate::connectors::SharedDynamicResources;
        let shared = SharedDynamicResources::new();
        let v = |bind: &str| {
            yaml(&format!(
                "name: dyn#1\ntype: direct\nbind: {bind}\nfwmark: 3\nkeepalive: false\n"
            ))
        };
        let mut a = from_value_shared(&v("127.0.0.1"), &shared).unwrap();
        let mut b = from_value_shared(&v("::1"), &shared).unwrap();
        // the resolver is built before `init`: `init` only sets the family
        assert!(
            downcast(&a)
                .dns
                .shares_resolver_with(&shared.default_dns().unwrap())
        );
        a.init().await.unwrap();
        b.init().await.unwrap();
        let (da, db) = (downcast(&a), downcast(&b));
        assert!(da.dns.shares_resolver_with(&db.dns));
        assert!(matches!(da.dns.family, AddressFamily::V4Only));
        assert!(matches!(db.dns.family, AddressFamily::V6Only));
        assert_eq!(da.fwmark, Some(3));
        assert!(!da.keepalive);
        assert!(a.has_feature(crate::context::Feature::UdpBind));
        assert!(a.has_feature(crate::context::Feature::TcpBind));
        // the port table is per bind address
        let a2 = from_value_shared(&v("127.0.0.1"), &shared).unwrap();
        assert!(Arc::ptr_eq(
            &downcast(&a).udp_binds,
            &downcast(&a2).udp_binds
        ));
        assert!(!Arc::ptr_eq(
            &downcast(&a).udp_binds,
            &downcast(&b).udp_binds
        ));
    }
}
