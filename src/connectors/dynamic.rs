//! Building connectors on request: shared read-only resources, the table of
//! connectors scripts can derive from, and the spec a `targetScript` yields.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context, Result, anyhow};
use chashmap_async::CHashMap;
use serde_yaml_ng::Value;

use super::{
    Connector,
    dynamic_pool::{CanonicalProtocol, CanonicalSpecKey, DynamicConnectorPool},
    script_schema::BaseConnectorKind,
};
use crate::common::{dns::DnsConfig, tls::TlsClientConfig};

static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_DYNAMIC_ID: AtomicU64 = AtomicU64::new(1);

/// A fresh, never reused id for a configured (static or template) connector
/// instance.
pub fn next_instance_id() -> u64 {
    NEXT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed)
}

/// The internal name of the next dynamically built connector: `dyn#<N>`.
pub fn next_dynamic_name() -> String {
    format!("dyn#{}", NEXT_DYNAMIC_ID.fetch_add(1, Ordering::Relaxed))
}

type UdpBindTable = Arc<CHashMap<String, SocketAddr>>;

/// Resources shared by all dynamic connectors: UDP port tables grouped by
/// the local `bind` address (so a TPROXY full-cone client keeps its port),
/// and the DNS resolvers, built once per `servers` setting.
#[derive(Default)]
pub struct SharedDynamicResources {
    udp_binds: StdMutex<HashMap<Option<IpAddr>, UdpBindTable>>,
    dns: StdMutex<HashMap<String, DnsConfig>>,
}

impl SharedDynamicResources {
    pub fn new() -> Self {
        Self::default()
    }

    /// An initialized DNS configuration for `servers` (`"system"` is the
    /// default). The resolver is built on the first call and shared by every
    /// clone, so a connector built per request builds none.
    pub fn dns_for(&self, servers: &str) -> Result<DnsConfig> {
        let mut table = self.dns.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(d) = table.get(servers) {
            return Ok(d.clone());
        }
        let mut dns = DnsConfig::default();
        dns.servers = servers.to_owned();
        dns.init()
            .with_context(|| format!("initialize DNS resolver for {servers:?}"))?;
        table.insert(servers.to_owned(), dns.clone());
        Ok(dns)
    }

    /// [`dns_for`](Self::dns_for) the system resolver.
    pub fn default_dns(&self) -> Result<DnsConfig> {
        self.dns_for("system")
    }

    /// The table for connectors that bind to `bind`.
    pub fn udp_binds_for(&self, bind: Option<IpAddr>) -> UdpBindTable {
        self.udp_binds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(bind)
            .or_default()
            .clone()
    }
}

/// A configured connector a script may derive from (or, when it is not a
/// template, reference by name).
#[derive(Clone)]
pub struct TemplateEntry {
    pub name: String,
    /// `template: true`: only `Derive` may use it.
    pub is_template: bool,
    pub connector: Arc<dyn Connector>,
    /// The configuration the connector was built from (without `template`).
    pub yaml: Value,
    /// The connector `type` (or its name when `type` is omitted).
    pub type_name: String,
    /// `None` when the type cannot be a `Derive` base.
    pub kind: Option<BaseConnectorKind>,
    /// Changes whenever the connector is rebuilt (not when it is reused by a
    /// reload).
    pub instance_id: u64,
}

impl std::fmt::Debug for TemplateEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TemplateEntry")
            .field("name", &self.name)
            .field("is_template", &self.is_template)
            .field("type_name", &self.type_name)
            .field("instance_id", &self.instance_id)
            .finish()
    }
}

pub type EntryTable = HashMap<String, Arc<TemplateEntry>>;

/// The name of the connector type a configuration has.
pub fn type_name_of(yaml: &Value) -> Option<String> {
    let name = yaml.get("name")?.as_str()?;
    Some(
        yaml.get("type")
            .and_then(Value::as_str)
            .unwrap_or(name)
            .to_owned(),
    )
}

/// Whether the configuration has `template: true`.
pub fn is_template(yaml: &Value) -> bool {
    yaml.get("template")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// The configuration without the `template` key.
pub fn strip_template(yaml: &Value) -> Value {
    let mut yaml = yaml.clone();
    if let Value::Mapping(m) = &mut yaml {
        m.remove("template");
    }
    yaml
}

/// Builds the entry table of a loaded connector set. `ids` gives the
/// instance ids to keep (reused connectors); the others get fresh ones.
pub fn build_entries(
    raw: &[Value],
    connectors: &super::ConnectorRegistry,
    ids: &HashMap<String, u64>,
) -> EntryTable {
    let mut out = HashMap::with_capacity(raw.len());
    for yaml in raw {
        let Some(name) = yaml.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(connector) = connectors.get(name) else {
            continue;
        };
        let type_name = type_name_of(yaml).unwrap_or_default();
        out.insert(
            name.to_owned(),
            Arc::new(TemplateEntry {
                name: name.to_owned(),
                is_template: is_template(yaml),
                connector: connector.clone(),
                yaml: strip_template(yaml),
                kind: BaseConnectorKind::from_type_name(&type_name),
                type_name,
                instance_id: ids.get(name).copied().unwrap_or_else(next_instance_id),
            }),
        );
    }
    out
}

/// A named client TLS configuration (`tlsProfiles`), validated when it is
/// loaded. Initialized configurations are cached per ALPN list, so nothing
/// is read from disk per request and a connector for one protocol never gets
/// the ALPN of another.
pub struct TlsProfileEntry {
    pub name: String,
    pub raw_config: TlsClientConfig,
    /// Changes whenever the profile is rebuilt (not when a reload reuses it).
    pub instance_id: u64,
    alpn_cache: StdMutex<HashMap<Vec<Vec<u8>>, TlsClientConfig>>,
}

impl std::fmt::Debug for TlsProfileEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsProfileEntry")
            .field("name", &self.name)
            .field("instance_id", &self.instance_id)
            .finish()
    }
}

impl TlsProfileEntry {
    /// Validates `config` (reads the certificates and keys) and keeps the
    /// result for connectors that offer no ALPN protocol.
    pub fn new(name: impl Into<String>, config: TlsClientConfig) -> Result<Self> {
        let entry = Self {
            name: name.into(),
            raw_config: config,
            instance_id: next_instance_id(),
            alpn_cache: StdMutex::default(),
        };
        entry
            .for_alpn(&[])
            .with_context(|| format!("tlsProfile {:?}", entry.name))?;
        Ok(entry)
    }

    /// The initialized configuration that offers `alpn`.
    pub fn for_alpn(&self, alpn: &[&[u8]]) -> Result<TlsClientConfig> {
        let key: Vec<Vec<u8>> = alpn.iter().map(|p| p.to_vec()).collect();
        let mut cache = self.alpn_cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = cache.get(&key) {
            return Ok(c.clone());
        }
        let config = if key.is_empty() {
            let mut config = self.raw_config.clone();
            config.init()?;
            config
        } else {
            // derived from the warmed no-ALPN configuration: reads no files
            let base = match cache.get(&Vec::new()) {
                Some(b) => b.clone(),
                None => {
                    let mut b = self.raw_config.clone();
                    b.init()?;
                    cache.insert(Vec::new(), b.clone());
                    b
                }
            };
            base.derive_with_alpn(key.clone())?
        };
        cache.insert(key, config.clone());
        Ok(config)
    }

    /// How many ALPN lists have a cached configuration.
    pub fn cached_alpn_lists(&self) -> usize {
        self.alpn_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

pub type TlsProfileTable = HashMap<String, Arc<TlsProfileEntry>>;

/// What one rule's script refers to, resolved when the rules are prepared
/// and never looked up again, so a reload cannot change it under a running
/// request.
#[derive(Default)]
pub struct RuleBindings {
    pub static_connectors: HashMap<String, Arc<dyn Connector>>,
    pub templates: HashMap<String, Arc<TemplateEntry>>,
    pub tls_profiles: HashMap<String, Arc<TlsProfileEntry>>,
}

/// A connector a script asked for: derived from a configured one, or built
/// from the fields it wrote.
#[derive(Debug, Clone)]
pub struct DynamicConnectorSpec {
    /// The connector type.
    pub kind: BaseConnectorKind,
    /// Name of the base in [`RuleBindings::templates`] (`Connector::Derive`).
    pub base: Option<String>,
    /// The configuration, with `name` set to the internal `dyn#<N>`.
    pub merged: Value,
    /// The `tlsProfile` to take the client TLS configuration from.
    pub tls_profile: Option<String>,
}

fn yaml_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn yaml_u64(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(Value::as_u64)
}

fn yaml_bool(v: &Value, key: &str) -> Option<bool> {
    v.get(key).and_then(Value::as_bool)
}

impl DynamicConnectorSpec {
    /// Whether the connector is kept in the [`DynamicConnectorPool`].
    pub fn is_pooled(&self) -> bool {
        self.kind.is_pooled()
    }

    /// The pool key, with every default spelled out. `None` for connectors
    /// that are built per request.
    pub fn pool_key(&self, bindings: &RuleBindings) -> Result<Option<CanonicalSpecKey>> {
        if !self.is_pooled() {
            return Ok(None);
        }
        let m = &self.merged;
        let base_instance_id = match &self.base {
            Some(b) => Some(
                bindings
                    .templates
                    .get(b)
                    .ok_or_else(|| anyhow!("base connector not bound: {b}"))?
                    .instance_id,
            ),
            None => None,
        };
        let tls_profile_instance_id = match &self.tls_profile {
            Some(p) => Some(
                bindings
                    .tls_profiles
                    .get(p)
                    .ok_or_else(|| anyhow!("tlsProfile not bound: {p}"))?
                    .instance_id,
            ),
            None => None,
        };
        let auth = m.get("auth").and_then(|a| {
            Some((
                yaml_str(a, "username")?.to_owned(),
                yaml_str(a, "password")?.to_owned(),
            ))
        });
        let httpx = self.kind == BaseConnectorKind::Httpx;
        let protocol = httpx.then(|| {
            let p = m.get("protocol");
            match p.and_then(|p| yaml_str(p, "type")) {
                Some("http/1.1") | None => CanonicalProtocol::Http1 {
                    keep_alive: p.and_then(|p| yaml_bool(p, "keep_alive")).unwrap_or(true),
                },
                Some("h2") => CanonicalProtocol::H2 {
                    max_concurrent_streams: p.and_then(|p| yaml_u64(p, "max_concurrent_streams")),
                },
                Some("h3") => CanonicalProtocol::H3,
                Some(other) => CanonicalProtocol::Other(other.to_owned()),
            }
        });
        Ok(Some(CanonicalSpecKey {
            kind: self.kind.as_str(),
            base_instance_id,
            base: self.base.clone(),
            tls_profile_instance_id,
            tls_profile: self.tls_profile.clone(),
            server: yaml_str(m, "server").unwrap_or_default().to_owned(),
            port: yaml_u64(m, "port").unwrap_or_default(),
            auth,
            protocol,
            enable_forward_proxy: httpx && yaml_bool(m, "enable_forward_proxy").unwrap_or(false),
            intercept_websocket_upgrades: httpx
                && yaml_bool(m, "intercept_websocket_upgrades").unwrap_or(false),
            connect_timeout_secs: httpx.then(|| yaml_u64(m, "connect_timeout_secs")).flatten(),
            bbr: self.kind == BaseConnectorKind::Quic && yaml_bool(m, "bbr").unwrap_or(true),
            inline_udp: self.kind == BaseConnectorKind::Quic
                && yaml_bool(m, "inlineUdp").unwrap_or(false),
        }))
    }

    /// The ALPN protocols the connector offers on TLS.
    fn alpn(&self) -> Vec<&'static [u8]> {
        if self.kind != BaseConnectorKind::Httpx {
            return Vec::new();
        }
        match self
            .merged
            .get("protocol")
            .and_then(|p| yaml_str(p, "type"))
        {
            Some("h2") => vec![b"h2".as_slice()],
            Some("h3") => vec![b"h3".as_slice()],
            _ => Vec::new(),
        }
    }

    /// Builds the connector (not initialized). Shared resources (DNS
    /// resolver, TLS client configuration, UDP port tables) are reused.
    pub fn build(
        &self,
        bindings: &RuleBindings,
        shared: &SharedDynamicResources,
    ) -> Result<super::ConnectorRef> {
        self.kind.require_feature()?;
        if let Some(base) = &self.base {
            let entry = bindings
                .templates
                .get(base)
                .ok_or_else(|| anyhow!("base connector not bound: {base}"))?;
            return entry
                .connector
                .derive_with(&self.merged, shared)
                .with_context(|| format!("derive from {base}"));
        }
        if self.kind == BaseConnectorKind::Direct {
            return super::direct::from_value_shared(&self.merged, shared);
        }
        let tls = match &self.tls_profile {
            Some(profile) => {
                let entry = bindings
                    .tls_profiles
                    .get(profile)
                    .ok_or_else(|| anyhow!("tlsProfile not bound: {profile}"))?;
                Some((
                    profile.as_str(),
                    entry
                        .for_alpn(&self.alpn())
                        .with_context(|| format!("tlsProfile {profile:?}"))?,
                ))
            }
            None => None,
        };
        if self.kind == BaseConnectorKind::Httpx {
            return super::httpx::from_value_with_tls(&self.merged, tls.map(|(_, t)| t))
                .with_context(|| format!("build {} connector", self.kind.as_str()));
        }
        let mut connector = super::from_value(&self.merged)
            .with_context(|| format!("build {} connector", self.kind.as_str()))?;
        if let Some((profile, tls)) = tls {
            connector
                .set_tls_config(tls)
                .with_context(|| format!("tlsProfile {profile:?}"))?;
        }
        Ok(connector)
    }

    /// Builds and initializes the connector.
    pub async fn instantiate(
        &self,
        bindings: &RuleBindings,
        shared: &SharedDynamicResources,
    ) -> Result<Arc<dyn Connector>> {
        let mut connector = self.build(bindings, shared)?;
        connector
            .init()
            .await
            .with_context(|| format!("initialize {} connector", self.kind.as_str()))?;
        connector.verify().await?;
        Ok(connector.into())
    }

    /// The connector for one request: built per request for the lightweight
    /// types, taken from (or built into) the pool for `Httpx` and `Quic`.
    pub async fn resolve(
        &self,
        bindings: &Arc<RuleBindings>,
        shared: &Arc<SharedDynamicResources>,
        pool: &DynamicConnectorPool,
    ) -> Result<Arc<dyn Connector>> {
        let Some(key) = self.pool_key(bindings)? else {
            return self.instantiate(bindings, shared).await;
        };
        let (spec, bindings, shared) = (self.clone(), bindings.clone(), shared.clone());
        pool.get_or_init(key, move || async move {
            spec.instantiate(&bindings, &shared).await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install_crypto() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    fn profile(yaml: &str) -> TlsClientConfig {
        serde_yaml_ng::from_str(yaml).unwrap()
    }

    fn ca_pem(dir: &std::path::Path) -> std::path::PathBuf {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let path = dir.join("ca.pem");
        std::fs::write(&path, cert.cert.pem()).unwrap();
        path
    }

    #[test]
    fn a_valid_profile_loads_and_gets_an_instance_id() {
        install_crypto();
        let a = TlsProfileEntry::new("a", profile("insecure: true\n")).unwrap();
        let b = TlsProfileEntry::new("b", profile("insecure: true\n")).unwrap();
        assert_eq!(a.name, "a");
        assert_ne!(a.instance_id, b.instance_id);
        assert_eq!(a.cached_alpn_lists(), 1, "validated with no ALPN");
    }

    #[test]
    fn bad_profiles_are_rejected_with_the_profile_name() {
        install_crypto();
        let e = TlsProfileEntry::new("corp", profile("ca: /nonexistent/ca.pem\n")).unwrap_err();
        assert!(format!("{e:#}").contains("corp"), "{e:#}");
        let dir = tempfile::tempdir().unwrap();
        let garbage = dir.path().join("bad.pem");
        std::fs::write(
            &garbage,
            "-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let e = TlsProfileEntry::new("garbled", profile(&format!("ca: {}\n", garbage.display())))
            .unwrap_err();
        assert!(format!("{e:#}").contains("garbled"), "{e:#}");
        // an unknown key is a typo, not a setting
        assert!(serde_yaml_ng::from_str::<TlsClientConfig>("caa: x\n").is_err());
    }

    #[test]
    fn configurations_are_cached_per_alpn_list() {
        install_crypto();
        let entry = TlsProfileEntry::new("p", profile("insecure: true\n")).unwrap();
        let none_a = entry.for_alpn(&[]).unwrap();
        let none_b = entry.for_alpn(&[]).unwrap();
        assert!(
            none_a.shares_client_config_with(&none_b),
            "same list: same Arc"
        );
        let h2_a = entry.for_alpn(&[b"h2"]).unwrap();
        let h2_b = entry.for_alpn(&[b"h2"]).unwrap();
        assert!(h2_a.shares_client_config_with(&h2_b));
        assert!(
            !h2_a.shares_client_config_with(&none_a),
            "no ALPN leaks across protocols"
        );
        assert_eq!(
            h2_a.client_config().unwrap().alpn_protocols,
            vec![b"h2".to_vec()]
        );
        assert!(none_a.client_config().unwrap().alpn_protocols.is_empty());
        let both = entry.for_alpn(&[b"h2", b"http/1.1"]).unwrap();
        assert_eq!(
            both.client_config().unwrap().alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert_eq!(entry.cached_alpn_lists(), 3);
        // the raw configuration is untouched
        assert!(entry.raw_config.client_config().is_err());
    }

    #[test]
    fn cached_configurations_do_not_read_the_certificates_again() {
        install_crypto();
        let dir = tempfile::tempdir().unwrap();
        let ca = ca_pem(dir.path());
        let entry = TlsProfileEntry::new("p", profile(&format!("ca: {}\n", ca.display()))).unwrap();
        let first = entry.for_alpn(&[]).unwrap();
        std::fs::remove_file(&ca).unwrap();
        let again = entry.for_alpn(&[]).expect("served from the cache");
        assert!(first.shares_client_config_with(&again));
        // a list not built yet is derived from the warmed configuration
        let h2 = entry.for_alpn(&[b"h2"]).expect("derived without the file");
        assert_eq!(
            h2.client_config().unwrap().alpn_protocols,
            vec![b"h2".to_vec()]
        );
    }

    #[test]
    fn a_first_alpn_request_does_not_read_the_disk() {
        install_crypto();
        let dir = tempfile::tempdir().unwrap();
        let ca = ca_pem(dir.path());
        let entry = TlsProfileEntry::new("p", profile(&format!("ca: {}\n", ca.display()))).unwrap();
        std::fs::remove_dir_all(dir.path()).unwrap();
        let h2 = entry.for_alpn(&[b"h2"]).expect("no disk access");
        assert_eq!(
            h2.client_config().unwrap().alpn_protocols,
            vec![b"h2".to_vec()]
        );
    }

    #[test]
    fn dns_configurations_are_cached_per_servers() {
        let shared = SharedDynamicResources::new();
        let a = shared.dns_for("system").unwrap();
        let b = shared.default_dns().unwrap();
        assert!(a.shares_resolver_with(&b));
        assert!(shared.dns_for("not a server list !").is_err());
    }
}
