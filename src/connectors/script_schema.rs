//! The `Connector` enum scripts build, and its translation to connector
//! configuration.
//!
//! `Connector::Derive({ base: "tpl", server: "x", .. })` overrides fields of
//! a configured connector. Which script field changes which part of the
//! configuration is an explicit table per connector type
//! ([`BaseConnectorKind::allowed_fields`]); a field outside the table is an
//! error, nothing relies on the connector config ignoring unknown keys.

use std::sync::{Arc, OnceLock};

use anyhow::{Result, anyhow, bail};
use milu::script::{EnumDef, RecordDef, RecordVal, Type, Value};
use serde_yaml_ng::{Mapping, Value as Yaml};

/// Name of the enum in scripts.
pub const ENUM_NAME: &str = "Connector";
/// Fields of `Derive` that name the base and label it; they never reach the
/// connector configuration.
pub const META_FIELDS: [&str; 2] = ["base", "tag"];

fn auth_def() -> Arc<RecordDef> {
    Arc::new(
        RecordDef::new("Auth")
            .with_field("username", Type::String)
            .with_field("password", Type::String),
    )
}

fn derive_def() -> Arc<RecordDef> {
    Arc::new(
        RecordDef::new("DeriveConfig")
            .with_literal_field("base")
            .with_optional_literal_field("tag")
            .with_optional_field("server", Type::String)
            .with_optional_field("port", Type::Integer)
            .with_optional_field("bind", Type::String)
            .with_optional_field("overrideBindAddress", Type::String)
            .with_optional_field("fwmark", Type::Integer)
            .with_optional_field("keepalive", Type::Boolean)
            .with_optional_field("auth", Type::Record(auth_def()))
            .with_optional_field("username", Type::String)
            .with_optional_field("password", Type::String)
            .with_optional_field("forceConnect", Type::Boolean)
            .with_optional_field("version", Type::Integer)
            .with_optional_field("fingerprint", Type::String),
    )
}

/// Name of the nested enum that selects the protocol of `Connector::Httpx`.
pub const HTTP_PROTOCOL_ENUM_NAME: &str = "HttpProtocol";

/// The `HttpProtocol` enum: `Http1({ keepAlive? })`,
/// `H2({ maxConcurrentStreams? })` and `H3({})` (only with the `h3` feature).
/// One definition per process.
pub fn http_protocol_enum() -> Arc<EnumDef> {
    static DEF: OnceLock<Arc<EnumDef>> = OnceLock::new();
    DEF.get_or_init(|| {
        let def = EnumDef::new(HTTP_PROTOCOL_ENUM_NAME)
            .with_variant(
                "Http1",
                record(
                    RecordDef::new("Http1Config").with_optional_field("keepAlive", Type::Boolean),
                ),
            )
            .with_variant(
                "H2",
                record(
                    RecordDef::new("H2Config")
                        .with_optional_field("maxConcurrentStreams", Type::Integer),
                ),
            );
        // Without the `h3` feature the variant does not exist, so a script
        // that names `HttpProtocol::H3` fails to compile when it is loaded.
        #[cfg(feature = "h3")]
        let def = def.with_variant("H3", record(RecordDef::new("H3Config")));
        Arc::new(def)
    })
    .clone()
}

fn record(def: RecordDef) -> Type {
    Type::Record(Arc::new(def))
}

fn direct_def() -> Arc<RecordDef> {
    Arc::new(
        RecordDef::new("DirectConfig")
            .with_optional_literal_field("tag")
            .with_optional_field("bind", Type::String)
            .with_optional_field("overrideBindAddress", Type::String)
            .with_optional_field("keepalive", Type::Boolean)
            .with_optional_field("fwmark", Type::Integer),
    )
}

fn socks_def() -> Arc<RecordDef> {
    Arc::new(
        RecordDef::new("SocksConfig")
            .with_optional_literal_field("tag")
            .with_optional_literal_field("tlsProfile")
            .with_field("server", Type::String)
            .with_field("port", Type::Integer)
            .with_optional_field("version", Type::Integer)
            .with_optional_field("auth", Type::Record(auth_def())),
    )
}

fn http_def() -> Arc<RecordDef> {
    Arc::new(
        RecordDef::new("HttpConfig")
            .with_optional_literal_field("tag")
            .with_optional_literal_field("tlsProfile")
            .with_field("server", Type::String)
            .with_field("port", Type::Integer)
            .with_optional_field("forceConnect", Type::Boolean)
            .with_optional_field("auth", Type::Record(auth_def())),
    )
}

fn httpx_def() -> Arc<RecordDef> {
    Arc::new(
        RecordDef::new("HttpxConfig")
            .with_optional_literal_field("tag")
            .with_optional_literal_field("tlsProfile")
            .with_field("server", Type::String)
            .with_field("port", Type::Integer)
            .with_optional_field("protocol", Type::Enum(http_protocol_enum()))
            .with_optional_field("enableForwardProxy", Type::Boolean)
            .with_optional_field("interceptWebsocketUpgrades", Type::Boolean)
            .with_optional_field("auth", Type::Record(auth_def()))
            .with_optional_field("connectTimeoutSecs", Type::Integer),
    )
}

fn quic_def() -> Arc<RecordDef> {
    Arc::new(
        RecordDef::new("QuicConfig")
            .with_optional_literal_field("tag")
            .with_literal_field("tlsProfile")
            .with_field("server", Type::String)
            .with_field("port", Type::Integer)
            .with_optional_field("bbr", Type::Boolean)
            .with_optional_field("inlineUdp", Type::Boolean),
    )
}

fn ssh_def() -> Arc<RecordDef> {
    Arc::new(
        RecordDef::new("SshConfig")
            .with_optional_literal_field("tag")
            .with_field("server", Type::String)
            .with_optional_field("port", Type::Integer)
            .with_field("username", Type::String)
            .with_field("password", Type::String)
            .with_optional_field("fingerprint", Type::String)
            .with_optional_field("inactivityTimeoutSecs", Type::Integer),
    )
}

/// The `Connector` enum. One definition per process, so program output types
/// can be compared with it.
///
/// All variants exist in every build. A variant whose connector type is not
/// compiled in (`Quic`, `Ssh`) is rejected with a clear error when a rule
/// that uses it is loaded (see [`BaseConnectorKind::require_feature`]).
pub fn connector_enum() -> Arc<EnumDef> {
    static DEF: OnceLock<Arc<EnumDef>> = OnceLock::new();
    DEF.get_or_init(|| {
        Arc::new(
            EnumDef::new(ENUM_NAME)
                .with_unit_variant("Deny")
                .with_literal_variant("Static", Type::String)
                .with_literal_variant("Derive", Type::Record(derive_def()))
                .with_literal_variant("Direct", Type::Record(direct_def()))
                .with_literal_variant("Socks", Type::Record(socks_def()))
                .with_literal_variant("Http", Type::Record(http_def()))
                .with_literal_variant("Httpx", Type::Record(httpx_def()))
                .with_literal_variant("Quic", Type::Record(quic_def()))
                .with_literal_variant("Ssh", Type::Record(ssh_def())),
        )
    })
    .clone()
}

/// Names of the variants that build or derive a connector (every variant but
/// `Deny` and `Static`).
pub const DYNAMIC_VARIANTS: [&str; 7] =
    ["Derive", "Direct", "Socks", "Http", "Httpx", "Quic", "Ssh"];

/// The connector types a script can derive from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseConnectorKind {
    Direct,
    Socks,
    Http,
    Httpx,
    Quic,
    Ssh,
}

impl BaseConnectorKind {
    /// `None` for a type that cannot be a base (see
    /// [`BaseConnectorKind::why_not_base`]).
    pub fn from_type_name(t: &str) -> Option<Self> {
        match t {
            "direct" => Some(Self::Direct),
            "socks" => Some(Self::Socks),
            "http" => Some(Self::Http),
            "httpx" => Some(Self::Httpx),
            "quic" => Some(Self::Quic),
            "ssh" => Some(Self::Ssh),
            _ => None,
        }
    }

    /// The connector type a `Connector::<variant>` constructor builds.
    /// `None` for `Deny`, `Static` and `Derive`.
    pub fn from_variant_name(variant: &str) -> Option<Self> {
        match variant {
            "Direct" => Some(Self::Direct),
            "Socks" => Some(Self::Socks),
            "Http" => Some(Self::Http),
            "Httpx" => Some(Self::Httpx),
            "Quic" => Some(Self::Quic),
            "Ssh" => Some(Self::Ssh),
            _ => None,
        }
    }

    /// The name of the `Connector` variant that builds this type.
    pub fn variant_name(self) -> &'static str {
        match self {
            Self::Direct => "Direct",
            Self::Socks => "Socks",
            Self::Http => "Http",
            Self::Httpx => "Httpx",
            Self::Quic => "Quic",
            Self::Ssh => "Ssh",
        }
    }

    /// Fails when this connector type is not part of the build.
    pub fn require_feature(self) -> Result<()> {
        match self {
            Self::Quic if cfg!(not(feature = "quic")) => {
                bail!("Connector::Quic needs a build with the 'quic' feature")
            }
            Self::Ssh if cfg!(not(feature = "ssh")) => {
                bail!("Connector::Ssh needs a build with the 'ssh' feature")
            }
            _ => Ok(()),
        }
    }

    /// Whether connectors of this type hold connection pools or endpoints
    /// worth keeping between requests (they go through the dynamic pool).
    pub fn is_pooled(self) -> bool {
        matches!(self, Self::Httpx | Self::Quic)
    }

    /// Why connector type `t` cannot be a `Derive` base.
    pub fn why_not_base(t: &str) -> String {
        match t {
            "loadbalance" => "Derive cannot use loadbalance connector as base".into(),
            t => format!("Derive cannot use a connector of type {t:?} as base"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Socks => "socks",
            Self::Http => "http",
            Self::Httpx => "httpx",
            Self::Quic => "quic",
            Self::Ssh => "ssh",
        }
    }

    /// The script fields (besides `base` and `tag`) that apply to this
    /// connector type.
    pub fn allowed_fields(self) -> &'static [&'static str] {
        match self {
            Self::Direct => &["bind", "overrideBindAddress", "fwmark", "keepalive"],
            Self::Socks => &["server", "port", "version", "auth"],
            Self::Http => &["server", "port", "forceConnect", "auth"],
            Self::Httpx => &["server", "port", "auth"],
            Self::Quic => &["server", "port"],
            Self::Ssh => &["server", "port", "username", "password", "fingerprint"],
        }
    }

    /// Checks that every key written in a `Derive` applies to this type.
    pub fn check_keys<'a>(self, keys: impl IntoIterator<Item = &'a str>) -> Result<()> {
        for k in keys {
            if !META_FIELDS.contains(&k) && !self.allowed_fields().contains(&k) {
                bail!(
                    "Derive field '{k}' does not apply to a {} base (allowed: {})",
                    self.as_str(),
                    self.allowed_fields().join(", ")
                );
            }
        }
        Ok(())
    }
}

/// Converts a script value to YAML: integers, booleans, strings, arrays,
/// tuples, records and options (`None` is null).
pub fn milu_value_to_yaml(v: &Value) -> Result<Yaml> {
    Ok(match v {
        Value::Integer(i) => Yaml::Number((*i).into()),
        Value::Boolean(b) => Yaml::Bool(*b),
        Value::String(s) => Yaml::String(s.to_string()),
        Value::Array(items) | Value::Tuple(items) => Yaml::Sequence(
            items
                .iter()
                .map(milu_value_to_yaml)
                .collect::<Result<Vec<_>>>()?,
        ),
        Value::Record(r) => {
            let mut m = Mapping::new();
            for (k, v) in r.fields() {
                m.insert(Yaml::String(k.to_string()), milu_value_to_yaml(v)?);
            }
            Yaml::Mapping(m)
        }
        Value::Variant(x) if x.is_option() => match x.payload() {
            Some(p) => milu_value_to_yaml(p)?,
            None => Yaml::Null,
        },
        other => bail!("cannot convert a {} to configuration", other.kind()),
    })
}

/// What a script returned.
pub enum ScriptConnector {
    Deny,
    Static(String),
    Derive {
        base: String,
        tag: Option<String>,
        fields: RecordVal,
    },
    /// `Connector::Direct/Socks/Http/Httpx/Quic/Ssh({ .. })`
    Build {
        kind: BaseConnectorKind,
        tag: Option<String>,
        tls_profile: Option<String>,
        fields: RecordVal,
    },
}

fn literal_field(fields: &RecordVal, key: &str) -> Result<Option<String>> {
    match fields.get(key) {
        // an optional field is an `Option`, a required one the bare value
        Some(t) => match t.as_option() {
            Ok(inner) => inner.map(|t| t.as_str().map(str::to_owned)).transpose(),
            Err(_) => t.as_str().map(|s| Some(s.to_owned())),
        },
        None => Ok(None),
    }
}

/// Reads the value of a `targetScript`.
pub fn parse_connector_value(v: &Value) -> Result<ScriptConnector> {
    let variant = v.as_variant()?;
    if variant.enum_name() != ENUM_NAME {
        bail!("script returned {}, not a Connector", variant.enum_name());
    }
    match variant.tag_name() {
        "Deny" => Ok(ScriptConnector::Deny),
        "Static" => {
            let name = variant
                .payload()
                .ok_or_else(|| anyhow!("Connector::Static without a name"))?
                .as_str()?;
            Ok(ScriptConnector::Static(name.to_owned()))
        }
        "Derive" => {
            let fields = variant
                .payload()
                .ok_or_else(|| anyhow!("Connector::Derive without fields"))?
                .as_record()?
                .clone();
            let base = fields
                .get("base")
                .ok_or_else(|| anyhow!("Connector::Derive without base"))?
                .as_str()?
                .to_owned();
            let tag = literal_field(&fields, "tag")?;
            Ok(ScriptConnector::Derive { base, tag, fields })
        }
        other if BaseConnectorKind::from_variant_name(other).is_some() => {
            let kind = BaseConnectorKind::from_variant_name(other)
                .ok_or_else(|| anyhow!("unsupported Connector variant: {other}"))?;
            kind.require_feature()?;
            let fields = variant
                .payload()
                .ok_or_else(|| anyhow!("Connector::{other} without fields"))?
                .as_record()?
                .clone();
            let tag = literal_field(&fields, "tag")?;
            let tls_profile = literal_field(&fields, "tlsProfile")?;
            Ok(ScriptConnector::Build {
                kind,
                tag,
                tls_profile,
                fields,
            })
        }
        other => bail!("unsupported Connector variant: {other}"),
    }
}

fn set(map: &mut Mapping, key: &str, value: Yaml) {
    map.insert(Yaml::String(key.to_owned()), value);
}

fn mapping_of(pairs: [(&str, Yaml); 2]) -> Yaml {
    let mut m = Mapping::new();
    for (k, v) in pairs {
        set(&mut m, k, v);
    }
    Yaml::Mapping(m)
}

/// Applies the fields written in a `Derive` to the configuration of its
/// base, and names the result `name`. Returns the configuration and a short
/// description of the upstream it reaches (without credentials).
pub fn merge_derive(
    base_yaml: &Yaml,
    type_name: &str,
    kind: BaseConnectorKind,
    fields: &RecordVal,
    name: &str,
) -> Result<(Yaml, String)> {
    let Yaml::Mapping(mut merged) = base_yaml.clone() else {
        bail!("base connector configuration is not a mapping");
    };
    merged.remove("template");
    // `type` may have been the name; the new name has to keep the type.
    set(&mut merged, "type", Yaml::String(type_name.to_owned()));
    set(&mut merged, "name", Yaml::String(name.to_owned()));

    for (key, value) in fields.fields() {
        if META_FIELDS.contains(&&**key) {
            continue;
        }
        let value = match value.as_option() {
            Ok(Some(inner)) => inner,
            Ok(None) => continue,
            Err(_) => value,
        };
        if !kind.allowed_fields().contains(&&**key) {
            bail!(
                "Derive field '{key}' does not apply to a {} base",
                kind.as_str()
            );
        }
        let yaml = milu_value_to_yaml(value)?;
        if &**key == "port" {
            check_port(&yaml)?;
        }
        match (kind, &**key) {
            (BaseConnectorKind::Ssh, "password") => set(
                &mut merged,
                "auth",
                mapping_of([("type", "password".into()), ("password", yaml)]),
            ),
            (BaseConnectorKind::Ssh, "fingerprint") => set(
                &mut merged,
                "serverKeyVerification",
                mapping_of([("type", "fingerprint".into()), ("fingerprint", yaml)]),
            ),
            (_, k) => set(&mut merged, k, yaml),
        }
    }

    if kind == BaseConnectorKind::Quic {
        // every dynamic endpoint takes its own port: a fixed one would clash
        set(&mut merged, "bind", QUIC_DYNAMIC_BIND.into());
    }

    let merged = Yaml::Mapping(merged);
    let detail = describe(&merged, kind);
    Ok((merged, detail))
}

/// A script-provided `port` must be a TCP/UDP port number (1-65535).
fn check_port(port: &Yaml) -> Result<()> {
    match port.as_i64() {
        Some(p) if (1..=65535).contains(&p) => Ok(()),
        Some(p) => bail!("port {p} out of range (1-65535)"),
        None => bail!("port {port:?} out of range (1-65535)"),
    }
}

/// The local address of dynamic QUIC endpoints.
pub const QUIC_DYNAMIC_BIND: &str = "[::]:0";

/// Reads a `HttpProtocol` value as the `protocol` of an httpx configuration.
fn protocol_to_yaml(v: &Value) -> Result<Yaml> {
    let variant = v.as_variant()?;
    if variant.enum_name() != HTTP_PROTOCOL_ENUM_NAME {
        bail!(
            "protocol must be an HttpProtocol, got {}",
            variant.enum_name()
        );
    }
    let mut m = Mapping::new();
    let payload = variant
        .payload()
        .map(Value::as_record)
        .transpose()?
        .cloned();
    let field = |name: &str| -> Result<Option<Yaml>> {
        let Some(p) = payload.as_ref().and_then(|p| p.get(name)) else {
            return Ok(None);
        };
        match p.as_option() {
            Ok(Some(inner)) => Ok(Some(milu_value_to_yaml(inner)?)),
            Ok(None) => Ok(None),
            Err(_) => Ok(Some(milu_value_to_yaml(p)?)),
        }
    };
    match variant.tag_name() {
        "Http1" => {
            set(&mut m, "type", "http/1.1".into());
            if let Some(k) = field("keepAlive")? {
                set(&mut m, "keep_alive", k);
            }
        }
        "H2" => {
            set(&mut m, "type", "h2".into());
            if let Some(n) = field("maxConcurrentStreams")? {
                set(&mut m, "max_concurrent_streams", n);
            }
        }
        "H3" => set(&mut m, "type", "h3".into()),
        other => bail!("unsupported HttpProtocol variant: {other}"),
    }
    Ok(Yaml::Mapping(m))
}

/// The configuration key a script field of `Connector::<kind>` has.
fn config_key(kind: BaseConnectorKind, field: &str) -> &str {
    match (kind, field) {
        (BaseConnectorKind::Httpx, "enableForwardProxy") => "enable_forward_proxy",
        (BaseConnectorKind::Httpx, "interceptWebsocketUpgrades") => "intercept_websocket_upgrades",
        (BaseConnectorKind::Httpx, "connectTimeoutSecs") => "connect_timeout_secs",
        (_, f) => f,
    }
}

/// Builds the connector configuration a direct constructor
/// (`Connector::Socks({..})` and the like) stands for, named `name`.
/// Returns it with a short description of the upstream (no credentials).
///
/// TLS credentials are not part of it: a `tlsProfile` is injected as an
/// already initialized client configuration.
pub fn build_config(
    kind: BaseConnectorKind,
    fields: &RecordVal,
    name: &str,
) -> Result<(Yaml, String)> {
    let mut m = Mapping::new();
    set(&mut m, "type", kind.as_str().into());
    set(&mut m, "name", name.into());

    for (key, value) in fields.fields() {
        if matches!(&**key, "tag" | "tlsProfile") {
            continue;
        }
        let value = match value.as_option() {
            Ok(Some(inner)) => inner,
            Ok(None) => continue,
            Err(_) => value,
        };
        let yaml = match (kind, &**key) {
            (BaseConnectorKind::Httpx, "protocol") => protocol_to_yaml(value)?,
            _ => milu_value_to_yaml(value)?,
        };
        if &**key == "port" {
            check_port(&yaml)?;
        }
        match (kind, &**key) {
            (BaseConnectorKind::Ssh, "password") => set(
                &mut m,
                "auth",
                mapping_of([("type", "password".into()), ("password", yaml)]),
            ),
            (BaseConnectorKind::Ssh, "fingerprint") => set(
                &mut m,
                "serverKeyVerification",
                mapping_of([("type", "fingerprint".into()), ("fingerprint", yaml)]),
            ),
            (kind, k) => set(&mut m, config_key(kind, k), yaml),
        }
    }

    match kind {
        BaseConnectorKind::Httpx if !m.contains_key("protocol") => {
            set(
                &mut m,
                "protocol",
                mapping_of([("type", "http/1.1".into()), ("keep_alive", true.into())]),
            );
        }
        BaseConnectorKind::Quic => {
            set(&mut m, "bind", QUIC_DYNAMIC_BIND.into());
            // replaced by the (initialized) configuration of the `tlsProfile`
            set(&mut m, "tls", Yaml::Mapping(Mapping::new()));
        }
        BaseConnectorKind::Ssh if !m.contains_key("port") => {
            set(&mut m, "port", 22.into());
        }
        _ => {}
    }

    let merged = Yaml::Mapping(m);
    let detail = describe(&merged, kind);
    Ok((merged, detail))
}

fn text(yaml: &Yaml, key: &str) -> String {
    match yaml.get(key) {
        Some(Yaml::String(s)) => s.clone(),
        Some(Yaml::Number(n)) => n.to_string(),
        Some(Yaml::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// `socks://host:port`, `ssh://user@host:port`, `direct(bind=1.2.3.4)`.
fn describe(merged: &Yaml, kind: BaseConnectorKind) -> String {
    match kind {
        BaseConnectorKind::Socks | BaseConnectorKind::Http => format!(
            "{}://{}:{}",
            kind.as_str(),
            text(merged, "server"),
            text(merged, "port")
        ),
        BaseConnectorKind::Httpx => {
            let protocol = match merged
                .get("protocol")
                .and_then(|p| p.get("type"))
                .and_then(Yaml::as_str)
            {
                Some("h2") => "h2",
                Some("h3") => "h3",
                _ => "h1",
            };
            format!(
                "httpx+{protocol}://{}:{}",
                text(merged, "server"),
                text(merged, "port")
            )
        }
        BaseConnectorKind::Quic => {
            format!("quic://{}:{}", text(merged, "server"), text(merged, "port"))
        }
        BaseConnectorKind::Ssh => {
            let port = match text(merged, "port") {
                p if p.is_empty() => "22".to_owned(),
                p => p,
            };
            format!(
                "ssh://{}@{}:{port}",
                text(merged, "username"),
                text(merged, "server")
            )
        }
        BaseConnectorKind::Direct => {
            let mut parts = Vec::new();
            for key in ["bind", "overrideBindAddress", "fwmark"] {
                let v = text(merged, key);
                if !v.is_empty() {
                    parts.push(format!("{key}={v}"));
                }
            }
            if parts.is_empty() {
                "direct".to_owned()
            } else {
                format!("direct({})", parts.join(","))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(fields: Vec<(&str, Value)>) -> RecordVal {
        RecordVal::new(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    fn some(v: impl Into<Value>) -> Value {
        Value::option_some(v.into())
    }

    #[test]
    fn values_convert_to_yaml() {
        let v = Value::record(vec![
            ("a".into(), 1.into()),
            ("b".into(), true.into()),
            ("c".into(), Value::array(vec!["x".into()])),
            ("d".into(), Value::option_none()),
            ("e".into(), some("y")),
        ]);
        let y = milu_value_to_yaml(&v).unwrap();
        assert_eq!(
            y,
            serde_yaml_ng::from_str::<Yaml>("a: 1\nb: true\nc: [x]\nd: null\ne: y\n").unwrap()
        );
        assert!(
            milu_value_to_yaml(&Value::variant_of(&connector_enum(), "Deny", None).unwrap())
                .is_err()
        );
    }

    #[test]
    fn socks_merge_maps_fields_and_names() {
        let base: Yaml = serde_yaml_ng::from_str(
            "name: tpl\ntype: socks\ntemplate: true\nserver: 127.0.0.1\nport: 1\n",
        )
        .unwrap();
        let fields = rec(vec![
            ("base", "tpl".into()),
            ("server", some("10.0.0.5")),
            ("port", some(1080)),
            ("version", Value::option_none()),
            (
                "auth",
                some(Value::record(vec![
                    ("username".into(), "u".into()),
                    ("password".into(), "p".into()),
                ])),
            ),
        ]);
        let (m, detail) =
            merge_derive(&base, "socks", BaseConnectorKind::Socks, &fields, "dyn#7").unwrap();
        assert_eq!(detail, "socks://10.0.0.5:1080");
        assert_eq!(m.get("name").unwrap().as_str(), Some("dyn#7"));
        assert!(m.get("template").is_none());
        assert_eq!(m.get("port").unwrap().as_i64(), Some(1080));
        assert_eq!(m["auth"]["username"].as_str(), Some("u"));
    }

    #[test]
    fn ssh_merge_uses_nested_paths_and_keeps_type() {
        let base: Yaml = serde_yaml_ng::from_str(
            "name: ssh\nserver: h\nport: 22\nusername: root\nauth:\n  type: privateKey\n  path: /k\n",
        )
        .unwrap();
        let fields = rec(vec![
            ("base", "ssh".into()),
            ("username", some("bob")),
            ("password", some("pw")),
            ("fingerprint", some("SHA256:abc")),
        ]);
        let (m, detail) =
            merge_derive(&base, "ssh", BaseConnectorKind::Ssh, &fields, "dyn#1").unwrap();
        assert_eq!(detail, "ssh://bob@h:22");
        assert_eq!(m["type"].as_str(), Some("ssh"));
        assert_eq!(m["auth"]["type"].as_str(), Some("password"));
        assert_eq!(m["auth"]["password"].as_str(), Some("pw"));
        assert_eq!(
            m["serverKeyVerification"]["type"].as_str(),
            Some("fingerprint")
        );
        assert!(m.get("fingerprint").is_none() && m.get("password").is_none());
    }

    #[test]
    fn direct_merge_and_description() {
        let base: Yaml = serde_yaml_ng::from_str("name: d\ntype: direct\n").unwrap();
        let fields = rec(vec![("base", "d".into()), ("bind", some("1.2.3.4"))]);
        let (m, detail) =
            merge_derive(&base, "direct", BaseConnectorKind::Direct, &fields, "dyn#2").unwrap();
        assert_eq!(detail, "direct(bind=1.2.3.4)");
        assert_eq!(m["bind"].as_str(), Some("1.2.3.4"));
        let (_, detail) = merge_derive(
            &base,
            "direct",
            BaseConnectorKind::Direct,
            &rec(vec![("base", "d".into())]),
            "dyn#3",
        )
        .unwrap();
        assert_eq!(detail, "direct");
    }

    #[test]
    fn fields_outside_the_table_are_errors() {
        let base: Yaml = serde_yaml_ng::from_str("name: d\ntype: direct\n").unwrap();
        let fields = rec(vec![("base", "d".into()), ("server", some("x"))]);
        let e = merge_derive(&base, "direct", BaseConnectorKind::Direct, &fields, "n").unwrap_err();
        assert!(e.to_string().contains("'server' does not apply"), "{e}");
        assert!(
            BaseConnectorKind::Socks
                .check_keys(["base", "tag", "port"])
                .is_ok()
        );
        let e = BaseConnectorKind::Socks
            .check_keys(["fingerprint"])
            .unwrap_err();
        assert!(e.to_string().contains("'fingerprint'"), "{e}");
    }

    #[test]
    fn base_kinds() {
        assert_eq!(
            BaseConnectorKind::from_type_name("ssh"),
            Some(BaseConnectorKind::Ssh)
        );
        assert_eq!(
            BaseConnectorKind::from_type_name("httpx"),
            Some(BaseConnectorKind::Httpx)
        );
        assert_eq!(
            BaseConnectorKind::from_type_name("quic"),
            Some(BaseConnectorKind::Quic)
        );
        assert_eq!(BaseConnectorKind::from_type_name("loadbalance"), None);
        assert!(BaseConnectorKind::why_not_base("loadbalance").contains("loadbalance"));
    }

    fn protocol(tag: &str, fields: Vec<(&str, Value)>) -> Value {
        let payload = Value::record(fields.into_iter().map(|(k, v)| (k.into(), v)).collect());
        Value::variant_of(&http_protocol_enum(), tag, Some(payload)).unwrap()
    }

    #[test]
    fn enums_have_every_variant() {
        let c = connector_enum();
        for v in [
            "Deny", "Static", "Derive", "Direct", "Socks", "Http", "Httpx", "Quic", "Ssh",
        ] {
            assert!(c.variant_index(v).is_some(), "{v}");
        }
        for v in DYNAMIC_VARIANTS {
            assert!(c.variant_index(v).is_some(), "{v}");
        }
        let p = http_protocol_enum();
        assert_eq!(p.name.as_ref(), HTTP_PROTOCOL_ENUM_NAME);
        for v in ["Http1", "H2"] {
            assert!(p.variant_index(v).is_some(), "{v}");
        }
        assert_eq!(p.variant_index("H3").is_some(), cfg!(feature = "h3"));
        // one definition per process
        assert!(Arc::ptr_eq(&connector_enum(), &connector_enum()));
    }

    #[test]
    fn variant_names_map_to_connector_kinds() {
        for v in ["Direct", "Socks", "Http", "Httpx", "Quic", "Ssh"] {
            let k = BaseConnectorKind::from_variant_name(v).unwrap();
            assert_eq!(k.variant_name(), v);
            assert_eq!(BaseConnectorKind::from_type_name(k.as_str()), Some(k));
        }
        for v in ["Deny", "Static", "Derive", "Nope"] {
            assert!(BaseConnectorKind::from_variant_name(v).is_none());
        }
        assert!(BaseConnectorKind::Httpx.is_pooled() && BaseConnectorKind::Quic.is_pooled());
        assert!(!BaseConnectorKind::Socks.is_pooled() && !BaseConnectorKind::Ssh.is_pooled());
        assert_eq!(
            BaseConnectorKind::Quic.require_feature().is_ok(),
            cfg!(feature = "quic")
        );
        assert_eq!(
            BaseConnectorKind::Ssh.require_feature().is_ok(),
            cfg!(feature = "ssh")
        );
        assert!(BaseConnectorKind::Httpx.require_feature().is_ok());
        if !cfg!(feature = "quic") {
            let e = BaseConnectorKind::Quic.require_feature().unwrap_err();
            assert!(e.to_string().contains("'quic' feature"), "{e}");
        }
    }

    #[test]
    fn http_protocols_become_httpx_configuration() {
        let y = protocol_to_yaml(&protocol("Http1", vec![("keepAlive", some(false))])).unwrap();
        assert_eq!(
            y,
            serde_yaml_ng::from_str::<Yaml>("type: http/1.1\nkeep_alive: false\n").unwrap()
        );
        let y = protocol_to_yaml(&protocol(
            "Http1",
            vec![("keepAlive", Value::option_none())],
        ))
        .unwrap();
        assert_eq!(
            y,
            serde_yaml_ng::from_str::<Yaml>("type: http/1.1\n").unwrap()
        );
        let y = protocol_to_yaml(&protocol("H2", vec![("maxConcurrentStreams", some(7))])).unwrap();
        assert_eq!(
            y,
            serde_yaml_ng::from_str::<Yaml>("type: h2\nmax_concurrent_streams: 7\n").unwrap()
        );
        #[cfg(feature = "h3")]
        {
            let y = protocol_to_yaml(&protocol("H3", vec![])).unwrap();
            assert_eq!(y, serde_yaml_ng::from_str::<Yaml>("type: h3\n").unwrap());
        }
        assert!(protocol_to_yaml(&Value::from("h2")).is_err());
    }

    #[test]
    fn out_of_range_ports_are_rejected() {
        for bad in [0i64, -1, 65536] {
            let e = build_config(
                BaseConnectorKind::Socks,
                &rec(vec![("server", "h".into()), ("port", bad.into())]),
                "dyn#1",
            )
            .unwrap_err();
            assert!(
                e.to_string()
                    .contains(&format!("port {bad} out of range (1-65535)")),
                "{e}"
            );
            let tpl: Yaml =
                serde_yaml_ng::from_str("name: t\ntype: socks\nserver: h\nport: 1\n").unwrap();
            let e = merge_derive(
                &tpl,
                "socks",
                BaseConnectorKind::Socks,
                &rec(vec![("port", some(bad))]),
                "dyn#2",
            )
            .unwrap_err();
            assert!(e.to_string().contains("out of range (1-65535)"), "{e}");
        }
        assert!(
            build_config(
                BaseConnectorKind::Socks,
                &rec(vec![("server", "h".into()), ("port", 65535.into())]),
                "dyn#1",
            )
            .is_ok()
        );
    }

    #[test]
    fn direct_build_configs() {
        let auth = Value::record(vec![
            ("username".into(), "u".into()),
            ("password".into(), "p".into()),
        ]);
        let (m, detail) = build_config(
            BaseConnectorKind::Socks,
            &rec(vec![
                ("server", "h".into()),
                ("port", 1080.into()),
                ("version", some(4)),
                ("auth", some(auth.clone())),
                ("tag", Value::option_none()),
                ("tlsProfile", some("corp")),
            ]),
            "dyn#1",
        )
        .unwrap();
        assert_eq!(detail, "socks://h:1080");
        assert_eq!(m["type"].as_str(), Some("socks"));
        assert_eq!(m["version"].as_i64(), Some(4));
        assert_eq!(m["auth"]["password"].as_str(), Some("p"));
        assert!(m.get("tag").is_none() && m.get("tlsProfile").is_none() && m.get("tls").is_none());

        let (m, detail) = build_config(
            BaseConnectorKind::Http,
            &rec(vec![
                ("server", "h".into()),
                ("port", 8080.into()),
                ("forceConnect", some(true)),
                ("auth", Value::option_none()),
            ]),
            "dyn#2",
        )
        .unwrap();
        assert_eq!(detail, "http://h:8080");
        assert_eq!(m["forceConnect"].as_bool(), Some(true));
        assert!(m.get("auth").is_none());

        let (m, detail) = build_config(
            BaseConnectorKind::Httpx,
            &rec(vec![
                ("server", "h".into()),
                ("port", 443.into()),
                (
                    "protocol",
                    some(protocol("H2", vec![("maxConcurrentStreams", some(3))])),
                ),
                ("enableForwardProxy", some(false)),
                ("interceptWebsocketUpgrades", some(true)),
                ("connectTimeoutSecs", some(4)),
                ("auth", some(auth)),
            ]),
            "dyn#3",
        )
        .unwrap();
        assert_eq!(detail, "httpx+h2://h:443");
        assert_eq!(m["protocol"]["max_concurrent_streams"].as_i64(), Some(3));
        assert_eq!(m["enable_forward_proxy"].as_bool(), Some(false));
        assert_eq!(m["intercept_websocket_upgrades"].as_bool(), Some(true));
        assert_eq!(m["connect_timeout_secs"].as_i64(), Some(4));
        // the config of httpx is read by serde: it parses
        assert!(crate::connectors::httpx::from_value(&m).is_ok());

        // no protocol: HTTP/1.1 with keep-alive, as the connector's own default
        let (m, detail) = build_config(
            BaseConnectorKind::Httpx,
            &rec(vec![("server", "h".into()), ("port", 80.into())]),
            "dyn#4",
        )
        .unwrap();
        assert_eq!(detail, "httpx+h1://h:80");
        assert_eq!(m["protocol"]["type"].as_str(), Some("http/1.1"));
        assert_eq!(m["protocol"]["keep_alive"].as_bool(), Some(true));

        let (m, detail) = build_config(
            BaseConnectorKind::Quic,
            &rec(vec![
                ("server", "q".into()),
                ("port", 443.into()),
                ("tlsProfile", "corp".into()),
                ("bbr", some(false)),
                ("inlineUdp", Value::option_none()),
            ]),
            "dyn#5",
        )
        .unwrap();
        assert_eq!(detail, "quic://q:443");
        assert_eq!(m["bind"].as_str(), Some(QUIC_DYNAMIC_BIND));
        assert_eq!(m["bbr"].as_bool(), Some(false));
        assert!(m.get("inlineUdp").is_none() && m.get("tlsProfile").is_none());
        assert!(m.get("tls").is_some(), "a placeholder the profile replaces");

        let (m, detail) = build_config(
            BaseConnectorKind::Ssh,
            &rec(vec![
                ("server", "s".into()),
                ("port", Value::option_none()),
                ("username", "bob".into()),
                ("password", "pw".into()),
                ("fingerprint", Value::option_none()),
            ]),
            "dyn#6",
        )
        .unwrap();
        assert_eq!(detail, "ssh://bob@s:22");
        assert_eq!(m["port"].as_i64(), Some(22));
        assert_eq!(m["auth"]["password"].as_str(), Some("pw"));
        assert!(
            m.get("serverKeyVerification").is_none(),
            "InsecureAcceptAny stays the default"
        );

        let (m, detail) = build_config(
            BaseConnectorKind::Direct,
            &rec(vec![
                ("bind", some("::1")),
                ("overrideBindAddress", some("10.0.0.1")),
                ("keepalive", some(false)),
                ("fwmark", some(9)),
            ]),
            "dyn#7",
        )
        .unwrap();
        assert_eq!(
            detail,
            "direct(bind=::1,overrideBindAddress=10.0.0.1,fwmark=9)"
        );
        assert_eq!(m["fwmark"].as_i64(), Some(9));
        assert_eq!(m["overrideBindAddress"].as_str(), Some("10.0.0.1"));
    }

    #[test]
    fn derive_from_httpx_and_quic_maps_server_port_and_auth() {
        let base: Yaml = serde_yaml_ng::from_str(
            "name: tpl\ntype: httpx\ntemplate: true\nserver: a\nport: 1\nprotocol:\n  type: h2\n",
        )
        .unwrap();
        let (m, detail) = merge_derive(
            &base,
            "httpx",
            BaseConnectorKind::Httpx,
            &rec(vec![
                ("base", "tpl".into()),
                ("server", some("edge")),
                ("port", some(8443)),
                (
                    "auth",
                    some(Value::record(vec![
                        ("username".into(), "u".into()),
                        ("password".into(), "p".into()),
                    ])),
                ),
            ]),
            "dyn#1",
        )
        .unwrap();
        assert_eq!(detail, "httpx+h2://edge:8443");
        assert_eq!(
            m["protocol"]["type"].as_str(),
            Some("h2"),
            "the protocol stays the base's"
        );
        assert_eq!(m["auth"]["username"].as_str(), Some("u"));
        assert!(
            BaseConnectorKind::Httpx
                .check_keys(["base", "server", "port", "auth", "tag"])
                .is_ok()
        );
        let e = BaseConnectorKind::Httpx.check_keys(["bind"]).unwrap_err();
        assert!(
            e.to_string()
                .contains("'bind' does not apply to a httpx base"),
            "{e}"
        );

        let base: Yaml = serde_yaml_ng::from_str(
            "name: q\ntype: quic\nserver: a\nport: 1\nbind: '0.0.0.0:7000'\ntls: {}\n",
        )
        .unwrap();
        let (m, detail) = merge_derive(
            &base,
            "quic",
            BaseConnectorKind::Quic,
            &rec(vec![("base", "q".into()), ("server", some("q.example"))]),
            "dyn#2",
        )
        .unwrap();
        assert_eq!(detail, "quic://q.example:1");
        assert_eq!(m["bind"].as_str(), Some("[::]:0"));
        let e = BaseConnectorKind::Quic.check_keys(["auth"]).unwrap_err();
        assert!(
            e.to_string()
                .contains("'auth' does not apply to a quic base"),
            "{e}"
        );
    }

    #[test]
    fn script_values_parse_into_build_requests() {
        let enum_def = connector_enum();
        let fields = Value::record(vec![
            ("server".into(), "h".into()),
            ("port".into(), 1.into()),
            ("tag".into(), some("t")),
            ("tlsProfile".into(), some("p")),
        ]);
        let v = Value::variant_of(&enum_def, "Socks", Some(fields)).unwrap();
        match parse_connector_value(&v).unwrap() {
            ScriptConnector::Build {
                kind,
                tag,
                tls_profile,
                ..
            } => {
                assert_eq!(kind, BaseConnectorKind::Socks);
                assert_eq!(tag.as_deref(), Some("t"));
                assert_eq!(tls_profile.as_deref(), Some("p"));
            }
            _ => panic!("not a build"),
        }
        // Quic's profile is a plain, required string
        if cfg!(feature = "quic") {
            let fields = Value::record(vec![
                ("server".into(), "h".into()),
                ("port".into(), 1.into()),
                ("tlsProfile".into(), "corp".into()),
            ]);
            let v = Value::variant_of(&enum_def, "Quic", Some(fields)).unwrap();
            match parse_connector_value(&v).unwrap() {
                ScriptConnector::Build {
                    kind,
                    tag,
                    tls_profile,
                    ..
                } => {
                    assert_eq!(kind, BaseConnectorKind::Quic);
                    assert!(tag.is_none());
                    assert_eq!(tls_profile.as_deref(), Some("corp"));
                }
                _ => panic!("not a build"),
            }
        } else {
            let fields = Value::record(vec![
                ("server".into(), "h".into()),
                ("port".into(), 1.into()),
                ("tlsProfile".into(), "corp".into()),
            ]);
            let v = Value::variant_of(&enum_def, "Quic", Some(fields)).unwrap();
            let e = parse_connector_value(&v).err().unwrap();
            assert!(e.to_string().contains("'quic' feature"), "{e}");
        }
    }
}
