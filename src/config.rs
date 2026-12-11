use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, path::Path};

use crate::common::tls::TlsClientConfig;

use crate::access_log::AccessLog;
use serde_yaml_ng::Sequence;

#[cfg(feature = "metrics")]
use crate::metrics::MetricsServer;

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    #[serde(default)]
    pub listeners: Sequence,
    #[serde(default)]
    pub connectors: Sequence,
    #[serde(default)]
    pub rules: Sequence,
    #[cfg(feature = "metrics")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<MetricsServer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_log: Option<AccessLog>,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub io_params: IoParams,
    #[serde(default, skip_serializing_if = "DynamicConnectorsConfig::is_default")]
    pub dynamic_connectors: DynamicConnectorsConfig,
    /// Named client TLS configurations scripts can use (`tlsProfile`).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub tls_profiles: HashMap<String, TlsClientConfig>,
}

/// Settings of scripted (dynamic) connectors.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DynamicConnectorsConfig {
    /// When false, rules may only use `Connector::Deny` and `Connector::Static`.
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_init_timeout_secs")]
    pub init_timeout_secs: u64,
}

const fn default_true() -> bool {
    true
}

const fn default_max_entries() -> usize {
    256
}

const fn default_idle_timeout_secs() -> u64 {
    300
}

const fn default_init_timeout_secs() -> u64 {
    10
}

impl DynamicConnectorsConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl Default for DynamicConnectorsConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            max_entries: default_max_entries(),
            idle_timeout_secs: default_idle_timeout_secs(),
            init_timeout_secs: default_init_timeout_secs(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IoParams {
    pub buffer_size: usize,
    pub use_splice: bool,
}

impl Default for IoParams {
    fn default() -> Self {
        Self {
            buffer_size: 65536,
            use_splice: true,
        }
    }
}

impl Config {
    pub async fn load(path: &str) -> Result<Self> {
        let s = tokio::fs::read(path).await.with_context(|| "read file")?;
        let s = String::from_utf8(s).with_context(|| "parse utf8")?;
        Self::from_yaml_str(&s)
    }

    pub fn from_yaml_str(s: &str) -> Result<Self> {
        serde_yaml_ng::from_str(s).with_context(|| "parse yaml")
    }

    pub fn to_yaml_string(&self) -> Result<String> {
        serde_yaml_ng::to_string(self).with_context(|| "serialize yaml")
    }

    pub async fn save(&self, path: &Path) -> Result<()> {
        let yaml = self.to_yaml_string()?;
        #[cfg(unix)]
        let target_mode = {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::metadata(path)
                .await
                .map(|m| m.permissions().mode() & 0o7777)
                .unwrap_or(0o600)
        };

        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.yaml");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = dir.join(format!(".{file_name}.tmp.{}.{nanos}", std::process::id()));

        write_config_file(&tmp, &yaml, {
            #[cfg(unix)]
            {
                target_mode
            }
            #[cfg(not(unix))]
            {
                0
            }
        })
        .await
        .with_context(|| format!("write temp config {}", tmp.display()))?;

        if let Err(rename_err) = tokio::fs::rename(&tmp, path).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(rename_err)
                .with_context(|| format!("replace config {} atomically", path.display()));
        }
        Ok(())
    }
}

async fn write_config_file(
    path: &Path,
    yaml: &str,
    #[allow(unused_variables)] target_mode: u32,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        // Always create with restrictive 0o600 first so secrets are never exposed via umask.
        opts.mode(0o600);
    }

    let mut file = opts.open(path).await?;
    file.write_all(yaml.as_bytes()).await?;
    file.flush().await?;
    file.sync_all().await?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(target_mode)).await?;
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Timeouts {
    #[serde(default = "default_timeout")]
    pub idle: u64,
    #[serde(default = "default_timeout")]
    pub udp: u64,
    /// Timeout in seconds to wait for active connections to complete during graceful shutdown
    #[serde(default = "default_shutdown_connection_timeout")]
    pub shutdown_connection: u64,
    /// Timeout in seconds to wait for listener tasks to finish gracefully
    #[serde(default = "default_shutdown_listener_timeout")]
    pub shutdown_listener: u64,
}

const fn default_shutdown_connection_timeout() -> u64 {
    30
}

const fn default_shutdown_listener_timeout() -> u64 {
    5
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            idle: default_timeout(),
            udp: default_timeout(),
            shutdown_connection: default_shutdown_connection_timeout(),
            shutdown_listener: default_shutdown_listener_timeout(),
        }
    }
}

fn default_timeout() -> u64 {
    600
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{connectors, listeners, rules};

    #[tokio::test]
    async fn test_load() {
        let cfg = Config::load("config.yaml").await.unwrap();
        let _listeners = listeners::from_config(&cfg.listeners).unwrap();
        #[cfg(feature = "quic")]
        let _connectors = connectors::from_config(&cfg.connectors).unwrap();
        #[cfg(not(feature = "quic"))]
        {
            let err = connectors::from_config(&cfg.connectors).err().unwrap();
            assert!(
                err.to_string().contains("unknown connector type: \"quic\""),
                "{err}"
            );
            let non_quic: Vec<_> = cfg
                .connectors
                .iter()
                .filter(|c| {
                    c.get("type")
                        .or_else(|| c.get("name"))
                        .and_then(|v| v.as_str())
                        != Some("quic")
                })
                .cloned()
                .collect();
            let _connectors = connectors::from_config(&non_quic).unwrap();
        }
        let _rules = rules::from_config(&cfg.rules).unwrap();
    }
}
