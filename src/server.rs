use anyhow::{Context, Result, anyhow};
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
#[cfg(windows)]
use tokio::signal;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{
    Mutex, RwLock, broadcast,
    mpsc::{Sender, channel},
    oneshot,
};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

#[cfg(feature = "metrics")]
use crate::metrics::MetricsServer;

use crate::{
    access_log,
    config::{self, Config, IoParams, Timeouts},
    connectors::{
        self, Connector, ConnectorRegistry, SharedDynamicResources,
        dynamic::{
            self, DynamicConnectorSpec, EntryTable, RuleBindings, TlsProfileEntry, TlsProfileTable,
        },
        dynamic_pool::DynamicConnectorPool,
    },
    context::{ContextManager, ContextRef, ContextRefOps, ContextState},
    listeners::{self, Listener},
    rules::{self, Rule, RuleDecision, RulesManager},
};

struct ActiveListener {
    listener: Arc<dyn Listener>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
    raw_config: serde_yaml_ng::Value,
}

struct ServerRuntime {
    request_tx: Sender<ContextRef>,
    shutdown_tx: broadcast::Sender<()>,
    active_listeners: HashMap<String, ActiveListener>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidationReport {
    pub restart_required: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReloadSummary {
    pub listeners_added: Vec<String>,
    pub listeners_updated: Vec<String>,
    pub listeners_removed: Vec<String>,
    pub listeners_unchanged: Vec<String>,
    pub connectors_count: usize,
    pub rules_count: usize,
    pub access_log_updated: bool,
    pub restart_required: Vec<String>,
    pub saved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_error: Option<String>,
}

struct ValidatedComponents {
    listeners: HashMap<String, Arc<dyn Listener>>,
    listener_raw: HashMap<String, serde_yaml_ng::Value>,
    connectors: ConnectorRegistry,
    entries: EntryTable,
    tls_profiles: TlsProfileTable,
    rules: Vec<Arc<Rule>>,
    restart_required: Vec<String>,
    warnings: Vec<String>,
}

pub struct ProxyServer {
    pub rules_manager: RulesManager,
    pub listeners: RwLock<HashMap<String, Arc<dyn Listener>>>,
    pub connectors: RwLock<ConnectorRegistry>,
    /// The configured connectors with their raw configuration (for `Derive`).
    entries: RwLock<EntryTable>,
    /// The `tlsProfiles` scripts can name.
    tls_profiles: RwLock<TlsProfileTable>,
    /// Resources dynamically built connectors share.
    shared_dynamic: Arc<SharedDynamicResources>,
    /// Dynamic `Httpx` and `Quic` connectors kept between requests.
    dynamic_pool: DynamicConnectorPool,
    pub contexts: Arc<ContextManager>,
    pub timeouts: RwLock<Timeouts>,
    #[cfg(feature = "metrics")]
    pub metrics: Option<Arc<MetricsServer>>,
    pub io_params: RwLock<IoParams>,
    pub config_path: Option<PathBuf>,
    pub started_at: Instant,
    current_config: RwLock<Config>,
    reload_lock: Mutex<()>,
    // Store what we need for initialization
    rules_config: serde_yaml_ng::Sequence,
    access_log_config: Option<access_log::AccessLog>,
    // Active runtime handles (populated in `start`)
    runtime: Mutex<Option<ServerRuntime>>,
}

impl ProxyServer {
    pub async fn from_config_file(config_path: &str) -> Result<Self> {
        let cfg = config::Config::load(config_path).await?;
        Self::from_config(cfg, Some(PathBuf::from(config_path))).await
    }

    pub async fn from_config(mut cfg: Config, config_path: Option<PathBuf>) -> Result<Self> {
        // Just construct components, don't initialize them
        let contexts = Arc::new(ContextManager::default());
        let listeners = listeners::from_config(&cfg.listeners)?;
        let connectors = connectors::from_config(&cfg.connectors)?;
        let rules_manager = RulesManager::new();

        #[cfg(feature = "metrics")]
        let metrics = cfg.metrics.clone().map(Arc::new);

        let rules_config = cfg.rules.clone();
        let access_log_config = cfg.access_log.take();
        let mut stored_config = cfg.clone();
        stored_config.access_log = access_log_config.clone();

        Ok(ProxyServer {
            rules_manager,
            listeners: RwLock::new(listeners),
            connectors: RwLock::new(connectors),
            entries: RwLock::new(EntryTable::new()),
            tls_profiles: RwLock::new(TlsProfileTable::new()),
            shared_dynamic: Arc::new(SharedDynamicResources::new()),
            dynamic_pool: DynamicConnectorPool::new(stored_config.dynamic_connectors.clone()),
            contexts,
            timeouts: RwLock::new(cfg.timeouts.clone()),
            #[cfg(feature = "metrics")]
            metrics,
            io_params: RwLock::new(cfg.io_params.clone()),
            config_path,
            started_at: Instant::now(),
            current_config: RwLock::new(stored_config),
            reload_lock: Mutex::new(()),
            rules_config,
            access_log_config,
            runtime: Mutex::new(None),
        })
    }

    pub async fn current_config(&self) -> Config {
        self.current_config.read().await.clone()
    }

    pub async fn listener_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.listeners.read().await.keys().cloned().collect();
        names.sort();
        names
    }

    pub async fn connector_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.connectors.read().await.keys().cloned().collect();
        names.sort();
        names
    }

    pub async fn set_rules_live(&self, rules: Vec<Arc<Rule>>, persist: bool) -> Result<()> {
        let _guard = self.reload_lock.lock().await;
        // Prepare and validate rules without mutating live state yet.
        let prepared = {
            let connectors = self.connectors.read().await;
            let entries = self.entries.read().await;
            let tls_profiles = self.tls_profiles.read().await;
            let dynamic = self.current_config.read().await.dynamic_connectors.clone();
            RulesManager::prepare_rules(rules, &connectors, &entries, &tls_profiles, &dynamic)
                .await?
        };
        let seq = rules_to_sequence(&prepared);

        // If persistence is requested, write to disk BEFORE committing live rules so a
        // save failure leaves both runtime rules and `current_config` completely untouched.
        if persist && let Some(path) = &self.config_path {
            let mut updated_cfg = self.current_config.read().await.clone();
            updated_cfg.rules = seq.clone();
            updated_cfg.save(path).await?;
        }

        self.rules_manager.commit_rules(prepared).await;
        self.current_config.write().await.rules = seq;

        Ok(())
    }

    pub async fn validate_config(&self, cfg: &Config) -> Result<ValidationReport> {
        let validated = self.build_validated_components(cfg, true, false).await?;
        Ok(ValidationReport {
            restart_required: validated.restart_required,
            warnings: validated.warnings,
        })
    }

    pub async fn reload_from_disk(&self) -> Result<(Config, ReloadSummary)> {
        let _guard = self.reload_lock.lock().await;
        let path = self
            .config_path
            .as_ref()
            .ok_or_else(|| anyhow!("No config file path configured"))?;
        let path_str = path
            .to_str()
            .ok_or_else(|| anyhow!("Invalid config file path"))?;
        let cfg = Config::load(path_str).await?;
        // Force-refresh listeners and file-backed credentials (TLS certs, CAs, SSH keys)
        // on explicit reload from disk even when config YAML paths are unchanged.
        let summary = self
            .apply_config_locked(cfg.clone(), false, true, true)
            .await?;
        Ok((cfg, summary))
    }

    pub async fn apply_config(
        &self,
        new_cfg: Config,
        save: bool,
        reload: bool,
    ) -> Result<ReloadSummary> {
        let _guard = self.reload_lock.lock().await;
        self.apply_config_locked(new_cfg, save, reload, false).await
    }

    async fn apply_config_locked(
        &self,
        new_cfg: Config,
        save: bool,
        reload: bool,
        force_refresh: bool,
    ) -> Result<ReloadSummary> {
        // Dry-run validation when not reloading so fixed-port sockets aren't rebound unnecessarily
        let validated = self
            .build_validated_components(&new_cfg, !reload, force_refresh)
            .await?;

        let old_cfg = self.current_config.read().await.clone();
        let mut summary = ReloadSummary {
            listeners_added: Vec::new(),
            listeners_updated: Vec::new(),
            listeners_removed: Vec::new(),
            listeners_unchanged: Vec::new(),
            connectors_count: validated.connectors.len(),
            rules_count: validated.rules.len(),
            access_log_updated: false,
            restart_required: validated.restart_required.clone(),
            saved: false,
            save_error: None,
        };

        if reload {
            // 1. Prepare replacement access log BEFORE mutating any live state, so a failure to
            //    open the new log file leaves listeners, timeouts, connectors, and rules untouched.
            let access_log_changed = old_cfg.access_log != new_cfg.access_log;
            let prepared_access_log = if access_log_changed {
                match new_cfg.access_log.clone() {
                    Some(mut log) => {
                        log.init()
                            .await
                            .context("Failed to initialize access log")?;
                        Some(Some(Arc::new(log)))
                    }
                    None => Some(None),
                }
            } else {
                None
            };

            // 2. Hot-reload listeners (binding ports can fail at runtime; rolls back on error)
            let timeouts_affect_listeners = old_cfg.timeouts.idle != new_cfg.timeouts.idle
                || old_cfg.timeouts.udp != new_cfg.timeouts.udp;

            let (added, updated, removed, unchanged) = self
                .reload_listeners(
                    validated.listeners,
                    validated.listener_raw,
                    new_cfg.timeouts.clone(),
                    timeouts_affect_listeners || force_refresh,
                )
                .await?;
            summary.listeners_added = added;
            summary.listeners_updated = updated;
            summary.listeners_removed = removed;
            summary.listeners_unchanged = unchanged;

            // 3. Atomically swap rules and connectors (reusing unchanged connectors)
            self.rules_manager.commit_rules(validated.rules).await;
            *self.entries.write().await = validated.entries;
            *self.tls_profiles.write().await = validated.tls_profiles;
            self.dynamic_pool
                .update_config(new_cfg.dynamic_connectors.clone());
            let (old_connectors, active_connectors) = {
                let mut guard = self.connectors.write().await;
                let old = std::mem::replace(&mut *guard, validated.connectors);
                (old, guard.clone())
            };

            // 4. Commit timeouts, I/O params, metrics history size, and prepared access log
            *self.timeouts.write().await = new_cfg.timeouts.clone();
            self.contexts.set_default_timeout(new_cfg.timeouts.idle);
            *self.io_params.write().await = new_cfg.io_params.clone();

            #[cfg(feature = "metrics")]
            if let Some(m) = &new_cfg.metrics {
                self.contexts.set_history_size(m.history_size);
            }

            if let Some(new_log) = prepared_access_log {
                self.contexts.set_access_log(new_log).await;
                summary.access_log_updated = true;
            }

            // 5. Shut down only connectors that were actually replaced or removed
            for (name, old_conn) in old_connectors {
                let reused = active_connectors
                    .get(&name)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &old_conn));
                if !reused && let Err(e) = old_conn.shutdown().await {
                    warn!("Error shutting down old connector {}: {}", name, e);
                }
            }

            *self.current_config.write().await = new_cfg.clone();
        }

        // Save to disk when requested. When reload == false, keep `self.current_config`
        // unchanged so the live runtime baseline remains accurate for subsequent reloads.
        // When reload == true, the new configuration is already live: report a save failure
        // explicitly in `summary.save_error` (partial success) instead of failing the whole
        // request and leaving callers out of sync with the live runtime state.
        if save && let Some(path) = &self.config_path {
            match new_cfg.save(path).await {
                Ok(()) => summary.saved = true,
                Err(e) if reload => {
                    let msg = format!("{e:#}");
                    warn!(
                        "Config hot-reloaded in memory, but failed to persist {}: {}",
                        path.display(),
                        msg
                    );
                    summary.saved = false;
                    summary.save_error = Some(msg);
                }
                Err(e) => return Err(e),
            }
        }

        Ok(summary)
    }

    async fn build_validated_components(
        &self,
        cfg: &Config,
        dry_run: bool,
        force_refresh: bool,
    ) -> Result<ValidatedComponents> {
        let mut listeners = listeners::from_config(&cfg.listeners)?;
        let mut listener_raw = HashMap::with_capacity(cfg.listeners.len());
        for val in &cfg.listeners {
            if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
                listener_raw.insert(name.to_owned(), val.clone());
            }
        }

        for l in listeners.values_mut() {
            if let Some(listener_mut) = Arc::get_mut(l) {
                listener_mut.init().await.with_context(|| {
                    format!("Failed to initialize listener {}", listener_mut.name())
                })?;
            }
        }

        let mut connectors = connectors::from_config(&cfg.connectors)?;
        let templates = template_names(&cfg.connectors);
        let mut reused_ids: HashMap<String, u64> = HashMap::new();
        if dry_run {
            for c in connectors.values_mut() {
                if let Some(connector_mut) = Arc::get_mut(c) {
                    connector_mut.validate_dry_run().await.with_context(|| {
                        format!("Failed to validate connector {}", connector_mut.name())
                    })?;
                }
            }
        } else {
            // Reuse unchanged non-LoadBalance connectors so fixed-port QUIC endpoints
            // do not collide with themselves and connection pools stay warm. On explicit
            // disk reload (`force_refresh`), re-initialize connectors that don't bind a
            // fixed nonzero local port so rotated client TLS certs/CAs are reloaded too.
            let old_raw = connector_raw_map(&self.current_config.read().await.connectors);
            let new_raw = connector_raw_map(&cfg.connectors);
            let live_connectors = self.connectors.read().await.clone();
            let old_entries = self.entries.read().await.clone();

            for (name, c) in connectors.iter_mut() {
                let is_lb = (c.as_ref() as &dyn std::any::Any)
                    .downcast_ref::<crate::connectors::loadbalance::LoadBalanceConnector>()
                    .is_some();
                let has_fixed_bind_port = new_raw
                    .get(name)
                    .and_then(|v| v.get("bind"))
                    .and_then(|b| b.as_str())
                    .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
                    .is_some_and(|addr| addr.port() != 0);
                let can_reuse = !is_lb
                    && old_raw.get(name) == new_raw.get(name)
                    && (!force_refresh || has_fixed_bind_port);
                if can_reuse && let Some(existing) = live_connectors.get(name) {
                    *c = existing.clone();
                    if let Some(old) = old_entries.get(name) {
                        reused_ids.insert(name.clone(), old.instance_id);
                    }
                    continue;
                }
                if let Some(connector_mut) = Arc::get_mut(c) {
                    // A template is only validated: it never serves requests itself.
                    let result = if templates.contains(name) {
                        connector_mut.validate_dry_run().await
                    } else {
                        connector_mut.init().await
                    };
                    result.with_context(|| {
                        format!("Failed to initialize connector {}", connector_mut.name())
                    })?;
                }
            }
        }

        setup_connector_registry_for(&connectors, &templates)?;
        let entries = dynamic::build_entries(&cfg.connectors, &connectors, &reused_ids);
        let tls_profiles = if dry_run {
            build_tls_profiles(&cfg.tls_profiles, None, false)?
        } else {
            let old_cfg = self.current_config.read().await.tls_profiles.clone();
            let live = self.tls_profiles.read().await.clone();
            build_tls_profiles(&cfg.tls_profiles, Some((&old_cfg, &live)), force_refresh)?
        };

        for l in listeners.values() {
            l.verify()
                .await
                .with_context(|| format!("Failed to verify listener {}", l.name()))?;
        }
        for c in connectors.values() {
            c.verify()
                .await
                .with_context(|| format!("Failed to verify connector {}", c.name()))?;
        }

        let rules = RulesManager::prepare_rules(
            rules::from_config(&cfg.rules)?,
            &connectors,
            &entries,
            &tls_profiles,
            &cfg.dynamic_connectors,
        )
        .await?;

        if let Some(access_log) = &cfg.access_log {
            access_log
                .validate()
                .await
                .context("Failed to validate accessLog")?;
        }

        #[cfg_attr(not(feature = "metrics"), allow(unused_mut))]
        let mut restart_required = Vec::new();
        let mut warnings = Vec::new();

        if cfg.io_params.buffer_size == 0 {
            return Err(anyhow!("ioParams.bufferSize must be greater than 0"));
        }

        #[cfg(feature = "metrics")]
        {
            if let Some(mut m) = cfg.metrics.clone() {
                m.init().context("Failed to validate metrics config")?;
            }
            let current = self.current_config.read().await;
            match (&current.metrics, &cfg.metrics) {
                (None, Some(_)) | (Some(_), None) => {
                    restart_required.push("metrics".to_string());
                }
                (Some(old_m), Some(new_m)) => {
                    if old_m.bind != new_m.bind {
                        restart_required.push("metrics.bind".to_string());
                    }
                    if old_m.api_prefix != new_m.api_prefix {
                        restart_required.push("metrics.apiPrefix".to_string());
                    }
                    if old_m.ui != new_m.ui {
                        restart_required.push("metrics.ui".to_string());
                    }
                    if old_m.cors != new_m.cors {
                        restart_required.push("metrics.cors".to_string());
                    }
                }
                (None, None) => {}
            }
        }

        if cfg.listeners.is_empty() {
            warnings.push("No listeners configured; proxy will not accept traffic".to_string());
        }
        if cfg.rules.is_empty() {
            warnings
                .push("No rules configured; all requests will be denied by default".to_string());
        }

        Ok(ValidatedComponents {
            listeners,
            listener_raw,
            connectors,
            entries,
            tls_profiles,
            rules,
            restart_required,
            warnings,
        })
    }

    async fn reload_listeners(
        &self,
        new_listeners: HashMap<String, Arc<dyn Listener>>,
        new_raw: HashMap<String, serde_yaml_ng::Value>,
        new_timeouts: Timeouts,
        timeouts_changed: bool,
    ) -> Result<(Vec<String>, Vec<String>, Vec<String>, Vec<String>)> {
        let mut runtime_guard = self.runtime.lock().await;
        let Some(runtime) = runtime_guard.as_mut() else {
            // Server has not been started yet (e.g. unit test); just replace the listener map
            let mut added: Vec<String> = new_listeners.keys().cloned().collect();
            added.sort();
            *self.listeners.write().await = new_listeners;
            return Ok((added, Vec::new(), Vec::new(), Vec::new()));
        };

        let mut added = Vec::new();
        let mut updated = Vec::new();
        let mut removed = Vec::new();
        let mut unchanged = Vec::new();

        for name in runtime.active_listeners.keys() {
            if !new_listeners.contains_key(name) {
                removed.push(name.clone());
            }
        }
        for (name, raw) in &new_raw {
            match runtime.active_listeners.get(name) {
                None => added.push(name.clone()),
                Some(active) => {
                    if active.raw_config == *raw && !timeouts_changed {
                        unchanged.push(name.clone());
                    } else {
                        updated.push(name.clone());
                    }
                }
            }
        }

        added.sort();
        updated.sort();
        removed.sort();
        unchanged.sort();

        // Stop removed and updated listeners, keeping references for rollback if rebind fails.
        // For QUIC/HTTP3 listeners, preserve active endpoints keyed by bind address so a
        // replacement (or rollback) on the same port reconfigures the socket in-place even while
        // established QUIC connections are still running.
        let mut stopped_old: Vec<(String, Arc<dyn Listener>, serde_yaml_ng::Value)> = Vec::new();
        #[cfg(feature = "quic")]
        let mut reusable_quic: HashMap<std::net::SocketAddr, quinn::Endpoint> = HashMap::new();

        for name in removed.iter().chain(updated.iter()) {
            if let Some(old) = runtime.active_listeners.remove(name) {
                old.cancel.cancel();
                if let Err(e) = old.listener.shutdown().await {
                    warn!("Error shutting down listener {}: {}", name, e);
                }
                let _ = tokio::time::timeout(Duration::from_millis(200), old.task).await;
                #[cfg(feature = "quic")]
                if let Some((addr, ep)) = old.listener.take_quic_endpoint().await {
                    reusable_quic.insert(addr, ep);
                }
                stopped_old.push((name.clone(), old.listener, old.raw_config));
            }
        }

        if !stopped_old.is_empty() {
            // Give spawned accept loops a brief moment to drop TCP/UDP sockets cleanly before rebind
            tokio::time::sleep(Duration::from_millis(60)).await;
        }

        // Start added and updated listeners (with retry on transient AddrInUse after stop)
        let mut started_new: Vec<String> = Vec::new();
        let mut start_err: Option<anyhow::Error> = None;

        for name in added.iter().chain(updated.iter()) {
            let Some(listener) = new_listeners.get(name).cloned() else {
                continue;
            };
            let raw = new_raw
                .get(name)
                .cloned()
                .unwrap_or(serde_yaml_ng::Value::Null);

            #[cfg(feature = "quic")]
            if let Some(addr) = listener.quic_bind_addr()
                && let Some(ep) = reusable_quic.remove(&addr)
            {
                listener.set_reused_quic_endpoint(addr, ep).await;
            }

            let mut attempt_result = Err(anyhow!("not attempted"));
            for attempt in 0..4 {
                match spawn_active_listener(
                    listener.clone(),
                    raw.clone(),
                    self.contexts.clone(),
                    new_timeouts.clone(),
                    runtime.request_tx.clone(),
                    runtime.shutdown_tx.subscribe(),
                )
                .await
                {
                    Ok(active) => {
                        attempt_result = Ok(active);
                        break;
                    }
                    Err(e) => {
                        if attempt < 3 && e.to_string().to_lowercase().contains("in use") {
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            continue;
                        }
                        attempt_result = Err(e);
                        break;
                    }
                }
            }

            match attempt_result {
                Ok(active) => {
                    runtime.active_listeners.insert(name.clone(), active);
                    started_new.push(name.clone());
                }
                Err(e) => {
                    #[cfg(feature = "quic")]
                    if let Some((addr, ep)) = listener.take_quic_endpoint().await {
                        reusable_quic.insert(addr, ep);
                    }
                    start_err = Some(e.context(format!("Failed to start listener {}", name)));
                    break;
                }
            }
        }

        if let Some(err) = start_err {
            // Roll back any newly started listeners
            for name in started_new {
                if let Some(active) = runtime.active_listeners.remove(&name) {
                    active.cancel.cancel();
                    let _ = active.listener.shutdown().await;
                    let _ = tokio::time::timeout(Duration::from_millis(150), active.task).await;
                    #[cfg(feature = "quic")]
                    if let Some((addr, ep)) = active.listener.take_quic_endpoint().await {
                        reusable_quic.insert(addr, ep);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;

            // Restore previously running listeners
            let old_timeouts = self.timeouts.read().await.clone();
            for (name, listener, raw) in stopped_old {
                #[cfg(feature = "quic")]
                if let Some(addr) = listener.quic_bind_addr()
                    && let Some(ep) = reusable_quic.remove(&addr)
                {
                    listener.set_reused_quic_endpoint(addr, ep).await;
                }
                match spawn_active_listener(
                    listener,
                    raw,
                    self.contexts.clone(),
                    old_timeouts.clone(),
                    runtime.request_tx.clone(),
                    runtime.shutdown_tx.subscribe(),
                )
                .await
                {
                    Ok(active) => {
                        runtime.active_listeners.insert(name, active);
                    }
                    Err(restore_err) => {
                        warn!(
                            "Failed to restore listener {} during rollback: {}",
                            name, restore_err
                        );
                    }
                }
            }
            return Err(err);
        }

        // Sync the public listeners map
        let updated_map: HashMap<String, Arc<dyn Listener>> = runtime
            .active_listeners
            .iter()
            .map(|(k, v)| (k.clone(), v.listener.clone()))
            .collect();
        *self.listeners.write().await = updated_map;

        Ok((added, updated, removed, unchanged))
    }

    pub async fn init(&mut self) -> Result<()> {
        self.init_contexts().await?;
        self.init_listeners().await?;
        self.init_tls_profiles().await?;
        self.init_connectors().await?;
        self.setup_connector_registry().await?;
        self.init_metrics()?;
        self.init_rules().await?;
        self.verify().await?;
        Ok(())
    }

    async fn init_contexts(&mut self) -> Result<()> {
        let idle = self.timeouts.read().await.idle;
        self.contexts.set_default_timeout(idle);

        // Initialize access log if configured
        if let Some(mut access_log) = self.access_log_config.take() {
            access_log.init().await?;
            self.contexts
                .set_access_log(Some(Arc::new(access_log)))
                .await;
        }
        Ok(())
    }

    async fn init_listeners(&mut self) -> Result<()> {
        let mut listeners = self.listeners.write().await;
        for l in listeners.values_mut() {
            if let Some(listener_mut) = Arc::get_mut(l) {
                listener_mut.init().await.with_context(|| {
                    format!("Failed to initialize listener {}", listener_mut.name())
                })?;
            } else {
                return Err(anyhow!(
                    "Cannot get mutable reference to listener during initialization"
                ));
            }
        }
        Ok(())
    }

    async fn init_tls_profiles(&mut self) -> Result<()> {
        let raw = self.current_config.read().await.tls_profiles.clone();
        *self.tls_profiles.write().await = build_tls_profiles(&raw, None, false)?;
        Ok(())
    }

    async fn init_connectors(&mut self) -> Result<()> {
        let raw = self.current_config.read().await.connectors.clone();
        let templates = template_names(&raw);
        let mut connectors = self.connectors.write().await;
        for c in connectors.values_mut() {
            if let Some(connector_mut) = Arc::get_mut(c) {
                // A template is only validated: it never serves requests itself.
                let result = if templates.contains(connector_mut.name()) {
                    connector_mut.validate_dry_run().await
                } else {
                    connector_mut.init().await
                };
                result.context(format!(
                    "Failed to initialize connector {}",
                    connector_mut.name()
                ))?;
            } else {
                return Err(anyhow!(
                    "Cannot get mutable reference to connector during initialization"
                ));
            }
        }
        *self.entries.write().await = dynamic::build_entries(&raw, &connectors, &HashMap::new());
        Ok(())
    }

    async fn setup_connector_registry(&self) -> Result<()> {
        let connectors = self.connectors.read().await;
        let templates: HashSet<String> = self
            .entries
            .read()
            .await
            .values()
            .filter(|e| e.is_template)
            .map(|e| e.name.clone())
            .collect();
        setup_connector_registry_for(&connectors, &templates)
    }

    #[cfg(feature = "metrics")]
    fn init_metrics(&mut self) -> Result<()> {
        if let Some(metrics) = &self.metrics
            && let Ok(mut metrics_mut) = Arc::try_unwrap(metrics.clone())
        {
            metrics_mut.init()?;
            self.contexts.set_history_size(metrics_mut.history_size);
            self.metrics = Some(Arc::new(metrics_mut));
        }
        Ok(())
    }

    #[cfg(not(feature = "metrics"))]
    fn init_metrics(&self) -> Result<()> {
        Ok(())
    }

    async fn init_rules(&self) -> Result<()> {
        let connectors = self.connectors.read().await;
        let entries = self.entries.read().await;
        let tls_profiles = self.tls_profiles.read().await;
        let dynamic = self.current_config.read().await.dynamic_connectors.clone();
        self.rules_manager
            .set_rules(
                rules::from_config(&self.rules_config)?,
                &connectors,
                &entries,
                &tls_profiles,
                &dynamic,
            )
            .await?;
        Ok(())
    }

    async fn verify(&self) -> Result<()> {
        for l in self.listeners.read().await.values() {
            l.verify().await?;
        }

        for c in self.connectors.read().await.values() {
            c.verify().await?;
        }

        Ok(())
    }

    pub async fn run(mut self) -> Result<()> {
        // Initialize all components before running
        self.init().await?;

        self.start().await
    }

    async fn start(self) -> Result<()> {
        let (tx, mut rx) = channel(100);
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);

        let initial_timeouts = self.timeouts.read().await.clone();
        let raw_listeners: HashMap<String, serde_yaml_ng::Value> = self
            .current_config
            .read()
            .await
            .listeners
            .iter()
            .filter_map(|v| {
                v.get("name")
                    .and_then(|n| n.as_str())
                    .map(|n| (n.to_owned(), v.clone()))
            })
            .collect();

        let mut active_listeners = HashMap::new();
        let listeners_snapshot: Vec<(String, Arc<dyn Listener>)> = self
            .listeners
            .read()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        for (name, l) in listeners_snapshot {
            let raw = raw_listeners
                .get(&name)
                .cloned()
                .unwrap_or(serde_yaml_ng::Value::Null);
            let listener_token = CancellationToken::new();
            let mut listener_shutdown_rx = shutdown_rx.resubscribe();
            let handle = tokio::spawn({
                let contexts = self.contexts.clone();
                let timeouts = initial_timeouts.clone();
                let tx = tx.clone();
                let l = l.clone();
                let listener_name = name.clone();
                let token = listener_token.clone();
                async move {
                    tokio::select! {
                        result = l.listen(contexts, timeouts, tx, token) => {
                            if let Err(e) = result {
                                warn!("Listener {} exited with error: {}", listener_name, e);
                            }
                        }
                        _ = listener_shutdown_rx.recv() => {
                            info!("Listener {} received shutdown signal", listener_name);
                        }
                    }
                }
            });
            active_listeners.insert(
                name,
                ActiveListener {
                    listener: l,
                    cancel: listener_token,
                    task: handle,
                    raw_config: raw,
                },
            );
        }

        *self.runtime.lock().await = Some(ServerRuntime {
            request_tx: tx.clone(),
            shutdown_tx: shutdown_tx.clone(),
            active_listeners,
        });

        let server = Arc::new(self);

        // Start metrics server if enabled
        #[cfg(feature = "metrics")]
        if let Some(metrics) = server.metrics.clone() {
            metrics.listen(server.clone()).await?;
        }

        // Start garbage collection thread
        server.contexts.clone().gc_thread();

        // Drop dynamic connectors nobody has used for a while
        server.dynamic_pool.spawn_reaper(shutdown_rx.resubscribe());

        // Start signal handler
        let signal_shutdown_tx = shutdown_tx.clone();
        tokio::spawn(async move {
            handle_signals(signal_shutdown_tx).await;
        });

        info!("Server started, listening for requests...");

        // Main request processing loop with shutdown handling
        let mut main_shutdown_rx = shutdown_rx.resubscribe();
        loop {
            tokio::select! {
                // Handle shutdown signal
                _ = main_shutdown_rx.recv() => {
                    info!("Shutdown signal received, initiating graceful shutdown...");
                    break;
                }

                // Handle incoming requests
                ctx = rx.recv() => {
                    match ctx {
                        Some(ctx) => {
                            let server = server.clone();
                            tokio::spawn(async move {
                                server.process_request(ctx).await;
                            });
                        }
                        None => {
                            warn!("Request channel closed unexpectedly");
                            break;
                        }
                    }
                }
            }
        }

        info!("Starting graceful shutdown sequence...");

        // Phase 1: Signal all listeners to stop accepting new connections
        info!("Phase 1: Signaling listeners to stop accepting new connections...");
        let _ = shutdown_tx.send(());

        let drained_listeners: Vec<ActiveListener> = {
            let mut guard = server.runtime.lock().await;
            guard
                .take()
                .map(|r| r.active_listeners.into_values().collect())
                .unwrap_or_default()
        };

        for active in &drained_listeners {
            active.cancel.cancel();
        }

        // Wait a moment for listeners to stop accepting
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Call shutdown on listeners for any additional cleanup
        for active in &drained_listeners {
            if let Err(e) = active.listener.shutdown().await {
                warn!(
                    "Error shutting down listener {}: {}",
                    active.listener.name(),
                    e
                );
            }
        }

        // Phase 2: Wait for existing connections to complete
        info!("Phase 2: Waiting for active connections to complete...");
        let current_timeouts = server.timeouts.read().await.clone();
        let shutdown_timeout = Duration::from_secs(current_timeouts.shutdown_connection);
        let start_wait = std::time::Instant::now();
        let mut last_reported_count = usize::MAX;

        loop {
            let alive_count = server.contexts.alive_count();

            // Report progress every 2 seconds or when count changes significantly
            if alive_count != last_reported_count
                || start_wait.elapsed().as_secs().is_multiple_of(2)
            {
                if alive_count > 0 {
                    info!(
                        "Waiting for {} active connections to complete... ({:.1}s elapsed)",
                        alive_count,
                        start_wait.elapsed().as_secs_f64()
                    );
                }
                last_reported_count = alive_count;
            }

            if alive_count == 0 {
                info!("All connections completed gracefully!");
                break;
            }

            if start_wait.elapsed() >= shutdown_timeout {
                warn!(
                    "Graceful shutdown timeout reached after {}s, {} connections still active",
                    shutdown_timeout.as_secs(),
                    alive_count
                );
                break;
            }

            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        // Phase 3: Wait for listener tasks to finish gracefully
        info!("Phase 3: Waiting for listener tasks to finish...");
        let task_timeout = Duration::from_secs(current_timeouts.shutdown_listener);
        let total_tasks = drained_listeners.len();
        let start_wait = std::time::Instant::now();

        // Wait for tasks to finish naturally
        while start_wait.elapsed() < task_timeout {
            let finished_count = drained_listeners
                .iter()
                .filter(|a| a.task.is_finished())
                .count();
            if finished_count == total_tasks {
                info!("All {} listener tasks finished gracefully", total_tasks);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // Abort remaining unfinished tasks and count results
        let mut finished_count = 0;
        for (i, active) in drained_listeners.iter().enumerate() {
            if active.task.is_finished() {
                finished_count += 1;
            } else {
                info!(
                    "Listener task {} did not finish within timeout, aborting",
                    i + 1
                );
                active.task.abort();
            }
        }

        info!(
            "{}/{} listener tasks finished gracefully",
            finished_count, total_tasks
        );

        // Phase 4: Force close remaining connections if any
        let remaining_count = server.contexts.alive_count();
        if remaining_count > 0 {
            info!(
                "Phase 4: Force closing {} remaining connections...",
                remaining_count
            );
            server.contexts.abort_all_contexts().await;

            // Give a short time for forced connections to clean up
            tokio::time::sleep(Duration::from_millis(1000)).await;
        }

        // Phase 5: Final cleanup
        info!("Phase 5: Cleaning up connectors...");
        server.dynamic_pool.shutdown_all().await;
        let connectors_snapshot: Vec<Arc<dyn crate::connectors::Connector>> =
            server.connectors.read().await.values().cloned().collect();
        for connector in connectors_snapshot {
            if let Err(e) = connector.shutdown().await {
                warn!("Error shutting down connector {}: {}", connector.name(), e);
            }
        }

        let final_count = server.contexts.alive_count();
        if final_count > 0 {
            warn!(
                "Warning: {} contexts still alive after shutdown",
                final_count
            );
        }

        info!("Graceful shutdown complete!");
        Ok(())
    }

    /// Builds the connector a `Dynamic` decision describes. Runs without any
    /// rule lock held.
    async fn resolve_dynamic_connector(
        &self,
        spec: &DynamicConnectorSpec,
        bindings: &Arc<RuleBindings>,
    ) -> Result<Arc<dyn Connector>> {
        spec.resolve(bindings, &self.shared_dynamic, &self.dynamic_pool)
            .await
    }

    /// How many dynamic connectors the pool holds.
    pub fn dynamic_pool_len(&self) -> usize {
        self.dynamic_pool.len()
    }

    /// What a `targetScript` decides for `props`, without building,
    /// pooling or connecting anything.
    pub async fn preview_target_script(
        &self,
        src: &str,
        props: Arc<crate::context::ContextProps>,
    ) -> Result<RuleDecision> {
        let connectors = self.connectors.read().await;
        let entries = self.entries.read().await;
        let tls_profiles = self.tls_profiles.read().await;
        let dynamic = self.current_config.read().await.dynamic_connectors.clone();
        rules::preview_target_script(src, props, &connectors, &entries, &tls_profiles, &dynamic)
            .await
    }

    async fn process_request(self: &Arc<Self>, ctx: ContextRef) {
        let decision = match self.rules_manager.eval_rules(&ctx).await {
            Ok(d) => d,
            Err(e) => {
                // Fail closed: a broken targetScript refuses the request.
                warn!("rule evaluation failed: {:#}", e);
                ctx.on_error(anyhow!("rule evaluation failed: {:#}", e))
                    .await;
                return;
            }
        };
        let (connector, metric_label, detail) = match decision {
            RuleDecision::Static {
                connector,
                metric_label,
            } => (connector, metric_label, None),
            RuleDecision::Dynamic {
                spec,
                bindings,
                metric_label,
                detail,
                stats,
            } => match self.resolve_dynamic_connector(&spec, &bindings).await {
                Ok(c) => (c, metric_label, Some(detail)),
                Err(e) => {
                    warn!("failed to build dynamic connector {}: {:#}", detail, e);
                    stats.record_error();
                    ctx.write()
                        .await
                        .set_connector(metric_label)
                        .set_connector_detail(detail.clone());
                    ctx.on_error(anyhow!("failed to build connector {}: {:#}", detail, e))
                        .await;
                    return;
                }
            },
            RuleDecision::Deny => {
                info!("denied: {}", ctx.to_string().await);
                ctx.on_error(anyhow!("access denied")).await;
                return;
            }
        };

        // Check if connector has requested feature
        let props = ctx.read().await.props().clone();
        let feature = props.request_feature;
        if !connector.has_feature(feature) {
            let e = anyhow!("unsupported connector feature: {:?}", feature);
            warn!(
                "failed to connect to upstream: {} \ncause: {:?} \nctx: {}",
                e,
                e.source(),
                props.to_string()
            );
            ctx.on_error(anyhow!("{}", e)).await;
            return;
        }

        {
            let mut guard = ctx.write().await;
            guard
                .set_state(ContextState::ServerConnecting)
                .set_connector(metric_label);
            if let Some(detail) = detail {
                guard.set_connector_detail(detail);
            }
        }
        let props = ctx.read().await.props().clone();
        if let Err(e) = connector.connect(ctx.clone()).await {
            warn!(
                "failed to connect to upstream: {} cause: {:?} \nctx: {}",
                e,
                e.source(),
                props.to_string()
            );
            ctx.on_error(anyhow!("{}", e)).await;
            return;
        }

        // Handle BIND operations that need to wait for incoming connections
        if let ContextState::BindWaiting = ctx.read().await.state()
            && let Err(e) = ctx.wait_for_bind().await
        {
            warn!("BIND operation failed: {} \nctx: {}", e, props.to_string());
            ctx.on_error(anyhow!("{}", e)).await;
            return;
        }

        ctx.on_connect().await;

        let io_loop = ctx.read().await.io_loop();
        let io_params = self.io_params.read().await.clone();
        let io_result = io_loop(ctx.clone(), &io_params).await;

        match io_result {
            Err(e) => {
                warn!(
                    "ctx: {}\n error in io thread: {} \nbacktrace: \n{}",
                    e,
                    e.backtrace(),
                    props.to_string()
                );
                ctx.on_error(e).await;
            }
            Ok(_) => {
                ctx.write().await.set_state(ContextState::Terminated);
                ctx.on_finish().await;
            }
        }
    }
}

/// Validates `raw` and builds the `tlsProfiles` table. With `previous` (the
/// old configuration and its live table) a profile that did not change keeps
/// its entry, instance id and ALPN cache, unless `force_refresh` asks for the
/// certificate files to be read again.
fn build_tls_profiles(
    raw: &HashMap<String, crate::common::tls::TlsClientConfig>,
    previous: Option<(
        &HashMap<String, crate::common::tls::TlsClientConfig>,
        &TlsProfileTable,
    )>,
    force_refresh: bool,
) -> Result<TlsProfileTable> {
    let same = |a: &crate::common::tls::TlsClientConfig,
                b: &crate::common::tls::TlsClientConfig| {
        match (serde_yaml_ng::to_value(a), serde_yaml_ng::to_value(b)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    };
    let mut table = TlsProfileTable::with_capacity(raw.len());
    for (name, cfg) in raw {
        if !force_refresh
            && let Some((old_cfg, live)) = previous
            && let (Some(old), Some(entry)) = (old_cfg.get(name), live.get(name))
            && same(old, cfg)
        {
            table.insert(name.clone(), entry.clone());
            continue;
        }
        let entry = TlsProfileEntry::new(name.clone(), cfg.clone())
            .with_context(|| format!("Failed to initialize tlsProfile {name}"))?;
        table.insert(name.clone(), Arc::new(entry));
    }
    Ok(table)
}

/// Names of the connectors configured with `template: true`.
fn template_names(cfg: &[serde_yaml_ng::Value]) -> HashSet<String> {
    cfg.iter()
        .filter(|v| dynamic::is_template(v))
        .filter_map(|v| v.get("name").and_then(|n| n.as_str()).map(str::to_owned))
        .collect()
}

fn connector_raw_map(cfg: &[serde_yaml_ng::Value]) -> HashMap<String, serde_yaml_ng::Value> {
    cfg.iter()
        .filter_map(|v| {
            v.get("name")
                .and_then(|n| n.as_str())
                .map(|n| (n.to_owned(), v.clone()))
        })
        .collect()
}

fn setup_connector_registry_for(
    connectors: &ConnectorRegistry,
    templates: &HashSet<String>,
) -> Result<()> {
    // Exclude LoadBalanceConnector instances from the stored registry so no Arc reference
    // cycle (`Arc<LoadBalanceConnector> -> OnceLock -> ConnectorRegistry -> Arc<LoadBalanceConnector>`)
    // is ever created. Validate LB->LB recursion explicitly first.
    let mut non_lb_registry = HashMap::with_capacity(connectors.len());
    for (name, connector) in connectors {
        let is_lb = (connector.as_ref() as &dyn std::any::Any)
            .downcast_ref::<crate::connectors::loadbalance::LoadBalanceConnector>()
            .is_some();
        if !is_lb {
            non_lb_registry.insert(name.clone(), connector.clone());
        }
    }

    for connector in connectors.values() {
        if let Some(lb_connector) = (connector.as_ref() as &dyn std::any::Any)
            .downcast_ref::<crate::connectors::loadbalance::LoadBalanceConnector>(
        ) {
            for target_name in lb_connector.target_connectors() {
                if templates.contains(target_name) {
                    return Err(anyhow!(
                        "LoadBalance connector '{}' cannot use template connector '{}' as target",
                        connector.name(),
                        target_name
                    ));
                }
                if let Some(target_connector) = connectors.get(target_name)
                    && (target_connector.as_ref() as &dyn std::any::Any)
                        .downcast_ref::<crate::connectors::loadbalance::LoadBalanceConnector>()
                        .is_some()
                {
                    return Err(anyhow!(
                        "LoadBalance connector '{}' cannot use another LoadBalance connector '{}' as target",
                        connector.name(),
                        target_name
                    ));
                }
            }
            lb_connector
                .registry
                .set(non_lb_registry.clone())
                .map_err(|_| anyhow!("LoadBalance connector registry already initialized"))?;
        }
    }
    Ok(())
}

fn rules_to_sequence(rules: &[Arc<Rule>]) -> serde_yaml_ng::Sequence {
    rules
        .iter()
        .map(|r| {
            let mut map = serde_yaml_ng::Mapping::new();
            if let Some(name) = r.name() {
                map.insert(
                    serde_yaml_ng::Value::String("name".to_string()),
                    serde_yaml_ng::Value::String(name.to_string()),
                );
            }
            if let Some(filter) = r.filter_str() {
                map.insert(
                    serde_yaml_ng::Value::String("filter".to_string()),
                    serde_yaml_ng::Value::String(filter.to_string()),
                );
            }
            if let Some(target) = r.target_name() {
                map.insert(
                    serde_yaml_ng::Value::String("target".to_string()),
                    serde_yaml_ng::Value::String(target.to_string()),
                );
            }
            if let Some(script) = r.target_script() {
                map.insert(
                    serde_yaml_ng::Value::String("targetScript".to_string()),
                    serde_yaml_ng::Value::String(script.to_string()),
                );
            }
            serde_yaml_ng::Value::Mapping(map)
        })
        .collect()
}

async fn spawn_active_listener(
    listener: Arc<dyn Listener>,
    raw_config: serde_yaml_ng::Value,
    contexts: Arc<ContextManager>,
    timeouts: Timeouts,
    tx: Sender<ContextRef>,
    mut shutdown_rx: broadcast::Receiver<()>,
) -> Result<ActiveListener> {
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let listener_name = listener.name().to_string();
    let l = listener.clone();
    let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();

    let task = tokio::spawn(async move {
        tokio::select! {
            result = l.listen(contexts, timeouts, tx, token) => {
                match result {
                    Ok(()) => {
                        let _ = ready_tx.send(Ok(()));
                    }
                    Err(e) => {
                        let msg = format!("{e:#}");
                        warn!("Listener {} exited with error: {}", listener_name, msg);
                        let _ = ready_tx.send(Err(msg));
                    }
                }
            }
            _ = shutdown_rx.recv() => {
                info!("Listener {} received shutdown signal", listener_name);
            }
        }
    });

    match tokio::time::timeout(Duration::from_millis(80), ready_rx).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => {
            cancel.cancel();
            return Err(anyhow!(e));
        }
        Ok(Err(_)) => {
            // Task exited via shutdown channel
        }
        Err(_) => {
            // Listener stays running inside `listen` (e.g. SSH listener); bind succeeded
        }
    }

    Ok(ActiveListener {
        listener,
        cancel,
        task,
        raw_config,
    })
}
async fn handle_signals(shutdown_tx: broadcast::Sender<()>) {
    #[cfg(unix)]
    {
        let mut sigterm = signal(SignalKind::terminate()).unwrap();
        let mut sigint = signal(SignalKind::interrupt()).unwrap();

        tokio::select! {
            _ = sigterm.recv() => info!("SIGTERM received"),
            _ = sigint.recv() => info!("SIGINT received"),
        }
    }

    #[cfg(windows)]
    {
        let _ = signal::ctrl_c().await;
        info!("CTRL+C received");
    }

    let _ = shutdown_tx.send(());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn create_test_config() -> String {
        r#"
listeners:
  - name: "test_http"
    type: "http"
    bind: "127.0.0.1:0"

connectors:
  - name: "test_direct"
    type: "direct"

rules:
  - filter: "true"
    target: "test_direct"

timeouts:
  idle: 300
  udp: 300
  shutdownConnection: 10
  shutdownListener: 2

ioParams:
  bufferSize: 8192
  useSplice: false
"#
        .to_string()
    }

    async fn server_from_yaml(yaml: &str) -> ProxyServer {
        let cfg: Config = serde_yaml_ng::from_str(yaml).unwrap();
        ProxyServer::from_config(cfg, None).await.unwrap()
    }

    #[tokio::test]
    async fn validate_config_rejects_bad_filter_and_missing_target() {
        let base = create_test_config();
        let server = server_from_yaml(&base).await;
        let bad_filter = base.replace("filter: \"true\"", "filter: \"request.target.host ==\"");
        let cfg: Config = serde_yaml_ng::from_str(&bad_filter).unwrap();
        assert!(server.validate_config(&cfg).await.is_err());
        let bad_target = base.replace("target: \"test_direct\"", "target: \"missing\"");
        let cfg: Config = serde_yaml_ng::from_str(&bad_target).unwrap();
        assert!(server.validate_config(&cfg).await.is_err());
        let ok: Config = serde_yaml_ng::from_str(&base).unwrap();
        assert!(server.validate_config(&ok).await.is_ok());
    }

    #[test]
    fn rules_to_sequence_preserves_name() {
        let v: Vec<serde_yaml_ng::Value> = serde_yaml_ng::from_str(
            "- name: first\n  filter: \"true\"\n  target: deny\n- target: deny\n",
        )
        .unwrap();
        let seq = rules_to_sequence(&rules::from_config(&v).unwrap());
        assert_eq!(seq[0].get("name").and_then(|n| n.as_str()), Some("first"));
        assert!(seq[1].get("name").is_none());
    }

    #[tokio::test]
    async fn hot_reload_binds_new_rules_without_recompiling() -> Result<()> {
        let base = create_test_config();
        let server = server_from_yaml(&base).await;
        let new_yaml = base.replace(
            "  - filter: \"true\"\n    target: \"test_direct\"",
            "  - name: r1\n    filter: \"true\"\n    target: \"test_direct\"\n  - name: r2\n    target: deny",
        );
        let new_cfg: Config = serde_yaml_ng::from_str(&new_yaml)?;
        server.apply_config(new_cfg, false, true).await?;
        let rules = server.rules_manager.rules().await;
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].name(), Some("r1"));
        assert!(rules[0].target.is_some());
        assert!(rules[1].target.is_none());
        Ok(())
    }

    fn dynamic_config(extra_connectors: &str, rules: &str, extra_top: &str) -> String {
        format!(
            r#"
listeners:
  - name: "test_http"
    type: "http"
    bind: "127.0.0.1:0"

connectors:
  - name: "test_direct"
    type: "direct"
  - name: tpl_socks
    type: socks
    template: true
    server: 127.0.0.1
    port: 1
  - name: tpl_direct
    type: direct
    template: true
{extra_connectors}
rules:
{rules}
{extra_top}
"#
        )
    }

    const DERIVE_RULE: &str = r#"  - name: dyn
    targetScript: |
      Connector::Derive({ base: "tpl_socks", server: "10.0.0.1", port: 1080 })
"#;

    async fn validate(yaml: &str) -> Result<ValidationReport> {
        let base = server_from_yaml(&create_test_config()).await;
        let cfg: Config = serde_yaml_ng::from_str(yaml)?;
        base.validate_config(&cfg).await
    }

    #[tokio::test]
    async fn dry_run_accepts_templates_and_target_scripts() {
        validate(&dynamic_config("", DERIVE_RULE, ""))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn dry_run_rejects_static_rules_and_lb_targets_that_name_templates() {
        let e = validate(&dynamic_config("", "  - target: tpl_socks\n", ""))
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("template"), "{e:#}");
        let lb = "  - name: lb\n    type: loadbalance\n    connectors: [test_direct, tpl_socks]\n    algo:\n      hashBy: request.source\n";
        let e = validate(&dynamic_config(lb, "  - target: lb\n", ""))
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("cannot use template connector 'tpl_socks'"),
            "{e:#}"
        );
        // a LB over plain connectors is fine
        let lb = "  - name: lb\n    type: loadbalance\n    connectors: [test_direct]\n    algo:\n      hashBy: request.source\n";
        validate(&dynamic_config(lb, "  - target: lb\n", ""))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn dry_run_validates_templates_as_complete_configs() {
        // a template with a bad certificate path is rejected at load
        let bad = "  - name: bad_tpl\n    type: socks\n    template: true\n    server: h\n    port: 1\n    tls:\n      ca: /nonexistent/ca.pem\n";
        let e = validate(&dynamic_config(bad, DERIVE_RULE, ""))
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("bad_tpl"), "{e:#}");
        // a template that is not a valid connector at all
        let bad = "  - name: bad_tpl\n    type: socks\n    template: true\n";
        assert!(
            validate(&dynamic_config(bad, DERIVE_RULE, ""))
                .await
                .is_err()
        );
        let bad = "  - name: bad_tpl\n    type: direct\n    template: maybe\n";
        assert!(
            validate(&dynamic_config(bad, DERIVE_RULE, ""))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn dry_run_checks_derive_keys_and_bases_at_load() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let r = |script: &str| format!("  - targetScript: |\n      {script}\n");
        let e = validate(&dynamic_config(
            "",
            &r(r#"Connector::Derive({ base: "tpl_socks", fingerprint: "x" })"#),
            "",
        ))
        .await
        .unwrap_err();
        assert!(
            format!("{e:#}").contains("'fingerprint' does not apply"),
            "{e:#}"
        );
        let e = validate(&dynamic_config(
            "",
            &r(r#"Connector::Derive({ base: "tpl_direct", server: "x" })"#),
            "",
        ))
        .await
        .unwrap_err();
        assert!(
            format!("{e:#}").contains("'server' does not apply"),
            "{e:#}"
        );
        let e = validate(&dynamic_config(
            "",
            &r(r#"Connector::Derive({ base: "missing" })"#),
            "",
        ))
        .await
        .unwrap_err();
        assert!(
            format!("{e:#}").contains("base connector not found"),
            "{e:#}"
        );
        let hx = "  - name: hx\n    type: httpx\n    server: 127.0.0.1\n    port: 1\n    protocol:\n      type: http/1.1\n    tls:\n      insecure: true\n";
        // an httpx connector is a valid base, with its own key set
        validate(&dynamic_config(
            hx,
            &r(r#"Connector::Derive({ base: "hx", server: "10.0.0.1", port: 2 })"#),
            "",
        ))
        .await
        .unwrap();
        let e = validate(&dynamic_config(
            hx,
            &r(r#"Connector::Derive({ base: "hx", fwmark: 1 })"#),
            "",
        ))
        .await
        .unwrap_err();
        assert!(
            format!("{e:#}").contains("'fwmark' does not apply to a httpx base"),
            "{e:#}"
        );
    }

    #[tokio::test]
    async fn dynamic_connectors_disabled_rejects_derive_but_not_static() {
        let off = "dynamicConnectors:\n  enabled: false\n";
        let e = validate(&dynamic_config("", DERIVE_RULE, off))
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("dynamicConnectors.enabled is false"),
            "{e:#}"
        );
        let ok = "  - targetScript: |\n      if request.target.port == 1 then Connector::Deny else Connector::Static(\"test_direct\")\n";
        validate(&dynamic_config("", ok, off)).await.unwrap();
    }

    #[test]
    fn dynamic_connectors_config_defaults() {
        let cfg: Config = serde_yaml_ng::from_str("{}").unwrap();
        let d = &cfg.dynamic_connectors;
        assert!(d.enabled);
        assert_eq!(
            (d.max_entries, d.idle_timeout_secs, d.init_timeout_secs),
            (256, 300, 10)
        );
        // defaults are not written back
        assert!(!cfg.to_yaml_string().unwrap().contains("dynamicConnectors"));
        let cfg: Config = serde_yaml_ng::from_str(
            "dynamicConnectors:\n  enabled: false\n  maxEntries: 8\n  idleTimeoutSecs: 5\n  initTimeoutSecs: 2\n",
        )
        .unwrap();
        assert_eq!(
            cfg.dynamic_connectors,
            config::DynamicConnectorsConfig {
                enabled: false,
                max_entries: 8,
                idle_timeout_secs: 5,
                init_timeout_secs: 2
            }
        );
        let again: Config = serde_yaml_ng::from_str(&cfg.to_yaml_string().unwrap()).unwrap();
        assert_eq!(again.dynamic_connectors, cfg.dynamic_connectors);
    }

    #[test]
    fn rules_to_sequence_round_trips_target_scripts() {
        let yaml = "- name: a\n  filter: \"true\"\n  target: deny\n- name: b\n  targetScript: |\n    Connector::Deny\n- targetScript: Connector::Deny\n  filter: request.listener == \"x\"\n";
        let v: Vec<serde_yaml_ng::Value> = serde_yaml_ng::from_str(yaml).unwrap();
        let first = rules::from_config(&v).unwrap();
        let seq = rules_to_sequence(&first);
        assert_eq!(seq[0].get("target").and_then(|t| t.as_str()), Some("deny"));
        assert!(seq[0].get("targetScript").is_none());
        assert!(seq[1].get("target").is_none());
        assert_eq!(
            seq[1].get("targetScript").and_then(|t| t.as_str()),
            Some("Connector::Deny\n")
        );
        assert_eq!(seq[1].get("name").and_then(|n| n.as_str()), Some("b"));
        assert_eq!(
            seq[2].get("filter").and_then(|n| n.as_str()),
            Some("request.listener == \"x\"")
        );
        // and back
        let second = rules::from_config(&seq).unwrap();
        assert_eq!(rules_to_sequence(&second), seq);
        assert_eq!(second[1].target_script(), first[1].target_script());
        // the API form (JSON) too
        let json = serde_json::to_value(&first).unwrap();
        assert_eq!(json[1]["targetScript"], "Connector::Deny\n");
        assert!(json[1].get("target").is_none());
        let back: Vec<Rule> = serde_json::from_value(json).unwrap();
        assert_eq!(back[1].target_script(), Some("Connector::Deny\n"));
    }

    #[tokio::test]
    async fn init_and_hot_reload_bind_target_scripts_and_track_instances() -> Result<()> {
        let yaml = dynamic_config("", DERIVE_RULE, "");
        let mut server = server_from_yaml(&yaml).await;
        server.init().await?;
        {
            let rules = server.rules_manager.rules().await;
            assert_eq!(rules.len(), 1);
            let b = &rules[0].script().unwrap().bindings;
            assert!(b.templates.contains_key("tpl_socks"));
        }
        let (id_tpl, id_direct) = {
            let e = server.entries.read().await;
            assert!(e["tpl_socks"].is_template && !e["test_direct"].is_template);
            (e["tpl_socks"].instance_id, e["test_direct"].instance_id)
        };
        assert_ne!(id_tpl, id_direct);

        // reload with an unchanged template: same instance, same id; the
        // changed template gets a new one
        let new_yaml = yaml.replace(
            "    type: direct\n    template: true\n",
            "    type: direct\n    template: true\n    keepalive: false\n",
        );
        let cfg: Config = serde_yaml_ng::from_str(&new_yaml)?;
        let old_conn = server.entries.read().await["tpl_socks"].connector.clone();
        let old_direct_id = server.entries.read().await["tpl_direct"].instance_id;
        server.apply_config(cfg, false, true).await?;
        let e = server.entries.read().await;
        assert_eq!(e["tpl_socks"].instance_id, id_tpl);
        assert!(Arc::ptr_eq(&e["tpl_socks"].connector, &old_conn));
        assert_ne!(e["tpl_direct"].instance_id, old_direct_id);
        // the live rule was bound against the new snapshot
        let rules = server.rules_manager.rules().await;
        let b = &rules[0].script().unwrap().bindings;
        assert_eq!(b.templates["tpl_socks"].instance_id, id_tpl);
        assert!(Arc::ptr_eq(&b.templates["tpl_socks"].connector, &old_conn));
        Ok(())
    }

    const PROFILES: &str = "tlsProfiles:\n  corp:\n    insecure: true\n";

    const TLS_RULE: &str = r#"  - name: edge
    targetScript: |
      Connector::Httpx({ server: "127.0.0.1", port: 1, protocol: HttpProtocol::H2({}), tlsProfile: "corp" })
"#;

    async fn server_from_file(yaml: &str) -> (ProxyServer, tempfile::NamedTempFile) {
        use std::io::Write;
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(yaml.as_bytes()).unwrap();
        let server = ProxyServer::from_config_file(f.path().to_str().unwrap())
            .await
            .unwrap();
        (server, f)
    }

    async fn profile_ids(server: &ProxyServer) -> (u64, u64) {
        let live = server.tls_profiles.read().await["corp"].instance_id;
        let rules = server.rules_manager.rules().await;
        let bound = rules[0].script().unwrap().bindings.tls_profiles["corp"].instance_id;
        (live, bound)
    }

    #[test]
    fn tls_profiles_round_trip_through_the_config() {
        let cfg: Config = serde_yaml_ng::from_str(&dynamic_config("", TLS_RULE, PROFILES)).unwrap();
        assert!(cfg.tls_profiles["corp"].insecure);
        let again: Config = serde_yaml_ng::from_str(&cfg.to_yaml_string().unwrap()).unwrap();
        assert!(again.tls_profiles["corp"].insecure);
        // not written when there are none
        let none: Config = serde_yaml_ng::from_str("{}").unwrap();
        assert!(none.tls_profiles.is_empty());
        assert!(!none.to_yaml_string().unwrap().contains("tlsProfiles"));
        // a misspelled key is an error
        assert!(serde_yaml_ng::from_str::<Config>("tlsProfiles:\n  a:\n    caa: x\n").is_err());
    }

    #[tokio::test]
    async fn dry_run_validates_tls_profiles_and_their_references() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        validate(&dynamic_config("", TLS_RULE, PROFILES))
            .await
            .unwrap();

        // a certificate that is not there
        let bad = "tlsProfiles:\n  corp:\n    ca: /nonexistent/ca.pem\n";
        let e = validate(&dynamic_config("", TLS_RULE, bad))
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("corp"), "{e:#}");

        // a certificate that is not PEM
        let dir = tempfile::tempdir().unwrap();
        let garbage = dir.path().join("bad.pem");
        std::fs::write(
            &garbage,
            "-----BEGIN CERTIFICATE-----\n???\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let bad = format!("tlsProfiles:\n  corp:\n    ca: {}\n", garbage.display());
        let e = validate(&dynamic_config("", TLS_RULE, &bad))
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("tlsProfile"), "{e:#}");

        // a profile no rule uses is validated too
        let bad = "tlsProfiles:\n  unused:\n    ca: /nonexistent/ca.pem\n";
        let e = validate(&dynamic_config("", DERIVE_RULE, bad))
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("unused"), "{e:#}");

        // a rule names a profile that does not exist
        let e = validate(&dynamic_config("", TLS_RULE, ""))
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("tlsProfile not found: corp"),
            "{e:#}"
        );
        let other = "tlsProfiles:\n  other:\n    insecure: true\n";
        let e = validate(&dynamic_config("", TLS_RULE, other))
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("tlsProfile not found: corp"),
            "{e:#}"
        );
    }

    #[tokio::test]
    async fn init_loads_tls_profiles_and_rejects_bad_ones() -> Result<()> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut server = server_from_yaml(&dynamic_config("", TLS_RULE, PROFILES)).await;
        server.init().await?;
        assert_eq!(server.tls_profiles.read().await.len(), 1);
        let (live, bound) = profile_ids(&server).await;
        assert_eq!(live, bound, "rules are bound to the live profile");

        let bad = "tlsProfiles:\n  corp:\n    ca: /nonexistent/ca.pem\n";
        let mut server = server_from_yaml(&dynamic_config("", TLS_RULE, bad)).await;
        let e = server.init().await.unwrap_err();
        assert!(format!("{e:#}").contains("corp"), "{e:#}");
        Ok(())
    }

    #[tokio::test]
    async fn hot_reload_keeps_unchanged_profiles_and_force_refresh_rebuilds_them() -> Result<()> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let yaml = dynamic_config("", TLS_RULE, PROFILES);
        let (mut server, _file) = server_from_file(&yaml).await;
        server.init().await?;
        let (id0, bound0) = profile_ids(&server).await;
        assert_eq!(id0, bound0);
        let entry0 = server.tls_profiles.read().await["corp"].clone();
        // warm the ALPN cache: a reused profile keeps it
        entry0.for_alpn(&[b"h2"])?;

        // the same configuration: the entry, its id and its cache stay
        let cfg: Config = serde_yaml_ng::from_str(&yaml)?;
        server.apply_config(cfg, false, true).await?;
        let (id1, bound1) = profile_ids(&server).await;
        assert_eq!((id1, bound1), (id0, id0));
        assert!(Arc::ptr_eq(
            &entry0,
            &server.tls_profiles.read().await["corp"]
        ));
        assert_eq!(entry0.cached_alpn_lists(), 2);

        // a changed profile is rebuilt
        let changed = yaml.replace(
            "insecure: true",
            "insecure: true\n    disableEarlyData: true",
        );
        let cfg: Config = serde_yaml_ng::from_str(&changed)?;
        server.apply_config(cfg, false, true).await?;
        let (id2, bound2) = profile_ids(&server).await;
        assert_ne!(id2, id0);
        assert_eq!(bound2, id2, "the rule is bound to the new profile");

        // a dry run (as `-t` or /config/validate) touches nothing live
        let cfg: Config = serde_yaml_ng::from_str(&yaml)?;
        server.validate_config(&cfg).await?;
        assert_eq!(profile_ids(&server).await, (id2, id2));

        // `reload_from_disk` reads the certificate files again, even when the
        // configuration did not change: a new instance id retires pool entries
        // built from the old profile
        let (_, _summary) = server.reload_from_disk().await?;
        let (id3, bound3) = profile_ids(&server).await;
        assert_ne!(id3, id2);
        assert_eq!(bound3, id3);
        let (_, _) = server.reload_from_disk().await?;
        let (id4, _) = profile_ids(&server).await;
        assert_ne!(id4, id3);
        Ok(())
    }

    #[tokio::test]
    async fn a_reload_that_drops_a_used_profile_fails_and_keeps_the_live_one() -> Result<()> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut server = server_from_yaml(&dynamic_config("", TLS_RULE, PROFILES)).await;
        server.init().await?;
        let (id, _) = profile_ids(&server).await;
        let cfg: Config = serde_yaml_ng::from_str(&dynamic_config("", TLS_RULE, ""))?;
        assert!(server.apply_config(cfg, false, true).await.is_err());
        assert_eq!(profile_ids(&server).await, (id, id));
        Ok(())
    }

    #[tokio::test]
    async fn set_rules_live_checks_tls_profiles() -> Result<()> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut server =
            server_from_yaml(&dynamic_config("", "  - target: test_direct\n", PROFILES)).await;
        server.init().await?;
        let ok: Vec<Rule> = serde_json::from_value(serde_json::json!([{
            "name": "api",
            "targetScript": "Connector::Socks({ server: \"h\", port: 1, tlsProfile: \"corp\" })"
        }]))?;
        server
            .set_rules_live(ok.into_iter().map(Arc::new).collect(), false)
            .await?;
        let bad: Vec<Rule> = serde_json::from_value(serde_json::json!([{
            "targetScript": "Connector::Socks({ server: \"h\", port: 1, tlsProfile: \"nope\" })"
        }]))?;
        let e = server
            .set_rules_live(bad.into_iter().map(Arc::new).collect(), false)
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("tlsProfile not found: nope"),
            "{e:#}"
        );
        assert_eq!(server.rules_manager.rules().await[0].name(), Some("api"));
        Ok(())
    }

    #[tokio::test]
    async fn reload_applies_new_pool_limits() -> Result<()> {
        let mut server = server_from_yaml(&dynamic_config("", DERIVE_RULE, "")).await;
        server.init().await?;
        assert_eq!(server.dynamic_pool.config().max_entries, 256);
        let limits =
            "dynamicConnectors:\n  maxEntries: 3\n  idleTimeoutSecs: 7\n  initTimeoutSecs: 2\n";
        let cfg: Config = serde_yaml_ng::from_str(&dynamic_config("", DERIVE_RULE, limits))?;
        server.apply_config(cfg, false, true).await?;
        let c = server.dynamic_pool.config();
        assert_eq!(
            (c.max_entries, c.idle_timeout_secs, c.init_timeout_secs),
            (3, 7, 2)
        );
        // a dry run does not change them
        let cfg: Config = serde_yaml_ng::from_str(&dynamic_config(
            "",
            DERIVE_RULE,
            "dynamicConnectors:\n  maxEntries: 99\n",
        ))?;
        server.validate_config(&cfg).await?;
        assert_eq!(server.dynamic_pool.config().max_entries, 3);
        Ok(())
    }

    #[tokio::test]
    async fn previews_build_nothing_and_leave_the_pool_empty() -> Result<()> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut server =
            server_from_yaml(&dynamic_config("", "  - target: test_direct\n", PROFILES)).await;
        server.init().await?;
        let props = Arc::new(crate::context::ContextProps::default());
        let d = server
            .preview_target_script(
                r#"Connector::Httpx({ server: "127.0.0.1", port: 1, tlsProfile: "corp" })"#,
                props.clone(),
            )
            .await?;
        match d {
            RuleDecision::Dynamic { spec, detail, .. } => {
                assert!(spec.is_pooled());
                assert_eq!(detail, "httpx+h1://127.0.0.1:1");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(server.dynamic_pool_len(), 0);
        let e = server
            .preview_target_script(r#"Connector::Static("nope")"#, props.clone())
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("connector not found: nope"),
            "{e:#}"
        );
        let e = server
            .preview_target_script(
                r#"Connector::Http({ server: "h", port: 1, tlsProfile: "nope" })"#,
                props.clone(),
            )
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("tlsProfile not found: nope"),
            "{e:#}"
        );
        assert_eq!(server.dynamic_pool_len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_dynamic_build_counts_as_a_rule_error_and_records_the_target() -> Result<()> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let rule = "  - name: bad\n    targetScript: |\n      Connector::Httpx({ server: \"127.0.0.1\", port: 1, tag: \"edge\" })\n";
        let mut server = server_from_yaml(&dynamic_config("", rule, PROFILES)).await;
        server.init().await?;
        let server = Arc::new(server);
        // a pooled connector cannot be built once the pool is shut down
        server.dynamic_pool.shutdown_all().await;
        let mgr = Arc::new(crate::context::ContextManager::default());
        let ctx = mgr
            .create_context("l".to_string(), ([127, 0, 0, 1], 5000).into())
            .await;
        ctx.write()
            .await
            .set_target(crate::context::TargetAddress::DomainPort(
                "example.com".to_string(),
                80,
            ));
        assert_eq!(server.rules_manager.rules().await[0].error_count(), 0);
        server.process_request(ctx.clone()).await;
        assert_eq!(server.rules_manager.rules().await[0].error_count(), 1);
        let props = ctx.read().await.props().clone();
        assert_eq!(props.connector.as_deref(), Some("edge"));
        assert_eq!(
            props.connector_detail.as_deref(),
            Some("httpx+h1://127.0.0.1:1")
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_reload_keeps_the_live_rules() -> Result<()> {
        let mut server = server_from_yaml(&dynamic_config("", DERIVE_RULE, "")).await;
        server.init().await?;
        let bad = dynamic_config(
            "",
            "  - targetScript: |\n      Connector::Derive({ base: \"tpl_direct\", port: 1 })\n",
            "",
        );
        let cfg: Config = serde_yaml_ng::from_str(&bad)?;
        assert!(server.apply_config(cfg, false, true).await.is_err());
        let rules = server.rules_manager.rules().await;
        assert_eq!(rules[0].name(), Some("dyn"));
        Ok(())
    }

    #[tokio::test]
    async fn set_rules_live_accepts_target_scripts_and_rejects_bad_ones() -> Result<()> {
        let mut server =
            server_from_yaml(&dynamic_config("", "  - target: test_direct\n", "")).await;
        server.init().await?;
        let ok: Vec<Rule> = serde_json::from_value(serde_json::json!([
            { "name": "api", "targetScript": "Connector::Derive({ base: \"tpl_socks\", port: 5 })" }
        ]))?;
        server
            .set_rules_live(ok.into_iter().map(Arc::new).collect(), false)
            .await?;
        assert!(
            server.rules_manager.rules().await[0]
                .target_script()
                .is_some()
        );
        let seq = server.current_config().await.rules;
        assert!(seq[0].get("targetScript").is_some());
        for bad in [
            serde_json::json!([{ "target": "deny", "targetScript": "Connector::Deny" }]),
            serde_json::json!([{ "filter": "true" }]),
            serde_json::json!([{ "target": "tpl_socks" }]),
            serde_json::json!([{ "targetScript": "Connector::Static(\"tpl_socks\")" }]),
            serde_json::json!([{ "targetScript": "Connector::Derive({ base: \"tpl_socks\", fwmark: 1 })" }]),
        ] {
            let rules: Vec<Rule> = serde_json::from_value(bad.clone())?;
            assert!(
                server
                    .set_rules_live(rules.into_iter().map(Arc::new).collect(), false)
                    .await
                    .is_err(),
                "{bad}"
            );
        }
        // the live rules are untouched
        assert_eq!(server.rules_manager.rules().await[0].name(), Some("api"));
        Ok(())
    }

    #[tokio::test]
    async fn test_proxy_server_construction() -> Result<()> {
        // Create a temporary config file
        let mut temp_file = NamedTempFile::new()?;
        temp_file.write_all(create_test_config().as_bytes())?;
        let config_path = temp_file.path().to_str().unwrap();

        // Test construction
        let server = ProxyServer::from_config_file(config_path).await?;

        // Verify basic structure
        assert_eq!(server.timeouts.read().await.idle, 300);
        assert_eq!(server.io_params.read().await.buffer_size, 8192);
        assert!(!server.io_params.read().await.use_splice);
        assert!(!server.listeners.read().await.is_empty());
        assert!(!server.connectors.read().await.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn test_proxy_server_init_contexts() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        temp_file.write_all(create_test_config().as_bytes())?;
        let config_path = temp_file.path().to_str().unwrap();

        let mut server = ProxyServer::from_config_file(config_path).await?;

        // Test context initialization
        server.init_contexts().await?;

        // Verify contexts are initialized
        assert!(server.contexts.default_timeout() > 0);

        Ok(())
    }

    #[tokio::test]
    async fn test_proxy_server_init_listeners() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        temp_file.write_all(create_test_config().as_bytes())?;
        let config_path = temp_file.path().to_str().unwrap();

        let mut server = ProxyServer::from_config_file(config_path).await?;

        // Test listener initialization
        server.init_listeners().await?;

        // Verify listeners exist
        assert!(!server.listeners.read().await.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn test_proxy_server_init_connectors() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        temp_file.write_all(create_test_config().as_bytes())?;
        let config_path = temp_file.path().to_str().unwrap();

        let mut server = ProxyServer::from_config_file(config_path).await?;

        // Test connector initialization
        server.init_connectors().await?;

        // Verify connectors exist
        assert!(!server.connectors.read().await.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn test_proxy_server_setup_connector_registry() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        temp_file.write_all(create_test_config().as_bytes())?;
        let config_path = temp_file.path().to_str().unwrap();

        let server = ProxyServer::from_config_file(config_path).await?;

        // Test connector registry setup (should not fail)
        server.setup_connector_registry().await?;

        Ok(())
    }

    #[tokio::test]
    async fn test_proxy_server_init_rules() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        temp_file.write_all(create_test_config().as_bytes())?;
        let config_path = temp_file.path().to_str().unwrap();

        let server = ProxyServer::from_config_file(config_path).await?;

        // Test rules initialization
        server.init_rules().await?;

        // Verify rules are set
        let rules = server.rules_manager.rules().await;
        assert!(!rules.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn test_proxy_server_full_init() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        temp_file.write_all(create_test_config().as_bytes())?;
        let config_path = temp_file.path().to_str().unwrap();

        let mut server = ProxyServer::from_config_file(config_path).await?;

        // Test full initialization sequence
        server.init().await?;

        // Verify all components are initialized
        let rules = server.rules_manager.rules().await;
        assert!(!rules.is_empty());
        assert!(!server.listeners.read().await.is_empty());
        assert!(!server.connectors.read().await.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn test_context_manager_graceful_methods() -> Result<()> {
        let manager = Arc::new(ContextManager::default());

        // Test alive_count on empty manager
        assert_eq!(manager.alive_count(), 0);

        // Create a test context
        let ctx = manager
            .create_context("test_listener".to_string(), ([127, 0, 0, 1], 8080).into())
            .await;

        // Test alive_count with one context
        assert_eq!(manager.alive_count(), 1);

        // Test wait_for_termination with timeout (should return false quickly since context is alive)
        let result = manager
            .wait_for_termination(Duration::from_millis(100))
            .await;
        assert!(!result, "Should timeout since context is still alive");

        // Drop the context
        drop(ctx);

        // Give some time for cleanup
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Test that count drops back to 0
        assert_eq!(manager.alive_count(), 0);

        // Test wait_for_termination should succeed now
        let result = manager
            .wait_for_termination(Duration::from_millis(100))
            .await;
        assert!(result, "Should return true since no contexts are alive");

        Ok(())
    }

    #[tokio::test]
    async fn test_graceful_shutdown_phases() -> Result<()> {
        // This test verifies the graceful shutdown implementation can be constructed
        // A full integration test would require setting up actual network listeners

        let mut temp_file = NamedTempFile::new()?;
        temp_file.write_all(create_test_config().as_bytes())?;
        let config_path = temp_file.path().to_str().unwrap();

        let mut server = ProxyServer::from_config_file(config_path).await?;
        server.init().await?;

        // Verify that the server has the necessary components for graceful shutdown
        assert!(
            server.runtime.lock().await.is_none(),
            "runtime should be None before start"
        );

        // Verify contexts manager has the new methods
        assert_eq!(server.contexts.alive_count(), 0);

        let wait_result = server
            .contexts
            .wait_for_termination(Duration::from_millis(10))
            .await;
        assert!(
            wait_result,
            "Should return true immediately when no contexts are alive"
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_efficient_wait_for_termination() -> Result<()> {
        let manager = Arc::new(ContextManager::default());

        // Test immediate return when no contexts
        let start = std::time::Instant::now();
        let result = manager.wait_for_termination(Duration::from_secs(1)).await;
        let elapsed = start.elapsed();

        assert!(result, "Should return true immediately when no contexts");
        assert!(
            elapsed < Duration::from_millis(100),
            "Should return quickly, got {:?}",
            elapsed
        );

        // Create contexts that will be dropped in a background task
        let ctx1 = manager
            .create_context("test1".to_string(), ([127, 0, 0, 1], 8080).into())
            .await;
        let ctx2 = manager
            .create_context("test2".to_string(), ([127, 0, 0, 1], 8081).into())
            .await;

        assert_eq!(manager.alive_count(), 2);

        // Start waiting in background
        let manager_clone = manager.clone();
        let wait_task = tokio::spawn(async move {
            let start = std::time::Instant::now();
            let result = manager_clone
                .wait_for_termination(Duration::from_secs(2))
                .await;
            (result, start.elapsed())
        });

        // Give wait_task time to start waiting
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Drop contexts to trigger notification
        drop(ctx1);
        tokio::time::sleep(Duration::from_millis(10)).await; // Allow drop to process
        drop(ctx2);
        tokio::time::sleep(Duration::from_millis(10)).await; // Allow drop to process

        // Wait should complete efficiently via notification
        let (result, elapsed) = wait_task.await.unwrap();
        assert!(result, "Should return true when contexts are terminated");
        assert!(
            elapsed < Duration::from_millis(500),
            "Should complete quickly via notification, got {:?}",
            elapsed
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_robust_abort_all_contexts() -> Result<()> {
        let manager = Arc::new(ContextManager::default());

        // Create several test contexts
        let contexts: Vec<_> = (0..3)
            .map(|i| {
                let manager = manager.clone();
                tokio::spawn(async move {
                    manager
                        .create_context(
                            format!("test_listener_{}", i),
                            ([127, 0, 0, 1], 8080 + i as u16).into(),
                        )
                        .await
                })
            })
            .collect();

        let mut created_contexts = Vec::new();
        for handle in contexts {
            created_contexts.push(handle.await.unwrap());
        }

        assert_eq!(manager.alive_count(), 3);

        // Test robust abort - should handle all contexts gracefully
        let start = std::time::Instant::now();
        manager.abort_all_contexts().await;
        let elapsed = start.elapsed();

        // Should complete in reasonable time
        assert!(
            elapsed < Duration::from_secs(1),
            "Abort should complete quickly, got {:?}",
            elapsed
        );

        // Drop the context references to allow them to be fully cleaned up
        drop(created_contexts);

        // Give time for cleanup
        tokio::time::sleep(Duration::from_millis(100)).await;

        // All contexts should be gone after dropping the strong references
        let final_count = manager.alive_count();
        assert_eq!(
            final_count, 0,
            "All contexts should be cleaned up after dropping references"
        );

        // Test that abort on empty manager is safe
        manager.abort_all_contexts().await; // Should not panic or hang

        Ok(())
    }

    #[tokio::test]
    async fn test_cancellation_token_mechanism() -> Result<()> {
        let manager = Arc::new(ContextManager::default());

        // Create a test context
        let ctx = manager
            .create_context("test_listener".to_string(), ([127, 0, 0, 1], 8080).into())
            .await;

        // Verify cancellation token is initially not cancelled
        {
            let ctx_lock = ctx.read().await;
            assert!(!ctx_lock.cancellation_token().is_cancelled());
        }

        // Test the abort mechanism through abort_all_contexts
        manager.abort_all_contexts().await;

        // Verify cancellation token is now cancelled
        {
            let ctx_lock = ctx.read().await;
            assert!(
                ctx_lock.cancellation_token().is_cancelled(),
                "Token should be cancelled after abort"
            );
        }

        // Verify that the cancellation token can be detected
        let token_cancelled = {
            let ctx_lock = ctx.read().await;
            ctx_lock.cancellation_token().clone()
        };

        // This should complete immediately since token is already cancelled
        let start = std::time::Instant::now();
        token_cancelled.cancelled().await;
        let elapsed = start.elapsed();

        assert!(
            elapsed < Duration::from_millis(10),
            "Cancelled token should resolve immediately, got {:?}",
            elapsed
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_wait_for_termination_timeout() -> Result<()> {
        let manager = Arc::new(ContextManager::default());

        // Create a context and keep it alive
        let _ctx = manager
            .create_context("persistent".to_string(), ([127, 0, 0, 1], 8080).into())
            .await;

        // Test timeout behavior
        let start = std::time::Instant::now();
        let result = manager
            .wait_for_termination(Duration::from_millis(200))
            .await;
        let elapsed = start.elapsed();

        assert!(!result, "Should timeout and return false");
        assert!(
            elapsed >= Duration::from_millis(190),
            "Should wait close to full timeout"
        );
        assert!(
            elapsed < Duration::from_millis(300),
            "Should not wait too long beyond timeout"
        );

        Ok(())
    }

    // ✅ COMPLETED: Integration Tests
    //
    // Comprehensive integration tests have been implemented in tests/graceful_shutdown_tests.rs:
    // ✅ Real TCP listeners and connections via HTTP CONNECT proxy
    // ✅ Multiple concurrent connection testing
    // ✅ Shutdown behavior under load with ongoing traffic
    // ✅ Timeout configuration validation
    // ✅ Context manager graceful shutdown methods
    // ✅ Resource cleanup verification (contexts, cancellation tokens)
    //
    // Test coverage includes:
    // ✅ Real network sockets with echo servers
    // ✅ HTTP proxy tunneling through CONNECT method
    // ✅ Concurrent connection handling during shutdown
    // ✅ Configuration parsing and timeout validation

    // ✅ COMPLETED: Core Architectural Improvements
    //
    // Major improvements have been implemented:
    //
    // ✅ 1. CONTEXT SHUTDOWN ARCHITECTURE - COMPLETED
    //    ✅ Added CancellationToken to Context for cooperative shutdown
    //    ✅ Context monitors cancellation token in copy_bidi loops
    //    ✅ Graceful termination instead of forcing locks/streams
    //    ✅ Ongoing transfers complete naturally via cancellation signals
    //
    // ✅ 2. CONFIGURATION - COMPLETED
    //    ✅ Configurable shutdown timeouts (shutdownConnection, shutdownListener)
    //    ✅ Integrated into existing timeouts section in config.yaml
    //    ✅ Proper defaults (30s connections, 5s listeners)
    //    ✅ Full configuration validation and testing
    //
    // 🔄 REMAINING FUTURE IMPROVEMENTS:
    //
    // ⚠️ 3. PROTOCOL-SPECIFIC SHUTDOWN
    //    Problem: Generic stream.shutdown() doesn't respect protocol semantics
    //    Solution: Add shutdown() method to Listener and Connector traits
    //    - HTTP: Send Connection: close, complete current request
    //    - SOCKS: Send proper close notification if protocol supports it
    //    - QUIC: Use connection.close() with appropriate error code
    //    - SSH: Send SSH_MSG_DISCONNECT before closing
    //
    // ⚠️ 4. LISTENER SHUTDOWN COORDINATION
    //    Problem: Listeners stop via tokio::select! but don't coordinate
    //    Solution: Add explicit shutdown coordination
    //    - Listeners should finish accepting current connection
    //    - Gracefully reject new connections with appropriate error
    //    - Wait for in-flight handshakes (TLS, SOCKS auth) to complete
    //
    // ⚠️ 5. METRICS AND OBSERVABILITY
    //    Problem: Limited visibility into shutdown process
    //    Solution: Add detailed shutdown metrics
    //    - Track connections by state during shutdown
    //    - Measure time spent in each shutdown phase
    //    - Expose shutdown progress via /metrics endpoint

    #[tokio::test]
    async fn test_proxy_server_verify() -> Result<()> {
        let mut temp_file = NamedTempFile::new()?;
        temp_file.write_all(create_test_config().as_bytes())?;
        let config_path = temp_file.path().to_str().unwrap();

        let mut server = ProxyServer::from_config_file(config_path).await?;
        server.init().await?;

        // Test component verification
        server.verify().await?;

        Ok(())
    }

    #[tokio::test]
    async fn test_invalid_config_file() {
        let result = ProxyServer::from_config_file("nonexistent_file.yaml").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_malformed_config() {
        let mut temp_file = NamedTempFile::new().unwrap();
        temp_file.write_all(b"invalid: yaml: content:").unwrap();
        let config_path = temp_file.path().to_str().unwrap();

        let result = ProxyServer::from_config_file(config_path).await;
        assert!(result.is_err());
    }
}
