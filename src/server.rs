use anyhow::{Context, Result, anyhow};
use serde::Serialize;
use std::{
    collections::HashMap,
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
    connectors::{self, ConnectorRegistry},
    context::{ContextManager, ContextRef, ContextRefOps, ContextState},
    listeners::{self, Listener},
    rules::{self, Rule, RulesManager},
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
    rules: Vec<Arc<Rule>>,
    restart_required: Vec<String>,
    warnings: Vec<String>,
}

pub struct ProxyServer {
    pub rules_manager: RulesManager,
    pub listeners: RwLock<HashMap<String, Arc<dyn Listener>>>,
    pub connectors: RwLock<ConnectorRegistry>,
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
            RulesManager::prepare_rules(rules, &connectors).await?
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
            let fresh_rules = rules::from_config(&new_cfg.rules)?;
            self.rules_manager
                .set_rules(fresh_rules, &validated.connectors)
                .await?;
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
            let old_raw: HashMap<String, serde_yaml_ng::Value> = self
                .current_config
                .read()
                .await
                .connectors
                .iter()
                .filter_map(|v| {
                    v.get("name")
                        .and_then(|n| n.as_str())
                        .map(|n| (n.to_owned(), v.clone()))
                })
                .collect();
            let new_raw: HashMap<String, serde_yaml_ng::Value> = cfg
                .connectors
                .iter()
                .filter_map(|v| {
                    v.get("name")
                        .and_then(|n| n.as_str())
                        .map(|n| (n.to_owned(), v.clone()))
                })
                .collect();
            let live_connectors = self.connectors.read().await.clone();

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
                    continue;
                }
                if let Some(connector_mut) = Arc::get_mut(c) {
                    connector_mut.init().await.with_context(|| {
                        format!("Failed to initialize connector {}", connector_mut.name())
                    })?;
                }
            }
        }

        setup_connector_registry_for(&connectors)?;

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

        let mut rules = rules::from_config(&cfg.rules)?;
        for r in rules.iter_mut() {
            if let Some(rule_mut) = Arc::get_mut(r) {
                rule_mut
                    .init()
                    .await
                    .with_context(|| "Failed to initialize rule")?;
            }
            if r.target_name() != "deny" && !connectors.contains_key(r.target_name()) {
                return Err(anyhow!("rule target not found: {}", r.target_name()));
            }
        }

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

    async fn init_connectors(&mut self) -> Result<()> {
        let mut connectors = self.connectors.write().await;
        for c in connectors.values_mut() {
            if let Some(connector_mut) = Arc::get_mut(c) {
                connector_mut.init().await.context(format!(
                    "Failed to initialize connector {}",
                    connector_mut.name()
                ))?;
            } else {
                return Err(anyhow!(
                    "Cannot get mutable reference to connector during initialization"
                ));
            }
        }
        Ok(())
    }

    async fn setup_connector_registry(&self) -> Result<()> {
        let connectors = self.connectors.read().await;
        setup_connector_registry_for(&connectors)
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
        self.rules_manager
            .set_rules(rules::from_config(&self.rules_config)?, &connectors)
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

    async fn process_request(self: &Arc<Self>, ctx: ContextRef) {
        let connector = match self.rules_manager.eval_rules(&ctx).await {
            Some(connector) => connector,
            None => {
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

        ctx.write()
            .await
            .set_state(ContextState::ServerConnecting)
            .set_connector(connector.name().to_owned());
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

fn setup_connector_registry_for(connectors: &ConnectorRegistry) -> Result<()> {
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
            if let Some(filter) = r.filter_str() {
                map.insert(
                    serde_yaml_ng::Value::String("filter".to_string()),
                    serde_yaml_ng::Value::String(filter.to_string()),
                );
            }
            map.insert(
                serde_yaml_ng::Value::String("target".to_string()),
                serde_yaml_ng::Value::String(r.target_name().to_string()),
            );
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
