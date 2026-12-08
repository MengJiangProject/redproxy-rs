use crate::{
    Config, ProxyServer, TargetAddress, VERSION,
    context::{ContextProps, Feature},
    rules::{
        Rule, RuleDecision,
        script_ext::{compile_script, script_globals},
    },
    server::ReloadSummary,
};
use anyhow::{Error, Result, anyhow, ensure};
use axum::{
    Json, Router,
    body::Body,
    extract::{Extension, Query, Request},
    http::{
        HeaderValue, Response, StatusCode,
        header::{
            self, ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN, VARY,
        },
    },
    middleware::{self, Next},
    response::IntoResponse,
    routing::{get, post},
};
use futures::StreamExt;
use milu::script::Type;
use prometheus::{
    Encoder, HistogramVec, IntCounterVec, TextEncoder, register_histogram_vec,
    register_int_counter_vec,
};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
};
use tower_http::{services::ServeDir, set_header::SetResponseHeaderLayer, trace::TraceLayer};
use tracing::{error, info};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MetricsServer {
    pub bind: SocketAddr,

    #[serde(default = "default_prefix", alias = "api_prefix")]
    pub api_prefix: String,

    #[serde(default = "default_ui_source")]
    pub ui: Option<String>,

    #[serde(default = "default_history_size", alias = "history_size")]
    pub history_size: usize,

    #[serde(default = "default_cors")]
    pub cors: String,
}

fn default_prefix() -> String {
    "/api".into()
}

fn default_cors() -> String {
    "*".into()
}

#[cfg(feature = "embedded-ui")]
fn default_ui_source() -> Option<String> {
    Some("<embedded>".into())
}
#[cfg(not(feature = "embedded-ui"))]
fn default_ui_source() -> Option<String> {
    None
}

fn default_history_size() -> usize {
    100
}

impl MetricsServer {
    pub fn init(&mut self) -> Result<()> {
        if let Some(ui) = &self.ui {
            #[cfg(feature = "embedded-ui")]
            if ui == "<embedded>" {
                return Ok(());
            }
            let path = std::path::Path::new(ui);
            ensure!(path.is_dir(), "not an accessible directory: {}", ui);
        }
        Ok(())
    }

    pub fn build_router(&self, state: Arc<ProxyServer>) -> Result<Router> {
        let cors_header =
            HeaderValue::from_str(&self.cors).unwrap_or_else(|_| HeaderValue::from_static("*"));
        let api = Self::api_router_with_cors(state, Some(cors_header.clone()));

        let ui = ui_service(self.ui.as_deref())?.layer(SetResponseHeaderLayer::if_not_present(
            ACCESS_CONTROL_ALLOW_ORIGIN,
            cors_header,
        ));

        Ok(ui
            .nest(&self.api_prefix, api)
            .layer(SetResponseHeaderLayer::if_not_present(
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=3600"),
            ))
            .layer(TraceLayer::new_for_http()))
    }

    pub async fn listen(self: Arc<Self>, state: Arc<ProxyServer>) -> Result<()> {
        let root = self.build_router(state)?;

        tokio::spawn(async move {
            info!("metrics server listening on {}", self.bind);
            match tokio::net::TcpListener::bind(self.bind).await {
                Ok(listener) => {
                    if let Err(e) = axum::serve(listener, root.into_make_service()).await {
                        error!("Metrics server error: {}", e);
                    }
                }
                Err(e) => {
                    error!("Failed to bind metrics server to {}: {}", self.bind, e);
                }
            }
        });

        Ok(())
    }

    pub fn api_router(state: Arc<ProxyServer>) -> Router {
        Self::api_router_with_cors(state, None)
    }

    fn api_router_with_cors(state: Arc<ProxyServer>, cors_header: Option<HeaderValue>) -> Router {
        let monitoring = Router::new()
            .route("/status", get(get_status))
            .route("/live", get(get_alive))
            .route("/history", get(get_history))
            .route("/rules", get(get_rules).post(post_rules))
            .route("/metrics", get(get_metrics))
            .route("/logrotate", post(post_logrotate));

        let monitoring = if let Some(cors) = cors_header {
            monitoring.layer(SetResponseHeaderLayer::if_not_present(
                ACCESS_CONTROL_ALLOW_ORIGIN,
                cors,
            ))
        } else {
            monitoring
        };

        // Config endpoints can read/write secrets (passwords, credentials, SSH keys/passphrases);
        // enforce same-origin access and never attach wildcard CORS headers to them.
        let config_admin = Router::new()
            .route("/config", get(get_config).put(put_config).post(put_config))
            .route("/config/validate", post(validate_config))
            .route("/config/reload", post(reload_config))
            .route("/scripts/test", post(test_script))
            .layer(middleware::from_fn(require_same_origin))
            .layer(SetResponseHeaderLayer::if_not_present(
                VARY,
                HeaderValue::from_static("Origin, Sec-Fetch-Site"),
            ));

        monitoring
            .merge(config_admin)
            .layer(Extension(state))
            .layer(SetResponseHeaderLayer::if_not_present(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            ))
    }
}

async fn require_same_origin(req: Request, next: Next) -> Response<Body> {
    if let Some(fetch_site) = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        && !matches!(fetch_site, "same-origin" | "none")
    {
        return forbidden_cross_origin(
            "Cross-origin access to configuration endpoints is forbidden",
        );
    }

    if let Some(origin) = req.headers().get(ORIGIN).and_then(|v| v.to_str().ok()) {
        let Some(host) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) else {
            return forbidden_cross_origin("Missing Host header for origin check");
        };
        let Ok(parsed) = url::Url::parse(origin) else {
            return forbidden_cross_origin("Invalid Origin header");
        };
        let Some(origin_host) = parsed.host_str() else {
            return forbidden_cross_origin("Origin header missing host");
        };
        let origin_authority = match parsed.port() {
            Some(port) => format!("{origin_host}:{port}"),
            None => origin_host.to_string(),
        };
        let host_matches = origin_authority.eq_ignore_ascii_case(host)
            || match (parsed.scheme(), parsed.port()) {
                ("http", None) => format!("{origin_host}:80").eq_ignore_ascii_case(host),
                ("https", None) => format!("{origin_host}:443").eq_ignore_ascii_case(host),
                _ => false,
            };
        if !host_matches {
            return forbidden_cross_origin(
                "Cross-origin access to configuration endpoints is forbidden",
            );
        }
    }

    next.run(req).await
}

fn forbidden_cross_origin(msg: &str) -> Response<Body> {
    let body = serde_json::json!({ "error": msg }).to_string();
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn ui_service(ui: Option<&str>) -> Result<Router> {
    if let Some(ui) = ui {
        #[cfg(feature = "embedded-ui")]
        if ui == "<embedded>" {
            return Ok(embedded_ui::app());
        }
        Ok(Router::new().fallback_service(ServeDir::new(ui)))
    } else {
        Ok(Router::new())
    }
}

use std::sync::OnceLock;

struct HttpMetrics {
    counter: IntCounterVec,
    histogram: HistogramVec,
}

impl HttpMetrics {
    fn new() -> Self {
        Self {
            counter: register_int_counter_vec!(
                "http_requests_total",
                "Number of HTTP requests made.",
                &["handler"]
            )
            .expect("Failed to register HTTP counter metric"),
            histogram: register_histogram_vec!(
                "http_request_duration_seconds",
                "The HTTP request latencies in seconds.",
                &["handler"],
                vec![
                    0.001, 0.0025, 0.005, 0.0075, 0.010, 0.025, 0.050, 0.075, 0.100, 0.250, 0.500,
                    0.750,
                ]
            )
            .expect("Failed to register HTTP histogram metric"),
        }
    }
}

static HTTP_METRICS: OnceLock<HttpMetrics> = OnceLock::new();

fn http_metrics() -> &'static HttpMetrics {
    HTTP_METRICS.get_or_init(HttpMetrics::new)
}

macro_rules! handler {
    ( $name:ident ( $($aname:ident : $atype:ty),* ) -> $rtype:ty $body:block ) => {
        async fn $name ($($aname : $atype),*) -> $rtype {
            http_metrics().counter.with_label_values(&[stringify!($name)]).inc();
            let timer = http_metrics().histogram
                .with_label_values(&[stringify!($name)])
                .start_timer();
            let ret = { $body };
            timer.stop_and_record();
            ret
        }
    };
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FeaturesInfo {
    quic: bool,
    h3: bool,
    ssh: bool,
    tproxy: bool,
    metrics: bool,
    embedded_ui: bool,
}

handler!(get_status(state: Extension<Arc<ProxyServer>>) -> impl IntoResponse {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Status {
        version: String,
        listeners: Vec<String>,
        connectors: Vec<String>,
        features: FeaturesInfo,
        os: String,
        config_path: Option<String>,
        uptime_secs: u64,
        alive_count: usize,
        history_count: usize,
        rules_count: usize,
        has_access_log: bool,
    }
    let listeners = state.listener_names().await;
    let connectors = state.connector_names().await;
    let history_count = state.contexts.terminated.lock().await.len();
    let rules_count = state.rules_manager.rules().await.len();
    let has_access_log = state.contexts.access_log().await.is_some();
    Json(Status {
        version: VERSION.to_string(),
        listeners,
        connectors,
        features: FeaturesInfo {
            quic: cfg!(feature = "quic"),
            h3: cfg!(feature = "h3"),
            ssh: cfg!(feature = "ssh"),
            tproxy: cfg!(any(target_os = "android", target_os = "linux")),
            metrics: cfg!(feature = "metrics"),
            embedded_ui: cfg!(feature = "embedded-ui"),
        },
        os: std::env::consts::OS.to_string(),
        config_path: state
            .config_path
            .as_ref()
            .map(|p| p.display().to_string()),
        uptime_secs: state.started_at.elapsed().as_secs(),
        alive_count: state.contexts.alive_count(),
        history_count,
        rules_count,
        has_access_log,
    })
});

handler!(get_alive(state: Extension<Arc<ProxyServer>>) -> impl IntoResponse {
    Json(
        futures::stream::iter(
            state
                .contexts
                .alive
                .lock()
                .await
                .values()
                .filter_map(Weak::upgrade),
        )
        .then(|x| async move { x.read().await.props().clone() })
        .collect::<Vec<_>>()
        .await,
    )
});

handler!(get_history(state: Extension<Arc<ProxyServer>>) -> impl IntoResponse {
    Json(
        state
            .contexts
            .terminated
            .lock()
            .await
            .iter()
            .cloned()
            .collect::<Vec<_>>(),
    )
});

handler!(get_rules(state: Extension<Arc<ProxyServer>>) -> impl IntoResponse {
    Json(state.rules_manager.rules().await.clone())
});

#[derive(Deserialize, Default)]
struct RulesQuery {
    #[serde(default)]
    persist: bool,
}

handler!(post_rules(
    state: Extension<Arc<ProxyServer>>,
    query: Query<RulesQuery>,
    rules: Json<Vec<Arc<Rule>>>
) -> Result<impl IntoResponse, MyError> {
    state
        .set_rules_live(rules.0, query.persist)
        .await
        .map_err(MyError::bad_request)?;
    Ok(Json(state.rules_manager.rules().await.clone()))
});

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigResponse {
    config: Config,
    yaml: String,
    config_path: Option<String>,
    writable: bool,
}

handler!(get_config(state: Extension<Arc<ProxyServer>>) -> Result<impl IntoResponse, MyError> {
    let config = state.current_config().await;
    let yaml = config.to_yaml_string().map_err(MyError::internal)?;
    let writable = state.config_path.is_some();
    Ok(Json(ConfigResponse {
        config,
        yaml,
        config_path: state
            .config_path
            .as_ref()
            .map(|p| p.display().to_string()),
        writable,
    }))
});

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfigPayload {
    config: Option<serde_json::Value>,
    yaml: Option<String>,
    #[serde(default = "default_true")]
    save: bool,
    #[serde(default = "default_true")]
    reload: bool,
}

fn default_true() -> bool {
    true
}

fn parse_config_payload(payload: &ConfigPayload) -> Result<Config> {
    if let Some(yaml) = &payload.yaml {
        Config::from_yaml_str(yaml)
    } else if let Some(json_val) = &payload.config {
        // Parse through serde_yaml_ng so singleton_map_recursive fields (accessLog.format, etc.)
        // match the exact YAML deserialization semantics.
        let json_str = serde_json::to_string(json_val)?;
        Config::from_yaml_str(&json_str)
    } else {
        Err(anyhow!("Request must contain either `config` or `yaml`"))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ValidateConfigResponse {
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config: Option<Config>,
    #[serde(skip_serializing_if = "Option::is_none")]
    yaml: Option<String>,
    restart_required: Vec<String>,
    warnings: Vec<String>,
}

handler!(validate_config(
    state: Extension<Arc<ProxyServer>>,
    payload: Json<ConfigPayload>
) -> impl IntoResponse {
    let cfg = match parse_config_payload(&payload.0) {
        Ok(c) => c,
        Err(e) => {
            return Json(ValidateConfigResponse {
                valid: false,
                error: Some(format!("{e:#}")),
                config: None,
                yaml: None,
                restart_required: Vec::new(),
                warnings: Vec::new(),
            });
        }
    };

    match state.validate_config(&cfg).await {
        Ok(report) => {
            let yaml = cfg.to_yaml_string().ok();
            Json(ValidateConfigResponse {
                valid: true,
                error: None,
                config: Some(cfg),
                yaml,
                restart_required: report.restart_required,
                warnings: report.warnings,
            })
        }
        Err(e) => Json(ValidateConfigResponse {
            valid: false,
            error: Some(format!("{e:#}")),
            config: None,
            yaml: None,
            restart_required: Vec::new(),
            warnings: Vec::new(),
        }),
    }
});

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PutConfigResponse {
    saved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    save_error: Option<String>,
    reloaded: bool,
    config: Config,
    yaml: String,
    summary: ReloadSummary,
}

handler!(put_config(
    state: Extension<Arc<ProxyServer>>,
    payload: Json<ConfigPayload>
) -> Result<impl IntoResponse, MyError> {
    let cfg = parse_config_payload(&payload.0).map_err(MyError::bad_request)?;
    let save = payload.0.save && state.config_path.is_some();
    let reload = payload.0.reload;
    let summary = state
        .apply_config(cfg.clone(), save, reload)
        .await
        .map_err(MyError::bad_request)?;
    let returned = if reload {
        state.current_config().await
    } else {
        cfg
    };
    let yaml = returned.to_yaml_string().map_err(MyError::internal)?;
    Ok(Json(PutConfigResponse {
        saved: summary.saved,
        save_error: summary.save_error.clone(),
        reloaded: reload,
        config: returned,
        yaml,
        summary,
    }))
});

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReloadConfigResponse {
    config: Config,
    yaml: String,
    summary: ReloadSummary,
}

handler!(reload_config(state: Extension<Arc<ProxyServer>>) -> Result<impl IntoResponse, MyError> {
    let (config, summary) = state.reload_from_disk().await.map_err(MyError::bad_request)?;
    let yaml = config.to_yaml_string().map_err(MyError::internal)?;
    Ok(Json(ReloadConfigResponse {
        config,
        yaml,
        summary,
    }))
});

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScriptTestRequest {
    script: String,
    #[serde(default = "default_script_mode")]
    mode: String,
    /// What the script is for: `filter`, `accessLog` or `hashBy` (or left
    /// out) evaluate it against the base environment as before;
    /// `targetScript` previews the routing decision of a rule's
    /// `targetScript`.
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    sample: Option<ScriptSampleRequest>,
}

fn default_script_mode() -> String {
    "filter".to_string()
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ScriptSampleRequest {
    source: Option<String>,
    target: Option<String>,
    listener: Option<String>,
    connector: Option<String>,
    feature: Option<String>,
    /// Values for `extra(request, key)`, e.g. `user`.
    #[serde(default)]
    extra: std::collections::HashMap<String, String>,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct ScriptTestResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// `targetScript` preview: `deny`, `static` or `dynamic`
    #[serde(skip_serializing_if = "Option::is_none")]
    decision: Option<&'static str>,
    /// `targetScript` preview: `Deny`, `Static`, or the connector type
    /// (`socks`, `httpx`, ...) a dynamic connector would have
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    /// `targetScript` preview: the low-cardinality label metrics would get
    #[serde(skip_serializing_if = "Option::is_none")]
    metric_label: Option<String>,
    /// `targetScript` preview: the upstream, without credentials
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    /// `targetScript` preview: the `Derive` base, or the static connector
    #[serde(skip_serializing_if = "Option::is_none")]
    connector: Option<String>,
    /// `targetScript` preview: whether a real request would use the pool
    #[serde(skip_serializing_if = "Option::is_none")]
    pooled: Option<bool>,
}

impl ScriptTestResponse {
    fn failure(error: impl std::fmt::Display) -> Self {
        Self {
            error: Some(format!("{error}")),
            ..Default::default()
        }
    }

    fn preview(decision: &RuleDecision, rendered: String) -> Self {
        let mut r = Self {
            ok: true,
            output_type: Some("Connector".into()),
            result: Some(rendered),
            ..Default::default()
        };
        match decision {
            RuleDecision::Deny => {
                r.decision = Some("deny");
                r.kind = Some("Deny".into());
            }
            RuleDecision::Static {
                connector,
                metric_label,
            } => {
                r.decision = Some("static");
                r.kind = Some("Static".into());
                r.metric_label = Some(metric_label.clone());
                r.connector = Some(connector.name().to_owned());
            }
            RuleDecision::Dynamic {
                spec,
                metric_label,
                detail,
                ..
            } => {
                r.decision = Some("dynamic");
                r.kind = Some(spec.kind.as_str().to_owned());
                r.metric_label = Some(metric_label.clone());
                r.detail = Some(detail.clone());
                r.connector = spec.base.clone();
                r.pooled = Some(spec.is_pooled());
            }
        }
        r
    }
}

/// The request a `/scripts/test` sample describes.
///
/// `default_connector`: what `connector` is when the sample gives none. A
/// `targetScript` runs before a connector is chosen, so it sees `None`.
fn sample_props(sample: ScriptSampleRequest, default_connector: Option<&str>) -> Arc<ContextProps> {
    let source: SocketAddr = sample
        .source
        .as_deref()
        .unwrap_or("127.0.0.1:54321")
        .parse()
        .unwrap_or_else(|_| ([127, 0, 0, 1], 54321).into());
    let target: TargetAddress = sample
        .target
        .as_deref()
        .unwrap_or("example.com:443")
        .parse()
        .unwrap_or_else(|_| TargetAddress::DomainPort("example.com".to_string(), 443));
    let feature = match sample.feature.as_deref().unwrap_or("TcpForward") {
        "UdpForward" => Feature::UdpForward,
        "UdpBind" => Feature::UdpBind,
        "TcpBind" => Feature::TcpBind,
        _ => Feature::TcpForward,
    };

    Arc::new(ContextProps {
        listener: sample.listener.unwrap_or_else(|| "http".to_string()),
        connector: sample
            .connector
            .or_else(|| default_connector.map(str::to_owned)),
        source,
        target,
        request_feature: feature,
        extra: sample.extra,
        ..Default::default()
    })
}

handler!(test_script(state: Extension<Arc<ProxyServer>>, payload: Json<ScriptTestRequest>) -> impl IntoResponse {
    match payload.0.kind.as_deref() {
        None | Some("filter" | "accessLog" | "hashBy") => {}
        Some("targetScript") => {
            // A dry run: the decision is worked out and described, nothing is
            // built, pooled or connected.
            let props = sample_props(payload.0.sample.unwrap_or_default(), None);
            return Json(
                match state.0.preview_target_script(&payload.0.script, props).await {
                    Ok(decision) => ScriptTestResponse::preview(&decision, format!("{decision:?}")),
                    Err(e) => ScriptTestResponse::failure(format!("{e:#}")),
                },
            );
        }
        Some(other) => {
            return Json(ScriptTestResponse::failure(format!(
                "unknown script kind {other:?} (use filter, accessLog, hashBy or targetScript)"
            )));
        }
    }

    let program = match compile_script(&payload.0.script) {
        Ok(p) => p,
        Err(e) => {
            return Json(ScriptTestResponse::failure(e));
        }
    };

    let output_type = program.output_type().clone();
    match payload.0.mode.as_str() {
        "filter" if output_type != Type::Boolean => {
            return Json(ScriptTestResponse {
                ok: false,
                output_type: Some(output_type.to_string()),
                result: None,
                error: Some(format!(
                    "filter return type mismatch: required boolean, got {output_type}"
                )),
                ..Default::default()
            });
        }
        "format" if output_type != Type::String => {
            return Json(ScriptTestResponse {
                ok: false,
                output_type: Some(output_type.to_string()),
                result: None,
                error: Some(format!(
                    "log script type mismatch: required string, got {output_type}"
                )),
                ..Default::default()
            });
        }
        _ => {}
    }

    let props = sample_props(payload.0.sample.unwrap_or_default(), Some("direct"));

    match program.eval(&script_globals(props)).await {
        Ok(val) => {
            let rendered = val
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|_| format!("{val}"));
            Json(ScriptTestResponse {
                ok: true,
                output_type: Some(output_type.to_string()),
                result: Some(rendered),
                error: None,
                ..Default::default()
            })
        }
        Err(e) => Json(ScriptTestResponse {
            ok: false,
            output_type: Some(output_type.to_string()),
            result: None,
            error: Some(format!("{e:#}")),
            ..Default::default()
        }),
    }
});

handler!(get_metrics() -> impl IntoResponse {
    let encoder = TextEncoder::new();
    let data = prometheus::gather();
    let mut buffer = vec![];
    if let Err(e) = encoder.encode(&data, &mut buffer) {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::from(format!("Failed to encode metrics: {}", e)))
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }
    Response::builder()
        .status(200)
        .header(CONTENT_TYPE, encoder.format_type())
        .body(Body::from(buffer))
        .unwrap_or_else(|_| Response::new(Body::empty()))
});

handler!(post_logrotate(state: Extension<Arc<ProxyServer>>) -> Result<(), MyError> {
    if let Some(log) = state.contexts.access_log().await {
        log.reopen().await.map_err(MyError::internal)
    } else {
        Ok(())
    }
});

struct MyError {
    status: StatusCode,
    err: Error,
}

impl MyError {
    fn bad_request(err: Error) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            err,
        }
    }

    fn internal(err: Error) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            err,
        }
    }
}

impl IntoResponse for MyError {
    fn into_response(self) -> Response<Body> {
        #[derive(Serialize)]
        struct ErrBody {
            error: String,
        }
        let body = serde_json::to_string(&ErrBody {
            error: format!("{:#}", self.err),
        })
        .unwrap_or_else(|_| format!("{{\"error\":{:?}}}", self.err.to_string()));
        Response::builder()
            .status(self.status)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap_or_else(|_| Response::new(Body::empty()))
            .into_response()
    }
}

#[cfg(feature = "embedded-ui")]
mod embedded_ui {
    include!(concat!(env!("OUT_DIR"), "/embedded-ui.rs"));
}

#[cfg(test)]
mod sample_tests {
    use super::*;

    #[test]
    fn a_sample_without_a_connector_gets_the_given_default() {
        let p = sample_props(ScriptSampleRequest::default(), None);
        assert_eq!(
            p.connector, None,
            "a targetScript runs before a connector is chosen"
        );
        let p = sample_props(ScriptSampleRequest::default(), Some("direct"));
        assert_eq!(p.connector.as_deref(), Some("direct"));
        let sample = ScriptSampleRequest {
            connector: Some("x".into()),
            ..Default::default()
        };
        assert_eq!(sample_props(sample, None).connector.as_deref(), Some("x"));
    }
}
