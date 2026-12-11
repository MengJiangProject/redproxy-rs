#![cfg(feature = "metrics")]

use anyhow::Result;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use redproxy_rs::{metrics::MetricsServer, server::ProxyServer};
use serde_json::{Value, json};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

async fn json_request(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let req = if let Some(b) = body {
        builder = builder.header("content-type", "application/json");
        builder.body(Body::from(b.to_string())).unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, parsed)
}

#[tokio::test]
async fn test_config_api_validate_apply_save_and_script_test() -> Result<()> {
    let dir = TempDir::new()?;
    let cfg_path = dir.path().join("config.yaml");
    let log_path = dir.path().join("access.log");
    let p1 = free_port().await;

    let initial_yaml = format!(
        r#"
listeners:
  - name: http1
    type: http
    bind: "127.0.0.1:{p1}"
connectors:
  - name: direct
    type: direct
rules:
  - filter: 'request.target.port == 443'
    target: direct
  - target: deny
timeouts:
  idle: 120
  udp: 60
ioParams:
  bufferSize: 32768
  useSplice: false
metrics:
  bind: "127.0.0.1:0"
  historySize: 50
"#
    );
    tokio::fs::write(&cfg_path, &initial_yaml).await?;

    let mut server = ProxyServer::from_config_file(cfg_path.to_str().unwrap()).await?;
    server.init().await?;
    let server = Arc::new(server);
    let app = MetricsServer::api_router(server.clone());

    // 0. Cross-origin requests to /api/config must be rejected with 403 and no CORS header
    let full_router = server
        .metrics
        .as_ref()
        .unwrap()
        .build_router(server.clone())?;
    let cross_origin_req = Request::builder()
        .method(Method::GET)
        .uri("/api/config")
        .header("host", "127.0.0.1:8888")
        .header("origin", "https://evil.example")
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty())
        .unwrap();
    let cross_resp = full_router.clone().oneshot(cross_origin_req).await.unwrap();
    assert_eq!(cross_resp.status(), StatusCode::FORBIDDEN);
    assert!(
        cross_resp
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );

    let same_origin_req = Request::builder()
        .method(Method::GET)
        .uri("/api/config")
        .header("host", "127.0.0.1:8888")
        .header("origin", "http://127.0.0.1:8888")
        .header("sec-fetch-site", "same-origin")
        .body(Body::empty())
        .unwrap();
    let same_resp = full_router.clone().oneshot(same_origin_req).await.unwrap();
    assert_eq!(same_resp.status(), StatusCode::OK);
    assert!(
        same_resp
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );

    // Monitoring routes keep the configured CORS header
    let status_req = Request::builder()
        .method(Method::GET)
        .uri("/api/status")
        .body(Body::empty())
        .unwrap();
    let status_resp = full_router.oneshot(status_req).await.unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
    assert_eq!(
        status_resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );

    // 1. GET /status
    let (status, body) = json_request(&app, Method::GET, "/status", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["listeners"], json!(["http1"]));
    assert_eq!(body["connectors"], json!(["direct"]));
    assert_eq!(body["rulesCount"], 2);

    // 2. GET /config
    let (status, cfg_resp) = json_request(&app, Method::GET, "/config", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cfg_resp["writable"], true);
    assert_eq!(cfg_resp["config"]["timeouts"]["idle"], 120);
    assert_eq!(cfg_resp["config"]["ioParams"]["bufferSize"], 32768);

    // 3. POST /config/validate — invalid rule target AND non-string connector/listener type must not panic
    let mut non_str_type_cfg = cfg_resp["config"].clone();
    non_str_type_cfg["connectors"] = json!([{ "name": "bad", "type": 42 }]);
    let (status, val_resp) = json_request(
        &app,
        Method::POST,
        "/config/validate",
        Some(json!({ "config": non_str_type_cfg })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val_resp["valid"], false);
    assert!(val_resp["error"].as_str().unwrap().contains("string"));

    let mut non_str_listener_cfg = cfg_resp["config"].clone();
    non_str_listener_cfg["listeners"] =
        json!([{ "name": "bad", "type": 42, "bind": "127.0.0.1:0" }]);
    let (status, val_resp) = json_request(
        &app,
        Method::POST,
        "/config/validate",
        Some(json!({ "config": non_str_listener_cfg })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val_resp["valid"], false);
    assert!(val_resp["error"].as_str().unwrap().contains("string"));

    let mut bad_cfg = cfg_resp["config"].clone();
    bad_cfg["rules"] = json!([{ "target": "nonexistent" }]);
    let (status, val_resp) = json_request(
        &app,
        Method::POST,
        "/config/validate",
        Some(json!({ "config": bad_cfg })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val_resp["valid"], false);
    assert!(val_resp["error"].as_str().unwrap().contains("nonexistent"));

    // 4. POST /config/validate — valid with metrics.bind change flagged as restartRequired
    let mut updated_cfg = cfg_resp["config"].clone();
    updated_cfg["timeouts"]["idle"] = json!(240);
    updated_cfg["ioParams"]["bufferSize"] = json!(65536);
    updated_cfg["metrics"]["historySize"] = json!(250);
    updated_cfg["accessLog"] = json!({
        "path": log_path.to_str().unwrap(),
        "format": { "script": "`dst=${request.target}`" }
    });
    updated_cfg["connectors"] = json!([
        { "name": "direct", "type": "direct" },
        { "name": "direct-v4", "type": "direct", "dns": { "servers": "system", "family": "V4Only" } }
    ]);
    updated_cfg["rules"] = json!([
        { "filter": "request.target.host == \"example.com\"", "target": "direct-v4" },
        { "target": "direct" }
    ]);

    let (status, val_resp) = json_request(
        &app,
        Method::POST,
        "/config/validate",
        Some(json!({ "config": updated_cfg })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val_resp["valid"], true, "validation failed: {val_resp}");
    assert_eq!(val_resp["restartRequired"], json!([]));

    // 5. PUT /config — apply hot reload + save to disk
    let (status, put_resp) = json_request(
        &app,
        Method::PUT,
        "/config",
        Some(json!({ "config": updated_cfg, "save": true, "reload": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "put failed: {put_resp}");
    assert_eq!(put_resp["saved"], true);
    assert_eq!(put_resp["reloaded"], true);
    assert_eq!(put_resp["summary"]["connectorsCount"], 2);
    assert_eq!(put_resp["summary"]["rulesCount"], 2);
    assert_eq!(put_resp["summary"]["accessLogUpdated"], true);

    // Verify in-memory runtime state updated
    assert_eq!(server.timeouts.read().await.idle, 240);
    assert_eq!(server.contexts.default_timeout(), 240);
    assert_eq!(server.io_params.read().await.buffer_size, 65536);
    assert_eq!(server.contexts.history_size(), 250);
    assert!(server.contexts.access_log().await.is_some());
    assert_eq!(server.connector_names().await, vec!["direct", "direct-v4"]);

    // Verify disk file persisted cleanly
    let disk_yaml = tokio::fs::read_to_string(&cfg_path).await?;
    assert!(disk_yaml.contains("direct-v4"));
    assert!(disk_yaml.contains("idle: 240"));

    // 6. POST /config/reload — edit disk externally and reload
    let disk_modified = disk_yaml.replace("idle: 240", "idle: 333");
    tokio::fs::write(&cfg_path, &disk_modified).await?;
    let (status, rel_resp) = json_request(&app, Method::POST, "/config/reload", None).await;
    assert_eq!(status, StatusCode::OK, "reload failed: {rel_resp}");
    assert_eq!(server.timeouts.read().await.idle, 333);

    // 7. POST /scripts/test — filter, format, and type mismatch
    let (status, ok_filter) = json_request(
        &app,
        Method::POST,
        "/scripts/test",
        Some(json!({
            "mode": "filter",
            "script": "request.target.host == \"example.com\" && request.target.port == 443",
            "sample": { "target": "example.com:443" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ok_filter["ok"], true);
    assert_eq!(ok_filter["result"], "true");

    let (status, bad_filter) = json_request(
        &app,
        Method::POST,
        "/scripts/test",
        Some(json!({ "mode": "filter", "script": "request.target.host" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bad_filter["ok"], false);
    assert!(bad_filter["error"].as_str().unwrap().contains("boolean"));

    let (status, ok_fmt) = json_request(
        &app,
        Method::POST,
        "/scripts/test",
        Some(json!({
            "mode": "format",
            "script": "`dst=${request.target}`",
            "sample": { "target": "example.com:80" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ok_fmt["ok"], true);
    assert_eq!(ok_fmt["result"], "dst=example.com:80");

    Ok(())
}

#[tokio::test]
async fn test_scripts_test_previews_target_scripts_without_building_anything() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = TempDir::new()?;
    let cfg_path = dir.path().join("config.yaml");
    let yaml = r#"
listeners:
  - name: http1
    type: http
    bind: "127.0.0.1:0"
connectors:
  - name: direct
    type: direct
  - name: tpl_socks
    type: socks
    template: true
    server: 127.0.0.1
    port: 1
  - name: tpl_hx
    type: httpx
    template: true
    server: 127.0.0.1
    port: 1
    protocol: { type: h2 }
    tls: { insecure: true }
tlsProfiles:
  corp:
    insecure: true
rules:
  - target: direct
metrics:
  bind: "127.0.0.1:0"
"#;
    tokio::fs::write(&cfg_path, yaml).await?;
    let mut server = ProxyServer::from_config_file(cfg_path.to_str().unwrap()).await?;
    server.init().await?;
    let server = Arc::new(server);
    let app = MetricsServer::api_router(server.clone());

    let preview = |script: &str, sample: Value| {
        let app = app.clone();
        let body = json!({ "kind": "targetScript", "script": script, "sample": sample });
        async move { json_request(&app, Method::POST, "/scripts/test", Some(body)).await }
    };

    let router = r#"match extra(request, "user") with
| Some(u) -> if u == "alice" then Connector::Derive({
               base: "tpl_socks", server: `egress-${u}.internal`, port: 1080 })
             else if u == "bob" then Connector::Static("direct")
             else if u == "carol" then Connector::Httpx({
               server: "edge.example", port: 443, protocol: HttpProtocol::H2({}),
               tlsProfile: "corp", tag: "edge" })
             else if u == "dave" then Connector::Derive({ base: "tpl_hx", server: "other.example" })
             else Connector::Socks({ server: "s.example", port: 1080 })
| None -> Connector::Deny
end"#;

    // Deny
    let (status, r) = preview(router, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["decision"], "deny");
    assert_eq!(r["kind"], "Deny");
    assert_eq!(r["outputType"], "Connector");

    // Derive from a template
    let (_, r) = preview(router, json!({ "extra": { "user": "alice" } })).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["decision"], "dynamic");
    assert_eq!(r["kind"], "socks");
    assert_eq!(r["metricLabel"], "dynamic:derive:tpl_socks");
    assert_eq!(r["detail"], "socks://egress-alice.internal:1080");
    assert_eq!(r["connector"], "tpl_socks");
    assert_eq!(r["pooled"], false);

    // Static
    let (_, r) = preview(router, json!({ "extra": { "user": "bob" } })).await;
    assert_eq!(r["decision"], "static");
    assert_eq!(r["kind"], "Static");
    assert_eq!(r["connector"], "direct");
    assert_eq!(r["metricLabel"], "direct");

    // a direct construction with a tag, which would go to the pool
    let (_, r) = preview(router, json!({ "extra": { "user": "carol" } })).await;
    assert_eq!(r["decision"], "dynamic");
    assert_eq!(r["kind"], "httpx");
    assert_eq!(r["metricLabel"], "edge");
    assert_eq!(r["detail"], "httpx+h2://edge.example:443");
    assert_eq!(r["pooled"], true);

    // derive from an httpx template
    let (_, r) = preview(router, json!({ "extra": { "user": "dave" } })).await;
    assert_eq!(r["kind"], "httpx");
    assert_eq!(r["connector"], "tpl_hx");
    assert_eq!(r["pooled"], true);
    assert_eq!(r["detail"], "httpx+h2://other.example:1");

    let (_, r) = preview(router, json!({ "extra": { "user": "zed" } })).await;
    assert_eq!(r["kind"], "socks");
    assert_eq!(r["metricLabel"], "dynamic:socks");

    // the sample request feeds the script
    let (_, r) = preview(
        r#"if request.target.port == 8443 then Connector::Http({ server: request.target.host, port: 3128 })
           else Connector::Deny"#,
        json!({ "target": "proxy.example:8443" }),
    )
    .await;
    assert_eq!(r["detail"], "http://proxy.example:3128");

    // none of the above built or pooled anything
    assert_eq!(server.dynamic_pool_len(), 0);

    // mistakes are reported, not applied
    let (status, r) = preview(r#"Connector::Static("missing")"#, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(r["ok"], false);
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("connector not found: missing"),
        "{r}"
    );
    let (_, r) = preview(
        r#"Connector::Derive({ base: "tpl_socks", fwmark: 1 })"#,
        json!({}),
    )
    .await;
    assert_eq!(r["ok"], false);
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("'fwmark' does not apply"),
        "{r}"
    );
    let (_, r) = preview(
        r#"Connector::Socks({ server: "h", port: 1, tlsProfile: "nope" })"#,
        json!({}),
    )
    .await;
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("tlsProfile not found: nope"),
        "{r}"
    );
    let (_, r) = preview(r#""not a connector""#, json!({})).await;
    assert_eq!(r["ok"], false);
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("must return a Connector"),
        "{r}"
    );
    let (_, r) = preview("Connector::Deny +", json!({})).await;
    assert_eq!(r["ok"], false);
    assert!(r.get("decision").is_none());
    // evaluation errors too
    let (_, r) = preview(
        "Connector::Socks({ server: \"h\", port: 1 / (request.target.port - request.target.port) })",
        json!({}),
    )
    .await;
    assert_eq!(r["ok"], false);
    assert!(
        r["error"].as_str().unwrap().contains("division by zero"),
        "{r}"
    );
    assert_eq!(server.dynamic_pool_len(), 0);

    // an unknown kind
    let (_, r) = json_request(
        &app,
        Method::POST,
        "/scripts/test",
        Some(json!({ "kind": "nope", "script": "true" })),
    )
    .await;
    assert_eq!(r["ok"], false);
    assert!(
        r["error"].as_str().unwrap().contains("unknown script kind"),
        "{r}"
    );

    // the other kinds, and no kind at all, behave as before: the routing
    // enums are not visible to them
    for kind in [
        json!("filter"),
        json!("accessLog"),
        json!("hashBy"),
        Value::Null,
    ] {
        let mut body = json!({ "mode": "filter", "script": "request.target.port == 443" });
        if !kind.is_null() {
            body["kind"] = kind.clone();
        }
        let (_, r) = json_request(&app, Method::POST, "/scripts/test", Some(body)).await;
        assert_eq!(r["ok"], true, "{kind}: {r}");
        assert_eq!(r["result"], "true");
        assert!(r.get("decision").is_none());
    }
    let (_, r) = json_request(
        &app,
        Method::POST,
        "/scripts/test",
        Some(json!({ "kind": "filter", "mode": "filter", "script": "Connector::Deny" })),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    Ok(())
}

#[tokio::test]
async fn test_live_listener_hot_reload_and_port_switch() -> Result<()> {
    let dir = TempDir::new()?;
    let cfg_path = dir.path().join("config.yaml");
    let metrics_port = free_port().await;
    let p1 = free_port().await;
    let p2 = free_port().await;

    let initial_yaml = format!(
        r#"
listeners:
  - name: http-a
    type: http
    bind: "127.0.0.1:{p1}"
connectors:
  - name: direct
    type: direct
rules:
  - target: direct
metrics:
  bind: "127.0.0.1:{metrics_port}"
  ui: null
"#
    );
    tokio::fs::write(&cfg_path, &initial_yaml).await?;

    let server = ProxyServer::from_config_file(cfg_path.to_str().unwrap()).await?;
    let server_task = tokio::spawn(async move {
        let _ = server.run().await;
    });

    // Wait for listener A and metrics API to come up
    let mut ready = false;
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(("127.0.0.1", metrics_port))
            .await
            .is_ok()
            && tokio::net::TcpStream::connect(("127.0.0.1", p1))
                .await
                .is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(ready, "server did not start in time");

    // Hot-reload via HTTP PUT /api/config: replace http-a (p1) with http-b (p2)
    let new_yaml = format!(
        r#"
listeners:
  - name: http-b
    type: http
    bind: "127.0.0.1:{p2}"
connectors:
  - name: direct
    type: direct
rules:
  - target: direct
metrics:
  bind: "127.0.0.1:{metrics_port}"
  ui: null
"#
    );

    let payload = json!({ "yaml": new_yaml, "save": true, "reload": true }).to_string();
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", metrics_port)).await?;
    let req = format!(
        "PUT /api/config HTTP/1.1\r\nHost: 127.0.0.1:{metrics_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(req.as_bytes()).await?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await?;
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK, got: {resp}"
    );
    assert!(resp.contains("\"http-b\""), "response: {resp}");
    assert!(resp.contains("\"http-a\""), "response: {resp}");

    // New listener p2 must accept TCP connections
    tokio::net::TcpStream::connect(("127.0.0.1", p2))
        .await
        .expect("new listener http-b should accept connections");

    // Old listener p1 must have stopped accepting
    let mut old_closed = false;
    for _ in 0..20 {
        if tokio::net::TcpStream::connect(("127.0.0.1", p1))
            .await
            .is_err()
        {
            old_closed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        old_closed,
        "old listener http-a should have released port {p1}"
    );

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn test_review_regressions_permissions_save_only_access_log_and_quic_validate() -> Result<()>
{
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = TempDir::new()?;
    let cfg_path = dir.path().join("config.yaml");
    let log_dir = dir.path().join("not-a-file");
    let valid_log = dir.path().join("real-access.log");
    tokio::fs::create_dir(&log_dir).await?;

    let p1 = free_port().await;

    #[cfg(feature = "quic")]
    let quic_bind_port = {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        s.local_addr()?.port()
    };

    #[cfg(feature = "quic")]
    let quic_connector_yaml = format!(
        r#"  - name: quic-fixed
    type: quic
    server: 127.0.0.1
    port: 4433
    bind: "127.0.0.1:{quic_bind_port}"
    tls:
      insecure: true
"#
    );
    #[cfg(not(feature = "quic"))]
    let quic_connector_yaml = String::new();

    let initial_yaml = format!(
        r#"
listeners:
  - name: http1
    type: http
    bind: "127.0.0.1:{p1}"
connectors:
  - name: direct
    type: direct
{quic_connector_yaml}  - name: lb
    type: loadbalance
    connectors:
      - direct
    algorithm: roundRobin
rules:
  - target: lb
timeouts:
  idle: 100
  udp: 100
metrics:
  bind: "127.0.0.1:0"
"#
    );
    tokio::fs::write(&cfg_path, &initial_yaml).await?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).await?;
    }

    let mut server = ProxyServer::from_config_file(cfg_path.to_str().unwrap()).await?;
    server.init().await?;
    let server = Arc::new(server);
    let app = MetricsServer::api_router(server.clone());

    // 0. Cross-origin requests to /api/config must be rejected with 403 and no CORS header
    let full_router = server
        .metrics
        .as_ref()
        .unwrap()
        .build_router(server.clone())?;
    let cross_origin_req = Request::builder()
        .method(Method::GET)
        .uri("/api/config")
        .header("host", "127.0.0.1:8888")
        .header("origin", "https://evil.example")
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty())
        .unwrap();
    let cross_resp = full_router.clone().oneshot(cross_origin_req).await.unwrap();
    assert_eq!(cross_resp.status(), StatusCode::FORBIDDEN);
    assert!(
        cross_resp
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );

    let same_origin_req = Request::builder()
        .method(Method::GET)
        .uri("/api/config")
        .header("host", "127.0.0.1:8888")
        .header("origin", "http://127.0.0.1:8888")
        .header("sec-fetch-site", "same-origin")
        .body(Body::empty())
        .unwrap();
    let same_resp = full_router.clone().oneshot(same_origin_req).await.unwrap();
    assert_eq!(same_resp.status(), StatusCode::OK);
    assert!(
        same_resp
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );

    // Monitoring routes keep the configured CORS header
    let status_req = Request::builder()
        .method(Method::GET)
        .uri("/api/status")
        .body(Body::empty())
        .unwrap();
    let status_resp = full_router.oneshot(status_req).await.unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
    assert_eq!(
        status_resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );

    let (status, cfg_resp) = json_request(&app, Method::GET, "/config", None).await;
    assert_eq!(status, StatusCode::OK);
    let base_cfg = cfg_resp["config"].clone();

    // 1. Validate with active fixed-port QUIC connector and LoadBalance connector must succeed
    let (status, val_resp) = json_request(
        &app,
        Method::POST,
        "/config/validate",
        Some(json!({ "config": base_cfg })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val_resp["valid"], true, "validation failed: {val_resp}");

    // 2. AccessLog path pointing at a directory must fail cleanly without mutating live timeouts
    let mut bad_log_cfg = base_cfg.clone();
    bad_log_cfg["timeouts"]["idle"] = json!(999);
    bad_log_cfg["accessLog"] = json!({
        "path": log_dir.to_str().unwrap(),
        "format": "json"
    });
    let (status, _) = json_request(
        &app,
        Method::PUT,
        "/config",
        Some(json!({ "config": bad_log_cfg, "save": true, "reload": true })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(server.timeouts.read().await.idle, 100);
    assert!(server.contexts.access_log().await.is_none());

    // 3. save: true, reload: false preserves 0600 permissions and does NOT overwrite live baseline
    let mut saved_only_cfg = base_cfg.clone();
    saved_only_cfg["timeouts"]["idle"] = json!(222);
    saved_only_cfg["accessLog"] = json!({
        "path": valid_log.to_str().unwrap(),
        "format": "json"
    });
    let (status, save_resp) = json_request(
        &app,
        Method::PUT,
        "/config",
        Some(json!({ "config": saved_only_cfg, "save": true, "reload": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "save-only failed: {save_resp}");
    assert_eq!(save_resp["saved"], true);
    assert_eq!(save_resp["reloaded"], false);
    assert_eq!(server.timeouts.read().await.idle, 100);
    assert!(server.contexts.access_log().await.is_none());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = tokio::fs::metadata(&cfg_path).await?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "config file permissions must stay 0600");
    }

    // 4. Subsequent POST /config/reload detects the accessLog delta and activates it (while reusing fixed-port QUIC!)
    let (status, reload_resp) = json_request(&app, Method::POST, "/config/reload", None).await;
    assert_eq!(status, StatusCode::OK, "reload failed: {reload_resp}");
    assert_eq!(reload_resp["summary"]["accessLogUpdated"], true);
    assert_eq!(server.timeouts.read().await.idle, 222);
    assert!(server.contexts.access_log().await.is_some());

    // 5. Partial success: if disk save fails during reload=true, response still returns 200 with
    //    reloaded=true, saved=false, saveError populated, and live state synchronized.
    let mut partial_cfg = base_cfg.clone();
    partial_cfg["timeouts"]["idle"] = json!(444);
    tokio::fs::remove_file(&cfg_path).await?;
    tokio::fs::create_dir(&cfg_path).await?; // make config_path unwritable as a regular file
    let (status, partial_resp) = json_request(
        &app,
        Method::PUT,
        "/config",
        Some(json!({ "config": partial_cfg, "save": true, "reload": true })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "partial reload failed: {partial_resp}"
    );
    assert_eq!(partial_resp["reloaded"], true);
    assert_eq!(partial_resp["saved"], false);
    assert!(partial_resp["saveError"].as_str().is_some());
    assert_eq!(server.timeouts.read().await.idle, 444);

    // Whereas save-only (reload=false) still fails on unwritable destination
    let (status, _) = json_request(
        &app,
        Method::PUT,
        "/config",
        Some(json!({ "config": partial_cfg, "save": true, "reload": false })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // And POST /rules?persist=true leaves live rules untouched when disk persistence fails
    let rules_before = server.rules_manager.rules().await.len();
    let (status, _) = json_request(
        &app,
        Method::POST,
        "/rules?persist=true",
        Some(json!([
            { "filter": "request.target.port == 80", "target": "direct" },
            { "target": "deny" }
        ])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(server.rules_manager.rules().await.len(), rules_before);
    assert_eq!(server.current_config().await.rules.len(), rules_before);

    Ok(())
}

#[cfg(feature = "quic")]
#[tokio::test]
async fn test_live_quic_listener_same_port_hot_reload_with_active_connection() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = TempDir::new()?;

    // Generate self-signed cert for QUIC listener
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_path = dir.path().join("server.crt");
    let key_path = dir.path().join("server.key");
    tokio::fs::write(&cert_path, cert.cert.pem()).await?;
    tokio::fs::write(&key_path, cert.signing_key.serialize_pem()).await?;

    let metrics_port = free_port().await;
    let quic_port = {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        s.local_addr()?.port()
    };

    let make_yaml = |bbr: bool, idle: u64| {
        format!(
            r#"
listeners:
  - name: quic-main
    type: quic
    bind: "127.0.0.1:{quic_port}"
    bbr: {bbr}
    tls:
      cert: "{}"
      key: "{}"
connectors:
  - name: direct
    type: direct
rules:
  - target: direct
timeouts:
  idle: {idle}
  udp: {idle}
metrics:
  bind: "127.0.0.1:{metrics_port}"
  ui: null
"#,
            cert_path.display(),
            key_path.display()
        )
    };

    let cfg_path = dir.path().join("config.yaml");
    tokio::fs::write(&cfg_path, make_yaml(true, 100)).await?;

    let server = ProxyServer::from_config_file(cfg_path.to_str().unwrap()).await?;
    let server_task = tokio::spawn(async move {
        let _ = server.run().await;
    });

    // Wait for metrics API
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(("127.0.0.1", metrics_port))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // Establish an active QUIC connection and keep it open across hot reload
    let mut tls_cfg = redproxy_rs::common::tls::TlsClientConfig::default();
    tls_cfg.insecure = true;
    tls_cfg.init()?;
    let quinn_client_cfg = redproxy_rs::common::quic::create_quic_client(&tls_cfg, true)?;
    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    client_ep.set_default_client_config(quinn_client_cfg);

    let active_conn = client_ep
        .connect(([127, 0, 0, 1], quic_port).into(), "localhost")?
        .await?;

    // Hot-reload same QUIC listener on same port with updated bbr + idle timeout while active_conn is open!
    let payload = json!({
        "yaml": make_yaml(false, 250),
        "save": true,
        "reload": true
    })
    .to_string();
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", metrics_port)).await?;
    let req = format!(
        "PUT /api/config HTTP/1.1\r\nHost: 127.0.0.1:{metrics_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(req.as_bytes()).await?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await?;
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "QUIC same-port hot reload must succeed even with an active connection, got: {resp}"
    );

    // Original connection must still be alive, AND a new QUIC connection must succeed on the same port
    assert!(
        active_conn.close_reason().is_none(),
        "existing QUIC connection should stay alive across same-port hot reload"
    );
    let second_conn = client_ep
        .connect(([127, 0, 0, 1], quic_port).into(), "localhost")?
        .await?;
    assert!(second_conn.close_reason().is_none());

    // Explicit POST /api/config/reload must refresh file-backed TLS certs even when config YAML is unchanged
    let cert2 = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    tokio::fs::write(&cert_path, cert2.cert.pem()).await?;
    tokio::fs::write(&key_path, cert2.signing_key.serialize_pem()).await?;

    let mut rel_stream = tokio::net::TcpStream::connect(("127.0.0.1", metrics_port)).await?;
    let rel_req = format!(
        "POST /api/config/reload HTTP/1.1\r\nHost: 127.0.0.1:{metrics_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    rel_stream.write_all(rel_req.as_bytes()).await?;
    let mut rel_resp = String::new();
    rel_stream.read_to_string(&mut rel_resp).await?;
    assert!(
        rel_resp.starts_with("HTTP/1.1 200 OK"),
        "disk reload must succeed: {rel_resp}"
    );
    assert!(
        rel_resp.contains("\"listenersUpdated\":[\"quic-main\"]"),
        "explicit disk reload must refresh listener credentials: {rel_resp}"
    );
    let third_conn = client_ep
        .connect(([127, 0, 0, 1], quic_port).into(), "localhost")?
        .await?;
    assert!(third_conn.close_reason().is_none());

    active_conn.close(0u32.into(), b"done");
    second_conn.close(0u32.into(), b"done");
    third_conn.close(0u32.into(), b"done");
    server_task.abort();
    Ok(())
}
