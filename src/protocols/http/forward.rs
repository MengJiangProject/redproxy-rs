//! Proxy semantics for forwarding a request to the next hop and its response back.
//!
//! These rules depend only on the message head, not on the HTTP version the message
//! arrived with, so the HTTP/1.1, HTTP/2 and HTTP/3 listeners share them. They work on
//! the [`RequestHead`] / [`HeaderFields`] traits, implemented for the HTTP/1.1 types
//! (which keep header case and order) and for the `http` crate types.

use std::net::IpAddr;

use anyhow::{Result, bail};

use crate::protocols::http::common::LoopDetectConfig;
use crate::protocols::http::common::get_proxy_identifier;
use crate::protocols::http::{HttpMessage, HttpRequest, HttpResponse};

/// Header fields of a message, by case-insensitive name
pub trait HeaderFields {
    /// Every value of `name`, in wire order
    fn values(&self, name: &str) -> Vec<String>;
    fn remove(&mut self, name: &str);
    /// Replace all fields named `name` with one field
    fn set(&mut self, name: &str, value: String);
}

/// A request head: header fields and the request target
pub trait RequestHead: HeaderFields {
    /// The request target as sent: origin-form (`/p?q`), absolute-form or authority-form
    fn target(&self) -> String;
    fn set_target(&mut self, target: String);
    /// Whether the method is OPTIONS, whose server-wide form targets `*`
    fn is_options(&self) -> bool;
}

/// Where the forwarded request goes
#[derive(Debug, Clone, Copy)]
pub enum NextHop<'a> {
    /// The origin server, directly or through a tunnel: origin-form target
    Origin,
    /// An HTTP proxy: absolute-form target, plus our credentials (`user:password`)
    Proxy { credentials: Option<&'a str> },
}

/// What the outgoing message keeps that the HTTP/1.1 wire format carries
#[derive(Debug, Clone, Copy)]
pub struct WireOptions {
    /// Keep `Transfer-Encoding`: the body is passed through unchanged. False when the
    /// body is re-framed (HTTP/2 or HTTP/3 on one side); `Content-Length` stays then,
    /// because it is end-to-end (it gives the length of an upload, or of a HEAD
    /// response's representation), unless `Transfer-Encoding` overrode it.
    pub keep_framing: bool,
    /// Keep `Upgrade` and its `Connection: upgrade` token (HTTP/1.1 WebSocket handshakes)
    pub keep_upgrade: bool,
}

impl WireOptions {
    /// HTTP/1.1 to HTTP/1.1: framing and upgrades pass through
    pub const HTTP1_PASSTHROUGH: Self = Self {
        keep_framing: true,
        keep_upgrade: true,
    };
    /// Between versions: the codec on each side frames the body itself
    pub const REFRAMED: Self = Self {
        keep_framing: false,
        keep_upgrade: false,
    };
}

/// Information about this hop added to the forwarded request
#[derive(Debug, Clone, Copy)]
pub struct Hop<'a> {
    pub next: NextHop<'a>,
    pub client_ip: IpAddr,
    /// Protocol version the request was received with, for `Via`: "1.0", "1.1", "2", "3"
    pub received_version: &'static str,
}

/// Headers that only apply to one connection (RFC 9110 section 7.6.1), plus the
/// proxy authentication headers, which are addressed to this proxy
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
];

const FRAMING: &[&str] = &["transfer-encoding", "content-length"];

/// Remove hop-by-hop fields, including the ones named in `Connection`
fn strip_hop_by_hop<H: HeaderFields>(head: &mut H, options: WireOptions) {
    let mut named: Vec<String> = head
        .values("connection")
        .iter()
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    named.extend(HOP_BY_HOP.iter().map(|h| h.to_string()));
    if !options.keep_framing {
        // With Transfer-Encoding present, Content-Length was ignored (RFC 9112 6.3) and
        // must not be passed on as the length
        if !head.values("transfer-encoding").is_empty() {
            named.push("content-length".to_string());
        }
        named.push("transfer-encoding".to_string());
    }
    for name in named {
        // Framing fields are never hop-by-hop on a pass-through, even if a peer lists them
        if options.keep_framing && FRAMING.contains(&name.as_str()) {
            continue;
        }
        if options.keep_upgrade && (name == "upgrade" || name == "connection") {
            continue;
        }
        head.remove(&name);
    }
    if options.keep_upgrade {
        // Only an upgrade token may stay in Connection; the caller sets keep-alive/close
        if head.values("upgrade").is_empty() {
            head.remove("connection");
        } else {
            head.set("connection", "Upgrade".to_string());
        }
    }
}

/// Append a value to a comma-separated header, keeping earlier entries
fn append_list<H: HeaderFields>(head: &mut H, name: &str, value: &str) {
    let mut values = head.values(name);
    values.push(value.to_string());
    head.set(name, values.join(", "));
}

/// `scheme://authority/path?query` split into its authority and origin-form target.
/// `asterisk`: an empty path means the server-wide `*` (OPTIONS, RFC 9112 3.2.4).
fn split_absolute(target: &str, asterisk: bool) -> Option<(String, String)> {
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let path = if path.is_empty() && asterisk {
        "*".to_string()
    } else if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('?') {
        format!("/{}", path)
    } else {
        path.to_string()
    };
    // Drop userinfo; it never belongs in Host
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    Some((authority.to_string(), path))
}

/// Split a `Via` value into hops at commas outside comments (RFC 9110 section 5.6.5):
/// comments nest in parentheses, and a backslash inside one escapes the next character.
fn split_via_hops(value: &str) -> Vec<&str> {
    let mut hops = Vec::new();
    let (mut start, mut depth, mut escaped) = (0, 0usize, false);
    for (i, c) in value.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if depth > 0 => escaped = true,
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                hops.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    hops.push(&value[start..]);
    hops
}

/// Reject a request that is looping through proxies, when loop detection is enabled.
///
/// It is a loop when `Via` already names this proxy, or lists more than `max_hops` hops.
pub fn check_via_loop<H: HeaderFields>(head: &H, config: &LoopDetectConfig) -> Result<()> {
    if !config.enable {
        return Ok(());
    }
    let via = head.values("via");
    let hops: Vec<&str> = via
        .iter()
        .flat_map(|v| split_via_hops(v))
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .collect();
    let own = get_proxy_identifier();
    if hops
        .iter()
        .any(|h| h.split_whitespace().nth(1) == Some(own))
    {
        bail!("proxy loop detected: Via already contains {}", own);
    }
    if hops.len() > usize::from(config.max_hops) {
        bail!(
            "proxy loop detected: Via lists {} hops, more than maxHops {}",
            hops.len(),
            config.max_hops
        );
    }
    Ok(())
}

/// Prepare a request head for the next hop.
///
/// Strips hop-by-hop fields and the client's proxy credentials, sets `Host` from an
/// absolute target (RFC 9112 section 3.2.2), uses origin-form towards an origin and
/// absolute-form towards a proxy (with our credentials), joins split `Cookie` fields,
/// and adds this hop to `Via` and `X-Forwarded-For`.
pub fn prepare_request<H: RequestHead>(head: &mut H, hop: &Hop<'_>, options: WireOptions) {
    // TE is hop-by-hop, but this proxy relays trailers on both sides, so the client's
    // support for them is announced to the next hop again
    let accepts_trailers = head
        .values("te")
        .iter()
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("trailers"));

    strip_hop_by_hop(head, options);

    if accepts_trailers {
        head.set("te", "trailers".to_string());
        // A sender of TE lists it in Connection (RFC 9110 section 10.1.4)
        let mut connection = head.values("connection");
        connection.push("TE".to_string());
        head.set("connection", connection.join(", "));
    }

    let cookies = head.values("cookie");
    if cookies.len() > 1 {
        // HTTP/2 and HTTP/3 may split cookies; HTTP/1.1 needs one field (RFC 9113 8.2.3)
        head.set("cookie", cookies.join("; "));
    }

    let target = head.target();
    if let Some((authority, origin_form)) = split_absolute(&target, head.is_options()) {
        head.set("host", authority);
        if matches!(hop.next, NextHop::Origin) {
            head.set_target(origin_form);
        }
    } else if target.starts_with('/')
        && let NextHop::Proxy { .. } = hop.next
        && let Some(host) = head.values("host").into_iter().next()
        && !host.trim().is_empty()
    {
        head.set_target(format!("http://{}{}", host.trim(), target));
    }

    if let NextHop::Proxy {
        credentials: Some(credentials),
    } = hop.next
        && let Some((user, password)) = credentials.split_once(':')
    {
        use base64::Engine;
        let token =
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", user, password));
        head.set("proxy-authorization", format!("Basic {}", token));
    }

    append_list(
        head,
        "via",
        &format!("{} {}", hop.received_version, get_proxy_identifier()),
    );
    append_list(head, "x-forwarded-for", &hop.client_ip.to_string());
}

/// Prepare a response head for the client: strip hop-by-hop fields.
/// A `101 Switching Protocols` keeps its upgrade fields when `options.keep_upgrade`.
pub fn prepare_response<H: HeaderFields>(head: &mut H, status: u16, options: WireOptions) {
    let options = WireOptions {
        keep_upgrade: options.keep_upgrade && status == 101,
        ..options
    };
    strip_hop_by_hop(head, options);
}

// ---- implementations for the HTTP/1.1 types (keep case and order) ----

fn message_values<M: HttpMessage>(m: &M, name: &str) -> Vec<String> {
    m.get_headers()
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
        .collect()
}

/// Replace in place, keeping the field where the client put it and its name's case
fn message_set<M: HttpMessage>(m: &mut M, name: &str, value: String) {
    let headers = m.get_headers_mut();
    match headers
        .iter()
        .position(|(n, _)| n.eq_ignore_ascii_case(name))
    {
        Some(first) => {
            headers[first].1 = value;
            let mut i = 0;
            headers.retain(|(n, _)| {
                let keep = i <= first || !n.eq_ignore_ascii_case(name);
                i += 1;
                keep
            });
        }
        None => headers.push((canonical_name(name), value)),
    }
}

/// `x-forwarded-for` -> `X-Forwarded-For`, for fields this proxy adds
fn canonical_name(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(c) => c.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

impl HeaderFields for HttpRequest {
    fn values(&self, name: &str) -> Vec<String> {
        message_values(self, name)
    }
    fn remove(&mut self, name: &str) {
        self.remove_header(name);
    }
    fn set(&mut self, name: &str, value: String) {
        message_set(self, name, value);
    }
}

impl RequestHead for HttpRequest {
    fn target(&self) -> String {
        self.uri.clone()
    }
    fn set_target(&mut self, target: String) {
        self.uri = target;
    }
    fn is_options(&self) -> bool {
        self.method == crate::protocols::http::HttpMethod::Options
    }
}

impl HeaderFields for HttpResponse {
    fn values(&self, name: &str) -> Vec<String> {
        message_values(self, name)
    }
    fn remove(&mut self, name: &str) {
        self.remove_header(name);
    }
    fn set(&mut self, name: &str, value: String) {
        message_set(self, name, value);
    }
}

// ---- implementations for the `http` crate types ----

impl HeaderFields for http::HeaderMap {
    fn values(&self, name: &str) -> Vec<String> {
        self.get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect()
    }
    fn remove(&mut self, name: &str) {
        http::HeaderMap::remove(self, name);
    }
    fn set(&mut self, name: &str, value: String) {
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(name.as_bytes()),
            http::HeaderValue::from_str(&value),
        ) {
            self.insert(name, value);
        }
    }
}

impl HeaderFields for http::request::Parts {
    fn values(&self, name: &str) -> Vec<String> {
        HeaderFields::values(&self.headers, name)
    }
    fn remove(&mut self, name: &str) {
        HeaderFields::remove(&mut self.headers, name);
    }
    fn set(&mut self, name: &str, value: String) {
        HeaderFields::set(&mut self.headers, name, value);
    }
}

impl RequestHead for http::request::Parts {
    fn target(&self) -> String {
        // An HTTP/2 or HTTP/3 `:path` of `*` serializes without the asterisk next to an
        // authority, which leaves the empty path that split_absolute reads as `*`
        self.uri.to_string()
    }
    fn is_options(&self) -> bool {
        self.method == http::Method::OPTIONS
    }
    fn set_target(&mut self, target: String) {
        if let Ok(uri) = target.parse() {
            self.uri = uri;
        }
    }
}

impl HeaderFields for http::response::Parts {
    fn values(&self, name: &str) -> Vec<String> {
        HeaderFields::values(&self.headers, name)
    }
    fn remove(&mut self, name: &str) {
        HeaderFields::remove(&mut self.headers, name);
    }
    fn set(&mut self, name: &str, value: String) {
        HeaderFields::set(&mut self.headers, name, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::http::{HttpMethod, HttpVersion};

    fn h1(target: &str, headers: &[(&str, &str)]) -> HttpRequest {
        let mut r = HttpRequest::new(HttpMethod::Get, target.to_string(), HttpVersion::Http1_1);
        for (k, v) in headers {
            r.add_header(k.to_string(), v.to_string());
        }
        r
    }

    fn hop(next: NextHop<'_>) -> Hop<'_> {
        Hop {
            next,
            client_ip: "10.0.0.1".parse().unwrap(),
            received_version: "1.1",
        }
    }

    #[test]
    fn origin_gets_origin_form_and_host_from_the_target() {
        let mut r = h1("http://example.com:8080/a?b=1", &[("Host", "wrong")]);
        prepare_request(
            &mut r,
            &hop(NextHop::Origin),
            WireOptions::HTTP1_PASSTHROUGH,
        );
        assert_eq!(r.uri, "/a?b=1");
        assert_eq!(r.values("host"), ["example.com:8080"]);

        let mut r = h1("http://example.com", &[]);
        prepare_request(
            &mut r,
            &hop(NextHop::Origin),
            WireOptions::HTTP1_PASSTHROUGH,
        );
        assert_eq!(r.uri, "/");
        let mut r = h1("http://example.com?q", &[]);
        prepare_request(
            &mut r,
            &hop(NextHop::Origin),
            WireOptions::HTTP1_PASSTHROUGH,
        );
        assert_eq!(r.uri, "/?q");
    }

    #[test]
    fn proxy_gets_absolute_form_and_our_credentials_only() {
        let mut r = h1(
            "/a",
            &[
                ("Host", "example.com"),
                ("Proxy-Authorization", "Basic Y2xpZW50"),
            ],
        );
        let next = NextHop::Proxy {
            credentials: Some("u:p"),
        };
        prepare_request(&mut r, &hop(next), WireOptions::HTTP1_PASSTHROUGH);
        assert_eq!(r.uri, "http://example.com/a");
        assert_eq!(r.values("proxy-authorization"), ["Basic dTpw"]);

        let mut r = h1(
            "http://example.com/a",
            &[("Proxy-Authorization", "Basic Y2xpZW50")],
        );
        prepare_request(
            &mut r,
            &hop(NextHop::Proxy { credentials: None }),
            WireOptions::HTTP1_PASSTHROUGH,
        );
        assert_eq!(r.uri, "http://example.com/a");
        assert!(r.values("proxy-authorization").is_empty());
    }

    #[test]
    fn server_wide_options_keeps_its_asterisk_towards_the_origin() {
        let mut r = HttpRequest::new(
            crate::protocols::http::HttpMethod::Options,
            "http://example.com".to_string(),
            HttpVersion::Http1_1,
        );
        prepare_request(
            &mut r,
            &hop(NextHop::Origin),
            WireOptions::HTTP1_PASSTHROUGH,
        );
        assert_eq!(r.uri, "*");
        assert_eq!(r.values("host"), ["example.com"]);

        // A resource OPTIONS and a GET with an empty path both get "/"
        let mut r = HttpRequest::new(
            crate::protocols::http::HttpMethod::Options,
            "http://example.com/".to_string(),
            HttpVersion::Http1_1,
        );
        prepare_request(
            &mut r,
            &hop(NextHop::Origin),
            WireOptions::HTTP1_PASSTHROUGH,
        );
        assert_eq!(r.uri, "/");
        let mut r = h1("http://example.com", &[]);
        prepare_request(
            &mut r,
            &hop(NextHop::Origin),
            WireOptions::HTTP1_PASSTHROUGH,
        );
        assert_eq!(r.uri, "/");

        // The http crate's form of an HTTP/2 `OPTIONS *`
        let req = http::Request::builder()
            .method(http::Method::OPTIONS)
            .uri(
                http::Uri::builder()
                    .scheme("http")
                    .authority("example.com")
                    .path_and_query("*")
                    .build()
                    .unwrap(),
            )
            .body(())
            .unwrap();
        let (mut parts, _) = req.into_parts();
        prepare_request(&mut parts, &hop(NextHop::Origin), WireOptions::REFRAMED);
        assert_eq!(parts.uri, "*");
    }

    #[test]
    fn trailer_support_is_announced_again_to_the_next_hop() {
        let mut r = h1(
            "http://example.com/",
            &[("TE", "trailers, deflate"), ("Connection", "TE")],
        );
        prepare_request(&mut r, &hop(NextHop::Origin), WireOptions::REFRAMED);
        assert_eq!(r.values("te"), ["trailers"]);
        assert_eq!(r.values("connection"), ["TE"]);

        // Other transfer codings are not passed on
        let mut r = h1("http://example.com/", &[("TE", "deflate")]);
        prepare_request(&mut r, &hop(NextHop::Origin), WireOptions::REFRAMED);
        assert!(r.values("te").is_empty());
    }

    #[test]
    fn hop_by_hop_fields_are_removed_including_connection_tokens() {
        let mut r = h1(
            "http://example.com/",
            &[
                ("Connection", "keep-alive, X-Secret"),
                ("Keep-Alive", "timeout=5"),
                ("Proxy-Connection", "keep-alive"),
                ("X-Secret", "1"),
                ("TE", "deflate"),
                ("Transfer-Encoding", "chunked"),
                ("X-Kept", "yes"),
            ],
        );
        prepare_request(
            &mut r,
            &hop(NextHop::Origin),
            WireOptions::HTTP1_PASSTHROUGH,
        );
        for gone in [
            "connection",
            "keep-alive",
            "proxy-connection",
            "x-secret",
            "te",
        ] {
            assert!(r.values(gone).is_empty(), "{gone} kept");
        }
        // Body framing passes through unchanged on HTTP/1.1 to HTTP/1.1
        assert_eq!(r.values("transfer-encoding"), ["chunked"]);
        assert_eq!(r.values("x-kept"), ["yes"]);

        let mut r = h1(
            "http://example.com/",
            &[("Transfer-Encoding", "chunked"), ("Content-Length", "3")],
        );
        prepare_request(&mut r, &hop(NextHop::Origin), WireOptions::REFRAMED);
        assert!(r.values("transfer-encoding").is_empty());
        assert!(r.values("content-length").is_empty());

        // A known length is end-to-end and stays when re-framing
        let mut r = h1("http://example.com/", &[("Content-Length", "3")]);
        prepare_request(&mut r, &hop(NextHop::Origin), WireOptions::REFRAMED);
        assert_eq!(r.values("content-length"), ["3"]);
    }

    #[test]
    fn websocket_upgrade_fields_survive_a_passthrough() {
        let mut r = h1(
            "http://example.com/ws",
            &[
                ("Connection", "keep-alive, Upgrade"),
                ("Upgrade", "websocket"),
            ],
        );
        prepare_request(
            &mut r,
            &hop(NextHop::Origin),
            WireOptions::HTTP1_PASSTHROUGH,
        );
        assert_eq!(r.values("upgrade"), ["websocket"]);
        assert_eq!(r.values("connection"), ["Upgrade"]);

        let mut r = h1(
            "http://example.com/ws",
            &[("Connection", "Upgrade"), ("Upgrade", "websocket")],
        );
        prepare_request(&mut r, &hop(NextHop::Origin), WireOptions::REFRAMED);
        assert!(r.values("upgrade").is_empty());
        assert!(r.values("connection").is_empty());
    }

    #[test]
    fn via_and_forwarded_for_are_appended_and_cookies_joined() {
        let mut r = h1(
            "http://example.com/",
            &[
                ("Via", "1.1 other"),
                ("X-Forwarded-For", "1.2.3.4"),
                ("Cookie", "a=1"),
                ("Cookie", "b=2"),
            ],
        );
        let mut h = hop(NextHop::Origin);
        h.received_version = "2";
        prepare_request(&mut r, &h, WireOptions::REFRAMED);
        let via = r.values("via");
        assert_eq!(via.len(), 1);
        assert!(via[0].starts_with("1.1 other, 2 redproxy-"), "{via:?}");
        assert_eq!(r.values("x-forwarded-for"), ["1.2.3.4, 10.0.0.1"]);
        assert_eq!(r.values("cookie"), ["a=1; b=2"]);
    }

    #[test]
    fn http1_header_case_and_position_are_kept() {
        let mut r = h1(
            "http://example.com/",
            &[
                ("X-Custom-Header", "1"),
                ("via", "1.0 a"),
                ("Accept", "*/*"),
            ],
        );
        prepare_request(
            &mut r,
            &hop(NextHop::Origin),
            WireOptions::HTTP1_PASSTHROUGH,
        );
        let names: Vec<_> = r.headers.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "X-Custom-Header",
                "via",
                "Accept",
                "Host",
                "X-Forwarded-For"
            ]
        );
    }

    #[test]
    fn http_crate_types_get_the_same_rules() {
        let req = http::Request::builder()
            .uri("http://example.com/p?q")
            .header("proxy-authorization", "Basic Y2xpZW50")
            .header("connection", "x-hop")
            .header("x-hop", "1")
            .body(())
            .unwrap();
        let (mut parts, _) = req.into_parts();
        let mut h = hop(NextHop::Origin);
        h.received_version = "2";
        prepare_request(&mut parts, &h, WireOptions::REFRAMED);
        assert_eq!(parts.uri, "/p?q");
        assert_eq!(parts.headers["host"], "example.com");
        assert!(parts.headers.get("proxy-authorization").is_none());
        assert!(parts.headers.get("x-hop").is_none());
    }

    #[test]
    fn responses_lose_hop_by_hop_fields_except_on_upgrade() {
        let mut resp = HttpResponse::new(HttpVersion::Http1_1, 200, "OK".to_string());
        resp.add_header("Connection".to_string(), "close".to_string());
        resp.add_header("Keep-Alive".to_string(), "timeout=5".to_string());
        resp.add_header("Content-Length".to_string(), "2".to_string());
        prepare_response(&mut resp, 200, WireOptions::HTTP1_PASSTHROUGH);
        assert!(resp.values("connection").is_empty() && resp.values("keep-alive").is_empty());
        assert_eq!(resp.values("content-length"), ["2"]);

        let mut ws =
            HttpResponse::new(HttpVersion::Http1_1, 101, "Switching Protocols".to_string());
        ws.add_header("Connection".to_string(), "Upgrade".to_string());
        ws.add_header("Upgrade".to_string(), "websocket".to_string());
        prepare_response(&mut ws, 101, WireOptions::HTTP1_PASSTHROUGH);
        assert_eq!(ws.values("upgrade"), ["websocket"]);
        assert_eq!(ws.values("connection"), ["Upgrade"]);
    }

    #[test]
    fn via_loop_check_matches_own_id_and_counts_hops_across_fields() {
        let own = get_proxy_identifier();
        let on = LoopDetectConfig {
            enable: true,
            max_hops: 2,
        };
        let off = LoopDetectConfig {
            enable: false,
            max_hops: 0,
        };
        let own_via = format!("1.1 a, 2 {own}");
        let looping = h1("/", &[("Via", own_via.as_str())]);
        assert!(check_via_loop(&looping, &on).is_err());
        assert!(check_via_loop(&looping, &off).is_ok());

        // Hops split over several fields are added up; a limit of 2 allows exactly 2
        let two = h1("/", &[("Via", "1.1 a"), ("Via", "1.1 b")]);
        assert!(check_via_loop(&two, &on).is_ok());
        let three = h1("/", &[("Via", "1.1 a, 1.1 b"), ("Via", "1.1 c")]);
        assert!(check_via_loop(&three, &on).is_err());

        // A similar name is not this proxy
        let other = h1("/", &[("Via", format!("1.1 {own}x").as_str())]);
        assert!(check_via_loop(&other, &on).is_ok());
        assert!(check_via_loop(&h1("/", &[]), &on).is_ok());

        // Commas inside comments (nested, escaped parentheses) do not start a hop
        let one = LoopDetectConfig {
            enable: true,
            max_hops: 1,
        };
        let commented = h1("/", &[("Via", r"1.1 up (edge, (a, b) \) c, d)")]);
        assert!(check_via_loop(&commented, &one).is_ok());
        let two_commented = h1("/", &[("Via", "1.1 up (x, y), 1.1 other (z, w)")]);
        assert!(check_via_loop(&two_commented, &one).is_err());
    }
}
