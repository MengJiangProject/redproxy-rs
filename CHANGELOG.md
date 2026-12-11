# Changelog

All notable changes to redproxy-rs will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Dynamic connectors**: a rule can choose its upstream with a Milu script instead of a fixed name. See "Rules" and the new sections 9 to 13 in `CONFIG_GUIDE.md`.
  - `rules[].targetScript` (exclusive with `target`) returns a `Connector`. `rules[].name` is a new optional, unique rule name. Scripts are compiled when the configuration is loaded: every `Connector::Static`, `Derive` base and `tlsProfile` they name is checked and bound, also in branches that never run. A script that fails when it runs, or a connector that cannot be built, refuses the request (fail-closed) and does not fall through to the next rule; failed evaluations are counted in the rule statistics (`errors`).
  - `Connector` and `HttpProtocol` enums for scripts. `Connector` has `Deny`, `Static`, `Derive`, `Direct`, `Socks`, `Http`, `Httpx`, `Quic` and `Ssh`. `HttpProtocol` has `Http1`, `H2` and `H3`. `Derive` overrides fields of a configured connector through an explicit per-type table of accepted fields.
  - `template: true` on a connector: a complete, validated connector that only `Connector::Derive` can use. Static rules and `loadbalance` members cannot name a template.
  - `tlsProfiles`: named client TLS configurations (selected with `tlsProfile`), loaded once and cached per ALPN list.
  - `dynamicConnectors` (`enabled`, `maxEntries`, `idleTimeoutSecs`, `initTimeoutSecs`) and `DynamicConnectorPool`: `Httpx` and `Quic` dynamic connectors are pooled (LRU, idle expiry, single-flight initialization with a timeout); `Direct`, `Socks`, `Http` and `Ssh` are built per request and share the DNS resolver, TLS configuration and UDP port tables.
  - Script functions `extra(request, key)` and `env(key)`, both returning `Option<string>`, in every script kind (filters, access-log formats, `hashBy` and `targetScript`).
  - Metrics and logs: `request.connector` (and the `connector` Prometheus label) is a low-cardinality label (`tag`, then the rule `name`, then `dynamic:<kind>` or `dynamic:derive:<base>`). The real upstream is in the new `request.connector_detail` and in `connector_detail` of `/api/live` and `/api/history`, never a label. New Prometheus metrics: `dynamic_connector_pool_entries`, `dynamic_connector_cache_total`, `dynamic_connector_evictions_total` and `dynamic_connector_init_seconds`.
  - `POST /api/scripts/test` with `kind: "targetScript"` previews a script's decision (`decision`, `kind`, `metricLabel`, `detail`, `connector`, `pooled`) for a sample request, with `sample.extra`, without building or connecting anything.
  - Web UI: rule names, static or `targetScript` targets with a dry-run tester and rule `errors`; `template` connectors (badge, excluded from static targets); `connector_detail` in the live and history connection lists and the inspector; editors for `dynamicConnectors` and `tlsProfiles`. Hot-applying rules from the UI keeps `name` and `targetScript`.
- **Milu**:
  - Record literals with spread: `{ a: 1, ..other, b }`, field shorthand, reserved words as explicit keys, structural equality.
  - Host schemas and enums: records with required and optional fields (optional fields are normalized to `Option<T>`; a plain value is wrapped in `Some`), enums with qualified variants (`Enum::Variant(payload)`), string-literal-only fields that the host can collect at compile time.
  - Built-in `Option<T>` with `Some(x)`, `None`, `Option::Some(x)` and `Option::None`.
  - `match ... with | pat -> body ... end` expressions with wildcard, literal (including negative integers), binding, `None`/`Some`, qualified variant, record (with `..`) and tuple patterns and `if` guards. Compilation rejects non-exhaustive matches (reporting a missing case) and unreachable arms, using Maranget's usefulness algorithm.
  - Top-level, non-recursive and non-generic `type` declarations: record aliases (with `k?: T` optional fields), enums (`type T = | A | B(integer);`) and scalar, array and tuple aliases. `type` stays usable as an identifier.
  - New API: `milu::parser::parse_script`, `milu::script::compile_script_ast`, `Env::with_enum`, `RecordDef`/`EnumDef`, `Program::referenced_literals` and `record_sites`. `compile` accepts declarations before the expression. `match`, `with` and `end` are now reserved words.
  - `MILU_LANG_GUIDE.md` documents records, options, enums, `match`, `type` declarations and the redproxy host functions.

### Changed
- `request.connector` returns the low-cardinality label for requests routed by a `targetScript` (and keeps the connector name for static targets). The detailed upstream is in `request.connector_detail`.
- `redproxy -t` (`--config-test`) now runs the full dry-run validation of the configuration (connectors, templates, `tlsProfiles`, rules and scripts) instead of only parsing and loading it.
- **Breaking**: `TlsClientConfig` (the `tls` blocks of connectors and `tlsProfiles`), its nested `auth`, `protocols` and `security` blocks, and `dynamicConnectors` now reject unknown keys (`deny_unknown_fields`). A misspelled or outdated key fails at load instead of being ignored. Migration: `tls.cert` / `tls.key` become `tls.auth.cert` / `tls.auth.key`; `tls.serverName` becomes `tls.security.sni_hostname`; remove any other key the sections above do not define. Run `redproxy -t` to find offending keys before upgrading.
- **Breaking** (Milu): `match`, `with` and `end` are reserved words; programs that used them as variable or function names must rename them (they are still allowed as explicit record keys and after `.`).

### Fixed
- SOCKS listener: an unauthenticated connection no longer sets `extra["user"]` to an empty string. `extra(request, "user")` is `None` without authentication.

## [0.11.0] - 2026-12-07

### Added
- **`httpx` listener and connector**: unified HTTP/1.1 implementation with keep-alive, CONNECT tunnels, forward proxying, WebSocket upgrade handling and proxy authentication (#721).
- **HTTP/2 on the `httpx` listener**: ALPN `h2` on TLS and h2c prior knowledge on cleartext, on the same port as HTTP/1.1. Each HTTP/2 stream is its own request context (rules, connectors, statistics, access log). `CONNECT` streams become tunnels; other requests are forwarded to the next hop as HTTP/1.1, with `100 Continue` relayed. `maxConcurrentStreams` and `initialWindowSize` apply (#727).
- **HTTP/3 on the `httpx` listener** (`h3` cargo feature, on by default): QUIC on a UDP socket, by default on the same port number as the TCP listener, with the listener's TLS configuration. HTTP/3 requests are handled like HTTP/2 ones (tunnels, forwarding as HTTP/1.1, 100 Continue) (#731).
- **HTTP/2 on the `httpx` connector** (`protocol.type: h2`): every request is a `CONNECT` stream on a connection to the upstream proxy that is shared by concurrent tunnels, over TLS with ALPN `h2` or cleartext with prior knowledge. Connections are opened as needed up to `pool.max_connections`, respect the server's stream limit and `max_concurrent_streams`, are pinged to detect dead peers, and are closed after `pool.idle_timeout_secs` without tunnels. `enable_forward_proxy` is not supported with `h2` (#733).
- **HTTP/3 on the `httpx` connector** (`protocol.type: h3`, `h3` cargo feature): every request is a `CONNECT` stream on a QUIC connection to the upstream proxy, shared by concurrent tunnels like with `h2`. `quic.max_bi_streams` limits tunnels per connection (default 100); `quic.max_idle_timeout` and `quic.keep_alive_interval` set the QUIC timers (#734).
- **TLS modernization (`aws-lc-rs`)**: migrated crypto provider from `ring` to `aws-lc-rs`; added `protocol` TLS version controls, `security` options, and SNI multi-domain certificate mapping (#422).
- **Milu 0.3.0**:
  - Hand-written linear-time Pratt parser with `line:col` error reporting, nesting depth cap, evaluation step budget, and Criterion benchmarks (#730).
  - Compile stage with static type checking, name resolution, precompiled literal regexes, lexical closures, and iterative n-ary operator chains; rules, access-log formats, and load-balancer hash keys are compiled once at config load (#732).
  - Template string interpolation (`${...}`) accepts scalars (strings, integers, booleans) and value-bearing host objects directly (#737).
  - Builtin reference generated from the builtin table with checked guide examples (#735).

### Changed
- **Unified I/O architecture**: refactored bidirectional stream and frame copying with `BufferedStream` and Linux `splice` optimization (#423).
- `httpx` listener: `http3.bind` defaults to the TCP `bind` address, and may use the same port number; `udp.enable` no longer gates HTTP/3.
- Updated all locked dependencies (including `russh` 0.65, `tokio` 1.54, `hyper` 1.13, `aws-lc-rs` 1.19, `rand` 0.10, `nix` 0.32).
- **Breaking**: `http` and `httpx` listeners only accept proxy credentials in `Proxy-Authorization`. The fallback to `Authorization` is removed, because that header was also forwarded to the origin server and leaked the proxy credentials. 407 responses now include `Proxy-Authenticate: Basic realm="redproxy"`.
- **Breaking** (Milu 0.3.0): `milu` crate API replaced `Evaluatable`/`NativeObject`/`ScriptContext` with `compile` + `Program::eval` (#732); assignments outside `let ... in` are now syntax errors (#737); `replace` inserts replacement text literally (#735); reserved keywords and logical operators enforce word boundaries (#729).
- `http` listener no longer forwards the client's `Proxy-Authorization` header. It was sent on to the origin or upstream proxy; when the next hop is an upstream proxy, the connector's configured credentials are sent instead.
- HTTP/1.1 forwarding also removes `Keep-Alive`, `Proxy-Connection` and fields named in `Connection`, and keeps `Trailer`. `Via` records the received version.
- Migrated comprehensive Docker integration tests to `pytest` (#421) and added native ARM64 release builds and Cachix binary cache publishing.

### Fixed
- **Milu safety & correctness**: checked integer arithmetic (errors instead of panic/overflow), structural equality for arrays and tuples, bounded evaluation depth, cyclic `let` detection, bounded type/value walks, and fuzz targets (#729, #732).
- Restored `--no-default-features` build and added CI coverage for it.
- `httpx` listener: `loopDetect` is enforced for HTTP/1.1, HTTP/2 and HTTP/3. With `enable: true`, a request whose `Via` already names this proxy, or lists more than `maxHops` hops, is answered with `508 Loop Detected` instead of being forwarded (#723, #740).
- Graceful shutdown: all listeners (`http`, `httpx` including HTTP/2 and HTTP/3, `socks`, `quic`, `ssh`, `tproxy`, `reverse`) stop accepting and release their ports when shutdown starts. Before, only the call to `listen` was stopped; the spawned accept tasks kept running and took new connections while the existing ones were drained, until the process exited. Established connections and `tproxy` full-cone UDP sessions keep running until they end or `shutdownConnection` passes. `Listener::listen` now takes a `CancellationToken` (#417, #744).
- UDP sockets (`reverse` UDP listener, UDP sessions, `tproxy`) were created with their file descriptor closed twice; this aborted debug builds.
- `http` listener forwarding: `Via` fields from the client are combined into one field with this proxy appended. Before, the old value was sent together with a second field that repeated it (#726, #742).
- Access log: entries are written to the file as soon as the queue of pending entries is empty (bursts are still batched), and the buffer is flushed when the logger stops. Before, entries sat in an 8 KiB buffer until SIGUSR1 rotation and were lost on exit (#725, #738).
- Tunnels and other copied connections pass a half-close on: when one side ends its stream, the other side's sending half is closed (TCP `FIN`, HTTP/2 `END_STREAM`). The other direction keeps flowing until it ends too. Before, the far side was not told, and the connection stayed open until the idle timeout. This broke with the I/O rewrite in 0.8.0 (#423).
- `http` connector: CONNECT requests from an `httpx` listener are sent upstream as CONNECT instead of taking the forward-proxy path (HTTPS through this combination failed).
- `httpx` connector with `http/1.1` and `enable_forward_proxy`: connections to the upstream proxy are returned to the pool after a complete, reusable response and reused by the next forwarded request. Before, every request opened a new TCP/TLS connection. A pooled connection that the upstream closed while idle is detected and replaced (#722, #741).
- `httpx` listener, HTTP/1.1: a response that the server sends while a large request body is still uploading (413, 401) is forwarded to the client. Before, the upload ran to the end first, so the client got 502 or a reset when the server stopped reading or closed (#724, #739). The client connection is closed after such a response. Request bodies over 64 KiB (and chunked ones) are now copied without `splice` on Linux, because the server stream is read and written at the same time.

## [0.10.0] - 2025-09-07

### Added
- **🔧 SOCKS BIND Support**: Complete SOCKS BIND command implementation for both SOCKS4 and SOCKS5 (#218, #420)
  - Direct TCP BIND operations with configurable bind addresses  
  - SOCKS proxy BIND with upstream server support
  - Timeout protection to prevent resource exhaustion attacks
  - NAT address override functionality for complex network scenarios
  - Comprehensive test coverage including timeout validation
- **🌐 HTTP/HTTPS Enhancements**: 
  - RFC 9298 Proxying UDP in HTTP protocol support (#406)
  - HTTP authentication support for connectors and listeners (#405)
  - Enhanced WebSocket detection with proper header parsing
  - HTTP forward proxy implementation with WebSocket support (#404)
  - HTTP loop prevention system with configurable hop limits
- **🔒 SSH Tunnel Support**: Full SSH tunneling for both listeners and connectors with key authentication
- **🧪 Comprehensive Test Suite**: Docker-based integration testing with matrix protocol validation
- **⚡ Performance Optimizations**: Zero-copy buffer operations and splice() syscall support on Linux
- **🛡️ Graceful Shutdown System**: SIGTERM/SIGINT/CTRL+C signal handling with configurable timeouts
- **🏗️ Development Environment**: Nix flake with direnv support and complete Rust toolchain

### Changed
- **🏗️ Architecture Overhaul**: Major refactoring of main.rs and connector architecture for improved testability
- **🔧 Modernization**: 
  - Replaced lazy_static with std::sync::OnceLock throughout codebase
  - Updated to Rust Edition 2024 with modern language features
  - Migrated from easy_error to anyhow for improved error handling
  - Replaced trust-dns-resolver with hickory-resolver for DNS
  - Replaced serde_yaml with serde_yaml_ng for better YAML handling
- **⚡ Performance Improvements**:
  - Zero-copy buffer allocation optimizations
  - Enhanced LoadBalanceConnector with OnceLock dependency injection
  - Linux splice() syscall integration for high-performance data transfer
- **🛡️ Security & Reliability**:
  - Improved error context messages across connectors and listeners
  - Enhanced HTTP loop detection algorithms
  - Better connection cleanup during server shutdown
  - Timeout-based resource protection for BIND operations

### Removed
- **🚫 Safety Improvements**: Eliminated all dangerous panic!() and unwrap() calls in production code
- **🧹 Code Cleanup**: Removed unused NoAuth struct from SOCKS implementation
- **📦 Deprecated Dependencies**: Removed legacy error handling and DNS resolver libraries

### Fixed
- **🔧 Build & Compatibility**:
  - Windows build compatibility issues resolved
  - Cross-compilation setup and CI workflow improvements
  - Import path corrections for TPROXY listener functions
  - Missing Debug derives added for internal structs
- **🧪 Testing & Reliability**:
  - HTTP test reliability and stability improvements
  - Socket operations and connector testing edge cases
  - Docker layer caching for comprehensive test suite
  - Permission errors in comprehensive test infrastructure
- **⚡ Performance & Memory**:
  - Connection cleanup during graceful server shutdown
  - Buffer allocation optimizations for zero-copy operations
  - Eliminated unused parameter warnings across codebase

### Security
- **🛡️ Resource Protection**: BIND operations now have configurable timeouts to prevent resource exhaustion attacks
- **🔒 Authentication**: Enhanced HTTP authentication support with proper credential handling  
- **🌐 Loop Prevention**: Comprehensive HTTP proxy loop detection prevents infinite request cycles
- **⚡ Memory Safety**: Eliminated all panic!() and unwrap() calls that could cause crashes in production

### Dependencies
- **📦 Major Updates**: Updated to Rust Edition 2024 with modern language features
- **🔄 Library Migration**: 
  - `trust-dns-resolver` → `hickory-resolver` (better DNS handling)
  - `serde_yaml` → `serde_yaml_ng` (improved YAML parsing) 
  - `easy_error` → `anyhow` (better error context)
  - `lazy_static` → `std::sync::OnceLock` (standard library solution)
- **⬆️ Version Bumps**: tokio 1.47+, rustls 0.23+, clap 4.5+, and 50+ other dependency updates

## [0.9.0] - 2022-10-28

### Added
- **SOCKS UDP**: SOCKS UDP Associate support (#222)

### Changed
- Dependency updates and maintenance

## [0.8.1] - 2022-10-14

### Added
- **Performance**: Linux splice() support to avoid memory copies (#219)

### Fixed
- Zero-copy optimization for improved performance

## [0.8.0] - 2022-09-20

### Added
- **UDP Forwarding**: Experimental UDP forwarding features (#201)

### Fixed
- Removed useless transmute operations (#188)
- Fixed various bugs (#189, #190)

## [0.7.0] - 2022-07-11

### Added
- **Timeouts**: Idle timeout support with zero value to disable timeouts
- **Linux**: Experimental fwmark support on Linux
- **Milu**: Short circuit evaluation in Milu language

### Changed
- Better OS-dependent handling
- Updated log levels for accepting errors
- Added half-closed stream status indicators
- Removed unnecessary callbacks and debug prints

### Fixed
- Copy operations no longer update state on errors

## [0.6.0] - 2021-12-21

### Added
- **SOCKS Auth**: Command-based authentication (`auth_cmd`) for SOCKS listener
- **Caching**: Authentication command cache
- **TLS**: Support for both PKCS1 and PKCS8 private keys in PEM format
- Username integration into extra map

### Changed
- Renamed `auth_cmd` parameter (was `cmd`)
- Authentication flow: check userdb first, then auth_cmd

### Fixed
- Missing connector in script_ext
- Configuration examples updated

---

## Release Notes

### Version Numbering
- **Major** version increments for breaking changes
- **Minor** version increments for new features (backward compatible)
- **Patch** version increments for bug fixes (backward compatible)

### Categories
- **Added** for new features
- **Changed** for changes in existing functionality
- **Deprecated** for soon-to-be removed features
- **Removed** for now removed features
- **Fixed** for any bug fixes
- **Security** for vulnerability fixes