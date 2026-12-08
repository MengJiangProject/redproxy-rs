// Canonical schemas, defaults, and type helpers matching redproxy-rs Rust structs.

export const LISTENER_TYPES = [
  { id: "http", label: "HTTP / HTTPS", badge: "badge-info" },
  { id: "httpx", label: "HTTPX (H1/H2/H3)", badge: "badge-brand" },
  { id: "socks", label: "SOCKS4/5", badge: "badge-purple" },
  { id: "reverse", label: "Reverse Proxy", badge: "badge-ok" },
  { id: "quic", label: "QUIC", badge: "badge-warn", feature: "quic" },
  { id: "ssh", label: "SSH Tunnel", badge: "badge-info", feature: "ssh" },
  { id: "tproxy", label: "TPROXY (Linux)", badge: "badge-warn", feature: "tproxy" },
];

export const CONNECTOR_TYPES = [
  { id: "direct", label: "Direct", badge: "badge-ok" },
  { id: "http", label: "HTTP / HTTPS", badge: "badge-info" },
  { id: "httpx", label: "HTTPX (H1/H2/H3)", badge: "badge-brand" },
  { id: "socks", label: "SOCKS4/5", badge: "badge-purple" },
  { id: "loadbalance", label: "Load Balance", badge: "badge-warn" },
  { id: "quic", label: "QUIC", badge: "badge-warn", feature: "quic" },
  { id: "ssh", label: "SSH Tunnel", badge: "badge-info", feature: "ssh" },
];

export function inferListenerType(item) {
  if (!item) return "http";
  if (item.type) return item.type;
  const name = String(item.name || "");
  if (LISTENER_TYPES.some((x) => x.id === name)) return name;
  return "http";
}

export function inferConnectorType(item) {
  if (!item) return "direct";
  if (item.type) return item.type;
  const name = String(item.name || "");
  if (CONNECTOR_TYPES.some((x) => x.id === name)) return name;
  return "direct";
}

export function listenerTypeMeta(typeId) {
  return LISTENER_TYPES.find((x) => x.id === typeId) || { id: typeId, label: typeId, badge: "" };
}

export function connectorTypeMeta(typeId) {
  return CONNECTOR_TYPES.find((x) => x.id === typeId) || { id: typeId, label: typeId, badge: "" };
}

export function defaultListener(type) {
  switch (type) {
    case "http":
      return { name: "http-proxy", type: "http", bind: "0.0.0.0:8080" };
    case "httpx":
      return {
        name: "httpx-proxy",
        type: "httpx",
        bind: "0.0.0.0:8443",
        protocols: {
          http1: { enable: true },
          http2: { enable: true },
          http3: { enable: false },
        },
        udp: { enable: true },
        loopDetect: { enable: false, maxHops: 5 },
      };
    case "socks":
      return {
        name: "socks-proxy",
        type: "socks",
        bind: "0.0.0.0:1080",
        allowUdp: true,
        enforceUdpClient: false,
        allowBind: false,
        enforceBindAddress: true,
      };
    case "reverse":
      return {
        name: "reverse-proxy",
        type: "reverse",
        bind: "0.0.0.0:8053",
        target: "1.1.1.1:53",
        protocol: "udp",
      };
    case "quic":
      return {
        name: "quic-proxy",
        type: "quic",
        bind: "0.0.0.0:4433",
        bbr: true,
        tls: { cert: "server.crt", key: "server.key" },
      };
    case "ssh":
      return {
        name: "ssh-tunnel",
        type: "ssh",
        bind: "0.0.0.0:2222",
        hostKeyPath: "/etc/ssh/ssh_host_ed25519_key",
        allowPassword: false,
        inactivityTimeoutSecs: 300,
      };
    case "tproxy":
      return {
        name: "tproxy-tcp",
        type: "tproxy",
        bind: "0.0.0.0:12345",
        protocol: "tcp",
        udpFullCone: false,
        maxUdpSocket: 128,
      };
    default:
      return { name: type, type, bind: "0.0.0.0:8080" };
  }
}

export function defaultConnector(type) {
  switch (type) {
    case "direct":
      return {
        name: "direct",
        type: "direct",
        keepalive: true,
        dns: { servers: "system", family: "V6First" },
      };
    case "http":
      return {
        name: "http-upstream",
        type: "http",
        server: "127.0.0.1",
        port: 8080,
        forceConnect: false,
      };
    case "httpx":
      return {
        name: "httpx-upstream",
        type: "httpx",
        server: "127.0.0.1",
        port: 8443,
        protocol: { type: "http/1.1", keep_alive: true },
        enable_forward_proxy: false,
        intercept_websocket_upgrades: false,
        pool: { enable: true, max_connections: 100, idle_timeout_secs: 60 },
        connect_timeout_secs: 10,
        resolve_timeout_secs: 5,
      };
    case "socks":
      return {
        name: "socks-upstream",
        type: "socks",
        version: 5,
        server: "127.0.0.1",
        port: 1080,
      };
    case "loadbalance":
      return {
        name: "loadbalance",
        type: "loadbalance",
        connectors: [],
        algorithm: "roundRobin",
      };
    case "quic":
      return {
        name: "quic-upstream",
        type: "quic",
        server: "127.0.0.1",
        port: 4433,
        bind: "[::]:0",
        bbr: true,
        inlineUdp: false,
        tls: { insecure: false },
      };
    case "ssh":
      return {
        name: "ssh-upstream",
        type: "ssh",
        server: "127.0.0.1",
        port: 22,
        username: "proxyuser",
        auth: { type: "password", password: "" },
        serverKeyVerification: { type: "insecureAcceptAny" },
        inactivityTimeoutSecs: 60,
      };
    default:
      return { name: type, type };
  }
}

export const MILU_FILTER_SNIPPETS = [
  { label: "target.host ==", code: 'request.target.host == "example.com"' },
  { label: "target regex", code: 'request.target =~ "example\\.com"' },
  { label: "target.port ==", code: "request.target.port == 443" },
  { label: "target.type", code: 'request.target.type == "ipv6"' },
  { label: "source.host", code: 'request.source.host == "127.0.0.1"' },
  { label: "listener ==", code: 'request.listener == "http"' },
  { label: "feature ==", code: 'request.feature == "UdpForward"' },
  { label: "cidr_match", code: 'cidr_match(request.target.host, "10.0.0.0/8")' },
];

/** Defaults of the top-level `dynamicConnectors` section (mirrors `DynamicConnectorsConfig`). */
export const DEFAULT_DYNAMIC_CONNECTORS = {
  enabled: true,
  maxEntries: 256,
  idleTimeoutSecs: 300,
  initTimeoutSecs: 10,
};

/** A connector with `template: true` is only usable through `Connector::Derive`. */
export function isTemplateConnector(item) {
  return Boolean(item) && item.template === true;
}
