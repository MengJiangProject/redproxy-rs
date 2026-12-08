import { el, deepClone, parseOptionalInt } from "../utils.js";
import { t } from "../i18n.js";
import {
  CONNECTOR_TYPES,
  inferConnectorType,
  connectorTypeMeta,
  defaultConnector,
  isTemplateConnector,
} from "../schema.js";
import {
  textField,
  numberField,
  selectField,
  checkboxField,
  buildTlsClientSection,
  openScriptTester,
} from "../components/forms.js";
import { openModal, closeModal, confirmDialog } from "../components/modal.js";

const viewState = { query: "" };

function normalizeLbAlgo(item) {
  const raw = item.algorithm ?? item.algo ?? "roundRobin";
  if (typeof raw === "string") {
    return raw === "rr" ? { mode: "roundRobin", hashBy: "" } : { mode: raw, hashBy: "" };
  }
  if (raw && typeof raw === "object") {
    return { mode: "hashBy", hashBy: raw.hashBy ?? raw.hash ?? "" };
  }
  return { mode: "roundRobin", hashBy: "" };
}

function summarizeConnector(item) {
  const type = inferConnectorType(item);
  const rows = [];
  const tags = [];

  if (type === "direct") {
    rows.push(["DNS", `${item.dns?.servers || "system"} (${item.dns?.family || "V6First"})`]);
    if (item.bind) rows.push(["Bind IP", item.bind]);
    if (item.overrideBindAddress) rows.push(["NAT Override", item.overrideBindAddress]);
    if (item.fwmark !== undefined) rows.push(["fwmark", String(item.fwmark)]);
    if (item.keepalive !== false) tags.push({ label: "Keepalive", cls: "badge-ok" });
  } else if (type === "loadbalance") {
    const algo = normalizeLbAlgo(item);
    rows.push(["Algorithm", algo.mode === "hashBy" ? `hashBy(${algo.hashBy})` : algo.mode]);
    rows.push(["Targets", (item.connectors || []).join(", ") || "—"]);
  } else {
    rows.push(["Upstream", `${item.server || "—"}:${item.port ?? "—"}`]);
    if (type === "httpx") {
      rows.push(["Protocol", item.protocol?.type || "http/1.1"]);
      if (item.enable_forward_proxy) tags.push({ label: "Forward Proxy", cls: "badge-info" });
      if (item.intercept_websocket_upgrades) tags.push({ label: "WS Intercept", cls: "badge-purple" });
    } else if (type === "http") {
      if (item.forceConnect) tags.push({ label: "Force CONNECT", cls: "badge-info" });
      if (item.udpProtocol === "rfc9298") tags.push({ label: "RFC 9298 UDP", cls: "badge-purple" });
    } else if (type === "socks") {
      rows.push(["Version", `SOCKS${item.version ?? 5}`]);
    } else if (type === "quic") {
      rows.push(["UDP Mode", item.inlineUdp ? "Inline Streams" : "Datagrams"]);
      if (item.bbr ?? true) tags.push({ label: "BBR", cls: "badge-ok" });
    } else if (type === "ssh") {
      rows.push(["User", item.username || "—"]);
      rows.push(["Auth", item.auth?.type || "password"]);
      rows.push(["Host Verify", item.serverKeyVerification?.type || "insecureAcceptAny"]);
    }
  }

  if (item.tls) {
    tags.push({ label: item.tls.insecure ? "TLS (insecure)" : "TLS", cls: item.tls.insecure ? "badge-warn" : "badge-ok" });
  }
  if (item.auth && type !== "ssh") {
    tags.push({ label: "Auth", cls: "badge-info" });
  }

  return { type, rows, tags };
}

function openConnectorEditor({ initialItem, existingNames, allConnectors, features, listeners, onSave }) {
  const isNew = !initialItem;
  let currentType = initialItem ? inferConnectorType(initialItem) : "direct";
  let working = initialItem ? deepClone(initialItem) : defaultConnector(currentType);

  const errorBox = el("div", {});
  const dynamicHost = el("div", { class: "form-stack" });
  let collectCurrent = () => working;

  const typeSelect = selectField({
    label: t("connectors.type"),
    value: currentType,
    options: CONNECTOR_TYPES.map((ct) => {
      const avail = !ct.feature || features?.[ct.feature];
      return {
        value: ct.id,
        label: avail ? ct.label : `${ct.label} (${t("listeners.featureUnavailable")})`,
      };
    }),
    onChange: (nextType) => {
      const prevName = working.name;
      const prevTemplate = collectCurrent().template === true;
      currentType = nextType;
      working = defaultConnector(nextType);
      if (!isNew || prevName) working.name = prevName;
      if (prevTemplate && nextType !== "loadbalance") working.template = true;
      renderTypeFields();
    },
  });

  const renderTypeFields = () => {
    const type = currentType;
    const item = working;
    const sections = [];

    const nameF = textField({ label: t("connectors.name"), value: item.name || "", required: true, mono: true });
    sections.push(nameF.node);

    const templateCb =
      type === "loadbalance"
        ? null
        : checkboxField({
            title: t("connectors.template"),
            desc: t("connectors.templateHint"),
            checked: item.template === true,
          });
    if (templateCb) sections.push(templateCb.node);

    let extraCollector = () => ({});

    if (type === "direct") {
      const bindF = textField({ label: "Source Bind IP (bind)", value: item.bind || "", placeholder: "Optional source IP, e.g. 192.168.1.10", mono: true });
      const natF = textField({ label: "SOCKS BIND NAT Override (overrideBindAddress)", value: item.overrideBindAddress || "", placeholder: "Optional external IP", mono: true });
      const fwmarkF = numberField({ label: "Linux fwmark", value: item.fwmark, min: 0, placeholder: "optional" });
      const keepalive = checkboxField({ title: "TCP Keepalive (keepalive)", checked: item.keepalive ?? true });

      const dnsServers = textField({
        label: "DNS Servers (dns.servers)",
        value: item.dns?.servers || "system",
        placeholder: "system | google | cloudflare | 1.1.1.1,8.8.8.8:53",
        mono: true,
      });
      const dnsPresets = el(
        "div",
        { class: "tag-row" },
        ...["system", "cloudflare", "google", "1.1.1.1,8.8.8.8"].map((preset) =>
          el(
            "button",
            {
              type: "button",
              class: "chip-btn",
              onClick: () => {
                dnsServers.input.value = preset;
              },
            },
            preset,
          ),
        ),
      );
      const dnsFamily = selectField({
        label: "IP Family Preference (dns.family)",
        value: item.dns?.family || "V6First",
        options: ["V6First", "V4First", "V4Only", "V6Only"],
      });

      sections.push(
        el("div", { class: "form-grid" }, bindF.node, natF.node, fwmarkF.node),
        keepalive.node,
        el(
          "details",
          { class: "disclosure", open: true },
          el("summary", {}, t("connectors.dnsSection")),
          el("div", { class: "disclosure-body" }, dnsServers.node, dnsPresets, dnsFamily.node),
        ),
      );

      extraCollector = () => {
        const out = {
          keepalive: keepalive.input.checked,
          dns: {
            servers: dnsServers.input.value.trim() || "system",
            family: dnsFamily.select.value,
          },
        };
        if (bindF.input.value.trim()) out.bind = bindF.input.value.trim();
        if (natF.input.value.trim()) out.overrideBindAddress = natF.input.value.trim();
        const fw = parseOptionalInt(fwmarkF.input.value);
        if (fw !== undefined) out.fwmark = fw;
        return out;
      };
    } else if (type === "http") {
      const serverF = textField({ label: t("connectors.server"), value: item.server || "", placeholder: "127.0.0.1", required: true, mono: true });
      const portF = numberField({ label: t("connectors.port"), value: item.port ?? 8080, min: 1, max: 65535 });
      const forceConn = checkboxField({
        title: "Force HTTP CONNECT Tunneling (forceConnect)",
        desc: "Route GET/POST/etc. through CONNECT instead of forward proxy.",
        checked: Boolean(item.forceConnect),
      });

      const authUser = textField({ label: "Username (auth.username)", value: item.auth?.username || "", mono: true });
      const authPass = textField({ label: "Password (auth.password)", value: item.auth?.password || "", type: "password", mono: true });
      const authSec = el(
        "details",
        { class: "disclosure", open: Boolean(item.auth) },
        el("summary", {}, t("connectors.authSection")),
        el("div", { class: "disclosure-body" }, el("div", { class: "form-grid" }, authUser.node, authPass.node)),
      );

      const udpProto = selectField({
        label: "UDP Protocol (udpProtocol)",
        value: item.udpProtocol || "custom",
        options: [
          { value: "custom", label: "custom (legacy)" },
          { value: "rfc9298", label: "rfc9298 (MASQUE UDP)" },
        ],
      });
      const rfcTpl = textField({
        label: "RFC 9298 URI Template (rfc9298UriTemplate)",
        value: item.rfc9298UriTemplate || "/.well-known/masque/udp/{host}/{port}/",
        mono: true,
      });
      const udpSec = el(
        "details",
        { class: "disclosure", open: item.udpProtocol === "rfc9298" },
        el("summary", {}, "UDP Over HTTP"),
        el("div", { class: "disclosure-body" }, udpProto.node, rfcTpl.node),
      );

      const tlsSec = buildTlsClientSection(item.tls);
      sections.push(el("div", { class: "form-grid" }, serverF.node, portF.node), forceConn.node, tlsSec.node, authSec, udpSec);

      extraCollector = () => {
        const out = {
          server: serverF.input.value.trim(),
          port: parseOptionalInt(portF.input.value) ?? 8080,
          forceConnect: forceConn.input.checked,
          tls: tlsSec.getValue(),
        };
        if (authUser.input.value.trim()) {
          out.auth = { username: authUser.input.value.trim(), password: authPass.input.value };
        }
        if (udpProto.select.value !== "custom") {
          out.udpProtocol = udpProto.select.value;
          if (rfcTpl.input.value.trim()) out.rfc9298UriTemplate = rfcTpl.input.value.trim();
        }
        return out;
      };
    } else if (type === "httpx") {
      const serverF = textField({ label: t("connectors.server"), value: item.server || "", placeholder: "proxy.example.com", required: true, mono: true });
      const portF = numberField({ label: t("connectors.port"), value: item.port ?? 443, min: 1, max: 65535 });

      const protoObj = item.protocol || { type: "http/1.1", keep_alive: true };
      const protoOptions = [
        { value: "http/1.1", label: "HTTP/1.1 (http/1.1)" },
        { value: "h2", label: "HTTP/2 (h2 — CONNECT streams)" },
        { value: "h3", label: "HTTP/3 over QUIC (h3 — requires TLS)" },
      ];
      if (protoObj.type === "http1-over-quic") {
        protoOptions.push({
          value: "http1-over-quic",
          label: "HTTP/1.1 over QUIC (http1-over-quic — legacy)",
        });
      }
      const protoType = selectField({
        label: "HTTP Protocol (protocol.type)",
        value: protoObj.type || "http/1.1",
        options: protoOptions,
      });

      const protoSubHost = el("div", { class: "form-stack" });
      let collectProto = () => ({ type: "http/1.1", keep_alive: true });

      const renderProtoSub = () => {
        const pt = protoType.select.value;
        if (pt === "http/1.1") {
          const ka = checkboxField({ title: "Keep-Alive (protocol.keep_alive)", checked: protoObj.keep_alive ?? true });
          protoSubHost.replaceChildren(ka.node);
          collectProto = () => ({ type: "http/1.1", keep_alive: ka.input.checked });
        } else if (pt === "h2") {
          const maxStreams = numberField({ label: "max_concurrent_streams", value: protoObj.max_concurrent_streams, min: 1, placeholder: "optional" });
          const hdrTbl = numberField({ label: "settings.header_table_size", value: protoObj.settings?.header_table_size, min: 0, placeholder: "optional" });
          const maxFrm = numberField({ label: "settings.max_frame_size", value: protoObj.settings?.max_frame_size, min: 16384, max: 16777215, placeholder: "16384–16777215" });
          const initWin = numberField({ label: "settings.initial_window_size", value: protoObj.settings?.initial_window_size, min: 0, max: 2147483647, placeholder: "optional" });
          protoSubHost.replaceChildren(el("div", { class: "form-grid" }, maxStreams.node, hdrTbl.node, maxFrm.node, initWin.node));
          collectProto = () => {
            const out = { type: "h2" };
            const ms = parseOptionalInt(maxStreams.input.value);
            if (ms !== undefined) out.max_concurrent_streams = ms;
            const settings = {};
            const ht = parseOptionalInt(hdrTbl.input.value);
            const mf = parseOptionalInt(maxFrm.input.value);
            const iw = parseOptionalInt(initWin.input.value);
            if (ht !== undefined) settings.header_table_size = ht;
            if (mf !== undefined) settings.max_frame_size = mf;
            if (iw !== undefined) settings.initial_window_size = iw;
            if (Object.keys(settings).length > 0) out.settings = settings;
            return out;
          };
        } else if (pt === "http1-over-quic") {
          const ka = checkboxField({ title: "Keep-Alive (protocol.keep_alive)", checked: protoObj.keep_alive ?? true });
          const maxBi = numberField({ label: "quic.max_bi_streams", value: protoObj.quic?.max_bi_streams, min: 1, placeholder: "100" });
          const idleT = textField({ label: "quic.max_idle_timeout", value: protoObj.quic?.max_idle_timeout || "", placeholder: "30s", mono: true });
          const kaInt = textField({ label: "quic.keep_alive_interval", value: protoObj.quic?.keep_alive_interval || "", placeholder: "15s", mono: true });
          protoSubHost.replaceChildren(ka.node, el("div", { class: "form-grid" }, maxBi.node, idleT.node, kaInt.node));
          collectProto = () => {
            const out = { type: "http1-over-quic", keep_alive: ka.input.checked };
            const quic = {};
            const mb = parseOptionalInt(maxBi.input.value);
            if (mb !== undefined) quic.max_bi_streams = mb;
            if (idleT.input.value.trim()) quic.max_idle_timeout = idleT.input.value.trim();
            if (kaInt.input.value.trim()) quic.keep_alive_interval = kaInt.input.value.trim();
            if (Object.keys(quic).length > 0) out.quic = quic;
            return out;
          };
        } else {
          const maxBi = numberField({ label: "quic.max_bi_streams", value: protoObj.quic?.max_bi_streams, min: 1, placeholder: "100" });
          const idleT = textField({ label: "quic.max_idle_timeout", value: protoObj.quic?.max_idle_timeout || "", placeholder: "30s (0 disables)", mono: true });
          const kaInt = textField({ label: "quic.keep_alive_interval", value: protoObj.quic?.keep_alive_interval || "", placeholder: "15s", mono: true });
          protoSubHost.replaceChildren(el("div", { class: "form-grid" }, maxBi.node, idleT.node, kaInt.node));
          collectProto = () => {
            const quic = {};
            const mb = parseOptionalInt(maxBi.input.value);
            if (mb !== undefined) quic.max_bi_streams = mb;
            if (idleT.input.value.trim()) quic.max_idle_timeout = idleT.input.value.trim();
            if (kaInt.input.value.trim()) quic.keep_alive_interval = kaInt.input.value.trim();
            return Object.keys(quic).length > 0 ? { type: "h3", quic } : { type: "h3" };
          };
        }
      };
      protoType.select.addEventListener("change", renderProtoSub);
      renderProtoSub();

      const fwdProxy = checkboxField({
        title: "Enable Forward Proxy (enable_forward_proxy)",
        desc: "HTTP/1.1 only; rejected on h2 and h3.",
        checked: Boolean(item.enable_forward_proxy),
      });
      const wsIntercept = checkboxField({
        title: "Intercept WebSocket Upgrades (intercept_websocket_upgrades)",
        desc: "Route Upgrade: websocket via CONNECT tunnel.",
        checked: Boolean(item.intercept_websocket_upgrades),
      });
      const udpProto = selectField({
        label: "UDP Protocol (udp_protocol)",
        value: item.udp_protocol || "",
        options: [
          { value: "", label: "(default)" },
          { value: "rfc9298", label: "rfc9298" },
          { value: "legacy", label: "legacy" },
          { value: "none", label: "none" },
        ],
      });

      const poolEnable = checkboxField({ title: "Enable Connection Pool (pool.enable)", checked: item.pool?.enable ?? true });
      const poolMax = numberField({ label: "pool.max_connections", value: item.pool?.max_connections ?? 100, min: 1 });
      const poolIdle = numberField({ label: "pool.idle_timeout_secs", value: item.pool?.idle_timeout_secs ?? 60, min: 0 });
      const connTimeout = numberField({ label: "connect_timeout_secs", value: item.connect_timeout_secs ?? 10, min: 1 });
      const resTimeout = numberField({ label: "resolve_timeout_secs", value: item.resolve_timeout_secs ?? 5, min: 1 });

      const poolSec = el(
        "details",
        { class: "disclosure" },
        el("summary", {}, t("connectors.poolSection")),
        el(
          "div",
          { class: "disclosure-body" },
          poolEnable.node,
          el("div", { class: "form-grid" }, poolMax.node, poolIdle.node, connTimeout.node, resTimeout.node),
        ),
      );

      const authUser = textField({ label: "Username (auth.username)", value: item.auth?.username || "", mono: true });
      const authPass = textField({ label: "Password (auth.password)", value: item.auth?.password || "", type: "password", mono: true });
      const authSec = el(
        "details",
        { class: "disclosure", open: Boolean(item.auth) },
        el("summary", {}, t("connectors.authSection")),
        el("div", { class: "disclosure-body" }, el("div", { class: "form-grid" }, authUser.node, authPass.node)),
      );

      const tlsSec = buildTlsClientSection(item.tls);

      sections.push(
        el("div", { class: "form-grid" }, serverF.node, portF.node),
        el("fieldset", { class: "form-section" }, el("legend", {}, "Protocol Settings"), protoType.node, protoSubHost),
        fwdProxy.node,
        wsIntercept.node,
        udpProto.node,
        tlsSec.node,
        authSec,
        poolSec,
      );

      extraCollector = () => {
        const out = {
          server: serverF.input.value.trim(),
          port: parseOptionalInt(portF.input.value) ?? 443,
          protocol: collectProto(),
          enable_forward_proxy: fwdProxy.input.checked,
          intercept_websocket_upgrades: wsIntercept.input.checked,
          pool: {
            enable: poolEnable.input.checked,
            max_connections: parseOptionalInt(poolMax.input.value) ?? 100,
            idle_timeout_secs: parseOptionalInt(poolIdle.input.value) ?? 60,
          },
          connect_timeout_secs: parseOptionalInt(connTimeout.input.value) ?? 10,
          resolve_timeout_secs: parseOptionalInt(resTimeout.input.value) ?? 5,
          tls: tlsSec.getValue(),
        };
        if (udpProto.select.value) out.udp_protocol = udpProto.select.value;
        if (authUser.input.value.trim()) {
          out.auth = { username: authUser.input.value.trim(), password: authPass.input.value };
        }
        return out;
      };
    } else if (type === "socks") {
      const serverF = textField({ label: t("connectors.server"), value: item.server || "", placeholder: "127.0.0.1", required: true, mono: true });
      const portF = numberField({ label: t("connectors.port"), value: item.port ?? 1080, min: 1, max: 65535 });
      const verF = selectField({
        label: "SOCKS Version (version)",
        value: String(item.version ?? 5),
        options: [
          { value: "5", label: "SOCKS5 (TCP + UDP + BIND)" },
          { value: "4", label: "SOCKS4 (TCP + BIND)" },
        ],
      });
      const authUser = textField({ label: "Username (auth.username)", value: item.auth?.username || "", mono: true });
      const authPass = textField({ label: "Password (auth.password)", value: item.auth?.password || "", type: "password", mono: true });
      const authSec = el(
        "details",
        { class: "disclosure", open: Boolean(item.auth) },
        el("summary", {}, t("connectors.authSection")),
        el("div", { class: "disclosure-body" }, el("div", { class: "form-grid" }, authUser.node, authPass.node)),
      );
      const tlsSec = buildTlsClientSection(item.tls);
      sections.push(el("div", { class: "form-grid" }, serverF.node, portF.node, verF.node), authSec, tlsSec.node);

      extraCollector = () => {
        const out = {
          server: serverF.input.value.trim(),
          port: parseOptionalInt(portF.input.value) ?? 1080,
          version: Number(verF.select.value),
          tls: tlsSec.getValue(),
        };
        if (authUser.input.value.trim()) {
          out.auth = { username: authUser.input.value.trim(), password: authPass.input.value };
        }
        return out;
      };
    } else if (type === "loadbalance") {
      const candidates = allConnectors.filter(
        (c) =>
          inferConnectorType(c) !== "loadbalance" && !isTemplateConnector(c) && c.name !== item.name,
      );
      const selected = new Set(item.connectors || []);

      const checksWrap = el(
        "div",
        { class: "form-grid" },
        ...candidates.map((c) => {
          const cb = checkboxField({
            title: c.name,
            desc: inferConnectorType(c),
            checked: selected.has(c.name),
            onChange: (on) => (on ? selected.add(c.name) : selected.delete(c.name)),
          });
          return cb.node;
        }),
      );

      const algo = normalizeLbAlgo(item);
      const algoSel = selectField({
        label: "Load Balancing Algorithm (algorithm)",
        value: algo.mode,
        options: [
          { value: "roundRobin", label: "Round Robin (roundRobin)" },
          { value: "random", label: "Random (random)" },
          { value: "hashBy", label: "Hash by Milu Script (hashBy)" },
        ],
      });
      const hashInput = textField({
        label: "Hash Expression (algorithm.hashBy)",
        value: algo.hashBy || "request.source.host",
        placeholder: "request.source.host",
        mono: true,
      });
      const testHashBtn = el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary btn-xs",
          onClick: () =>
            openScriptTester({
              initialScript: hashInput.input.value,
              mode: "hash",
              listeners,
              connectors: allConnectors.map((c) => c.name),
              onApply: (v) => (hashInput.input.value = v),
            }),
        },
        t("actions.testScript"),
      );
      const hashBox = el("div", { class: "form-stack" }, hashInput.node, el("div", {}, testHashBtn));
      hashBox.hidden = algo.mode !== "hashBy";
      algoSel.select.addEventListener("change", () => (hashBox.hidden = algoSel.select.value !== "hashBy"));

      sections.push(
        el(
          "fieldset",
          { class: "form-section" },
          el("legend", {}, "Target Connectors (cannot include other loadbalance connectors)"),
          candidates.length > 0 ? checksWrap : el("p", { class: "field-hint", style: "margin:0" }, "Add non-loadbalance connectors first."),
        ),
        algoSel.node,
        hashBox,
      );

      extraCollector = () => {
        const mode = algoSel.select.value;
        return {
          connectors: [...selected],
          algorithm: mode === "hashBy" ? { hashBy: hashInput.input.value.trim() || "request.source.host" } : mode,
        };
      };
    } else if (type === "quic") {
      const serverF = textField({ label: t("connectors.server"), value: item.server || "", placeholder: "127.0.0.1", required: true, mono: true });
      const portF = numberField({ label: t("connectors.port"), value: item.port ?? 4433, min: 1, max: 65535 });
      const bindF = textField({ label: "Local Bind Address (bind)", value: item.bind || "[::]:0", placeholder: "[::]:0", mono: true });
      const bbr = checkboxField({ title: "Enable BBR Congestion Control (bbr)", checked: item.bbr ?? true });
      const inlineUdp = checkboxField({
        title: "Inline UDP over Streams (inlineUdp)",
        desc: "Use reliable QUIC streams instead of datagrams for UDP forwarding.",
        checked: Boolean(item.inlineUdp ?? item.inline_udp),
      });
      const tlsSec = buildTlsClientSection(item.tls, { required: true });

      sections.push(el("div", { class: "form-grid" }, serverF.node, portF.node, bindF.node), bbr.node, inlineUdp.node, tlsSec.node);

      extraCollector = () => ({
        server: serverF.input.value.trim(),
        port: parseOptionalInt(portF.input.value) ?? 4433,
        bind: bindF.input.value.trim() || "[::]:0",
        bbr: bbr.input.checked,
        inlineUdp: inlineUdp.input.checked,
        tls: tlsSec.getValue(),
      });
    } else if (type === "ssh") {
      const serverF = textField({ label: t("connectors.server"), value: item.server || "", placeholder: "ssh.example.com", required: true, mono: true });
      const portF = numberField({ label: t("connectors.port"), value: item.port ?? 22, min: 1, max: 65535 });
      const userF = textField({ label: "Username (username)", value: item.username || "", required: true, mono: true });
      const timeoutF = numberField({ label: "Inactivity Timeout (inactivityTimeoutSecs)", value: item.inactivityTimeoutSecs ?? 60, min: 0 });

      const authType = selectField({
        label: "SSH Auth Method (auth.type)",
        value: item.auth?.type || "password",
        options: [
          { value: "password", label: "Password (password)" },
          { value: "privateKey", label: "Private Key (privateKey)" },
        ],
      });
      const pwdF = textField({ label: "Password (auth.password)", value: item.auth?.password || "", type: "password", mono: true });
      const keyPathF = textField({ label: "Private Key Path (auth.path)", value: item.auth?.path || "", placeholder: "~/.ssh/id_ed25519", mono: true });
      const keyPassF = textField({ label: "Key Passphrase (auth.passphrase)", value: item.auth?.passphrase || "", type: "password", placeholder: "optional", mono: true });
      const pwdBox = el("div", {}, pwdF.node);
      const keyBox = el("div", { class: "form-grid" }, keyPathF.node, keyPassF.node);
      const syncAuth = () => {
        const isKey = authType.select.value === "privateKey";
        pwdBox.hidden = isKey;
        keyBox.hidden = !isKey;
      };
      authType.select.addEventListener("change", syncAuth);
      syncAuth();

      const verifyType = selectField({
        label: "Server Key Verification (serverKeyVerification.type)",
        value: item.serverKeyVerification?.type || "insecureAcceptAny",
        options: [
          { value: "fingerprint", label: "SHA256 Fingerprint (recommended)" },
          { value: "insecureAcceptAny", label: "Insecure Accept Any (dev only)" },
        ],
      });
      const fpF = textField({
        label: "Expected SHA256 Fingerprint",
        value: item.serverKeyVerification?.fingerprint || "",
        placeholder: "SHA256:...",
        mono: true,
      });
      const syncVerify = () => {
        fpF.node.hidden = verifyType.select.value !== "fingerprint";
      };
      verifyType.select.addEventListener("change", syncVerify);
      syncVerify();

      sections.push(
        el("div", { class: "form-grid" }, serverF.node, portF.node, userF.node, timeoutF.node),
        el("fieldset", { class: "form-section" }, el("legend", {}, "SSH Authentication"), authType.node, pwdBox, keyBox),
        el("fieldset", { class: "form-section" }, el("legend", {}, "Host Key Verification"), verifyType.node, fpF.node),
      );

      extraCollector = () => {
        const auth =
          authType.select.value === "privateKey"
            ? {
                type: "privateKey",
                path: keyPathF.input.value.trim(),
                ...(keyPassF.input.value ? { passphrase: keyPassF.input.value } : {}),
              }
            : { type: "password", password: pwdF.input.value };

        const serverKeyVerification =
          verifyType.select.value === "fingerprint"
            ? { type: "fingerprint", fingerprint: fpF.input.value.trim() }
            : { type: "insecureAcceptAny" };

        return {
          server: serverF.input.value.trim(),
          port: parseOptionalInt(portF.input.value) ?? 22,
          username: userF.input.value.trim(),
          auth,
          serverKeyVerification,
          inactivityTimeoutSecs: parseOptionalInt(timeoutF.input.value) ?? 60,
        };
      };
    }

    collectCurrent = () => {
      const result = {
        name: nameF.input.value.trim(),
        type,
        ...extraCollector(),
      };
      if (templateCb?.input.checked) result.template = true;
      for (const [k, v] of Object.entries(result)) {
        if (v === undefined) delete result[k];
      }
      return result;
    };

    dynamicHost.replaceChildren(...sections);
  };

  renderTypeFields();

  const body = el("div", { class: "form-stack" }, errorBox, typeSelect.node, dynamicHost);

  const saveBtn = el(
    "button",
    {
      type: "button",
      class: "btn btn-primary",
      onClick: () => {
        const result = collectCurrent();
        if (!result.name) {
          errorBox.replaceChildren(el("div", { class: "alert alert-err" }, "Connector name is required."));
          return;
        }
        if (result.name === "deny") {
          errorBox.replaceChildren(el("div", { class: "alert alert-err" }, t("connectors.reservedDeny")));
          return;
        }
        if (existingNames.has(result.name)) {
          errorBox.replaceChildren(el("div", { class: "alert alert-err" }, t("connectors.duplicateName")));
          return;
        }
        if (result.tls?.auth && (!result.tls.auth.cert || !result.tls.auth.key)) {
          errorBox.replaceChildren(
            el("div", { class: "alert alert-err" }, "Client certificate and key paths (tls.auth.cert, tls.auth.key) are required when client mTLS is enabled."),
          );
          return;
        }
        onSave(result);
        closeModal();
      },
    },
    t("actions.save"),
  );

  openModal({
    title: isNew ? t("connectors.newConnector") : `${t("connectors.editConnector")}: ${initialItem.name}`,
    body,
    footer: [
      el("button", { type: "button", class: "btn btn-secondary", onClick: () => closeModal() }, t("actions.cancel")),
      saveBtn,
    ],
    size: "lg",
    lightDismiss: false,
  });
}

function findConnectorRefs(cfg, name) {
  const refs = [];
  for (let i = 0; i < (cfg.rules || []).length; i++) {
    if (cfg.rules[i].target === name) refs.push(`Rule #${i + 1}`);
    const script = cfg.rules[i].targetScript;
    if (typeof script === "string" && script.includes(`"${name}"`)) refs.push(`Rule #${i + 1} (targetScript)`);
  }
  for (const c of cfg.connectors || []) {
    if (inferConnectorType(c) === "loadbalance" && Array.isArray(c.connectors) && c.connectors.includes(name)) {
      refs.push(`LoadBalance "${c.name}"`);
    }
  }
  return refs;
}

export function renderConnectors(container, ctx) {
  const { draftConfig, status, actions } = ctx;
  const list = draftConfig?.connectors || [];
  const features = status?.features || {};
  const listenerNames = (draftConfig?.listeners || []).map((l) => l.name);

  const searchInput = el("input", {
    type: "search",
    value: viewState.query,
    placeholder: t("connectors.searchPlaceholder"),
    "aria-label": t("connectors.searchPlaceholder"),
  });

  const addBtn = el(
    "button",
    {
      type: "button",
      class: "btn btn-primary btn-sm",
      onClick: () => {
        const names = new Set(list.map((x) => x.name));
        openConnectorEditor({
          initialItem: null,
          existingNames: names,
          allConnectors: list,
          features,
          listeners: listenerNames,
          onSave: (item) => {
            actions.updateDraft((cfg) => {
              cfg.connectors = [...(cfg.connectors || []), item];
            });
          },
        });
      },
    },
    `+ ${t("connectors.addConnector")}`,
  );

  const gridHost = el("div", {});

  const renderGrid = () => {
    const q = viewState.query.trim().toLowerCase();
    const filtered = list
      .map((item, index) => ({ item, index }))
      .filter(({ item }) => {
        if (!q) return true;
        const type = inferConnectorType(item);
        return `${item.name || ""} ${type} ${item.server || ""}`.toLowerCase().includes(q);
      });

    if (filtered.length === 0) {
      gridHost.replaceChildren(
        el(
          "div",
          { class: "panel" },
          el(
            "div",
            { class: "empty-state" },
            el("h3", {}, t("nav.connectors")),
            el("p", {}, t("connectors.empty")),
          ),
        ),
      );
      return;
    }

    gridHost.replaceChildren(
      el(
        "div",
        { class: "card-grid" },
        ...filtered.map(({ item, index }) => {
          const { type, rows, tags } = summarizeConnector(item);
          const meta = connectorTypeMeta(type);
          const isRunning = (status?.connectors || []).includes(item.name);

          return el(
            "article",
            { class: "entity-card" },
            el(
              "div",
              { class: "entity-card-head" },
              el("h3", { class: "entity-card-title mono" }, item.name || "(unnamed)"),
              el(
                "div",
                { class: "tag-row" },
                el("span", { class: `badge ${meta.badge} badge-mono` }, type),
                item.template === true
                  ? el("span", { class: "badge badge-purple", title: t("connectors.templateHint") }, t("connectors.templateBadge"))
                  : null,
                isRunning ? el("span", { class: "badge badge-ok" }, "LIVE") : el("span", { class: "badge badge-warn" }, "DRAFT"),
              ),
            ),
            el(
              "div",
              { class: "entity-card-meta" },
              ...rows.map(([k, v]) =>
                el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, k), el("span", { class: "meta-val" }, v)),
              ),
            ),
            tags.length > 0
              ? el("div", { class: "tag-row" }, ...tags.map((tg) => el("span", { class: `badge ${tg.cls}` }, tg.label)))
              : null,
            el(
              "div",
              { class: "entity-card-actions" },
              el(
                "button",
                {
                  type: "button",
                  class: "btn btn-ghost btn-xs",
                  onClick: () => {
                    const copy = deepClone(item);
                    let suffix = 2;
                    const names = new Set(list.map((x) => x.name));
                    while (names.has(`${copy.name}-${suffix}`)) suffix++;
                    copy.name = `${copy.name}-${suffix}`;
                    actions.updateDraft((cfg) => {
                      cfg.connectors.splice(index + 1, 0, copy);
                    });
                  },
                },
                t("actions.duplicate"),
              ),
              el(
                "button",
                {
                  type: "button",
                  class: "btn btn-secondary btn-xs",
                  onClick: () => {
                    const names = new Set(list.filter((_, i) => i !== index).map((x) => x.name));
                    openConnectorEditor({
                      initialItem: item,
                      existingNames: names,
                      allConnectors: list,
                      features,
                      listeners: listenerNames,
                      onSave: (updated) => {
                        const oldName = item.name;
                        actions.updateDraft((cfg) => {
                          cfg.connectors[index] = updated;
                          // Keep references in sync if renamed
                          if (oldName && oldName !== updated.name) {
                            for (const r of cfg.rules || []) {
                              if (r.target === oldName) r.target = updated.name;
                            }
                            for (const c of cfg.connectors || []) {
                              if (Array.isArray(c.connectors)) {
                                c.connectors = c.connectors.map((n) => (n === oldName ? updated.name : n));
                              }
                            }
                          }
                        });
                      },
                    });
                  },
                },
                t("actions.edit"),
              ),
              el(
                "button",
                {
                  type: "button",
                  class: "btn btn-danger btn-xs",
                  onClick: async () => {
                    const refs = findConnectorRefs(draftConfig, item.name);
                    const ok = await confirmDialog({
                      title: t("actions.delete"),
                      message: t("connectors.deleteConfirm", { name: item.name }),
                      warning: refs.length > 0 ? t("connectors.inUseWarning", { name: item.name, refs: refs.join(", ") }) : "",
                      confirmText: t("actions.delete"),
                      danger: true,
                    });
                    if (ok) {
                      actions.updateDraft((cfg) => {
                        cfg.connectors.splice(index, 1);
                      });
                    }
                  },
                },
                t("actions.delete"),
              ),
            ),
          );
        }),
      ),
    );
  };

  searchInput.addEventListener("input", () => {
    viewState.query = searchInput.value;
    renderGrid();
  });

  const toolbar = el(
    "search",
    { class: "toolbar" },
    el(
      "div",
      { class: "search-box" },
      el("span", {
        html: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>`,
      }),
      searchInput,
    ),
    el("div", { class: "toolbar-group" }, addBtn),
  );

  renderGrid();
  container.replaceChildren(toolbar, gridHost);
}
