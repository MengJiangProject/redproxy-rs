import { el, deepClone, parseOptionalInt } from "../utils.js";
import { t } from "../i18n.js";
import { LISTENER_TYPES, inferListenerType, listenerTypeMeta, defaultListener } from "../schema.js";
import {
  textField,
  numberField,
  selectField,
  checkboxField,
  pairListEditor,
  buildTlsServerSection,
  buildListenerAuthSection,
} from "../components/forms.js";
import { openModal, closeModal, confirmDialog } from "../components/modal.js";

const viewState = { query: "" };

function summarizeListener(item) {
  const type = inferListenerType(item);
  const rows = [[t("listeners.bind"), item.bind || "—"]];
  if (type === "reverse") {
    rows.push([t("listeners.target"), item.target || "—"]);
    rows.push([t("listeners.protocol"), item.protocol || "tcp"]);
  } else if (type === "httpx") {
    const p = item.protocols || {};
    const vers = [];
    if (p.http1?.enable ?? true) vers.push("H1");
    if (p.http2?.enable) vers.push("H2");
    if (p.http3?.enable) vers.push("H3");
    rows.push(["Protocols", vers.join(" / ") || "none"]);
    if (item.loopDetect?.enable) rows.push(["Loop Detect", `max ${item.loopDetect.maxHops ?? 5} hops`]);
  } else if (type === "socks") {
    rows.push(["UDP / BIND", `UDP:${item.allowUdp ?? true ? "on" : "off"} · BIND:${item.allowBind ? "on" : "off"}`]);
  } else if (type === "quic") {
    rows.push(["BBR", (item.bbr ?? true) ? "on" : "off"]);
  } else if (type === "ssh") {
    rows.push(["Host Key", item.hostKeyPath || "—"]);
    rows.push(["Auth", [item.authorizedKeysPath ? "PubKey" : null, item.allowPassword ? "Password" : null].filter(Boolean).join(" + ") || "none"]);
  } else if (type === "tproxy") {
    rows.push([t("listeners.protocol"), item.protocol || "tcp"]);
    if (item.protocol === "udp") rows.push(["Full Cone", item.udpFullCone ? "on" : "off"]);
  }
  const tags = [];
  if (item.tls) tags.push({ label: item.tls.client ? "mTLS" : "TLS", cls: "badge-ok" });
  if (item.auth?.required) tags.push({ label: "Auth", cls: "badge-warn" });
  return { type, rows, tags };
}

function openListenerEditor({ initialItem, existingNames, features, onSave }) {
  const isNew = !initialItem;
  let currentType = initialItem ? inferListenerType(initialItem) : "http";
  let working = initialItem ? deepClone(initialItem) : defaultListener(currentType);

  const errorBox = el("div", {});
  const dynamicHost = el("div", { class: "form-stack" });

  let collectCurrent = () => working;

  const typeSelect = selectField({
    label: t("listeners.type"),
    value: currentType,
    options: LISTENER_TYPES.map((lt) => {
      const avail = !lt.feature || features?.[lt.feature];
      return {
        value: lt.id,
        label: avail ? lt.label : `${lt.label} (${t("listeners.featureUnavailable")})`,
      };
    }),
    onChange: (nextType) => {
      const prevName = working.name;
      const prevBind = working.bind;
      currentType = nextType;
      working = defaultListener(nextType);
      if (!isNew || prevName) working.name = prevName;
      if (prevBind) working.bind = prevBind;
      renderTypeFields();
    },
  });

  const renderTypeFields = () => {
    const type = currentType;
    const item = working;
    const sections = [];

    const nameF = textField({ label: t("listeners.name"), value: item.name || "", required: true, mono: true });
    const bindF = textField({
      label: t("listeners.bind"),
      value: item.bind || "0.0.0.0:8080",
      placeholder: "0.0.0.0:8080",
      hint: t("listeners.bindHint"),
      required: true,
      mono: true,
    });
    sections.push(el("div", { class: "form-grid" }, nameF.node, bindF.node));

    let extraCollector = () => ({});

    if (type === "http") {
      const tlsSec = buildTlsServerSection(item.tls);
      const authSec = buildListenerAuthSection(item.auth);
      sections.push(tlsSec.node, authSec.node);
      extraCollector = () => ({
        tls: tlsSec.getValue(),
        auth: authSec.getValue(),
      });
    } else if (type === "httpx") {
      const p = item.protocols || {};
      const h1Enable = checkboxField({ title: "HTTP/1.1 (protocols.http1.enable)", checked: p.http1?.enable ?? true });
      const h2Enable = checkboxField({ title: "HTTP/2 (protocols.http2.enable)", desc: "ALPN h2 over TLS, or h2c prior knowledge on cleartext", checked: Boolean(p.http2?.enable) });
      const h2MaxStreams = numberField({ label: "H2 maxConcurrentStreams", value: p.http2?.maxConcurrentStreams, min: 1, placeholder: "default" });
      const h2InitWin = numberField({ label: "H2 initialWindowSize", value: p.http2?.initialWindowSize, min: 1, placeholder: "default" });

      const h3Enable = checkboxField({ title: "HTTP/3 over QUIC (protocols.http3.enable)", desc: "Requires TLS (with TLS 1.3 enabled)", checked: Boolean(p.http3?.enable) });
      const h3Bind = textField({ label: "H3 UDP Bind (optional)", value: p.http3?.bind || "", placeholder: "defaults to TCP bind", mono: true });
      const h3MaxStreams = numberField({ label: "H3 maxConcurrentStreams", value: p.http3?.maxConcurrentStreams, min: 1, placeholder: "default" });
      const h3Idle = textField({ label: "H3 maxIdleTimeout", value: p.http3?.maxIdleTimeout || "", placeholder: "e.g. 30s (default: timeouts.idle)", mono: true });

      const protoSec = el(
        "details",
        { class: "disclosure", open: true },
        el("summary", {}, t("listeners.protocolsSection")),
        el(
          "div",
          { class: "disclosure-body" },
          h1Enable.node,
          h2Enable.node,
          el("div", { class: "form-grid" }, h2MaxStreams.node, h2InitWin.node),
          h3Enable.node,
          el("div", { class: "form-grid" }, h3Bind.node, h3MaxStreams.node, h3Idle.node),
        ),
      );

      const udpEnable = checkboxField({ title: "UDP Support (udp.enable)", checked: item.udp?.enable ?? true });
      const loopEnable = checkboxField({ title: "Loop Detection (loopDetect.enable)", desc: "Rejects Via header loops with 508 Loop Detected", checked: Boolean(item.loopDetect?.enable) });
      const loopHops = numberField({ label: "loopDetect.maxHops", value: item.loopDetect?.maxHops ?? 5, min: 1, max: 255 });

      const advSec = el(
        "details",
        { class: "disclosure" },
        el("summary", {}, t("listeners.advancedSection")),
        el("div", { class: "disclosure-body" }, udpEnable.node, loopEnable.node, loopHops.node),
      );

      const tlsSec = buildTlsServerSection(item.tls);
      const authSec = buildListenerAuthSection(item.auth);
      sections.push(protoSec, tlsSec.node, authSec.node, advSec);

      extraCollector = () => {
        const http2 = { enable: h2Enable.input.checked };
        const h2ms = parseOptionalInt(h2MaxStreams.input.value);
        const h2iw = parseOptionalInt(h2InitWin.input.value);
        if (h2ms !== undefined) http2.maxConcurrentStreams = h2ms;
        if (h2iw !== undefined) http2.initialWindowSize = h2iw;

        const http3 = { enable: h3Enable.input.checked };
        if (h3Bind.input.value.trim()) http3.bind = h3Bind.input.value.trim();
        const h3ms = parseOptionalInt(h3MaxStreams.input.value);
        if (h3ms !== undefined) http3.maxConcurrentStreams = h3ms;
        if (h3Idle.input.value.trim()) http3.maxIdleTimeout = h3Idle.input.value.trim();

        return {
          protocols: {
            http1: { enable: h1Enable.input.checked },
            http2,
            http3,
          },
          udp: { enable: udpEnable.input.checked },
          loopDetect: {
            enable: loopEnable.input.checked,
            maxHops: parseOptionalInt(loopHops.input.value) ?? 5,
          },
          tls: tlsSec.getValue(),
          auth: authSec.getValue(),
        };
      };
    } else if (type === "socks") {
      const allowUdp = checkboxField({ title: "Allow UDP Associate (allowUdp)", checked: item.allowUdp ?? true });
      const enforceUdp = checkboxField({ title: "Enforce UDP Client Address (enforceUdpClient)", checked: Boolean(item.enforceUdpClient) });
      const overrideUdp = textField({ label: "Override UDP Address (overrideUdpAddress)", value: item.overrideUdpAddress || "", placeholder: "e.g. 203.0.113.10 (optional)", mono: true });
      const allowBind = checkboxField({ title: "Allow SOCKS BIND Command (allowBind)", checked: Boolean(item.allowBind) });
      const enforceBind = checkboxField({ title: "Enforce System-Allocated Bind Address (enforceBindAddress)", checked: item.enforceBindAddress ?? true });

      const advSec = el(
        "details",
        { class: "disclosure", open: true },
        el("summary", {}, "SOCKS5 Options"),
        el("div", { class: "disclosure-body" }, allowUdp.node, enforceUdp.node, overrideUdp.node, allowBind.node, enforceBind.node),
      );

      const authSec = buildListenerAuthSection(item.auth);
      const tlsSec = buildTlsServerSection(item.tls);
      sections.push(advSec, authSec.node, tlsSec.node);

      extraCollector = () => {
        const out = {
          allowUdp: allowUdp.input.checked,
          enforceUdpClient: enforceUdp.input.checked,
          allowBind: allowBind.input.checked,
          enforceBindAddress: enforceBind.input.checked,
          auth: authSec.getValue(),
          tls: tlsSec.getValue(),
        };
        if (overrideUdp.input.value.trim()) out.overrideUdpAddress = overrideUdp.input.value.trim();
        return out;
      };
    } else if (type === "reverse") {
      const targetF = textField({
        label: t("listeners.target"),
        value: item.target || "1.1.1.1:53",
        placeholder: "one.one.one.one:53",
        hint: t("listeners.targetHint"),
        required: true,
        mono: true,
      });
      const protoF = selectField({
        label: t("listeners.protocol"),
        value: item.protocol || "tcp",
        options: [
          { value: "tcp", label: "TCP" },
          { value: "udp", label: "UDP" },
        ],
      });
      sections.push(el("div", { class: "form-grid" }, targetF.node, protoF.node));
      extraCollector = () => ({
        target: targetF.input.value.trim(),
        protocol: protoF.select.value,
      });
    } else if (type === "quic") {
      const bbr = checkboxField({ title: "Enable BBR Congestion Control (bbr)", checked: item.bbr ?? true });
      const tlsSec = buildTlsServerSection(item.tls, { required: true });
      const authSec = buildListenerAuthSection(item.auth);
      sections.push(bbr.node, tlsSec.node, authSec.node);
      extraCollector = () => ({
        bbr: bbr.input.checked,
        tls: tlsSec.getValue(),
        auth: authSec.getValue(),
      });
    } else if (type === "ssh") {
      const hostKey = textField({ label: "Host Key Path (hostKeyPath)", value: item.hostKeyPath || "", placeholder: "/etc/ssh/ssh_host_ed25519_key", required: true, mono: true });
      const authKeys = textField({ label: "Authorized Keys Path (authorizedKeysPath)", value: item.authorizedKeysPath || "", placeholder: "/home/user/.ssh/authorized_keys", mono: true });
      const timeoutF = numberField({ label: "Inactivity Timeout (inactivityTimeoutSecs)", value: item.inactivityTimeoutSecs ?? 300, min: 0 });
      const allowPwd = checkboxField({ title: "Allow Password Authentication (allowPassword)", checked: Boolean(item.allowPassword) });
      const pwdUsers = pairListEditor({
        title: "Password Users (passwordUsers)",
        entries: Object.entries(item.passwordUsers || {}).map(([k, v]) => ({ k, v })),
        keyPlaceholder: "username",
        valPlaceholder: "password",
        addLabel: "User",
      });
      sections.push(
        el("div", { class: "form-grid" }, hostKey.node, authKeys.node, timeoutF.node),
        allowPwd.node,
        pwdUsers.node,
      );
      extraCollector = () => {
        const out = {
          hostKeyPath: hostKey.input.value.trim(),
          allowPassword: allowPwd.input.checked,
          inactivityTimeoutSecs: parseOptionalInt(timeoutF.input.value) ?? 300,
        };
        if (authKeys.input.value.trim()) out.authorizedKeysPath = authKeys.input.value.trim();
        const entries = pwdUsers.getEntries();
        if (entries.length > 0) {
          out.passwordUsers = Object.fromEntries(entries.map((e) => [e.k.trim(), e.v]));
        }
        return out;
      };
    } else if (type === "tproxy") {
      const protoF = selectField({
        label: t("listeners.protocol"),
        value: item.protocol || "tcp",
        options: [
          { value: "tcp", label: "TCP" },
          { value: "udp", label: "UDP" },
        ],
      });
      const fullCone = checkboxField({
        title: "UDP Full Cone NAT (udpFullCone)",
        desc: "Maps by source IP/port only; required for SOCKS5 UDP upstreams.",
        checked: Boolean(item.udpFullCone),
      });
      const maxSock = numberField({
        label: "Max Cached UDP Sockets (maxUdpSocket)",
        value: item.maxUdpSocket ?? 128,
        min: 1,
      });
      sections.push(protoF.node, fullCone.node, maxSock.node);
      extraCollector = () => ({
        protocol: protoF.select.value,
        udpFullCone: fullCone.input.checked,
        maxUdpSocket: parseOptionalInt(maxSock.input.value) ?? 128,
      });
    }

    collectCurrent = () => {
      const result = {
        name: nameF.input.value.trim(),
        type,
        bind: bindF.input.value.trim(),
        ...extraCollector(),
      };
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
          errorBox.replaceChildren(el("div", { class: "alert alert-err" }, "Listener name is required."));
          return;
        }
        if (!result.bind) {
          errorBox.replaceChildren(el("div", { class: "alert alert-err" }, "Bind address is required."));
          return;
        }
        if (existingNames.has(result.name)) {
          errorBox.replaceChildren(el("div", { class: "alert alert-err" }, t("listeners.duplicateName")));
          return;
        }
        if (result.tls?.client && !result.tls.client.ca) {
          errorBox.replaceChildren(
            el("div", { class: "alert alert-err" }, "Client CA path (tls.client.ca) is required when client certificate verification is enabled."),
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
    title: isNew ? t("listeners.newListener") : `${t("listeners.editListener")}: ${initialItem.name}`,
    body,
    footer: [
      el("button", { type: "button", class: "btn btn-secondary", onClick: () => closeModal() }, t("actions.cancel")),
      saveBtn,
    ],
    size: "lg",
    lightDismiss: false,
  });
}

export function renderListeners(container, ctx) {
  const { draftConfig, status, actions } = ctx;
  const list = draftConfig?.listeners || [];
  const features = status?.features || {};

  const searchInput = el("input", {
    type: "search",
    value: viewState.query,
    placeholder: t("listeners.searchPlaceholder"),
    "aria-label": t("listeners.searchPlaceholder"),
  });

  const addBtn = el(
    "button",
    {
      type: "button",
      class: "btn btn-primary btn-sm",
      onClick: () => {
        const names = new Set(list.map((x) => x.name));
        openListenerEditor({
          initialItem: null,
          existingNames: names,
          features,
          onSave: (item) => {
            actions.updateDraft((cfg) => {
              cfg.listeners = [...(cfg.listeners || []), item];
            });
          },
        });
      },
    },
    `+ ${t("listeners.addListener")}`,
  );

  const gridHost = el("div", {});

  const renderGrid = () => {
    const q = viewState.query.trim().toLowerCase();
    const filtered = list
      .map((item, index) => ({ item, index }))
      .filter(({ item }) => {
        if (!q) return true;
        const type = inferListenerType(item);
        return `${item.name || ""} ${type} ${item.bind || ""} ${item.target || ""}`.toLowerCase().includes(q);
      });

    if (filtered.length === 0) {
      gridHost.replaceChildren(
        el(
          "div",
          { class: "panel" },
          el(
            "div",
            { class: "empty-state" },
            el("h3", {}, t("nav.listeners")),
            el("p", {}, t("listeners.empty")),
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
          const { type, rows, tags } = summarizeListener(item);
          const meta = listenerTypeMeta(type);
          const isRunning = (status?.listeners || []).includes(item.name);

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
                      cfg.listeners.splice(index + 1, 0, copy);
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
                    openListenerEditor({
                      initialItem: item,
                      existingNames: names,
                      features,
                      onSave: (updated) => {
                        actions.updateDraft((cfg) => {
                          cfg.listeners[index] = updated;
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
                    const ok = await confirmDialog({
                      title: t("actions.delete"),
                      message: t("listeners.deleteConfirm", { name: item.name }),
                      confirmText: t("actions.delete"),
                      danger: true,
                    });
                    if (ok) {
                      actions.updateDraft((cfg) => {
                        cfg.listeners.splice(index, 1);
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
