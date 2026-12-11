import { el, parseOptionalInt } from "../utils.js";
import { t } from "../i18n.js";
import { DEFAULT_DYNAMIC_CONNECTORS } from "../schema.js";
import { textField, numberField, selectField, checkboxField, openScriptTester, buildTlsClientSection } from "../components/forms.js";
import { openModal, closeModal, confirmDialog } from "../components/modal.js";

function parseAccessLogFormat(al) {
  if (!al) return { kind: "json", script: "" };
  if (typeof al.format === "string") return { kind: "json", script: "" };
  if (al.format && typeof al.format === "object" && typeof al.format.script === "string") {
    return { kind: "script", script: al.format.script };
  }
  return { kind: "json", script: "" };
}

export function renderSettings(container, ctx) {
  const { draftConfig, status, actions } = ctx;
  const timeouts = draftConfig?.timeouts || { idle: 600, udp: 600, shutdownConnection: 30, shutdownListener: 5 };
  const ioParams = draftConfig?.ioParams || { bufferSize: 65536, useSplice: true };
  const accessLog = draftConfig?.accessLog || null;
  const metrics = draftConfig?.metrics || null;

  const listenerNames = (draftConfig?.listeners || []).map((l) => l.name);
  const connectorNames = (draftConfig?.connectors || []).map((c) => c.name);

  // 1. Timeouts Panel
  const idleF = numberField({
    label: t("settings.idle"),
    value: timeouts.idle ?? 600,
    hint: t("settings.idleHint"),
    min: 0,
    onInput: (v) =>
      actions.updateDraft((cfg) => {
        cfg.timeouts = { ...timeouts, ...(cfg.timeouts || {}), idle: v ?? 0 };
      }, { rerender: false }),
  });
  const udpF = numberField({
    label: t("settings.udp"),
    value: timeouts.udp ?? 600,
    hint: t("settings.udpHint"),
    min: 0,
    onInput: (v) =>
      actions.updateDraft((cfg) => {
        cfg.timeouts = { ...timeouts, ...(cfg.timeouts || {}), udp: v ?? 0 };
      }, { rerender: false }),
  });
  const shutConnF = numberField({
    label: t("settings.shutdownConn"),
    value: timeouts.shutdownConnection ?? 30,
    min: 0,
    onInput: (v) =>
      actions.updateDraft((cfg) => {
        cfg.timeouts = { ...timeouts, ...(cfg.timeouts || {}), shutdownConnection: v ?? 30 };
      }, { rerender: false }),
  });
  const shutLstF = numberField({
    label: t("settings.shutdownListener"),
    value: timeouts.shutdownListener ?? 5,
    min: 0,
    onInput: (v) =>
      actions.updateDraft((cfg) => {
        cfg.timeouts = { ...timeouts, ...(cfg.timeouts || {}), shutdownListener: v ?? 5 };
      }, { rerender: false }),
  });

  const timeoutsPanel = el(
    "section",
    { class: "panel" },
    el(
      "div",
      { class: "panel-header" },
      el("div", {}, el("h2", { class: "panel-title" }, t("settings.timeoutsTitle")), el("p", { class: "panel-desc" }, t("settings.timeoutsDesc"))),
      el("span", { class: "badge badge-ok" }, t("settings.hotBadge")),
    ),
    el("div", { class: "panel-body" }, el("div", { class: "form-grid" }, idleF.node, udpF.node, shutConnF.node, shutLstF.node)),
  );

  // 2. I/O Params Panel
  const bufF = numberField({
    label: t("settings.bufferSize"),
    value: ioParams.bufferSize ?? 65536,
    min: 1024,
    onInput: (v) =>
      actions.updateDraft((cfg) => {
        cfg.ioParams = { ...ioParams, ...(cfg.ioParams || {}), bufferSize: v ?? 65536 };
      }, { rerender: false }),
  });
  const bufPresets = el(
    "div",
    { class: "tag-row" },
    ...[16384, 32768, 65536, 131072, 262144].map((sz) =>
      el(
        "button",
        {
          type: "button",
          class: "chip-btn",
          onClick: () => {
            bufF.input.value = String(sz);
            actions.updateDraft((cfg) => {
              cfg.ioParams = { ...ioParams, ...(cfg.ioParams || {}), bufferSize: sz };
            }, { rerender: false });
          },
        },
        `${sz / 1024} KiB`,
      ),
    ),
  );
  const spliceCb = checkboxField({
    title: t("settings.useSplice"),
    desc: t("settings.useSpliceHint"),
    checked: ioParams.useSplice ?? true,
    onChange: (on) =>
      actions.updateDraft((cfg) => {
        cfg.ioParams = { ...ioParams, ...(cfg.ioParams || {}), useSplice: on };
      }, { rerender: false }),
  });

  const ioPanel = el(
    "section",
    { class: "panel" },
    el(
      "div",
      { class: "panel-header" },
      el("div", {}, el("h2", { class: "panel-title" }, t("settings.ioTitle")), el("p", { class: "panel-desc" }, t("settings.ioDesc"))),
      el("span", { class: "badge badge-ok" }, t("settings.hotBadge")),
    ),
    el("div", { class: "panel-body form-stack" }, bufF.node, bufPresets, spliceCb.node),
  );

  // 3. Access Log Panel
  const alEnabled = Boolean(accessLog);
  const alFmt = parseAccessLogFormat(accessLog);

  const alEnableCb = checkboxField({
    title: t("settings.enableAccessLog"),
    checked: alEnabled,
    onChange: (on) => {
      actions.updateDraft((cfg) => {
        if (on) {
          cfg.accessLog = cfg.accessLog || { path: "access.log", format: "json" };
        } else {
          delete cfg.accessLog;
        }
      });
    },
  });

  const alPath = textField({
    label: t("settings.logPath"),
    value: accessLog?.path || "access.log",
    placeholder: "access.log",
    mono: true,
    onInput: (v) =>
      actions.updateDraft((cfg) => {
        if (cfg.accessLog) cfg.accessLog.path = v.trim();
      }, { rerender: false }),
  });

  const alFormatSel = selectField({
    label: t("settings.logFormat"),
    value: alFmt.kind,
    options: [
      { value: "json", label: t("settings.formatJson") },
      { value: "script", label: t("settings.formatScript") },
    ],
    onChange: (kind) => {
      actions.updateDraft((cfg) => {
        if (!cfg.accessLog) return;
        if (kind === "json") {
          cfg.accessLog.format = "json";
        } else {
          cfg.accessLog.format = {
            script: alFmt.script || "`src=${request.source} dst=${request.target} listener=${request.listener} connector=${request.connector}`",
          };
        }
      });
    },
  });

  const alScriptArea = el("textarea", {
    class: "code-editor",
    rows: "3",
    value: alFmt.script,
    placeholder: t("settings.logScriptPlaceholder"),
  });
  alScriptArea.addEventListener("input", () => {
    actions.updateDraft((cfg) => {
      if (cfg.accessLog) cfg.accessLog.format = { script: alScriptArea.value };
    }, { rerender: false });
  });

  const accessLogPanel = el(
    "section",
    { class: "panel" },
    el(
      "div",
      { class: "panel-header" },
      el("div", {}, el("h2", { class: "panel-title" }, t("settings.accessLogTitle")), el("p", { class: "panel-desc" }, t("settings.accessLogDesc"))),
      el(
        "div",
        { class: "toolbar-group" },
        el("span", { class: "badge badge-ok" }, t("settings.hotBadge")),
        status?.hasAccessLog
          ? el(
              "button",
              { type: "button", class: "btn btn-secondary btn-xs", onClick: () => actions.logrotate() },
              t("actions.logrotate"),
            )
          : null,
      ),
    ),
    el(
      "div",
      { class: "panel-body form-stack" },
      alEnableCb.node,
      alEnabled
        ? el(
            "div",
            { class: "form-stack" },
            el("div", { class: "form-grid" }, alPath.node, alFormatSel.node),
            alFmt.kind === "script"
              ? el(
                  "div",
                  { class: "field" },
                  el(
                    "div",
                    { class: "toolbar" },
                    el("label", {}, t("settings.formatScript")),
                    el(
                      "button",
                      {
                        type: "button",
                        class: "btn btn-secondary btn-xs",
                        onClick: () =>
                          openScriptTester({
                            initialScript: alScriptArea.value,
                            mode: "format",
                            listeners: listenerNames,
                            connectors: connectorNames,
                            onApply: (val) => {
                              alScriptArea.value = val;
                              actions.updateDraft((cfg) => {
                                if (cfg.accessLog) cfg.accessLog.format = { script: val };
                              }, { rerender: false });
                            },
                          }),
                      },
                      t("actions.testScript"),
                    ),
                  ),
                  alScriptArea,
                )
              : null,
          )
        : null,
    ),
  );

  // 4. Metrics & Web UI Panel
  const mEnabled = Boolean(metrics);
  const mEnableCb = checkboxField({
    title: t("settings.enableMetrics"),
    checked: mEnabled,
    onChange: (on) => {
      actions.updateDraft((cfg) => {
        if (on) {
          cfg.metrics = cfg.metrics || {
            bind: "0.0.0.0:8888",
            apiPrefix: "/api",
            ui: "<embedded>",
            historySize: 100,
            cors: "*",
          };
        } else {
          delete cfg.metrics;
        }
      });
    },
  });

  const mBind = textField({
    label: `${t("settings.metricsBind")} (${t("settings.restartBadge")})`,
    value: metrics?.bind || "0.0.0.0:8888",
    mono: true,
    onInput: (v) =>
      actions.updateDraft((cfg) => {
        if (cfg.metrics) cfg.metrics.bind = v.trim();
      }, { rerender: false }),
  });
  const mPrefix = textField({
    label: `${t("settings.apiPrefix")} (${t("settings.restartBadge")})`,
    value: metrics?.apiPrefix || "/api",
    mono: true,
    onInput: (v) =>
      actions.updateDraft((cfg) => {
        if (cfg.metrics) cfg.metrics.apiPrefix = v.trim();
      }, { rerender: false }),
  });
  const mUi = textField({
    label: `${t("settings.uiSource")} (${t("settings.restartBadge")})`,
    value: metrics?.ui ?? "",
    placeholder: "<embedded> or ./ui",
    hint: t("settings.uiHint"),
    mono: true,
    onInput: (v) =>
      actions.updateDraft((cfg) => {
        if (!cfg.metrics) return;
        const s = v.trim();
        cfg.metrics.ui = s ? s : null;
      }, { rerender: false }),
  });
  const mHist = numberField({
    label: `${t("settings.historySize")} (${t("settings.hotBadge")})`,
    value: metrics?.historySize ?? 100,
    hint: t("settings.historyHint"),
    min: 0,
    onInput: (v) =>
      actions.updateDraft((cfg) => {
        if (cfg.metrics) cfg.metrics.historySize = parseOptionalInt(v) ?? 100;
      }, { rerender: false }),
  });
  const mCors = textField({
    label: `${t("settings.cors")} (${t("settings.restartBadge")})`,
    value: metrics?.cors || "*",
    mono: true,
    onInput: (v) =>
      actions.updateDraft((cfg) => {
        if (cfg.metrics) cfg.metrics.cors = v.trim() || "*";
      }, { rerender: false }),
  });

  const metricsPanel = el(
    "section",
    { class: "panel" },
    el(
      "div",
      { class: "panel-header" },
      el("div", {}, el("h2", { class: "panel-title" }, t("settings.metricsTitle")), el("p", { class: "panel-desc" }, t("settings.metricsDesc"))),
      el("span", { class: "badge badge-warn" }, t("settings.restartBadge")),
    ),
    el(
      "div",
      { class: "panel-body form-stack" },
      mEnableCb.node,
      mEnabled
        ? el("div", { class: "form-grid" }, mBind.node, mPrefix.node, mHist.node, mCors.node, mUi.node)
        : null,
    ),
  );

  // 5. Dynamic connectors (rules[].targetScript) panel
  const dyn = { ...DEFAULT_DYNAMIC_CONNECTORS, ...(draftConfig?.dynamicConnectors || {}) };
  const setDyn = (patch) =>
    actions.updateDraft((cfg) => {
      cfg.dynamicConnectors = { ...dyn, ...(cfg.dynamicConnectors || {}), ...patch };
    }, { rerender: false });
  const dynEnableCb = checkboxField({
    title: t("settings.dynEnabled"),
    desc: t("settings.dynEnabledHint"),
    checked: dyn.enabled !== false,
    onChange: (on) => setDyn({ enabled: on }),
  });
  const dynMax = numberField({
    label: t("settings.dynMaxEntries"),
    value: dyn.maxEntries,
    hint: t("settings.dynMaxEntriesHint"),
    min: 1,
    onInput: (v) => setDyn({ maxEntries: parseOptionalInt(v) ?? 256 }),
  });
  const dynIdle = numberField({
    label: t("settings.dynIdle"),
    value: dyn.idleTimeoutSecs,
    hint: t("settings.dynIdleHint"),
    min: 0,
    onInput: (v) => setDyn({ idleTimeoutSecs: parseOptionalInt(v) ?? 300 }),
  });
  const dynInit = numberField({
    label: t("settings.dynInit"),
    value: dyn.initTimeoutSecs,
    hint: t("settings.dynInitHint"),
    min: 1,
    onInput: (v) => setDyn({ initTimeoutSecs: parseOptionalInt(v) ?? 10 }),
  });
  const dynamicPanel = el(
    "section",
    { class: "panel" },
    el(
      "div",
      { class: "panel-header" },
      el("div", {}, el("h2", { class: "panel-title" }, t("settings.dynTitle")), el("p", { class: "panel-desc" }, t("settings.dynDesc"))),
      el("span", { class: "badge badge-ok" }, t("settings.hotBadge")),
    ),
    el("div", { class: "panel-body form-stack" }, dynEnableCb.node, el("div", { class: "form-grid" }, dynMax.node, dynIdle.node, dynInit.node)),
  );

  // 6. Named client TLS profiles (tlsProfiles)
  const profiles = draftConfig?.tlsProfiles || {};
  const profileNames = Object.keys(profiles);

  const openProfileEditor = (oldName) => {
    const initial = oldName ? profiles[oldName] : null;
    const errorBox = el("div", {});
    const nameF = textField({ label: t("settings.tlsProfileName"), value: oldName || "", required: true, mono: true });
    const tlsSec = buildTlsClientSection(initial || {}, { required: true });
    openModal({
      title: oldName ? `${t("settings.tlsProfileEdit")}: ${oldName}` : t("settings.tlsProfileNew"),
      body: el("div", { class: "form-stack" }, errorBox, nameF.node, tlsSec.node),
      footer: [
        el("button", { type: "button", class: "btn btn-secondary", onClick: () => closeModal() }, t("actions.cancel")),
        el(
          "button",
          {
            type: "button",
            class: "btn btn-primary",
            onClick: () => {
              const name = nameF.input.value.trim();
              const value = tlsSec.getValue() || {};
              const err = (msg) => errorBox.replaceChildren(el("div", { class: "alert alert-err" }, msg));
              if (!name) return err(t("settings.tlsProfileNameRequired"));
              if (name !== oldName && profileNames.includes(name)) return err(t("settings.tlsProfileDuplicate"));
              if (value.auth && (!value.auth.cert || !value.auth.key)) {
                return err("Client certificate and key paths (auth.cert, auth.key) are required when client mTLS is enabled.");
              }
              actions.updateDraft((cfg) => {
                const next = {};
                // Keep the existing order; a renamed profile keeps its position.
                for (const [k, v] of Object.entries(cfg.tlsProfiles || {})) {
                  if (k === oldName) next[name] = value;
                  else next[k] = v;
                }
                if (!oldName) next[name] = value;
                cfg.tlsProfiles = next;
              });
              closeModal();
            },
          },
          t("actions.save"),
        ),
      ],
      size: "lg",
      lightDismiss: false,
    });
  };

  const profileCards = profileNames.map((name) => {
    const p = profiles[name] || {};
    const tags = [];
    if (p.insecure) tags.push({ label: "insecure", cls: "badge-warn" });
    if (p.ca) tags.push({ label: "CA", cls: "badge-ok" });
    if (p.auth) tags.push({ label: "mTLS", cls: "badge-info" });
    if (p.security?.sni_hostname) tags.push({ label: `SNI: ${p.security.sni_hostname}`, cls: "badge-mono" });
    if (tags.length === 0) tags.push({ label: t("settings.tlsProfileDefault"), cls: "badge-mono" });
    return el(
      "article",
      { class: "entity-card" },
      el("div", { class: "entity-card-head" }, el("h3", { class: "entity-card-title mono" }, name)),
      el("div", { class: "tag-row" }, ...tags.map((tg) => el("span", { class: `badge ${tg.cls}` }, tg.label))),
      el(
        "div",
        { class: "entity-card-actions" },
        el("button", { type: "button", class: "btn btn-secondary btn-xs", onClick: () => openProfileEditor(name) }, t("actions.edit")),
        el(
          "button",
          {
            type: "button",
            class: "btn btn-danger btn-xs",
            onClick: async () => {
              const used = (draftConfig?.rules || []).some(
                (r) => typeof r.targetScript === "string" && r.targetScript.includes(`"${name}"`),
              );
              const ok = await confirmDialog({
                title: t("actions.delete"),
                message: t("settings.tlsProfileDeleteConfirm", { name }),
                warning: used ? t("settings.tlsProfileInUse", { name }) : "",
                confirmText: t("actions.delete"),
                danger: true,
              });
              if (!ok) return;
              actions.updateDraft((cfg) => {
                delete cfg.tlsProfiles[name];
                if (Object.keys(cfg.tlsProfiles).length === 0) delete cfg.tlsProfiles;
              });
            },
          },
          t("actions.delete"),
        ),
      ),
    );
  });

  const tlsProfilesPanel = el(
    "section",
    { class: "panel" },
    el(
      "div",
      { class: "panel-header" },
      el("div", {}, el("h2", { class: "panel-title" }, t("settings.tlsProfilesTitle")), el("p", { class: "panel-desc" }, t("settings.tlsProfilesDesc"))),
      el(
        "div",
        { class: "toolbar-group" },
        el("span", { class: "badge badge-ok" }, t("settings.hotBadge")),
        el("button", { type: "button", class: "btn btn-primary btn-xs", onClick: () => openProfileEditor(null) }, `+ ${t("settings.tlsProfileAdd")}`),
      ),
    ),
    el(
      "div",
      { class: "panel-body" },
      profileCards.length > 0
        ? el("div", { class: "card-grid" }, ...profileCards)
        : el("div", { class: "empty-state" }, el("p", {}, t("settings.tlsProfilesEmpty"))),
    ),
  );

  container.replaceChildren(
    el("div", { class: "two-col-grid" }, timeoutsPanel, ioPanel),
    accessLogPanel,
    metricsPanel,
    dynamicPanel,
    tlsProfilesPanel,
  );
}
