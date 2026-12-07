import { el, formatBytes, formatDuration, timeAgo } from "../utils.js";
import { t } from "../i18n.js";
import { openConnectionInspector } from "./connections.js";

function kpiCard(label, value, sub = "", tone = "") {
  return el(
    "div",
    { class: "kpi-card" },
    el("div", { class: "kpi-label" }, label),
    el("div", { class: `kpi-value ${tone ? `tone-${tone}` : ""}` }, String(value)),
    sub ? el("div", { class: "kpi-sub" }, sub) : null,
  );
}

export function renderOverview(container, ctx) {
  const { status, live, history, draftConfig, actions } = ctx;

  const allConns = [...(live || []), ...(history || [])];
  let totalUp = 0;
  let totalDown = 0;
  const byListener = new Map();
  const byConnector = new Map();
  for (const c of allConns) {
    totalUp += Number(c.client_stat?.read_bytes || 0);
    totalDown += Number(c.server_stat?.read_bytes || 0);
    const l = c.listener || "—";
    byListener.set(l, (byListener.get(l) || 0) + 1);
    const cn = c.connector || "deny/none";
    byConnector.set(cn, (byConnector.get(cn) || 0) + 1);
  }

  const kpis = el(
    "section",
    { class: "kpi-grid", "aria-label": "Key metrics" },
    kpiCard(t("overview.activeConns"), status?.aliveCount ?? (live?.length || 0)),
    kpiCard(t("overview.historyConns"), status?.historyCount ?? (history?.length || 0)),
    kpiCard(t("overview.listeners"), draftConfig?.listeners?.length ?? (status?.listeners?.length || 0)),
    kpiCard(t("overview.connectors"), draftConfig?.connectors?.length ?? (status?.connectors?.length || 0)),
    kpiCard(t("overview.rules"), draftConfig?.rules?.length ?? (status?.rulesCount || 0)),
    kpiCard(t("overview.uptime"), status ? formatDuration(status.uptimeSecs) : "—"),
  );

  // Runtime & Features panel
  const features = status?.features || {};
  const featureEntries = [
    ["QUIC", features.quic],
    ["HTTP/3", features.h3],
    ["SSH", features.ssh],
    ["TPROXY", features.tproxy],
    ["Metrics", features.metrics],
    ["Embedded UI", features.embeddedUi],
  ];

  const runtimePanel = el(
    "section",
    { class: "panel" },
    el(
      "div",
      { class: "panel-header" },
      el("h2", { class: "panel-title" }, t("overview.serverInfo")),
      el("span", { class: "badge badge-mono badge-brand" }, `v${status?.version || "—"}`),
    ),
    el(
      "div",
      { class: "panel-body form-stack" },
      el(
        "div",
        { class: "entity-card-meta" },
        el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, t("overview.os")), el("span", { class: "meta-val" }, status?.os || "—")),
        el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, t("config.configFile")), el("span", { class: "meta-val" }, status?.configPath || "—")),
        el(
          "div",
          { class: "meta-row" },
          el("span", { class: "meta-key" }, t("overview.accessLog")),
          el(
            "span",
            { class: `badge ${status?.hasAccessLog ? "badge-ok" : ""}` },
            status?.hasAccessLog ? t("overview.enabled") : t("overview.disabled"),
          ),
        ),
      ),
      el(
        "div",
        { class: "field" },
        el("span", { class: "field-label" }, t("overview.features")),
        el(
          "div",
          { class: "tag-row" },
          ...featureEntries.map(([name, on]) =>
            el("span", { class: `badge badge-mono ${on ? "badge-ok" : ""}` }, `${on ? "✓" : "×"} ${name}`),
          ),
        ),
      ),
      el(
        "div",
        { class: "field" },
        el("span", { class: "field-label" }, t("overview.quickActions")),
        el(
          "div",
          { class: "toolbar-group" },
          el("button", { type: "button", class: "btn btn-secondary btn-sm", onClick: () => actions.reloadFromDisk() }, t("actions.reloadDisk")),
          el(
            "button",
            {
              type: "button",
              class: "btn btn-secondary btn-sm",
              disabled: !status?.hasAccessLog,
              onClick: () => actions.logrotate(),
            },
            t("actions.logrotate"),
          ),
          el("button", { type: "button", class: "btn btn-secondary btn-sm", onClick: () => actions.validateDraft() }, t("actions.validate")),
          el("button", { type: "button", class: "btn btn-secondary btn-sm", onClick: () => actions.exportYaml() }, t("actions.exportYaml")),
        ),
      ),
    ),
  );

  // Traffic Summary panel
  const trafficPanel = el(
    "section",
    { class: "panel" },
    el("div", { class: "panel-header" }, el("h2", { class: "panel-title" }, t("overview.trafficSummary"))),
    el(
      "div",
      { class: "panel-body form-stack" },
      el(
        "div",
        { class: "form-grid" },
        el(
          "div",
          { class: "kpi-card" },
          el("div", { class: "kpi-label" }, t("overview.upload")),
          el("div", { class: "kpi-value", style: "font-size:20px" }, `▲ ${formatBytes(totalUp)}`),
        ),
        el(
          "div",
          { class: "kpi-card" },
          el("div", { class: "kpi-label" }, t("overview.download")),
          el("div", { class: "kpi-value", style: "font-size:20px" }, `▼ ${formatBytes(totalDown)}`),
        ),
      ),
      byListener.size > 0
        ? el(
            "div",
            { class: "field" },
            el("span", { class: "field-label" }, t("nav.listeners")),
            el(
              "div",
              { class: "tag-row" },
              ...[...byListener.entries()].map(([k, v]) =>
                el("span", { class: "badge badge-info badge-mono" }, `${k}: ${v}`),
              ),
            ),
          )
        : null,
      byConnector.size > 0
        ? el(
            "div",
            { class: "field" },
            el("span", { class: "field-label" }, t("nav.connectors")),
            el(
              "div",
              { class: "tag-row" },
              ...[...byConnector.entries()].map(([k, v]) =>
                el("span", { class: "badge badge-purple badge-mono" }, `${k}: ${v}`),
              ),
            ),
          )
        : null,
      allConns.length === 0 ? el("p", { class: "field-hint", style: "margin:0" }, t("overview.noTraffic")) : null,
    ),
  );

  // Recent Activity panel
  const recent = allConns.slice(0, 8);
  const recentPanel = el(
    "section",
    { class: "panel" },
    el(
      "div",
      { class: "panel-header" },
      el("h2", { class: "panel-title" }, t("overview.recentConnections")),
      el(
        "div",
        { class: "toolbar-group" },
        el("button", { type: "button", class: "btn btn-ghost btn-xs", onClick: () => actions.navigate("live") }, t("nav.live")),
        el("button", { type: "button", class: "btn btn-ghost btn-xs", onClick: () => actions.navigate("history") }, t("nav.history")),
      ),
    ),
    recent.length === 0
      ? el("div", { class: "empty-state" }, el("p", {}, t("overview.noTraffic")))
      : el(
          "div",
          { class: "table-wrap" },
          el(
            "table",
            { class: "data-table" },
            el(
              "thead",
              {},
              el(
                "tr",
                {},
                el("th", {}, t("conns.id")),
                el("th", {}, t("conns.source")),
                el("th", {}, t("conns.target")),
                el("th", {}, t("conns.listener")),
                el("th", {}, t("conns.connector")),
                el("th", {}, t("conns.state")),
                el("th", {}, t("conns.traffic")),
              ),
            ),
            el(
              "tbody",
              {},
              ...recent.map((item) => {
                const lastState = item.state?.[item.state.length - 1];
                const stateName = lastState?.state || "Unknown";
                const badgeTone =
                  item.error || stateName === "ErrorOccured"
                    ? "badge-err"
                    : stateName === "Connected"
                    ? "badge-ok"
                    : stateName === "Terminated"
                    ? ""
                    : "badge-warn";
                return el(
                  "tr",
                  { class: "clickable", onClick: () => openConnectionInspector(item) },
                  el("td", { class: "mono nowrap" }, `#${item.id}`),
                  el("td", { class: "mono cell-trunc" }, item.source),
                  el("td", { class: "mono cell-trunc" }, item.target),
                  el("td", {}, el("span", { class: "badge badge-info badge-mono" }, item.listener)),
                  el("td", {}, item.connector ? el("span", { class: "badge badge-purple badge-mono" }, item.connector) : "—"),
                  el("td", {}, el("span", { class: `badge ${badgeTone}` }, stateName)),
                  el(
                    "td",
                    { class: "mono nowrap" },
                    `▲ ${formatBytes(item.client_stat?.read_bytes)} · ▼ ${formatBytes(item.server_stat?.read_bytes)} · ${timeAgo(lastState?.time)}`,
                  ),
                );
              }),
            ),
          ),
        ),
  );

  container.replaceChildren(kpis, el("div", { class: "two-col-grid" }, runtimePanel, trafficPanel), recentPanel);
}
