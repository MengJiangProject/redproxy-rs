import { el, formatBytes, formatTimestamp, timeAgo } from "../utils.js";
import { t } from "../i18n.js";
import { openModal, closeModal } from "../components/modal.js";

const viewState = {
  live: { query: "", errorsOnly: false },
  history: { query: "", errorsOnly: false },
};

function stateBadgeClass(item, stateName) {
  if (item.error || stateName === "ErrorOccured") return "badge-err";
  if (stateName === "Connected") return "badge-ok";
  if (stateName === "Terminated") return "";
  return "badge-warn";
}

export function openConnectionInspector(item) {
  const states = item.state || [];
  const firstTime = states[0]?.time || 0;

  const addrGrid = el(
    "div",
    { class: "entity-card-meta" },
    el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, t("conns.source")), el("span", { class: "meta-val" }, item.source)),
    el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, t("conns.target")), el("span", { class: "meta-val" }, item.target)),
    el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, t("conns.listener")), el("span", { class: "meta-val" }, item.listener)),
    el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, t("conns.connector")), el("span", { class: "meta-val" }, item.connector || "—")),
    item.connector_detail
      ? el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, t("conns.connectorDetail")), el("span", { class: "meta-val mono" }, item.connector_detail))
      : null,
    el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, t("conns.feature")), el("span", { class: "meta-val" }, item.request_feature || "—")),
    el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, t("conns.localAddr")), el("span", { class: "meta-val" }, item.local_addr || "—")),
    el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, t("conns.serverAddr")), el("span", { class: "meta-val" }, item.server_addr || "—")),
    el("div", { class: "meta-row" }, el("span", { class: "meta-key" }, t("conns.idleTimeout")), el("span", { class: "meta-val" }, `${item.idle_timeout ?? 0}s`)),
  );

  const statGrid = el(
    "div",
    { class: "form-grid" },
    el(
      "div",
      { class: "kpi-card" },
      el("div", { class: "kpi-label" }, t("overview.upload")),
      el("div", { class: "kpi-value", style: "font-size:18px" }, `▲ ${formatBytes(item.client_stat?.read_bytes)}`),
      el("div", { class: "kpi-sub mono" }, `${item.client_stat?.read_frames ?? 0} ${t("conns.frames")} · ${timeAgo(item.client_stat?.last_read)}`),
    ),
    el(
      "div",
      { class: "kpi-card" },
      el("div", { class: "kpi-label" }, t("overview.download")),
      el("div", { class: "kpi-value", style: "font-size:18px" }, `▼ ${formatBytes(item.server_stat?.read_bytes)}`),
      el("div", { class: "kpi-sub mono" }, `${item.server_stat?.read_frames ?? 0} ${t("conns.frames")} · ${timeAgo(item.server_stat?.last_read)}`),
    ),
  );

  const timeline = el(
    "ul",
    { class: "timeline" },
    ...states.map((st) => {
      const delta = firstTime && st.time >= firstTime ? `+${st.time - firstTime}ms` : "";
      return el(
        "li",
        {},
        el("span", { class: `badge ${stateBadgeClass({}, st.state)}` }, st.state),
        el("span", { class: "mono" }, `${formatTimestamp(st.time)} ${delta ? `(${delta})` : ""}`),
      );
    }),
  );

  const extraEntries = Object.entries(item.extra || {});

  const body = el(
    "div",
    { class: "form-stack" },
    item.error
      ? el("div", { class: "alert alert-err" }, el("strong", {}, t("conns.error")), el("pre", {}, item.error))
      : null,
    statGrid,
    el("fieldset", { class: "form-section" }, el("legend", {}, t("conns.addresses")), addrGrid),
    el("fieldset", { class: "form-section" }, el("legend", {}, t("conns.stateTimeline")), timeline),
    extraEntries.length > 0
      ? el(
          "fieldset",
          { class: "form-section" },
          el("legend", {}, t("conns.extraMeta")),
          el(
            "div",
            { class: "entity-card-meta" },
            ...extraEntries.map(([k, v]) =>
              el("div", { class: "meta-row" }, el("span", { class: "meta-key mono" }, k), el("span", { class: "meta-val" }, v)),
            ),
          ),
        )
      : null,
  );

  openModal({
    title: t("conns.inspectorTitle", { id: item.id }),
    body,
    footer: [
      el("button", { type: "button", class: "btn btn-primary", onClick: () => closeModal() }, t("actions.close")),
    ],
    size: "md",
  });
}

export function renderConnections(container, ctx, mode) {
  const list = mode === "live" ? ctx.live || [] : ctx.history || [];
  const st = viewState[mode];

  const searchInput = el("input", {
    type: "search",
    value: st.query,
    placeholder: t("conns.searchPlaceholder"),
    "aria-label": t("conns.searchPlaceholder"),
  });

  const errorsCb = el("input", { type: "checkbox", checked: st.errorsOnly });
  const tableHolder = el("div", { class: "panel" });

  const renderTable = () => {
    const q = st.query.trim().toLowerCase();
    const filtered = list.filter((item) => {
      if (st.errorsOnly && !item.error) return false;
      if (!q) return true;
      const lastState = item.state?.[item.state.length - 1]?.state || "";
      const hay = `${item.id} ${item.source} ${item.target} ${item.listener} ${item.connector || ""} ${item.connector_detail || ""} ${item.request_feature || ""} ${lastState} ${item.error || ""}`.toLowerCase();
      return hay.includes(q);
    });

    if (filtered.length === 0) {
      tableHolder.replaceChildren(
        el("div", { class: "empty-state" }, el("p", {}, mode === "live" ? t("conns.emptyLive") : t("conns.emptyHistory"))),
      );
      return;
    }

    tableHolder.replaceChildren(
      el(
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
              el("th", {}, t("conns.feature")),
              el("th", {}, t("conns.state")),
              el("th", {}, t("conns.traffic")),
              el("th", {}, t("conns.activity")),
            ),
          ),
          el(
            "tbody",
            {},
            ...filtered.map((item) => {
              const lastState = item.state?.[item.state.length - 1];
              const stateName = lastState?.state || "Unknown";
              const lastAct = Math.max(
                item.client_stat?.last_read || 0,
                item.server_stat?.last_read || 0,
                lastState?.time || 0,
              );
              return el(
                "tr",
                { class: "clickable", onClick: () => openConnectionInspector(item) },
                el("td", { class: "mono nowrap" }, `#${item.id}`),
                el("td", { class: "mono cell-trunc", title: item.source }, item.source),
                el("td", { class: "mono cell-trunc", title: item.target }, item.target),
                el("td", {}, el("span", { class: "badge badge-info badge-mono" }, item.listener)),
                el(
                  "td",
                  {},
                  item.connector
                    ? el(
                        "div",
                        { class: "connector-cell" },
                        el("span", { class: "badge badge-purple badge-mono" }, item.connector),
                        item.connector_detail
                          ? el("span", { class: "mono cell-sub cell-trunc", title: item.connector_detail }, item.connector_detail)
                          : null,
                      )
                    : el("span", { class: "badge badge-err" }, "deny"),
                ),
                el("td", {}, el("span", { class: "badge badge-mono" }, item.request_feature || "—")),
                el(
                  "td",
                  {},
                  el(
                    "span",
                    { class: `badge ${stateBadgeClass(item, stateName)}`, title: item.error || "" },
                    stateName,
                  ),
                ),
                el(
                  "td",
                  { class: "mono nowrap" },
                  `▲ ${formatBytes(item.client_stat?.read_bytes)} · ▼ ${formatBytes(item.server_stat?.read_bytes)}`,
                ),
                el("td", { class: "mono nowrap" }, timeAgo(lastAct)),
              );
            }),
          ),
        ),
      ),
    );
  };

  searchInput.addEventListener("input", () => {
    st.query = searchInput.value;
    renderTable();
  });
  errorsCb.addEventListener("change", () => {
    st.errorsOnly = errorsCb.checked;
    renderTable();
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
    el(
      "div",
      { class: "toolbar-group" },
      el("label", { class: "switch-inline" }, errorsCb, el("span", {}, t("conns.errorsOnly"))),
      el("span", { class: "badge badge-mono" }, `${list.length}`),
    ),
  );

  renderTable();
  container.replaceChildren(toolbar, tableHolder);
}
