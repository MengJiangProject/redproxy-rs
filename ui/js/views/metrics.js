import { el } from "../utils.js";
import { t } from "../i18n.js";

const state = {
  query: "",
  viewMode: "parsed", // "parsed" | "raw"
};

function parsePrometheusText(raw) {
  const families = new Map();
  const lines = String(raw || "").split(/\r?\n/);

  const ensure = (name) => {
    if (!families.has(name)) {
      families.set(name, { name, help: "", type: "untyped", samples: [] });
    }
    return families.get(name);
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("# HELP ")) {
      const rest = trimmed.slice(7);
      const sp = rest.indexOf(" ");
      if (sp > 0) {
        ensure(rest.slice(0, sp)).help = rest.slice(sp + 1);
      }
      continue;
    }
    if (trimmed.startsWith("# TYPE ")) {
      const rest = trimmed.slice(7);
      const sp = rest.indexOf(" ");
      if (sp > 0) {
        ensure(rest.slice(0, sp)).type = rest.slice(sp + 1);
      }
      continue;
    }
    if (trimmed.startsWith("#")) continue;

    // Sample line: metric_name{labels} value [timestamp]
    const match = trimmed.match(/^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+([^\s]+)/);
    if (!match) continue;
    const [, sampleName, labels = "", value] = match;
    // Group _bucket / _sum / _count back into parent family if present
    const baseName = sampleName.replace(/_(bucket|sum|count)$/, "");
    const fam = families.has(baseName) ? families.get(baseName) : ensure(sampleName);
    fam.samples.push({ name: sampleName, labels, value });
  }

  return [...families.values()];
}

export function renderMetrics(container, ctx) {
  const raw = ctx.metricsRaw || "";
  const families = parsePrometheusText(raw);

  const searchInput = el("input", {
    type: "search",
    value: state.query,
    placeholder: t("metrics.searchPlaceholder"),
    "aria-label": t("metrics.searchPlaceholder"),
  });

  const btnParsed = el(
    "button",
    {
      type: "button",
      "aria-pressed": String(state.viewMode === "parsed"),
      onClick: () => {
        state.viewMode = "parsed";
        renderMetrics(container, ctx);
      },
    },
    t("metrics.viewParsed"),
  );
  const btnRaw = el(
    "button",
    {
      type: "button",
      "aria-pressed": String(state.viewMode === "raw"),
      onClick: () => {
        state.viewMode = "raw";
        renderMetrics(container, ctx);
      },
    },
    t("metrics.viewRaw"),
  );

  const btnCopy = el(
    "button",
    {
      type: "button",
      class: "btn btn-secondary btn-sm",
      onClick: async () => {
        try {
          await navigator.clipboard.writeText(raw);
          ctx.toast(t("actions.copy"), "ok");
        } catch {}
      },
    },
    t("actions.copy"),
  );

  const bodyHost = el("div", { class: "form-stack" });

  const renderBody = () => {
    const q = state.query.trim().toLowerCase();
    if (state.viewMode === "raw") {
      const filteredRaw = q
        ? raw
            .split(/\r?\n/)
            .filter((l) => l.toLowerCase().includes(q))
            .join("\n")
        : raw;
      bodyHost.replaceChildren(
        el("pre", { class: "code-block", role: "region", tabindex: "0", "aria-label": "Prometheus metrics" }, el("code", {}, filteredRaw || "(empty)")),
      );
      return;
    }

    const filtered = families.filter((f) => {
      if (!q) return true;
      if (f.name.toLowerCase().includes(q) || f.help.toLowerCase().includes(q)) return true;
      return f.samples.some((s) => s.name.toLowerCase().includes(q) || s.labels.toLowerCase().includes(q));
    });

    if (filtered.length === 0) {
      bodyHost.replaceChildren(el("div", { class: "panel" }, el("div", { class: "empty-state" }, el("p", {}, t("metrics.noMatch")))));
      return;
    }

    bodyHost.replaceChildren(
      ...filtered.map((fam) => {
        const samples = q
          ? fam.samples.filter(
              (s) =>
                fam.name.toLowerCase().includes(q) ||
                s.name.toLowerCase().includes(q) ||
                s.labels.toLowerCase().includes(q),
            )
          : fam.samples;
        const shown = samples.slice(0, 60);
        return el(
          "section",
          { class: "panel" },
          el(
            "div",
            { class: "panel-header" },
            el(
              "div",
              {},
              el("h2", { class: "panel-title mono", style: "font-size:13.5px" }, fam.name),
              fam.help ? el("p", { class: "panel-desc" }, fam.help) : null,
            ),
            el(
              "div",
              { class: "toolbar-group" },
              el("span", { class: "badge badge-info badge-mono" }, fam.type),
              el("span", { class: "badge badge-mono" }, `${samples.length}`),
            ),
          ),
          el(
            "div",
            { class: "table-wrap" },
            el(
              "table",
              { class: "data-table" },
              el(
                "tbody",
                {},
                ...shown.map((s) =>
                  el(
                    "tr",
                    {},
                    el("td", { class: "mono", style: "font-size:12px;word-break:break-all" }, `${s.name}${s.labels}`),
                    el("td", { class: "mono nowrap", style: "text-align:end;font-weight:600" }, s.value),
                  ),
                ),
                samples.length > shown.length
                  ? el(
                      "tr",
                      {},
                      el("td", { colspan: "2", class: "field-hint" }, `… +${samples.length - shown.length} more samples`),
                    )
                  : null,
              ),
            ),
          ),
        );
      }),
    );
  };

  searchInput.addEventListener("input", () => {
    state.query = searchInput.value;
    renderBody();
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
      el("span", { class: "badge badge-mono" }, t("metrics.familyCount", { n: families.length })),
      el("div", { class: "segmented" }, btnParsed, btnRaw),
      btnCopy,
    ),
  );

  renderBody();
  container.replaceChildren(toolbar, bodyHost);
}
