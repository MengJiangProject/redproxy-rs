import { el } from "../utils.js";
import { t } from "../i18n.js";
import { MILU_FILTER_SNIPPETS, isTemplateConnector } from "../schema.js";
import { openScriptTester } from "../components/forms.js";

const norm = (v) => (v === undefined || v === null ? "" : String(v));

function sameRule(live, rule) {
  return (
    norm(live.filter) === norm(rule.filter) &&
    norm(live.target) === norm(rule.target) &&
    norm(live.targetScript).trim() === norm(rule.targetScript).trim() &&
    norm(live.name) === norm(rule.name)
  );
}

function findLiveStats(liveRules, rule, idx) {
  if (!Array.isArray(liveRules)) return null;
  const candidate = liveRules[idx];
  if (candidate && sameRule(candidate, rule)) {
    return candidate.stats || null;
  }
  const match = liveRules.find((lr) => sameRule(lr, rule));
  return match?.stats || null;
}

export function renderRules(container, ctx) {
  const { draftConfig, liveRules, actions } = ctx;
  const rules = draftConfig?.rules || [];
  // Connectors marked `template: true` can only be used through `Connector::Derive`, never as a static target.
  const connectorNames = (draftConfig?.connectors || [])
    .filter((c) => !isTemplateConnector(c))
    .map((c) => c.name)
    .filter(Boolean);
  const listenerNames = (draftConfig?.listeners || []).map((l) => l.name).filter(Boolean);
  const validTargets = new Set([...connectorNames, "deny"]);

  let focusedInput = null;
  let focusedIndex = -1;

  const header = el(
    "div",
    { class: "toolbar" },
    el("p", { class: "panel-desc", style: "margin:0" }, t("rules.subtitle")),
    el(
      "div",
      { class: "toolbar-group" },
      el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary btn-sm",
          onClick: () =>
            openScriptTester({
              initialScript: focusedInput ? focusedInput.value : rules[0]?.filter || "",
              mode: "filter",
              listeners: listenerNames,
              connectors: connectorNames,
              onApply:
                focusedIndex >= 0
                  ? (val) => {
                      actions.updateDraft((cfg) => {
                        if (cfg.rules[focusedIndex]) {
                          if (val.trim()) cfg.rules[focusedIndex].filter = val.trim();
                          else delete cfg.rules[focusedIndex].filter;
                        }
                      });
                    }
                  : null,
            }),
        },
        t("actions.testScript"),
      ),
      el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary btn-sm",
          onClick: () => actions.hotApplyRulesOnly(),
        },
        t("actions.hotApplyRules"),
      ),
      el(
        "button",
        {
          type: "button",
          class: "btn btn-primary btn-sm",
          onClick: () => {
            actions.updateDraft((cfg) => {
              cfg.rules = [
                ...(cfg.rules || []),
                { filter: "", target: connectorNames[0] || "deny" },
              ];
            });
          },
        },
        `+ ${t("rules.addRule")}`,
      ),
    ),
  );

  const snippetBar = el(
    "div",
    { class: "tag-row", style: "align-items:center" },
    el("span", { class: "field-hint" }, t("rules.snippets")),
    ...MILU_FILTER_SNIPPETS.map((sn) =>
      el(
        "button",
        {
          type: "button",
          class: "chip-btn",
          title: sn.code,
          onClick: () => {
            if (focusedInput && focusedIndex >= 0 && rules[focusedIndex]) {
              const cur = focusedInput.value.trim();
              const next = cur ? `${cur} && ${sn.code}` : sn.code;
              focusedInput.value = next;
              actions.updateDraft(
                (cfg) => {
                  cfg.rules[focusedIndex].filter = next;
                },
                { rerender: false },
              );
              focusedInput.focus();
            } else {
              actions.updateDraft((cfg) => {
                cfg.rules = [...(cfg.rules || []), { filter: sn.code, target: connectorNames[0] || "deny" }];
              });
            }
          },
        },
        sn.label,
      ),
    ),
  );

  if (rules.length === 0) {
    container.replaceChildren(
      header,
      snippetBar,
      el("div", { class: "panel" }, el("div", { class: "empty-state" }, el("p", {}, t("rules.empty")))),
    );
    return;
  }

  const listEl = el(
    "div",
    { class: "rule-list" },
    ...rules.map((rule, index) => {
      const filterInput = el("input", {
        type: "text",
        class: "mono",
        value: rule.filter || "",
        placeholder: t("rules.filterPlaceholder"),
        "aria-label": `${t("rules.filter")} #${index + 1}`,
      });
      filterInput.addEventListener("focus", () => {
        focusedInput = filterInput;
        focusedIndex = index;
      });
      filterInput.addEventListener("input", () => {
        actions.updateDraft(
          (cfg) => {
            const v = filterInput.value.trim();
            if (v) cfg.rules[index].filter = v;
            else delete cfg.rules[index].filter;
          },
          { rerender: false },
        );
      });

      const isScript = typeof rule.targetScript === "string";

      const nameInput = el("input", {
        type: "text",
        value: rule.name || "",
        placeholder: t("rules.namePlaceholder"),
        "aria-label": `${t("rules.name")} #${index + 1}`,
      });
      nameInput.addEventListener("input", () => {
        actions.updateDraft(
          (cfg) => {
            const v = nameInput.value.trim();
            if (v) cfg.rules[index].name = v;
            else delete cfg.rules[index].name;
          },
          { rerender: false },
        );
      });

      const modeSelect = el(
        "select",
        { "aria-label": `${t("rules.targetMode")} #${index + 1}` },
        el("option", { value: "static", selected: !isScript }, t("rules.modeStatic")),
        el("option", { value: "script", selected: isScript }, t("rules.modeScript")),
      );
      modeSelect.addEventListener("change", () => {
        actions.updateDraft((cfg) => {
          const r = cfg.rules[index];
          if (modeSelect.value === "script") {
            const prev = r.target;
            delete r.target;
            r.targetScript =
              r.targetScript ??
              (prev && prev !== "deny"
                ? `Connector::Static("${prev.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}")`
                : "Connector::Deny");
          } else {
            // Keep the earlier choice when the script is a plain Static/Deny.
            const src = typeof r.targetScript === "string" ? r.targetScript.trim() : "";
            const m = src.match(/^Connector::Static\(\s*"((?:[^"\\]|\\.)*)"\s*\)$/);
            const kept = m ? m[1].replace(/\\(.)/g, "$1") : src === "Connector::Deny" ? "deny" : null;
            delete r.targetScript;
            r.target =
              kept && (kept === "deny" || connectorNames.includes(kept))
                ? kept
                : connectorNames[0] || "deny";
          }
        });
      });

      const scriptInput = el("textarea", {
        class: "code-editor mono",
        rows: "3",
        value: rule.targetScript || "",
        placeholder: t("rules.targetScriptPlaceholder"),
        "aria-label": `${t("rules.targetScript")} #${index + 1}`,
      });
      scriptInput.addEventListener("input", () => {
        actions.updateDraft(
          (cfg) => {
            cfg.rules[index].targetScript = scriptInput.value;
          },
          { rerender: false },
        );
      });

      const targetOptions = [
        ...connectorNames.map((n) => ({ value: n, label: n })),
        { value: "deny", label: t("rules.targetDeny") },
      ];
      if (rule.target && !validTargets.has(rule.target)) {
        targetOptions.unshift({ value: rule.target, label: `${rule.target} (${t("rules.unknownTarget")})` });
      }

      const targetSelect = isScript ? null : el(
        "select",
        { "aria-label": `${t("rules.target")} #${index + 1}` },
        ...targetOptions.map((o) =>
          el("option", { value: o.value, selected: o.value === rule.target }, o.label),
        ),
      );
      targetSelect?.addEventListener("change", () => {
        actions.updateDraft(
          (cfg) => {
            cfg.rules[index].target = targetSelect.value;
          },
          { rerender: true },
        );
      });

      const stats = findLiveStats(liveRules, rule, index);
      const exec = stats?.exec || 0;
      const hits = stats?.hits || 0;
      const avgUs = exec > 0 ? ((stats.time || 0) / exec / 1000).toFixed(2) : "0.00";
      const errors = stats?.errors || 0;
      const targetTone = isScript
        ? "badge-info"
        : rule.target === "deny"
          ? "badge-err"
          : validTargets.has(rule.target)
            ? "badge-purple"
            : "badge-warn";
      const targetLabel = isScript
        ? `→ ${t("rules.dynamic")}`
        : `→ ${rule.target ?? "—"}`;

      return el(
        "div",
        { class: "rule-card" },
        el("div", { class: "rule-index" }, String(index + 1)),
        el(
          "div",
          { class: "rule-main" },
          el(
            "div",
            { class: "rule-fields" },
            el("div", { class: "field" }, nameInput),
            el("div", { class: "field" }, modeSelect),
            el("div", { class: "field" }, filterInput),
            isScript ? null : el("div", { class: "field" }, targetSelect),
          ),
          isScript ? el("div", { class: "field" }, scriptInput) : null,
          el(
            "div",
            { class: "rule-stats-bar" },
            !rule.filter ? el("span", { class: "badge badge-info" }, t("rules.catchAll")) : null,
            rule.name ? el("span", { class: "badge badge-mono" }, rule.name) : null,
            el("span", { class: `badge badge-mono ${targetTone}` }, targetLabel),
            stats
              ? [
                  el("span", { class: "badge badge-mono" }, `${t("rules.exec")}: ${exec}`),
                  el("span", { class: "badge badge-mono badge-ok" }, `${t("rules.hits")}: ${hits}`),
                  el("span", { class: "badge badge-mono" }, `${t("rules.avgUs")}: ${avgUs}µs`),
                  isScript || errors > 0
                    ? el(
                        "span",
                        { class: `badge badge-mono ${errors > 0 ? "badge-err" : ""}`, title: t("rules.errorsHint") },
                        `${t("rules.errors")}: ${errors}`,
                      )
                    : null,
                ]
              : null,
          ),
        ),
        el(
          "div",
          { class: "rule-actions" },
          el(
            "button",
            {
              type: "button",
              class: "icon-btn",
              title: t("actions.testScript"),
              "aria-label": t("actions.testScript"),
              onClick: () =>
                openScriptTester({
                  initialScript: rule.filter || "",
                  mode: "filter",
                  listeners: listenerNames,
                  connectors: connectorNames,
                  onApply: (val) => {
                    actions.updateDraft((cfg) => {
                      if (val.trim()) cfg.rules[index].filter = val.trim();
                      else delete cfg.rules[index].filter;
                    });
                  },
                }),
            },
            "▶",
          ),
          isScript
            ? el(
                "button",
                {
                  type: "button",
                  class: "icon-btn",
                  title: t("rules.testTargetScript"),
                  "aria-label": t("rules.testTargetScript"),
                  onClick: () =>
                    openScriptTester({
                      initialScript: scriptInput.value,
                      mode: "targetScript",
                      listeners: listenerNames,
                      connectors: connectorNames,
                      onApply: (val) => {
                        actions.updateDraft((cfg) => {
                          cfg.rules[index].targetScript = val;
                        });
                      },
                    }),
                },
                "ƒ",
              )
            : null,
          el(
            "button",
            {
              type: "button",
              class: "icon-btn",
              disabled: index === 0,
              title: t("actions.moveUp"),
              "aria-label": t("actions.moveUp"),
              onClick: () => {
                actions.updateDraft((cfg) => {
                  const [r] = cfg.rules.splice(index, 1);
                  cfg.rules.splice(index - 1, 0, r);
                });
              },
            },
            "↑",
          ),
          el(
            "button",
            {
              type: "button",
              class: "icon-btn",
              disabled: index === rules.length - 1,
              title: t("actions.moveDown"),
              "aria-label": t("actions.moveDown"),
              onClick: () => {
                actions.updateDraft((cfg) => {
                  const [r] = cfg.rules.splice(index, 1);
                  cfg.rules.splice(index + 1, 0, r);
                });
              },
            },
            "↓",
          ),
          el(
            "button",
            {
              type: "button",
              class: "icon-btn",
              title: t("actions.delete"),
              "aria-label": t("actions.delete"),
              onClick: () => {
                actions.updateDraft((cfg) => {
                  cfg.rules.splice(index, 1);
                });
              },
            },
            "×",
          ),
        ),
      );
    }),
  );

  container.replaceChildren(header, snippetBar, listEl);
}
