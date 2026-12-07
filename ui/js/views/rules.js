import { el } from "../utils.js";
import { t } from "../i18n.js";
import { MILU_FILTER_SNIPPETS } from "../schema.js";
import { openScriptTester } from "../components/forms.js";

function findLiveStats(liveRules, rule, idx) {
  if (!Array.isArray(liveRules)) return null;
  const candidate = liveRules[idx];
  if (candidate && (candidate.filter || "") === (rule.filter || "") && candidate.target === rule.target) {
    return candidate.stats || null;
  }
  const match = liveRules.find(
    (lr) => (lr.filter || "") === (rule.filter || "") && lr.target === rule.target,
  );
  return match?.stats || null;
}

export function renderRules(container, ctx) {
  const { draftConfig, liveRules, actions } = ctx;
  const rules = draftConfig?.rules || [];
  const connectorNames = (draftConfig?.connectors || []).map((c) => c.name).filter(Boolean);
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

      const targetOptions = [
        ...connectorNames.map((n) => ({ value: n, label: n })),
        { value: "deny", label: t("rules.targetDeny") },
      ];
      if (rule.target && !validTargets.has(rule.target)) {
        targetOptions.unshift({ value: rule.target, label: `${rule.target} (${t("rules.unknownTarget")})` });
      }

      const targetSelect = el(
        "select",
        { "aria-label": `${t("rules.target")} #${index + 1}` },
        ...targetOptions.map((o) =>
          el("option", { value: o.value, selected: o.value === rule.target }, o.label),
        ),
      );
      targetSelect.addEventListener("change", () => {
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
      const targetTone =
        rule.target === "deny" ? "badge-err" : validTargets.has(rule.target) ? "badge-purple" : "badge-warn";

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
            el("div", { class: "field" }, filterInput),
            el("div", { class: "field" }, targetSelect),
          ),
          el(
            "div",
            { class: "rule-stats-bar" },
            !rule.filter ? el("span", { class: "badge badge-info" }, t("rules.catchAll")) : null,
            el("span", { class: `badge badge-mono ${targetTone}` }, `→ ${rule.target}`),
            stats
              ? [
                  el("span", { class: "badge badge-mono" }, `${t("rules.exec")}: ${exec}`),
                  el("span", { class: "badge badge-mono badge-ok" }, `${t("rules.hits")}: ${hits}`),
                  el("span", { class: "badge badge-mono" }, `${t("rules.avgUs")}: ${avgUs}µs`),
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
