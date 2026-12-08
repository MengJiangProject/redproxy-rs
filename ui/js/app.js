import { api } from "./api.js";
import { t, getLang, toggleLang, onLangChange } from "./i18n.js";
import { el, deepClone, deepEqual, downloadText } from "./utils.js";
import { renderOverview } from "./views/overview.js";
import { renderConnections } from "./views/connections.js";
import { renderMetrics } from "./views/metrics.js";
import { renderListeners } from "./views/listeners.js";
import { renderConnectors } from "./views/connectors.js";
import { renderRules } from "./views/rules.js";
import { renderSettings } from "./views/settings.js";
import { renderYaml } from "./views/yaml.js";

const THEME_KEY = "redproxy-color-scheme";
const REFRESH_KEY = "redproxy-auto-refresh";

const NAV_GROUPS = [
  {
    labelKey: "nav.monitor",
    items: [
      {
        id: "overview",
        titleKey: "nav.overview",
        icon: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg>`,
      },
      {
        id: "live",
        titleKey: "nav.live",
        badge: () => store.status?.aliveCount ?? store.live.length,
        icon: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>`,
      },
      {
        id: "history",
        titleKey: "nav.history",
        badge: () => store.status?.historyCount ?? store.history.length,
        icon: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>`,
      },
      {
        id: "metrics",
        titleKey: "nav.metrics",
        icon: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M3 3v18h18"/><path d="M7 16l4-6 4 3 5-7"/></svg>`,
      },
    ],
  },
  {
    labelKey: "nav.config",
    items: [
      {
        id: "listeners",
        titleKey: "nav.listeners",
        badge: () => store.draftConfig?.listeners?.length ?? 0,
        icon: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M4 12a8 8 0 0 1 16 0"/><path d="M8 12a4 4 0 0 1 8 0"/><circle cx="12" cy="12" r="1.5"/><path d="M12 13.5V21"/></svg>`,
      },
      {
        id: "connectors",
        titleKey: "nav.connectors",
        badge: () => store.draftConfig?.connectors?.length ?? 0,
        icon: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="6" cy="12" r="3"/><circle cx="18" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><path d="M8.7 10.7 15.3 7.3M8.7 13.3l6.6 3.4"/></svg>`,
      },
      {
        id: "rules",
        titleKey: "nav.rules",
        badge: () => store.draftConfig?.rules?.length ?? 0,
        icon: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M4 6h16M4 12h10M4 18h14"/><circle cx="19" cy="12" r="2"/></svg>`,
      },
      {
        id: "settings",
        titleKey: "nav.settings",
        icon: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`,
      },
      {
        id: "yaml",
        titleKey: "nav.yaml",
        icon: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>`,
      },
    ],
  },
];

const ALL_PAGES = NAV_GROUPS.flatMap((g) => g.items);

const store = {
  page: "overview",
  connected: true,
  autoRefresh: false,
  saveToDisk: true,
  status: null,
  live: [],
  history: [],
  liveRules: [],
  metricsRaw: "",
  serverConfig: null,
  serverYaml: "",
  draftConfig: null,
  yamlText: "",
  yamlDirty: false,
  writable: true,
  configPath: null,
};

function isDirty() {
  if (!store.serverConfig || !store.draftConfig) return false;
  return !deepEqual(store.serverConfig, store.draftConfig);
}

/* ---------- Toast System ---------- */

export function toast(message, kind = "info", title = "") {
  const stack = document.getElementById("toast-stack");
  if (!stack) return;
  const node = el(
    "div",
    { class: "toast", dataset: { kind } },
    el("div", { class: "toast-body" }, title ? el("div", { class: "toast-title" }, title) : null, el("div", {}, message)),
    el(
      "button",
      {
        type: "button",
        class: "icon-btn",
        "aria-label": t("actions.close"),
        onClick: () => node.remove(),
      },
      "×",
    ),
  );
  stack.append(node);
  setTimeout(() => node.remove(), kind === "err" ? 7000 : 4200);
}

/* ---------- Theme Control (3-state: system -> light -> dark) ---------- */

function getTheme() {
  try {
    const v = localStorage.getItem(THEME_KEY);
    if (v === "light" || v === "dark") return v;
  } catch {}
  return "system";
}

function applyTheme(mode) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (mode === "light" || mode === "dark") {
    meta.content = mode;
    try {
      localStorage.setItem(THEME_KEY, mode);
    } catch {}
  } else {
    meta.content = "light dark";
    try {
      localStorage.removeItem(THEME_KEY);
    } catch {}
  }
  renderThemeButton();
}

function cycleTheme() {
  const cur = getTheme();
  const next = cur === "system" ? "light" : cur === "light" ? "dark" : "system";
  applyTheme(next);
}

function renderThemeButton() {
  const btn = document.getElementById("btn-theme");
  if (!btn) return;
  const mode = getTheme();
  const icons = {
    system: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>`,
    light: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>`,
    dark: `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`,
  };
  const label =
    mode === "light" ? t("topbar.themeLight") : mode === "dark" ? t("topbar.themeDark") : t("topbar.themeSystem");
  btn.innerHTML = icons[mode];
  btn.title = label;
  btn.setAttribute("aria-label", label);
}

/* ---------- Data Loading ---------- */

async function loadStatus() {
  try {
    store.status = await api.getStatus();
    store.connected = true;
  } catch (e) {
    store.connected = false;
    throw e;
  }
}

async function loadConfig({ preserveDraftIfDirty = false } = {}) {
  const res = await api.getConfig();
  const wasDirty = isDirty();
  store.serverConfig = deepClone(res.config);
  store.serverYaml = res.yaml || "";
  store.writable = Boolean(res.writable);
  store.configPath = res.configPath || null;
  if (!preserveDraftIfDirty || (!wasDirty && !store.yamlDirty) || !store.draftConfig) {
    store.draftConfig = deepClone(res.config);
    store.yamlText = store.serverYaml;
    store.yamlDirty = false;
  }
}

async function loadPageData({ quiet = false } = {}) {
  try {
    await loadStatus();
    const p = store.page;
    if (p === "overview") {
      const [live, history] = await Promise.all([api.getLive(), api.getHistory()]);
      live.sort((a, b) => a.id - b.id);
      store.live = live;
      store.history = history;
      if (!store.serverConfig) await loadConfig({ preserveDraftIfDirty: true });
    } else if (p === "live") {
      const live = await api.getLive();
      live.sort((a, b) => a.id - b.id);
      store.live = live;
    } else if (p === "history") {
      store.history = await api.getHistory();
    } else if (p === "metrics") {
      store.metricsRaw = await api.getMetrics();
    } else if (p === "rules") {
      const [rules] = await Promise.all([
        api.getRules(),
        store.serverConfig ? Promise.resolve() : loadConfig({ preserveDraftIfDirty: true }),
      ]);
      store.liveRules = rules;
    } else if (p === "yaml") {
      if (!store.serverConfig) {
        await loadConfig({ preserveDraftIfDirty: true });
      } else if (isDirty() && !store.yamlDirty) {
        try {
          const res = await api.validateConfig({ config: store.draftConfig });
          if (!store.yamlDirty && res?.yaml) store.yamlText = res.yaml;
        } catch {}
      }
    } else {
      if (!store.serverConfig) {
        await loadConfig({ preserveDraftIfDirty: true });
      }
    }
    store.connected = true;
  } catch (e) {
    store.connected = false;
    if (!quiet) toast(e.message, "err");
  }
  renderChrome();
  renderCurrentView();
}

/* ---------- Actions ---------- */

const actions = {
  navigate(pageId) {
    if (!ALL_PAGES.some((p) => p.id === pageId)) pageId = "overview";
    store.page = pageId;
    if (location.hash !== `#${pageId}`) {
      history.replaceState(null, "", `#${pageId}`);
    }
    closeMobileSidebar();
    renderChrome();
    renderCurrentView();
    loadPageData({ quiet: true });
  },

  updateDraft(mutator, { rerender = true } = {}) {
    if (!store.draftConfig) return;
    mutator(store.draftConfig);
    updateDirtyBar();
    renderNav();
    if (rerender) renderCurrentView();
  },

  setYamlText(text, { userEdited = true } = {}) {
    store.yamlText = text;
    store.yamlDirty = Boolean(userEdited);
  },

  replaceDraftFromParsed(parsedConfig, canonicalYaml) {
    store.draftConfig = deepClone(parsedConfig);
    store.yamlText = canonicalYaml;
    store.yamlDirty = false;
    updateDirtyBar();
    renderNav();
    renderCurrentView();
  },

  async validateDraft() {
    if (!store.draftConfig) return;
    try {
      const res = await api.validateConfig({ config: store.draftConfig });
      if (!res.valid) {
        toast(res.error || t("config.validFailed"), "err", t("config.validFailed"));
        return false;
      }
      if (!store.yamlDirty && res.yaml) {
        store.yamlText = res.yaml;
      }
      let msg = t("config.validOk");
      if (res.restartRequired?.length) {
        msg += ` (${t("config.restartNotice")} ${res.restartRequired.join(", ")})`;
      }
      toast(msg, res.warnings?.length ? "warn" : "ok");
      return true;
    } catch (e) {
      toast(e.message, "err", t("config.validFailed"));
      return false;
    }
  },

  async applyDraft() {
    if (!store.draftConfig) return;
    try {
      const res = await api.putConfig({
        config: store.draftConfig,
        save: store.saveToDisk && store.writable,
        reload: true,
      });
      store.serverConfig = deepClone(res.config);
      store.serverYaml = res.yaml || "";
      store.draftConfig = deepClone(res.config);
      store.yamlText = store.serverYaml;
      store.yamlDirty = false;
      await loadStatus();
      if (store.page === "rules") store.liveRules = await api.getRules();

      const s = res.summary || {};
      const parts = [];
      if (s.listenersAdded?.length) parts.push(`+${s.listenersAdded.length} listener`);
      if (s.listenersUpdated?.length) parts.push(`~${s.listenersUpdated.length} listener`);
      if (s.listenersRemoved?.length) parts.push(`-${s.listenersRemoved.length} listener`);
      parts.push(`${s.connectorsCount ?? 0} connectors`, `${s.rulesCount ?? 0} rules`);
      if (res.saved) parts.push("saved");

      toast(parts.join(" · "), res.saveError ? "warn" : "ok", t("config.appliedOk"));
      if (res.saveError) {
        toast(`Failed to save config.yaml: ${res.saveError}`, "warn");
      }
      if (s.restartRequired?.length) {
        toast(`${t("config.restartNotice")} ${s.restartRequired.join(", ")}`, "warn");
      }
      renderChrome();
      renderCurrentView();
    } catch (e) {
      toast(e.message, "err", t("config.validFailed"));
    }
  },

  async applyYaml(yamlStr) {
    try {
      const res = await api.putConfig({
        yaml: yamlStr,
        save: store.saveToDisk && store.writable,
        reload: true,
      });
      store.serverConfig = deepClone(res.config);
      store.serverYaml = res.yaml || "";
      store.draftConfig = deepClone(res.config);
      store.yamlText = store.serverYaml;
      store.yamlDirty = false;
      await loadStatus();
      toast(t("config.appliedOk"), res.saveError ? "warn" : "ok");
      if (res.saveError) {
        toast(`Failed to save config.yaml: ${res.saveError}`, "warn");
      }
      if (res.summary?.restartRequired?.length) {
        toast(`${t("config.restartNotice")} ${res.summary.restartRequired.join(", ")}`, "warn");
      }
      renderChrome();
      renderCurrentView();
    } catch (e) {
      toast(e.message, "err", t("config.validFailed"));
    }
  },

  async hotApplyRulesOnly() {
    if (!store.draftConfig) return;
    try {
      // Keep `name`, and send either the static `target` or the dynamic `targetScript` (never both).
      const canonicalRules = (store.draftConfig.rules || []).map((r) => {
        const out = {};
        if (r.name && String(r.name).trim()) out.name = String(r.name).trim();
        const filter = r.filter && r.filter.trim() ? r.filter.trim() : null;
        if (filter) out.filter = filter;
        if (typeof r.targetScript === "string") out.targetScript = r.targetScript;
        else if (r.target) out.target = r.target;
        return out;
      });
      const cleanRules = canonicalRules.map((r) => ({ ...r, filter: r.filter ?? null }));
      const liveRules = await api.postRules(cleanRules, { persist: store.saveToDisk && store.writable });
      store.liveRules = liveRules;
      // Update ONLY the rules baseline in serverConfig and draftConfig so unrelated pending
      // edits (listeners, connectors, settings) are preserved instead of being discarded.
      if (store.serverConfig) store.serverConfig.rules = deepClone(canonicalRules);
      store.draftConfig.rules = deepClone(canonicalRules);
      // Keep cached YAML synchronized with the updated rules without discarding unrelated draft edits.
      try {
        const res = await api.getConfig();
        if (res?.yaml) {
          store.serverYaml = res.yaml;
          if (!store.yamlDirty) store.yamlText = res.yaml;
        }
      } catch {}
      await loadStatus();
      toast(t("config.appliedOk"), "ok");
      renderChrome();
      renderCurrentView();
    } catch (e) {
      toast(e.message, "err");
    }
  },

  discardDraft() {
    if (!store.serverConfig) return;
    store.draftConfig = deepClone(store.serverConfig);
    store.yamlText = store.serverYaml;
    store.yamlDirty = false;
    renderChrome();
    renderCurrentView();
  },

  async reloadFromDisk() {
    try {
      const res = await api.reloadConfig();
      store.serverConfig = deepClone(res.config);
      store.serverYaml = res.yaml || "";
      store.draftConfig = deepClone(res.config);
      store.yamlText = store.serverYaml;
      store.yamlDirty = false;
      await loadStatus();
      toast(t("config.reloadedDisk"), "ok");
      renderChrome();
      renderCurrentView();
    } catch (e) {
      toast(e.message, "err");
    }
  },

  async logrotate() {
    try {
      await api.postLogrotate();
      toast(t("actions.logrotate"), "ok");
    } catch (e) {
      toast(e.message, "err");
    }
  },

  async exportYaml() {
    try {
      const res = await api.validateConfig({ config: store.draftConfig || store.serverConfig });
      downloadText("config.yaml", res.yaml || store.yamlText || "");
    } catch {
      downloadText("config.yaml", store.yamlText || "");
    }
  },
};

/* ---------- Shell Rendering ---------- */

function renderNav() {
  const nav = document.getElementById("sidebar-nav");
  if (!nav) return;
  nav.replaceChildren(
    ...NAV_GROUPS.map((group) =>
      el(
        "div",
        {},
        el("div", { class: "nav-group-label" }, t(group.labelKey)),
        el(
          "ul",
          { class: "nav-list" },
          ...group.items.map((item) => {
            const count = item.badge ? item.badge() : null;
            return el(
              "li",
              {},
              el(
                "button",
                {
                  type: "button",
                  class: "nav-item",
                  "aria-current": store.page === item.id ? "page" : null,
                  onClick: () => actions.navigate(item.id),
                },
                el("span", { html: item.icon }),
                el("span", {}, t(item.titleKey)),
                count !== null ? el("span", { class: "nav-badge" }, String(count)) : null,
              ),
            );
          }),
        ),
      ),
    ),
  );
}

function updateDirtyBar() {
  const bar = document.getElementById("dirty-bar");
  const text = document.getElementById("dirty-bar-text");
  const saveWrap = document.getElementById("save-to-disk-wrap");
  if (!bar) return;
  const dirty = isDirty();
  bar.hidden = !dirty;
  if (text) text.textContent = t("config.unsaved");
  if (saveWrap) saveWrap.hidden = !store.writable;
}

function renderChrome() {
  const pageMeta = ALL_PAGES.find((p) => p.id === store.page) || ALL_PAGES[0];
  const title = t(pageMeta.titleKey);
  document.title = `${title} — redproxy-rs`;
  const titleNode = document.getElementById("page-title");
  if (titleNode) titleNode.textContent = title;

  const verNode = document.getElementById("brand-version");
  if (verNode && store.status?.version) verNode.textContent = `v${store.status.version}`;

  const pill = document.getElementById("connection-pill");
  const connLabel = document.getElementById("connection-label");
  if (pill && connLabel) {
    pill.dataset.state = store.connected ? "ok" : "err";
    connLabel.textContent = store.connected ? t("topbar.connected") : t("topbar.disconnected");
  }

  const langBtn = document.getElementById("btn-lang");
  if (langBtn) langBtn.textContent = getLang() === "zh" ? "EN" : "中文";

  for (const node of document.querySelectorAll("[data-i18n]")) {
    node.textContent = t(node.dataset.i18n);
  }

  const footer = document.getElementById("sidebar-footer");
  if (footer) {
    footer.replaceChildren(
      el("div", {}, t("config.configFile")),
      el("div", { class: "config-path", title: store.configPath || "" }, store.configPath || "in-memory"),
    );
  }

  renderNav();
  renderThemeButton();
  updateDirtyBar();
}

function renderCurrentView() {
  const main = document.getElementById("main-content");
  if (!main) return;
  const ctx = {
    status: store.status,
    live: store.live,
    history: store.history,
    liveRules: store.liveRules,
    metricsRaw: store.metricsRaw,
    draftConfig: store.draftConfig,
    yamlText: store.yamlText,
    actions,
    toast,
  };

  switch (store.page) {
    case "overview":
      renderOverview(main, ctx);
      break;
    case "live":
      renderConnections(main, ctx, "live");
      break;
    case "history":
      renderConnections(main, ctx, "history");
      break;
    case "metrics":
      renderMetrics(main, ctx);
      break;
    case "listeners":
      renderListeners(main, ctx);
      break;
    case "connectors":
      renderConnectors(main, ctx);
      break;
    case "rules":
      renderRules(main, ctx);
      break;
    case "settings":
      renderSettings(main, ctx);
      break;
    case "yaml":
      renderYaml(main, ctx);
      break;
  }
}

/* ---------- Mobile Sidebar Drawer ---------- */

function openMobileSidebar() {
  document.getElementById("sidebar")?.classList.add("open");
  const bd = document.getElementById("sidebar-backdrop");
  if (bd) bd.hidden = false;
}

function closeMobileSidebar() {
  document.getElementById("sidebar")?.classList.remove("open");
  const bd = document.getElementById("sidebar-backdrop");
  if (bd) bd.hidden = true;
}

/* ---------- Bootstrap ---------- */

function init() {
  // Restore hash route
  const initialHash = location.hash.replace(/^#/, "");
  if (ALL_PAGES.some((p) => p.id === initialHash)) {
    store.page = initialHash;
  }

  // Restore auto-refresh
  try {
    store.autoRefresh = localStorage.getItem(REFRESH_KEY) === "true";
  } catch {}
  const autoCb = document.getElementById("toggle-auto-refresh");
  if (autoCb) {
    autoCb.checked = store.autoRefresh;
    autoCb.addEventListener("change", () => {
      store.autoRefresh = autoCb.checked;
      try {
        localStorage.setItem(REFRESH_KEY, String(store.autoRefresh));
      } catch {}
    });
  }

  const saveDiskCb = document.getElementById("toggle-save-disk");
  if (saveDiskCb) {
    saveDiskCb.checked = store.saveToDisk;
    saveDiskCb.addEventListener("change", () => {
      store.saveToDisk = saveDiskCb.checked;
    });
  }

  document.getElementById("btn-refresh")?.addEventListener("click", () => loadPageData());
  document.getElementById("btn-lang")?.addEventListener("click", () => toggleLang());
  document.getElementById("btn-theme")?.addEventListener("click", () => cycleTheme());
  document.getElementById("btn-discard")?.addEventListener("click", () => actions.discardDraft());
  document.getElementById("btn-validate")?.addEventListener("click", () => actions.validateDraft());
  document.getElementById("btn-apply")?.addEventListener("click", () => actions.applyDraft());
  document.getElementById("btn-open-sidebar")?.addEventListener("click", openMobileSidebar);
  document.getElementById("btn-close-sidebar")?.addEventListener("click", closeMobileSidebar);
  document.getElementById("sidebar-backdrop")?.addEventListener("click", closeMobileSidebar);

  window.addEventListener("hashchange", () => {
    const next = location.hash.replace(/^#/, "");
    if (ALL_PAGES.some((p) => p.id === next) && next !== store.page) {
      store.page = next;
      renderChrome();
      renderCurrentView();
      loadPageData({ quiet: true });
    }
  });

  window.addEventListener("storage", (e) => {
    if (e.key === THEME_KEY) applyTheme(getTheme());
  });

  onLangChange(() => {
    renderChrome();
    renderCurrentView();
  });

  // Periodic auto-refresh for monitor views (never clobbers form edits)
  setInterval(() => {
    if (!store.autoRefresh) return;
    if (["overview", "live", "history", "metrics"].includes(store.page)) {
      loadPageData({ quiet: true });
    }
  }, 3000);

  renderChrome();
  loadConfig({ preserveDraftIfDirty: false })
    .catch((e) => toast(e.message, "err"))
    .finally(() => loadPageData({ quiet: true }));
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
