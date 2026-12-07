import { el, downloadText } from "../utils.js";
import { t } from "../i18n.js";
import { api } from "../api.js";

export function renderYaml(container, ctx) {
  const { draftConfig, yamlText, actions, toast } = ctx;

  const diagnosticHost = el("div", {});
  const editor = el("textarea", {
    class: "code-editor",
    rows: "24",
    spellcheck: "false",
    "aria-label": t("yaml.title"),
    value: yamlText || "",
  });

  editor.addEventListener("input", () => {
    actions.setYamlText(editor.value);
  });

  // Sync YAML from structured draft via backend serializer (validate endpoint returns canonical YAML)
  const syncFromForm = async () => {
    try {
      const res = await api.validateConfig({ config: draftConfig });
      if (res.yaml) {
        editor.value = res.yaml;
        actions.setYamlText(res.yaml, { userEdited: false });
        renderDiag(res);
      } else {
        renderDiag(res);
      }
    } catch (e) {
      diagnosticHost.replaceChildren(el("div", { class: "alert alert-err" }, e.message));
    }
  };

  const renderDiag = (res) => {
    if (!res) {
      diagnosticHost.replaceChildren();
      return;
    }
    if (!res.valid) {
      diagnosticHost.replaceChildren(
        el("div", { class: "alert alert-err" }, el("strong", {}, t("config.validFailed")), el("pre", {}, res.error || "")),
      );
      return;
    }
    const items = [el("div", { class: "alert alert-ok" }, el("strong", {}, `✓ ${t("config.validOk")}`))];
    if (res.warnings?.length) {
      items.push(
        el("div", { class: "alert alert-warn" }, el("strong", {}, t("config.warningsTitle")), ...res.warnings.map((w) => el("div", {}, `• ${w}`))),
      );
    }
    if (res.restartRequired?.length) {
      items.push(
        el(
          "div",
          { class: "alert alert-warn" },
          `${t("config.restartNotice")} ${res.restartRequired.join(", ")}`,
        ),
      );
    }
    diagnosticHost.replaceChildren(...items);
  };

  const validateYaml = async () => {
    try {
      const res = await api.validateConfig({ yaml: editor.value });
      renderDiag(res);
      return res;
    } catch (e) {
      diagnosticHost.replaceChildren(el("div", { class: "alert alert-err" }, e.message));
      return null;
    }
  };

  const loadIntoForm = async () => {
    const res = await validateYaml();
    if (res?.valid && res.config) {
      actions.replaceDraftFromParsed(res.config, res.yaml || editor.value);
      toast(t("config.validOk"), "ok");
    }
  };

  const applyYamlDirectly = async () => {
    await actions.applyYaml(editor.value);
  };

  const fileInput = el("input", { type: "file", accept: ".yaml,.yml,text/yaml,text/plain", hidden: true });
  fileInput.addEventListener("change", async () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    const text = await file.text();
    editor.value = text;
    actions.setYamlText(text);
    toast(t("yaml.imported"), "info");
    fileInput.value = "";
  });

  const panel = el(
    "section",
    { class: "panel" },
    el(
      "div",
      { class: "panel-header" },
      el("div", {}, el("h2", { class: "panel-title" }, t("yaml.title")), el("p", { class: "panel-desc" }, t("yaml.desc"))),
      el(
        "div",
        { class: "toolbar-group" },
        fileInput,
        el("button", { type: "button", class: "btn btn-secondary btn-sm", onClick: () => syncFromForm() }, t("yaml.syncFromForm")),
        el("button", { type: "button", class: "btn btn-secondary btn-sm", onClick: () => loadIntoForm() }, t("yaml.applyToForm")),
        el("button", { type: "button", class: "btn btn-secondary btn-sm", onClick: () => fileInput.click() }, t("actions.importYaml")),
        el(
          "button",
          {
            type: "button",
            class: "btn btn-secondary btn-sm",
            onClick: () => downloadText("config.yaml", editor.value),
          },
          t("actions.exportYaml"),
        ),
        el(
          "button",
          {
            type: "button",
            class: "btn btn-ghost btn-sm",
            onClick: async () => {
              try {
                await navigator.clipboard.writeText(editor.value);
                toast(t("yaml.copied"), "ok");
              } catch {}
            },
          },
          t("actions.copy"),
        ),
      ),
    ),
    el(
      "div",
      { class: "panel-body form-stack" },
      diagnosticHost,
      editor,
      el(
        "div",
        { class: "toolbar" },
        el(
          "button",
          { type: "button", class: "btn btn-ghost btn-sm", onClick: () => actions.reloadFromDisk() },
          t("actions.reloadDisk"),
        ),
        el(
          "div",
          { class: "toolbar-group" },
          el("button", { type: "button", class: "btn btn-secondary btn-sm", onClick: () => validateYaml() }, t("actions.validate")),
          el("button", { type: "button", class: "btn btn-primary btn-sm", onClick: () => applyYamlDirectly() }, t("actions.applyReload")),
        ),
      ),
    ),
  );

  container.replaceChildren(panel);
}
