import { el, parseOptionalInt } from "../utils.js";
import { t } from "../i18n.js";
import { api } from "../api.js";
import { openModal, closeModal } from "./modal.js";

export function textField({ label, value = "", placeholder = "", hint = "", type = "text", mono = false, required = false, spanFull = false, onInput }) {
  const input = el("input", {
    type,
    value: value ?? "",
    placeholder,
    required,
    class: mono ? "mono" : "",
  });
  if (onInput) input.addEventListener("input", () => onInput(input.value));
  const node = el(
    "div",
    { class: `field ${spanFull ? "span-full" : ""}` },
    el("label", {}, label),
    input,
    hint ? el("span", { class: "field-hint" }, hint) : null,
  );
  return { node, input };
}

export function numberField({ label, value = "", placeholder = "", hint = "", min, max, spanFull = false, onInput }) {
  const input = el("input", {
    type: "number",
    value: value === undefined || value === null ? "" : String(value),
    placeholder,
    min,
    max,
    class: "mono",
  });
  if (onInput) input.addEventListener("input", () => onInput(parseOptionalInt(input.value)));
  const node = el(
    "div",
    { class: `field ${spanFull ? "span-full" : ""}` },
    el("label", {}, label),
    input,
    hint ? el("span", { class: "field-hint" }, hint) : null,
  );
  return { node, input };
}

export function selectField({ label, value = "", options = [], hint = "", spanFull = false, onChange }) {
  const select = el(
    "select",
    {},
    ...options.map((opt) => {
      const o = typeof opt === "string" ? { value: opt, label: opt } : opt;
      return el("option", { value: o.value, selected: String(o.value) === String(value) }, o.label);
    }),
  );
  if (onChange) select.addEventListener("change", () => onChange(select.value));
  const node = el(
    "div",
    { class: `field ${spanFull ? "span-full" : ""}` },
    el("label", {}, label),
    select,
    hint ? el("span", { class: "field-hint" }, hint) : null,
  );
  return { node, select };
}

export function checkboxField({ title, desc = "", checked = false, onChange }) {
  const input = el("input", { type: "checkbox", checked: Boolean(checked) });
  if (onChange) input.addEventListener("change", () => onChange(input.checked));
  const node = el(
    "label",
    { class: "checkbox-row" },
    input,
    el("div", {}, el("div", { class: "cb-title" }, title), desc ? el("div", { class: "cb-desc" }, desc) : null),
  );
  return { node, input };
}

/**
 * Editable list of { key, value } rows (e.g. users, SNI certs, passwordUsers).
 */
export function pairListEditor({ title, entries = [], keyPlaceholder = "key", valPlaceholder = "value", valType = "text", addLabel }) {
  const rows = entries.map((e) => ({ k: e.k ?? "", v: e.v ?? "" }));
  const listEl = el("div", { class: "repeater-list" });

  const render = () => {
    listEl.replaceChildren(
      ...rows.map((row, idx) => {
        const kIn = el("input", { type: "text", value: row.k, placeholder: keyPlaceholder, class: "mono" });
        const vIn = el("input", { type: valType, value: row.v, placeholder: valPlaceholder, class: "mono" });
        kIn.addEventListener("input", () => (row.k = kIn.value));
        vIn.addEventListener("input", () => (row.v = vIn.value));
        return el(
          "div",
          { class: "repeater-row" },
          kIn,
          vIn,
          el(
            "button",
            {
              type: "button",
              class: "icon-btn",
              "aria-label": t("actions.delete"),
              onClick: () => {
                rows.splice(idx, 1);
                render();
              },
            },
            "×",
          ),
        );
      }),
    );
  };

  render();

  const node = el(
    "div",
    { class: "field span-full" },
    el(
      "div",
      { class: "toolbar" },
      el("span", { class: "field-label" }, title),
      el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary btn-xs",
          onClick: () => {
            rows.push({ k: "", v: "" });
            render();
          },
        },
        `+ ${addLabel || t("actions.add")}`,
      ),
    ),
    listEl,
  );

  return {
    node,
    getEntries: () => rows.filter((r) => r.k.trim() !== ""),
  };
}

/**
 * Reusable Server TLS section (for http, httpx, socks, quic listeners).
 * Matches `crate::common::tls::TlsServerConfig`.
 */
export function buildTlsServerSection(initialTls, { required = false } = {}) {
  const hasTls = required || Boolean(initialTls);
  const tls = initialTls || {};

  const enableCb = checkboxField({
    title: required ? "TLS (Required)" : "Enable TLS / HTTPS",
    checked: hasTls,
  });
  if (required) enableCb.input.disabled = true;

  const cert = textField({ label: "Certificate Path (cert)", value: tls.cert || "", placeholder: "server.crt", mono: true });
  const key = textField({ label: "Private Key Path (key)", value: tls.key || "", placeholder: "server.key", mono: true });

  const hasClient = Boolean(tls.client);
  const clientEnable = checkboxField({ title: "Client Certificate Verification (mTLS)", checked: hasClient });
  const clientCa = textField({ label: "Client CA Path (client.ca)", value: tls.client?.ca || "", placeholder: "ca.crt", mono: true });
  const clientRequired = checkboxField({ title: "Require valid client certificate (client.required)", checked: Boolean(tls.client?.required) });
  const clientBox = el("div", { class: "form-stack" }, clientCa.node, clientRequired.node);
  clientBox.hidden = !hasClient;
  clientEnable.input.addEventListener("change", () => (clientBox.hidden = !clientEnable.input.checked));

  const tls12 = checkboxField({ title: "TLS 1.2 (protocols.tls_1_2)", checked: tls.protocols?.tls_1_2 ?? true });
  const tls13 = checkboxField({ title: "TLS 1.3 (protocols.tls_1_3)", checked: tls.protocols?.tls_1_3 ?? true });

  const sniEnable = checkboxField({ title: "Enable SNI multi-domain certificates (security.sni.enable)", checked: Boolean(tls.security?.sni?.enable) });
  const ocsp = checkboxField({ title: "OCSP Stapling (security.ocsp_stapling)", checked: Boolean(tls.security?.ocsp_stapling) });
  const reqSni = checkboxField({ title: "Require SNI extension (security.require_sni)", checked: Boolean(tls.security?.require_sni) });

  const sniCerts = Object.entries(tls.security?.sni?.certificates || {}).map(([host, cfg]) => ({
    host,
    cert: cfg.cert || "",
    key: cfg.key || "",
  }));
  const sniListEl = el("div", { class: "repeater-list" });
  const renderSni = () => {
    sniListEl.replaceChildren(
      ...sniCerts.map((row, i) => {
        const hIn = el("input", { type: "text", value: row.host, placeholder: "example.com", class: "mono" });
        const cIn = el("input", { type: "text", value: row.cert, placeholder: "cert.pem", class: "mono" });
        const kIn = el("input", { type: "text", value: row.key, placeholder: "key.pem", class: "mono" });
        hIn.addEventListener("input", () => (row.host = hIn.value));
        cIn.addEventListener("input", () => (row.cert = cIn.value));
        kIn.addEventListener("input", () => (row.key = kIn.value));
        return el(
          "div",
          { class: "repeater-row" },
          hIn,
          cIn,
          kIn,
          el(
            "button",
            {
              type: "button",
              class: "icon-btn",
              onClick: () => {
                sniCerts.splice(i, 1);
                renderSni();
              },
            },
            "×",
          ),
        );
      }),
    );
  };
  renderSni();

  const sniWrap = el(
    "div",
    { class: "form-stack" },
    el(
      "div",
      { class: "toolbar" },
      el("span", { class: "field-label" }, "SNI Certificates (hostname / cert / key)"),
      el(
        "button",
        {
          type: "button",
          class: "btn btn-secondary btn-xs",
          onClick: () => {
            sniCerts.push({ host: "", cert: "", key: "" });
            renderSni();
          },
        },
        "+ Add SNI Cert",
      ),
    ),
    sniListEl,
  );
  sniWrap.hidden = !sniEnable.input.checked;
  sniEnable.input.addEventListener("change", () => (sniWrap.hidden = !sniEnable.input.checked));

  const fieldsWrap = el(
    "div",
    { class: "form-stack" },
    el("div", { class: "form-grid" }, cert.node, key.node),
    clientEnable.node,
    clientBox,
    el("div", { class: "form-grid" }, tls12.node, tls13.node),
    el("div", { class: "form-grid" }, ocsp.node, reqSni.node),
    sniEnable.node,
    sniWrap,
  );
  fieldsWrap.hidden = !hasTls;
  enableCb.input.addEventListener("change", () => (fieldsWrap.hidden = !enableCb.input.checked));

  const node = el(
    "details",
    { class: "disclosure", open: hasTls },
    el("summary", {}, t("listeners.tlsSection")),
    el("div", { class: "disclosure-body" }, enableCb.node, fieldsWrap),
  );

  return {
    node,
    getValue: () => {
      if (!required && !enableCb.input.checked) return undefined;
      const out = {
        cert: cert.input.value.trim(),
        key: key.input.value.trim(),
      };
      if (clientEnable.input.checked) {
        out.client = {
          ca: clientCa.input.value.trim(),
          required: clientRequired.input.checked,
        };
      }
      if (!tls12.input.checked || !tls13.input.checked) {
        out.protocols = {
          tls_1_2: tls12.input.checked,
          tls_1_3: tls13.input.checked,
        };
      }
      const certsMap = {};
      for (const row of sniCerts) {
        if (row.host.trim()) {
          certsMap[row.host.trim()] = { cert: row.cert.trim(), key: row.key.trim() };
        }
      }
      if (sniEnable.input.checked || ocsp.input.checked || reqSni.input.checked || Object.keys(certsMap).length > 0) {
        out.security = {
          sni: { enable: sniEnable.input.checked, certificates: certsMap },
          ocsp_stapling: ocsp.input.checked,
          require_sni: reqSni.input.checked,
        };
      }
      return out;
    },
  };
}

/**
 * Reusable Client TLS section (for http, httpx, socks, quic connectors).
 * Matches `crate::common::tls::TlsClientConfig`.
 */
export function buildTlsClientSection(initialTls, { required = false } = {}) {
  const hasTls = required || Boolean(initialTls);
  const tls = initialTls || {};

  const enableCb = checkboxField({
    title: required ? "TLS (Required)" : "Enable TLS",
    checked: hasTls,
  });
  if (required) enableCb.input.disabled = true;

  const insecure = checkboxField({
    title: "Skip certificate verification (insecure)",
    desc: "Allows self-signed certificates. Use with caution.",
    checked: Boolean(tls.insecure),
  });
  const ca = textField({ label: "Custom CA Certificate Path (ca)", value: tls.ca || "", placeholder: "ca.crt (optional)", mono: true });
  const sniHost = textField({ label: "SNI Hostname Override (security.sni_hostname)", value: tls.security?.sni_hostname || "", placeholder: "proxy.example.com", mono: true });
  const disableEarly = checkboxField({ title: "Disable TLS 1.3 0-RTT early data (disable_early_data)", checked: Boolean(tls.disable_early_data) });

  const tls12 = checkboxField({ title: "TLS 1.2 (protocols.tls_1_2)", checked: tls.protocols?.tls_1_2 ?? true });
  const tls13 = checkboxField({ title: "TLS 1.3 (protocols.tls_1_3)", checked: tls.protocols?.tls_1_3 ?? true });

  const hasAuth = Boolean(tls.auth);
  const authEnable = checkboxField({ title: "Client Certificate mTLS (auth)", checked: hasAuth });
  const authCert = textField({ label: "Client Cert Path (auth.cert)", value: tls.auth?.cert || "", placeholder: "client.crt", mono: true });
  const authKey = textField({ label: "Client Key Path (auth.key)", value: tls.auth?.key || "", placeholder: "client.key", mono: true });
  const authBox = el("div", { class: "form-grid" }, authCert.node, authKey.node);
  authBox.hidden = !hasAuth;
  authEnable.input.addEventListener("change", () => (authBox.hidden = !authEnable.input.checked));

  const fieldsWrap = el(
    "div",
    { class: "form-stack" },
    insecure.node,
    el("div", { class: "form-grid" }, ca.node, sniHost.node),
    el("div", { class: "form-grid" }, tls12.node, tls13.node),
    disableEarly.node,
    authEnable.node,
    authBox,
  );
  fieldsWrap.hidden = !hasTls;
  enableCb.input.addEventListener("change", () => (fieldsWrap.hidden = !enableCb.input.checked));

  const node = el(
    "details",
    { class: "disclosure", open: hasTls },
    el("summary", {}, t("connectors.tlsSection")),
    el("div", { class: "disclosure-body" }, enableCb.node, fieldsWrap),
  );

  return {
    node,
    getValue: () => {
      if (!required && !enableCb.input.checked) return undefined;
      const out = {
        insecure: insecure.input.checked,
      };
      if (ca.input.value.trim()) out.ca = ca.input.value.trim();
      if (disableEarly.input.checked) out.disable_early_data = true;
      if (sniHost.input.value.trim()) {
        out.security = { sni_hostname: sniHost.input.value.trim() };
      }
      if (!tls12.input.checked || !tls13.input.checked) {
        out.protocols = {
          tls_1_2: tls12.input.checked,
          tls_1_3: tls13.input.checked,
        };
      }
      if (authEnable.input.checked) {
        out.auth = {
          cert: authCert.input.value.trim(),
          key: authKey.input.value.trim(),
        };
      }
      return out;
    },
  };
}

/**
 * Reusable Listener Auth section (`crate::common::auth::AuthData`).
 */
export function buildListenerAuthSection(initialAuth) {
  const hasAuth = Boolean(
    initialAuth && (initialAuth.required || (initialAuth.users && initialAuth.users.length) || (initialAuth.cmd && initialAuth.cmd.length)),
  );
  const auth = initialAuth || {};

  const required = checkboxField({
    title: "Require Authentication (auth.required)",
    desc: "Clients must authenticate via user list or external command.",
    checked: Boolean(auth.required),
  });

  const usersEd = pairListEditor({
    title: "Static Users (auth.users)",
    entries: (auth.users || []).map((u) => ({ k: u.username, v: u.password })),
    keyPlaceholder: "username",
    valPlaceholder: "password",
    addLabel: "User",
  });

  const cmdInput = textField({
    label: "External Auth Command (auth.cmd)",
    value: Array.isArray(auth.cmd) ? auth.cmd.join("\n") : "",
    placeholder: "One argument per line, e.g.:\ntest\n#USER#\n==\n#PASS#",
    hint: "Supports #USER# and #PASS# placeholders; exit 0 = allow.",
    spanFull: true,
  });
  // Replace single-line input with textarea for multi-arg command
  const cmdArea = el("textarea", {
    class: "code-editor",
    rows: "3",
    value: Array.isArray(auth.cmd) ? auth.cmd.join("\n") : "",
    placeholder: "test\n#USER#\n==\n#PASS#",
  });
  cmdInput.input.replaceWith(cmdArea);

  const cacheTimeout = numberField({
    label: "Command Auth Cache Timeout (s)",
    value: auth.cache?.timeout ?? 300,
    min: 0,
  });

  const node = el(
    "details",
    { class: "disclosure", open: hasAuth },
    el("summary", {}, t("listeners.authSection")),
    el("div", { class: "disclosure-body" }, required.node, usersEd.node, cmdInput.node, cacheTimeout.node),
  );

  return {
    node,
    getValue: () => {
      const users = usersEd.getEntries().map((e) => ({ username: e.k.trim(), password: e.v }));
      const cmd = cmdArea.value
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const timeout = parseOptionalInt(cacheTimeout.input.value);
      if (!required.input.checked && users.length === 0 && cmd.length === 0) {
        return undefined;
      }
      const out = { required: required.input.checked };
      if (users.length > 0) out.users = users;
      if (cmd.length > 0) out.cmd = cmd;
      if (timeout !== undefined && timeout !== 300) out.cache = { timeout };
      else if (cmd.length > 0) out.cache = { timeout: timeout ?? 300 };
      return out;
    },
  };
}

/**
 * Modal Milu Script Tester backed by POST /api/scripts/test.
 */
export function openScriptTester({ initialScript = "", mode = "filter", onApply = null, listeners = [], connectors = [] }) {
  const isTarget = mode === "targetScript";
  const scriptArea = el("textarea", {
    class: "code-editor",
    rows: "4",
    value: initialScript,
    placeholder:
      mode === "format"
        ? '`src=${request.source} dst=${request.target}`'
        : isTarget
          ? 'if request.target.host == "example.com" then Connector::Static("direct") else Connector::Deny'
          : 'request.target.host == "example.com"',
  });
  const extraArea = isTarget
    ? el("textarea", {
        class: "code-editor",
        rows: "2",
        placeholder: "user=alice\nregion=eu",
        "aria-label": t("rules.sampleExtra"),
      })
    : null;

  const srcField = textField({ label: "request.source", value: "127.0.0.1:54321", mono: true });
  const dstField = textField({ label: "request.target", value: "example.com:443", mono: true });
  const lstField = textField({ label: "request.listener", value: listeners[0] || "http", mono: true });
  const conField = textField({ label: "request.connector", value: connectors[0] || "direct", mono: true });
  const featField = selectField({
    label: "request.feature",
    value: "TcpForward",
    options: ["TcpForward", "UdpForward", "TcpBind", "UdpBind"],
  });

  const resultBox = el("div", {});

  const run = async () => {
    const script = scriptArea.value.trim();
    if (!script) {
      resultBox.replaceChildren(el("div", { class: "alert alert-info" }, mode === "filter" ? "Empty filter matches all requests (true)." : "Enter a script expression to test."));
      return;
    }
    try {
      const sample = {
        source: srcField.input.value.trim(),
        target: dstField.input.value.trim(),
        listener: lstField.input.value.trim(),
        connector: conField.input.value.trim(),
        feature: featField.select.value,
      };
      if (isTarget) {
        const extra = {};
        for (const line of extraArea.value.split("\n")) {
          const i = line.indexOf("=");
          if (i > 0) extra[line.slice(0, i).trim()] = line.slice(i + 1).trim();
        }
        sample.extra = extra;
      }
      const res = await api.testScript(isTarget ? { script, kind: "targetScript", sample } : { script, mode, sample });
      if (isTarget && res.ok) {
        const rows = [
          ["decision", res.decision],
          ["kind", res.kind],
          ["metricLabel", res.metricLabel],
          ["detail", res.detail],
          ["connector", res.connector],
          ["pooled", res.pooled === undefined ? undefined : String(res.pooled)],
        ].filter(([, v]) => v !== undefined && v !== null && v !== "");
        resultBox.replaceChildren(
          el(
            "div",
            { class: "alert alert-ok" },
            el("strong", {}, `✓ ${t("rules.decisionPreview")}`),
            el(
              "div",
              { class: "entity-card-meta" },
              ...rows.map(([k, v]) =>
                el("div", { class: "meta-row" }, el("span", { class: "meta-key mono" }, k), el("span", { class: "meta-val mono" }, String(v))),
              ),
            ),
          ),
        );
      } else if (res.ok) {
        resultBox.replaceChildren(
          el(
            "div",
            { class: "alert alert-ok" },
            el("strong", {}, `✓ Valid (${res.outputType})`),
            el("pre", {}, `Result: ${res.result}`),
          ),
        );
      } else {
        resultBox.replaceChildren(
          el("div", { class: "alert alert-err" }, el("strong", {}, "× Error"), el("pre", {}, res.error || "Unknown error")),
        );
      }
    } catch (e) {
      resultBox.replaceChildren(el("div", { class: "alert alert-err" }, e.message));
    }
  };

  const body = el(
    "div",
    { class: "form-stack" },
    el("div", { class: "field" }, el("label", {}, `Milu Script (${mode})`), scriptArea),
    isTarget
      ? el("div", { class: "field" }, el("label", {}, t("rules.sampleExtra")), extraArea, el("div", { class: "field-hint" }, t("rules.sampleExtraHint")))
      : null,
    el(
      "fieldset",
      { class: "form-section" },
      el("legend", {}, t("rules.sampleRequest")),
      el("div", { class: "form-grid" }, srcField.node, dstField.node, lstField.node, conField.node, featField.node),
    ),
    resultBox,
  );

  const footer = [
    el("button", { type: "button", class: "btn btn-secondary", onClick: () => run() }, t("rules.runTest")),
    onApply
      ? el(
          "button",
          {
            type: "button",
            class: "btn btn-primary",
            onClick: () => {
              onApply(scriptArea.value);
              closeModal();
            },
          },
          t("actions.save"),
        )
      : el("button", { type: "button", class: "btn btn-primary", onClick: () => closeModal() }, t("actions.close")),
  ];

  openModal({
    title: t("rules.testerTitle"),
    body,
    footer,
    size: "md",
  });
  if (initialScript.trim()) run();
}
