import { el } from "../utils.js";
import { t } from "../i18n.js";

const dialog = () => document.getElementById("app-modal");
const titleEl = () => document.getElementById("modal-title");
const bodyEl = () => document.getElementById("modal-body");
const footerEl = () => document.getElementById("modal-footer");
const closeBtn = () => document.getElementById("modal-close-btn");

let initialized = false;
let currentOnClose = null;

function ensureInit() {
  if (initialized) return;
  initialized = true;
  const dlg = dialog();

  closeBtn().addEventListener("click", () => closeModal());
  dlg.addEventListener("close", () => {
    const cb = currentOnClose;
    currentOnClose = null;
    dlg.returnValue = "";
    if (cb) cb();
  });

  // Fallback for browsers without <dialog closedby="any">
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const isOutside = (e) => {
      const r = dlg.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    dlg.addEventListener("pointerdown", (e) => {
      if (dlg.getAttribute("closedby") === "any") pressedOutside = isOutside(e);
    });
    dlg.addEventListener("pointerup", (e) => {
      if (dlg.getAttribute("closedby") === "any" && pressedOutside && isOutside(e)) {
        closeModal();
      }
      pressedOutside = false;
    });
  }
}

export function openModal({ title, body, footer = [], size = "md", lightDismiss = true, onClose = null }) {
  ensureInit();
  const dlg = dialog();
  if (dlg.open) dlg.close();

  dlg.dataset.size = size;
  dlg.setAttribute("closedby", lightDismiss ? "any" : "closerequest");
  titleEl().textContent = title || "";

  const b = bodyEl();
  b.replaceChildren();
  if (body instanceof Node) {
    b.append(body);
  } else if (Array.isArray(body)) {
    b.append(...body.filter(Boolean));
  } else if (typeof body === "string") {
    b.textContent = body;
  }

  const f = footerEl();
  f.replaceChildren();
  if (footer && footer.length) {
    f.hidden = false;
    f.append(...footer.filter(Boolean));
  } else {
    f.hidden = true;
  }

  currentOnClose = onClose;
  dlg.showModal();
}

export function closeModal() {
  const dlg = dialog();
  if (dlg && dlg.open) dlg.close();
}

export function confirmDialog({ title, message, warning = "", confirmText, danger = false }) {
  return new Promise((resolve) => {
    let resolved = false;
    const finish = (val) => {
      if (resolved) return;
      resolved = true;
      closeModal();
      resolve(val);
    };

    const body = el(
      "div",
      { class: "form-stack" },
      el("p", { style: "margin:0" }, message),
      warning ? el("div", { class: "alert alert-warn" }, warning) : null,
    );

    const cancelBtn = el(
      "button",
      { type: "button", class: "btn btn-secondary", autofocus: true, onClick: () => finish(false) },
      t("actions.cancel"),
    );
    const okBtn = el(
      "button",
      {
        type: "button",
        class: `btn ${danger ? "btn-danger" : "btn-primary"}`,
        onClick: () => finish(true),
      },
      confirmText || t("actions.save"),
    );

    openModal({
      title,
      body,
      footer: [cancelBtn, okBtn],
      size: "sm",
      lightDismiss: true,
      onClose: () => {
        if (!resolved) {
          resolved = true;
          resolve(false);
        }
      },
    });
  });
}
