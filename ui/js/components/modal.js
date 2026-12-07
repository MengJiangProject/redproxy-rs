import { el } from "../utils.js";
import { t } from "../i18n.js";

const dialog = () => document.getElementById("app-modal");
const titleEl = () => document.getElementById("modal-title");
const bodyEl = () => document.getElementById("modal-body");
const footerEl = () => document.getElementById("modal-footer");
const closeBtn = () => document.getElementById("modal-close-btn");

let initialized = false;
let currentModal = null;
const modalStack = [];

function captureCurrentModal() {
  if (!currentModal) return null;
  const bodyFrag = document.createDocumentFragment();
  bodyFrag.append(...bodyEl().childNodes);
  const footerFrag = document.createDocumentFragment();
  footerFrag.append(...footerEl().childNodes);
  return {
    title: currentModal.title,
    size: currentModal.size,
    lightDismiss: currentModal.lightDismiss,
    onClose: currentModal.onClose,
    bodyFrag,
    footerFrag,
    footerHidden: footerEl().hidden,
  };
}

function mountModalState(state) {
  const dlg = dialog();
  dlg.dataset.size = state.size || "md";
  dlg.setAttribute("closedby", state.lightDismiss ? "any" : "closerequest");
  titleEl().textContent = state.title || "";

  const b = bodyEl();
  b.replaceChildren();
  if (state.bodyFrag) {
    b.append(state.bodyFrag);
  } else if (state.body instanceof Node) {
    b.append(state.body);
  } else if (Array.isArray(state.body)) {
    b.append(...state.body.filter(Boolean));
  } else if (typeof state.body === "string") {
    b.textContent = state.body;
  }

  const f = footerEl();
  f.replaceChildren();
  if (state.footerFrag) {
    f.hidden = state.footerHidden;
    f.append(state.footerFrag);
  } else if (state.footer && state.footer.length) {
    f.hidden = false;
    f.append(...state.footer.filter(Boolean));
  } else {
    f.hidden = true;
  }

  currentModal = {
    title: state.title || "",
    size: state.size || "md",
    lightDismiss: Boolean(state.lightDismiss),
    onClose: state.onClose || null,
  };
}

function ensureInit() {
  if (initialized) return;
  initialized = true;
  const dlg = dialog();

  closeBtn().addEventListener("click", () => closeModal());
  dlg.addEventListener("close", () => {
    const closing = currentModal;
    currentModal = null;
    dlg.returnValue = "";

    // Restore parent modal if a nested modal (e.g. Script Tester inside Connector Editor) closed
    if (modalStack.length > 0) {
      const parent = modalStack.pop();
      mountModalState(parent);
      dlg.showModal();
    }

    if (closing?.onClose) closing.onClose();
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

  if (dlg.open && currentModal) {
    // Preserve the active parent modal (including live DOM inputs and listeners) on the stack
    modalStack.push(captureCurrentModal());
  }

  mountModalState({ title, body, footer, size, lightDismiss, onClose });
  if (!dlg.open) {
    dlg.showModal();
  }
}

export function closeModal() {
  const dlg = dialog();
  if (!dlg || !dlg.open) return;

  if (modalStack.length > 0) {
    const closing = currentModal;
    const parent = modalStack.pop();
    mountModalState(parent);
    if (closing?.onClose) closing.onClose();
    return;
  }

  dlg.close();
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
