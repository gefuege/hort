// Shared accessible DOM, live-region, IME, dialog, and textarea helpers.
export type Child = Node | string | null | false | undefined;
export type HFn = <K extends keyof HTMLElementTagNameMap>(tag: K, props?: Record<string, unknown>, ...children: Child[]) => HTMLElementTagNameMap[K];

export const isImeComposing = (e: KeyboardEvent): boolean => e.isComposing || e.keyCode === 229;

export async function yieldToMain(): Promise<void> {
  const s = (globalThis as { scheduler?: { yield?: () => Promise<void> } }).scheduler;
  if (s && typeof s.yield === "function") return s.yield();
  return new Promise((resolve) => setTimeout(resolve, 0));
}

// VoiceOver skips identical consecutive messages in a live region even after
// clearing; append a non-breaking space when a message repeats.
let lastLiveMessage = "";
function dedupeLive(text: string): string {
  if (!text) return "";
  const out = text === lastLiveMessage ? `${text}\u00A0` : text;
  lastLiveMessage = out;
  return out;
}

export type StatusOut = {
  el: HTMLElement;
  set: (text: string, kind?: "error" | "ok", visualSuffix?: string) => void;
};

// Separates polite status updates (role="status") from assertive errors
// (role="alert") and keeps rapid visual countdown text out of the live region.
export function createStatus(h: HFn, inline = false): StatusOut {
  const base = inline ? "status" : "v-status status";
  const polite = h("span", { class: "status-polite", role: "status", "aria-live": "polite" });
  const assertive = h("span", { class: "status-alert", role: "alert", "aria-live": "assertive" });
  const visual = h("span", { class: "status-visual", "aria-hidden": "true" });
  const el = h("div", { class: base, "data-empty": "true" }, polite, assertive, visual);
  return {
    el,
    set(text, kind, visualSuffix = "") {
      const has = Boolean(text || visualSuffix);
      el.setAttribute("data-empty", has ? "false" : "true");
      el.className = `${base}${kind ? ` status-${kind}` : ""}`;
      if (kind === "error") {
        polite.textContent = "";
        visual.textContent = "";
        assertive.textContent = text ? dedupeLive(text) : "";
      } else {
        assertive.textContent = "";
        polite.textContent = text ? dedupeLive(text) : "";
        visual.textContent = visualSuffix;
      }
    },
  };
}

export function setFieldInvalid(el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement, invalid: boolean): void {
  if (invalid) el.setAttribute("aria-invalid", "true");
  else el.removeAttribute?.("aria-invalid");
}

// Native modal <dialog> confirmation with autofocus on the safe cancel action.
let dialogSeq = 0;
export type ConfirmOptions = {
  title: string;
  body?: string;
  cancelLabel?: string;
  confirmLabel: string;
  danger?: boolean;
};

export function confirmDialog(h: HFn, opts: ConfirmOptions): Promise<boolean> {
  if (typeof document === "undefined" || typeof document.createElement !== "function") {
    return Promise.resolve(false);
  }
  const titleId = `confirm-title-${++dialogSeq}`;
  const cancelBtn = h("button", { class: "tbtn", type: "submit", value: "cancel", autofocus: true }, opts.cancelLabel ?? "Cancel");
  const confirmBtn = h("button", { class: `tbtn ${opts.danger ? "danger armed" : "tbtn-primary"}`, type: "submit", value: "confirm" }, opts.confirmLabel);
  const dialog = h(
    "dialog",
    { class: "confirm-dialog", "aria-labelledby": titleId },
    h("h1", { id: titleId }, opts.title),
    opts.body ? h("p", {}, opts.body) : null,
    h("form", { method: "dialog" }, cancelBtn, confirmBtn),
  ) as HTMLDialogElement;

  if (typeof dialog.showModal !== "function") {
    const msg = opts.body ? `${opts.title} ${opts.body}` : opts.title;
    return Promise.resolve(typeof globalThis.confirm === "function" ? globalThis.confirm(msg) : false);
  }

  return new Promise<boolean>((resolve) => {
    dialog.addEventListener("close", () => {
      const ok = dialog.returnValue === "confirm";
      dialog.returnValue = "";
      dialog.remove();
      resolve(ok);
    });
    document.body.append(dialog);
    dialog.showModal();
  });
}

// Attaches the CSS grid mirror fallback only when field-sizing: content is unsupported.
export function wrapGrowableTextarea(h: HFn, area: HTMLTextAreaElement): HTMLElement {
  if (typeof CSS !== "undefined" && typeof CSS.supports === "function" && !CSS.supports("field-sizing", "content")) {
    const wrap = h("div", { class: "growable-textarea", "data-replicated-value": area.value }, area);
    area.addEventListener("input", () => {
      wrap.setAttribute("data-replicated-value", area.value);
    });
    return wrap;
  }
  return area;
}
