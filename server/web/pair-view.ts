import { parsePairingToken, pairingTokenFromLink, sealPairing } from "./pair-core";
import { createStatus } from "./ui";
import type { Host as DevicesHost } from "./devices-view";
import { accountIdEncode } from "./vault-core";

type Vault = { accountId: Uint8Array; vk: Uint8Array };
export type Host = Pick<DevicesHost, "h" | "api" | "messageOf"> & {
  unlocked: () => Vault | null;
  token: string | null;
  origin: string;
  open: (token: string) => void;
  close: (text: string, kind?: "ok" | "error") => void;
  unlock: () => void;
  sessionLost: () => void;
};

export async function pairingView(into: HTMLElement, host: Host): Promise<void> {
  const { h } = host;
  const out = createStatus(h, true);
  const command = `hort enroll${host.origin === "https://hort.pm" ? "" : ` --server ${host.origin}`}`;
  const copy = h("button", { class: "tbtn", type: "button" }, "Copy command");
  copy.addEventListener("click", () => {
    void navigator.clipboard.writeText(command).then(() => { copy.textContent = "Copied!"; }, () => out.set("Could not copy. Select and copy the command above.", "error"));
  });
  const link = h("input", { id: "pairing-link", name: "pairing_link", type: "text", autocomplete: "off", autocapitalize: "none", spellcheck: false, required: true, placeholder: "https://…/devices#pair=…" });
  const paste = h("form", {},
    h("label", { htmlFor: link.id }, "Pairing link from your terminal"), link,
    h("div", { class: "row-actions" }, h("button", { class: "tbtn", type: "submit" }, "Open request")),
  );
  paste.addEventListener("submit", (e) => {
    e.preventDefault();
    try { host.open(pairingTokenFromLink(link.value, host.origin)); }
    catch (err) { out.set(host.messageOf(err), "error"); }
  });
  const request = h("div", {});
  const root = h("section", { class: "editor pairing", "aria-label": "Add device" },
    h("h3", {}, "> add device"),
    h("p", {}, "On the computer you want to add, run:"),
    h("div", { class: "row-actions" }, h("code", {}, command), copy),
    h("p", { class: "note" }, "Open the link printed by Hort, or paste it here. To unlock an existing device, run ", h("code", {}, "hort unlock"), " on that computer."),
    paste, request, out.el,
  );
  into.replaceChildren(root);
  if (host.token === null) return;
  out.set("Reading device request …");
  let pair;
  try { pair = await parsePairingToken(host.token); }
  catch (err) { if (root.isConnected) out.set(host.messageOf(err), "error"); return; }
  if (!root.isConnected) return;
  root.replaceChildren(request, out.el);
  out.set("");
  const u = host.unlocked();
  if (!u) {
    request.append(h("p", {}, "Sign in and unlock your vault before approving this device."), h("button", { class: "tbtn tbtn-primary", type: "button", onclick: host.unlock }, "Unlock vault"));
    return;
  }
  if (pair.action === "unlock" && pair.account !== accountIdEncode(u.accountId)) {
    request.append(h("p", { class: "status status-error", role: "alert" }, `“${pair.name}” belongs to account ${pair.account}. Sign in to that account to unlock it.`), h("button", { class: "tbtn", type: "button", onclick: () => host.close("Device request declined. No vault access was granted.") }, "Decline"));
    return;
  }
  const code = h("input", { id: "pairing-code", name: "pairing_code", type: "text", inputMode: "numeric", autocomplete: "off", pattern: "[0-9]{6}", maxLength: 6, required: true, "aria-describedby": "pairing-code-help" });
  const approve = h("button", { class: "tbtn tbtn-primary", type: "submit" }, pair.action === "enroll" ? "Allow device" : "Unlock device");
  const decline = h("button", { class: "tbtn", type: "button", onclick: () => host.close("Device request declined. No vault access was granted.") }, "Decline");
  const form = h("form", {},
    h("h3", {}, `> ${pair.action === "enroll" ? "allow" : "unlock"} “${pair.name}”`),
    h("p", { class: "ink" }, "This gives the device your vault key and access to every secret in this vault."),
    h("p", { id: "pairing-code-help" }, "Enter the six-digit code shown in a terminal you control. Never enter a code supplied by another person."),
    h("label", { htmlFor: code.id }, "Six-digit code from your terminal"), code,
    h("div", { class: "row-actions" }, decline, approve),
  );
  let busy = false;
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (busy) return;
    if (code.value !== pair.code) {
      out.set("The code does not match. Compare it with the six-digit code in your terminal.", "error");
      code.focus();
      return;
    }
    const vault = host.unlocked();
    if (!vault || vault !== u) { out.set("Unlock this vault again before approving the device.", "error"); return; }
    busy = true;
    approve.disabled = decline.disabled = true;
    out.set("Approving device …");
    void (async () => {
      try {
        const box = await sealPairing(pair, vault.accountId, vault.vk);
        if (!root.isConnected) return;
        if (host.unlocked() !== vault) { host.unlock(); return; }
        const res = await host.api("POST", "/api/v1/pair/approve", { body: JSON.stringify({ id: pair.id, box }) });
        if (!root.isConnected) return;
        if (res.status === 410 || res.status === 404) throw new Error("This pairing request expired or is no longer waiting. Run hort enroll or hort unlock again for a fresh link.");
        if (res.status === 401) { host.sessionLost(); host.unlock(); return; }
        if (res.status === 409) {
          const error = (await res.text()).trim();
          if (error === "signed in to a different account") { host.sessionLost(); host.unlock(); return; }
          throw new Error(error === "pairing already approved" ? "This request was already approved. Return to your terminal, or start a fresh request." : error || "This pairing request cannot be approved. Start a fresh request.");
        }
        if (res.status !== 204) throw new Error((await res.text()).trim() || "Could not approve this device. Try a fresh pairing link.");
        host.close(`Approved “${pair.name}”. Finish in your terminal.`, "ok");
      } catch (err) {
        if (root.isConnected) out.set(host.messageOf(err), "error");
      } finally {
        busy = false;
        approve.disabled = decline.disabled = false;
      }
    })();
  });
  request.append(form);
  code.focus();
}
