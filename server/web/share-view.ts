// Hort web app: /s/<id>, the page for a secret shared by link. It opens
// without an account: the recipient types their name, which with the link key
// from the URL fragment opens the share (share-core.ts). The link key never
// leaves this page: no request, log, storage or query string carries it.
// Values stay masked until Show; no innerHTML (Trusted Types). A request
// shows the values as masked inputs the recipient can change and send once.
import { b64Decode, b64Encode, b64urlDecode } from "../src/wire";
import { notALogin } from "./not-a-login";
import { deriveShareKeys, formatShareLink, normalizeShareName, openShare, sealShareAnswer, SHARE_LINK_KEY_BYTES, type SharedAnswer, type SharedSecret, type ShareKeys } from "./share-core";
import { confirmDialog, createStatus, setFieldInvalid, wrapGrowableTextarea, type ConfirmOptions } from "./ui";
import { current, entryOf, lookupKey } from "./vault-core";
import { CLIPBOARD_S, copy, pull, REVEAL_S, SignInRequired, write, type Change, type Unlocked } from "./vault-view";

type Child = Node | string | null | false | undefined;

// What the page needs from the app shell.
export type Host = {
  h: <K extends keyof HTMLElementTagNameMap>(tag: K, props?: Record<string, unknown>, ...children: Child[]) => HTMLElementTagNameMap[K];
  messageOf: (err: unknown) => string;
  api: (method: string, path: string, o?: { body?: string }) => Promise<Response>;
  ok: <T>(res: Response) => Promise<T>;
  // The unlocked vault when there is a passkey session as well, else null.
  unlocked: () => Unlocked | null;
  // The server no longer accepts the session.
  sessionLost: () => void;
  confirm?: (opts: ConfirmOptions) => Promise<boolean>;
};

export const SHARE_PATH = /^\/s\/([0-9a-f]{32})$/;
export const GONE = "This link no longer opens. Ask the sender for a new one.";
const DELETED = "Deleted. The link no longer opens, and the sender sees it was picked up.";
const DECLINED = "Deleted. The link no longer opens, and the sender sees you declined.";
const SENT = "Sent. The sender checks the values before using them. The link no longer opens.";

// A recipient call: no session, the access token alone.
export type Send = (method: "POST" | "DELETE", path: string, token: Uint8Array, body?: string) => Promise<Response>;
export const send: Send = (method, path, token, body) =>
  fetch(path, { method, headers: { "Hort-Share-Token": b64Encode(token) }, credentials: "omit", ...(body === undefined ? {} : { body }) });

export type Opened = { kind: "secret"; secret: SharedSecret; keys: ShareKeys } | { kind: "wrong"; triesLeft: number } | { kind: "gone" };

const failed = async (res: Response) => new Error((await res.text()).trim() || `request failed (${res.status})`);

// Opens share shareId for the name the recipient typed.
export async function openShared(call: Send, shareId: string, linkKey: Uint8Array, name: string): Promise<Opened> {
  const keys = await deriveShareKeys(name, linkKey, shareId);
  const res = await call("POST", `/api/v1/shares/${shareId}/open`, keys.token);
  if (res.status === 404) return { kind: "gone" };
  if (res.status === 403) return { kind: "wrong", triesLeft: ((await res.json()) as { tries_left: number }).tries_left };
  if (!res.ok) throw await failed(res);
  const { ct } = (await res.json()) as { ct: string };
  return { kind: "secret", secret: await openShare(keys, shareId, b64Decode(ct) ?? new Uint8Array()), keys };
}

// Sends the answer to request shareId once. False when it no longer opened.
export async function answerShared(call: Send, shareId: string, keys: ShareKeys, answer: SharedAnswer): Promise<boolean> {
  const ct = await sealShareAnswer(keys, shareId, answer);
  const res = await call("POST", `/api/v1/shares/${shareId}/answer`, keys.token, JSON.stringify({ ct: b64Encode(ct) }));
  if (res.status === 404) return false;
  if (!res.ok) throw await failed(res);
  return true;
}

// Deletes the share for everyone. False when it no longer opened anyway.
export async function deleteShared(call: Send, shareId: string, token: Uint8Array): Promise<boolean> {
  const res = await call("DELETE", `/api/v1/shares/${shareId}`, token);
  if (res.status === 404) return false;
  if (!res.ok) throw await failed(res);
  return true;
}

// Saves the shared fields as default values (any env and context) plus the
// description under `name`. Empty field names from older Hort links normalize
// to "default". An existing secret of that name, in any letter case, is
// refused; nothing is overwritten or merged.
export async function saveShared(host: Pick<Host, "api" | "ok">, u: Unlocked, name: string, s: SharedSecret): Promise<void> {
  const v = await pull(host, u);
  const existing = entryOf(v.entries, name);
  if (current(existing.revisions).visible) throw new Error(`Your vault has a secret named ${existing.name} already. Pick another name.`);
  const changes: Change[] = s.fields.map((f) => ({ op: "set", field: f.field || "default", key: lookupKey("", ""), value: f.value }));
  if (s.description !== "") changes.push({ op: "describe", field: "", key: "", value: s.description });
  await write(host, u, name, changes);
}

const fieldCount = (n: number) => `${n} ${n === 1 ? "field" : "fields"}`;

export function shareView(main: HTMLElement, host: Host, path: string): void {
  const { h, messageOf } = host;
  const id = SHARE_PATH.exec(path)![1];
  const linkKey = b64urlDecode(location.hash.slice(1));
  const body = h("div");
  const out = createStatus(h);
  const say = (text: string, kind?: "error" | "ok") => out.set(text, kind);
  const root = h(
    "div",
    { class: "console-view" },
    h("div", { class: "prompt static" }, h("span", { class: "ps1" }, "> ", h("span", { class: "cmd" }, "hort take"))),
    body,
    h("div", { class: "foot" }, out.el),
  );
  main.append(root);

  const end = (title: string, text: string) => body.replaceChildren(h("section", { class: "block lead" }, h("h1", { class: "view-title", tabIndex: -1 }, title), h("p", { class: "ink" }, text)));
  if (!linkKey || linkKey.length !== SHARE_LINK_KEY_BYTES) return end("> link closed", GONE);

  const input = h("input", {
    id: "f-share-name",
    name: "recipient_name",
    autocomplete: "off",
    autocorrect: "off",
    spellcheck: false,
    autocapitalize: "none",
    enterkeyhint: "done",
    required: true,
    "aria-describedby": "f-share-name-hint",
    ...notALogin,
  });
  input.addEventListener("input", () => setFieldInvalid(input, false));
  const openButton = h("button", { class: "tbtn tbtn-primary tbtn-big", type: "submit" }, h("kbd", {}, "⏎"), "open");
  const form = h(
    "form",
    { novalidate: true, ...notALogin },
    h("div", { class: "f" }, h("label", { htmlFor: input.id }, "Your name"), input, h("p", { id: "f-share-name-hint", class: "hint" }, "Five wrong names permanently destroy the link.")),
    h("div", { class: "row-actions" }, openButton),
  );
  const gateTrust = h(
    "div",
    { class: "trust-box" },
    h("p", {}, h("strong", {}, "🔒 Why this is safe")),
    h(
      "ul",
      {},
      h("li", {}, "Encrypted in your browser before leaving your device."),
      h("li", {}, "Key lives only in the ", h("code", {}, "#fragment"), " + your name so the server sees ciphertext only."),
      h("li", {}, "One-time link closes after use or expiry."),
    ),
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (normalizeShareName(input.value) === "") {
      setFieldInvalid(input, true);
      input.focus();
      return say("Type your name.", "error");
    }
    openButton.disabled = true;
    say("Opening …");
    try {
      const opened = await openShared(send, id, linkKey, input.value);
      if (!root.isConnected) return;
      if (opened.kind === "gone") {
        say("");
        return end("> link closed", GONE);
      }
      if (opened.kind === "wrong") {
        setFieldInvalid(input, true);
        say(`That's not who this is for. ${opened.triesLeft} ${opened.triesLeft === 1 ? "try" : "tries"} left.`, "error");
        return input.select();
      }
      say("");
      if (opened.secret.kind === "request") requestView(opened.secret, opened.keys);
      else secretView(opened.secret, opened.keys.token);
    } catch (err) {
      say(messageOf(err), "error");
    } finally {
      openButton.disabled = false;
    }
  });
  body.append(
    h(
      "section",
      { class: "block lead" },
      h("h1", { class: "view-title", tabIndex: -1 }, "> encrypted credential link"),
      h("p", { class: "ink" }, "Someone sent you a one-time Hort link — either to share credentials with you or to ask you for them. Enter the name the sender told you to unlock it."),
      form,
      gateTrust,
    ),
  );
  input.focus();

  function copyButton(label: string, value: () => string, what: string, ariaLabel?: string): HTMLButtonElement {
    const b = h("button", { class: "tbtn", type: "button", ...(ariaLabel ? { "aria-label": ariaLabel } : {}) }, label);
    b.addEventListener("click", async () => {
      try {
        await copy(value(), (done) => root.isConnected && say(done ? "Clipboard cleared." : "This browser kept it on the clipboard; Hort clears it on your next click or key press here.", done ? "ok" : "error"));
        say(`Copied ${what}. The clipboard clears in ${CLIPBOARD_S} s.`, "ok");
      } catch (err) {
        say(messageOf(err), "error");
      }
    });
    return b;
  }

  // Deletes the link for everyone after a confirm; `done` ends the page.
  function removeButton(label: string, token: Uint8Array, done: (deleted: boolean) => void, cls = "tbtn danger"): HTMLButtonElement {
    const remove = h("button", { class: cls, type: "button" }, label);
    remove.addEventListener("click", async () => {
      const okDelete = await (host.confirm
        ? host.confirm({ title: "Delete link for everyone?", body: "The link will stop opening for anyone who holds it.", cancelLabel: "Keep link", confirmLabel: "Delete link", danger: true })
        : confirmDialog(h, { title: "Delete link for everyone?", body: "The link will stop opening for anyone who holds it.", cancelLabel: "Keep link", confirmLabel: "Delete link", danger: true }));
      if (!okDelete) return;
      remove.disabled = true;
      try {
        done(await deleteShared(send, id, token));
        say("");
      } catch (err) {
        say(messageOf(err), "error");
        remove.disabled = false;
      }
    });
    return remove;
  }

  // A request: masked inputs with explicit show/hide toggle, sent back once.
  function requestView(s: SharedSecret, keys: ShareKeys): void {
    const fieldInputs = s.fields.map((f, i) => {
      const labelText = f.field || "default";
      const prefilled = f.value !== "";
      const multiline = f.value.includes("\n");
      const idAttr = `f-answer-${i}`;
      const showBtn = h("button", { class: "tbtn", type: "button", "aria-pressed": "false", "aria-label": `show ${labelText}` }, "show");
      let shown = false;

      let getValue: () => string;
      let clearValue: () => void;
      let wrapChildren: Child[];

      if (multiline) {
        const mask = h("span", { class: "muted" }, "•••••••• (multi-line)");
        const area = h("textarea", { id: idAttr, name: `answer_${i}`, rows: Math.min(10, Math.max(3, f.value.split("\n").length)), value: f.value, placeholder: "empty", autocomplete: "off", hidden: true, ...notALogin });
        area.spellcheck = false;
        const areaWrap = wrapGrowableTextarea(h, area);
        if (areaWrap !== area) areaWrap.hidden = true;
        showBtn.addEventListener("click", () => {
          shown = !shown;
          mask.hidden = shown;
          area.hidden = !shown;
          if (areaWrap !== area) areaWrap.hidden = !shown;
          showBtn.textContent = shown ? "hide" : "show";
          showBtn.setAttribute("aria-pressed", String(shown));
          showBtn.setAttribute("aria-label", `${shown ? "hide" : "show"} ${labelText}`);
          if (shown) area.focus();
        });
        getValue = () => area.value;
        clearValue = () => {
          area.value = "";
        };
        wrapChildren = [mask, areaWrap, showBtn];
      } else {
        const fieldInput = h("input", { id: idAttr, name: `answer_${i}`, type: "password", value: f.value, placeholder: "empty", autocomplete: "off", autocorrect: "off", spellcheck: false, autocapitalize: "none", ...notALogin });
        showBtn.addEventListener("click", () => {
          shown = !shown;
          fieldInput.type = shown ? "text" : "password";
          showBtn.textContent = shown ? "hide" : "show";
          showBtn.setAttribute("aria-pressed", String(shown));
          showBtn.setAttribute("aria-label", `${shown ? "hide" : "show"} ${labelText}`);
        });
        getValue = () => fieldInput.value;
        clearValue = () => {
          fieldInput.value = "";
        };
        wrapChildren = [fieldInput, showBtn];
      }

      const card = h(
        "div",
        { class: "field-card" },
        h(
          "div",
          { class: "fc-head" },
          h("label", { htmlFor: idAttr }, labelText),
          h("span", { class: `fc-badge ${prefilled ? "prefilled" : "missing"}` }, prefilled ? "pre-filled — please check" : "missing — please enter"),
        ),
        h("div", { class: "fc-input-wrap" }, ...wrapChildren),
      );

      return { card, getValue, clearValue };
    });

    const finish = (title: string, text: string) => {
      for (const fi of fieldInputs) fi.clearValue();
      keys.token.fill(0);
      s.fields = [];
      end(title, text);
    };

    const facts = h("dl", { class: "facts" }, h("dt", {}, "Secret"), h("dd", {}, h("code", {}, s.name)));
    if (s.description !== "") facts.append(h("dt", {}, "Purpose"), h("dd", {}, s.description));

    const guide = h(
      "div",
      { class: "guide-box" },
      h("p", {}, h("strong", {}, "What to do: "), "enter missing values or check pre-filled ones, then click Send encrypted. The link closes immediately; the sender reviews your entry before saving it."),
    );

    const sendButton = h("button", { class: "tbtn tbtn-primary tbtn-big", type: "submit" }, h("kbd", {}, "⏎"), "Send encrypted");
    const remove = removeButton("Decline & delete link", keys.token, (deleted) => (deleted ? finish("> deleted", DECLINED) : finish("> link closed", GONE)));
    const form = h(
      "form",
      notALogin,
      ...fieldInputs.map((fi) => fi.card),
      h("div", { class: "row-actions" }, sendButton, remove),
    );
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      sendButton.disabled = remove.disabled = true;
      say("Sending …");
      try {
        const answer = { name: s.name, description: s.description, fields: s.fields.map((f, i) => ({ field: f.field, value: fieldInputs[i].getValue() })) };
        if (await answerShared(send, id, keys, answer)) finish("> sent", SENT);
        else finish("> link closed", GONE);
        say("");
      } catch (err) {
        say(messageOf(err), "error");
        sendButton.disabled = remove.disabled = false;
      }
    });

    const trust = h(
      "div",
      { class: "trust-box" },
      h("p", {}, "🔒 Values are encrypted in your browser before leaving your device. The server never sees plaintext."),
      h(
        "details",
        { class: "trust-details" },
        h("summary", {}, "Technical details"),
        h("p", {}, "AES-256-GCM + Argon2id + URL ", h("code", {}, "#fragment"), " key. Your name and the URL fragment derive the encryption key locally; only ciphertext is sent."),
      ),
    );

    body.replaceChildren(
      h("section", { class: "block lead" }, h("h1", { class: "view-title", tabIndex: -1 }, "> credentials requested from you"), facts, guide, form, trust),
    );
  }

  function secretView(s: SharedSecret, token: Uint8Array): void {
    const timers: number[] = [];
    const finish = (title: string, text: string) => {
      for (const t of timers) window.clearTimeout(t);
      token.fill(0);
      s.fields = [];
      end(title, text);
    };
    const facts = h("dl", { class: "facts" }, h("dt", {}, "Secret"), h("dd", {}, h("code", {}, s.name)));
    if (s.description !== "") facts.append(h("dt", {}, "Description"), h("dd", {}, s.description));

    const guide = h(
      "div",
      { class: "guide-box" },
      h("p", {}, h("strong", {}, "What to do: "), "Copy these values into your password manager or app, then delete the link below so nobody else can open it."),
    );

    const cards = s.fields.map((f) => {
      const label = f.field || "default";
      const value = h("span", { class: "muted" }, "••••••••");
      let timer: number | undefined;
      const hide = () => {
        window.clearTimeout(timer);
        value.className = "muted";
        value.textContent = "••••••••";
        show.textContent = "show";
        show.setAttribute("aria-pressed", "false");
        show.setAttribute("aria-label", `show ${label}`);
      };
      const show = h("button", { class: "tbtn", type: "button", "aria-pressed": "false", "aria-label": `show ${label}` }, "show");
      show.addEventListener("click", () => {
        if (show.textContent === "hide") return hide();
        value.className = "c-val";
        value.textContent = f.value === "" ? "(empty)" : f.value;
        show.textContent = "hide";
        show.setAttribute("aria-pressed", "true");
        show.setAttribute("aria-label", `hide ${label}`);
        timer = window.setTimeout(hide, REVEAL_S * 1000);
        timers.push(timer);
      });
      return h(
        "div",
        { class: "field-card" },
        h("div", { class: "fc-head" }, h("span", { class: "fc-name" }, label)),
        h("div", { class: "fc-input-wrap" }, value, show, copyButton("copy", () => f.value, label, `copy ${label}`)),
      );
    });

    const remove = removeButton("I have them — delete link", token, (deleted) => (deleted ? finish("> deleted", DELETED) : finish("> link closed", GONE)), "tbtn tbtn-primary tbtn-big");

    const command = `hort take '${formatShareLink(location.origin, id, linkKey!)}'`;
    const cliDetails = h(
      "details",
      { class: "cli-details" },
      h("summary", {}, "Using Hort CLI?"),
      h("p", {}, "Take it directly into your vault with the Hort CLI:"),
      h("div", { class: "prompt static" }, h("span", { class: "ps1" }, "$ ", h("span", { class: "cmd" }, command))),
      h("div", { class: "row-actions" }, copyButton("copy command", () => command, "the command")),
      h("p", { class: "hint" }, "No Hort yet? ", h("code", {}, "npm install -g @s16e/hort && hort init"), " installs it."),
    );

    const trust = h(
      "div",
      { class: "trust-box" },
      h("p", {}, "🔒 Decrypted locally in your browser from the URL ", h("code", {}, "#fragment"), " and your name. Deleting the link permanently removes it from the server."),
    );

    const u = host.unlocked();
    let save: HTMLElement | null = null;
    if (u) {
      const name = h("input", {
        id: "f-save-name",
        name: "save_name",
        autocomplete: "off",
        autocorrect: "off",
        spellcheck: false,
        autocapitalize: "none",
        enterkeyhint: "done",
        required: true,
        "aria-describedby": "f-save-name-hint",
        value: s.name,
        ...notALogin,
      });
      name.addEventListener("input", () => setFieldInvalid(name, false));
      const saveButton = h("button", { class: "tbtn", type: "submit" }, "Save to my vault");
      save = h(
        "form",
        { novalidate: true, ...notALogin },
        h("div", { class: "f" }, h("label", { htmlFor: name.id }, "Save as"), name, h("p", { id: "f-save-name-hint", class: "hint" }, "A secret of that name in your vault is never overwritten.")),
        h("div", { class: "row-actions" }, saveButton),
      );
      const form = save;
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const as = name.value.trim();
        if (!as) {
          setFieldInvalid(name, true);
          name.focus();
          say("Secret name is required.", "error");
          return;
        }
        saveButton.disabled = true;
        say("Saving …");
        try {
          await saveShared(host, u, as, s);
        } catch (err) {
          if (err instanceof SignInRequired) {
            host.sessionLost();
            form.remove();
          }
          setFieldInvalid(name, true);
          say(messageOf(err), "error");
          saveButton.disabled = false;
          return;
        }
        const saved = `Saved ${as} to your vault (${fieldCount(s.fields.length)}).`;
        try {
          if (await deleteShared(send, id, token)) finish("> saved", `${saved} The link no longer opens, and the sender sees it was picked up.`);
          else finish("> saved", `${saved} The link no longer opens.`);
          say("");
        } catch (err) {
          form.remove();
          say(`${saved} The link was not deleted (${messageOf(err)}); delete it above, or it stays open until it expires.`, "error");
        }
      });
    }

    body.replaceChildren(
      h(
        "section",
        { class: "block lead" },
        h("h1", { class: "view-title", tabIndex: -1 }, "> credentials shared with you"),
        facts,
        guide,
        ...cards,
        h("div", { class: "row-actions" }, remove),
        cliDetails,
        trust,
      ),
    );
    if (save) body.append(h("section", { class: "block" }, h("h2", {}, "> save to my vault"), save));
  }
}
