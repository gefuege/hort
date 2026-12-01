// /vault (contract §8.1, §8.2): the vault view of the console, for the unlocked vault in this tab. The first
// visit pulls every revision from cursor 0, later visits in the same tab pull
// deltas. Revisions are decrypted and reduced in memory only. Every write goes
// through validateWrite and the Append rule against the in-memory entry, then
// POST /revisions. Values reach the DOM only once a field's "show" is clicked or
// edited; inherited fields stay masked until shown.
import { b64Decode, b64Encode, b64urlDecode, b64urlEncode } from "../src/wire";
import { formatTime } from "./format-time";
import { notALogin } from "./not-a-login";
import { confirmDialog, createStatus, isImeComposing, setFieldInvalid, wrapGrowableTextarea, yieldToMain, type ConfirmOptions } from "./ui";
import { accountIdEncode, appendStamp, current, entries, entryOf, foldKey, lookupKey, newId, nowNs, openRevision, resolve, sealRevision, spelling, validateWrite, type AccountKeys, type Current, type Op, type Revision } from "./vault-core";
import {
  deriveShareKeys,
  formatShareLink,
  normalizeShareName,
  openShareAnswer,
  openShareMeta,
  sealShare,
  sealShareMeta,
  SHARE_LINK_KEY_BYTES,
  type SharedAnswer,
  type SharedField,
  type SharedSecret,
  type ShareKind,
} from "./share-core";

type Child = Node | string | null | false | undefined;
export type Unlocked = { accountId: Uint8Array; keys: AccountKeys };
type Api = Pick<Host, "api" | "ok">;

const FIELD_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const CONTROL_OR_SPACE = /[\s\p{Cc}]/u;

// What the page needs from the app shell, which owns the unlocked vault.
export type Host = {
  h: <K extends keyof HTMLElementTagNameMap>(tag: K, props?: Record<string, unknown>, ...children: Child[]) => HTMLElementTagNameMap[K];
  messageOf: (err: unknown) => string;
  // Session calls carry Hort-Account of the unlocked vault; the server answers
  // 409 when the session belongs to another account.
  api: (method: string, path: string, o?: { body?: string }) => Promise<Response>;
  ok: <T>(res: Response) => Promise<T>;
  unlocked: () => Unlocked | null;
  // Renders passkey sign-in (and unlock) into `into`; the vault opens once it is unlocked.
  login: (into: HTMLElement) => void;
  // A line for the status bar once the vault is loaded, such as the outcome of a request.
  notice?: { text: string; kind?: "ok" | "error" };
  confirm?: (opts: ConfirmOptions) => Promise<boolean>;
};

type Vault = { account: string; cursor: number; entries: Map<string, Revision[]>; ids: Set<string>; skipped: number };
let vault: Vault | null = null;

export function forgetVault(): void {
  vault = null;
}

// The server refused the session: missing or expired (401), or signed in to
// another account than the vault unlocked in this tab (409).
export class SignInRequired extends Error {}

function sessionRefused(res: Response): SignInRequired | null {
  if (res.status === 401) return new SignInRequired("Your session ended. Your passkey signs you in and unlocks your vault.");
  if (res.status === 409) {
    return new SignInRequired("You are signed in to a different account than the vault unlocked in this tab. Sign in with a passkey of this account, or use its Emergency Kit.");
  }
  return null;
}

type Page = { revisions: { seq: number; id: string; ct: string }[]; cursor: number; more: boolean };

function remember(v: Vault, name: string, r: Revision): void {
  if (v.ids.has(r.id)) return;
  v.ids.add(r.id);
  const list = v.entries.get(name);
  if (list) list.push(r);
  else v.entries.set(name, [r]);
}

// Pulls everything after the cursor and merges by revision ID. A revision
// that does not decrypt or decode is skipped and counted (§3.4).
export async function pull(host: Api, u: Unlocked): Promise<Vault> {
  const account = accountIdEncode(u.accountId);
  if (vault?.account !== account) vault = { account, cursor: 0, entries: new Map(), ids: new Set(), skipped: 0 };
  const v = vault;
  for (;;) {
    const res = await host.api("GET", `/api/v1/revisions?after=${v.cursor}`);
    const refused = sessionRefused(res);
    if (refused) throw refused;
    const page = await host.ok<Page>(res);
    for (let i = 0; i < page.revisions.length; i++) {
      const { id, ct } = page.revisions[i];
      if (i > 0 && i % 50 === 0) await yieldToMain();
      if (v.ids.has(id)) continue;
      try {
        const { name, revision } = await openRevision(u.keys, id, b64Decode(ct) ?? new Uint8Array());
        remember(v, name, revision);
      } catch {
        // The error may quote decrypted bytes, so only the ID is logged.
        v.skipped++;
        console.warn(`skipped revision ${id}: it does not decrypt or decode`);
      }
    }
    v.cursor = page.cursor;
    if (!page.more) return v;
  }
}

export type Change = { op: Op; field: string; key: string; value: string };

// Pulls deltas first, so the Append rule sees writes from other devices,
// then stamps, validates, seals and pushes the changes as one batch. Changes
// land on the entry `name` folds to, in the spelling it already holds; the
// result names that entry and the revisions as written.
export async function write(host: Api, u: Unlocked, typed: string, changes: Change[]): Promise<{ name: string; written: Revision[] }> {
  const v = await pull(host, u);
  const { name, revisions: entry } = entryOf(v.entries, typed);
  const known = [...entry];
  const built: Revision[] = [];
  for (const c of changes) {
    const r: Revision = { id: newId(), recordedAt: appendStamp(known, nowNs()), ...c, ...spelling(known, c.field, c.key) };
    const problem = validateWrite(name, r);
    if (problem) throw new Error(problem);
    known.push(r);
    built.push(r);
  }
  const revisions = await Promise.all(built.map(async (r) => ({ id: r.id, ct: b64Encode(await sealRevision(u.keys, name, r)) })));
  const res = await host.api("POST", "/api/v1/revisions", { body: JSON.stringify({ revisions }) });
  const refused = sessionRefused(res);
  if (refused) throw refused;
  const result = await host.ok<{ accepted: string[]; duplicate: string[] }>(res);
  const stored = new Set([...result.accepted, ...result.duplicate]);
  for (const r of built) if (stored.has(r.id)) remember(v, name, r);
  return { name, written: built };
}

// ---------------------------------------------------------------------------
// Shares: a snapshot of one secret for one recipient, opened by link (share-core.ts).
// A request is a share the recipient answers once; the owner reviews the answer.

export type Expiry = 3600 | 86400 | 604800;
const EXPIRY_LABEL: Record<Expiry, string> = { 3600: "1 hour", 86400: "1 day", 604800: "7 days" };

// What a share of the secret carries for the row's env and context: each field
// with the value it resolves to there (hort get NAME FIELD --env E --context C).
export function shareFields(revisions: Revision[], env: string, context: string): SharedField[] {
  const fields = [...new Set([...current(revisions).values.values()].map((x) => x.field))].sort(order);
  const out: SharedField[] = [];
  for (const field of fields) {
    const value = resolve(revisions, field, env, context);
    if (value !== null) out.push({ field, value });
  }
  return out;
}

// Seals the snapshot of the row env/context for `recipient`, stores it with
// POST /shares and returns the link. The link key exists only in this call and
// in the returned link, and for a request in the meta sealed under RK.
export async function createShare(
  host: Api,
  u: Unlocked,
  origin: string,
  secret: SharedSecret,
  recipient: string,
  expiresIn: Expiry,
  row: { env: string; context: string } = { env: "", context: "" },
): Promise<string> {
  const id = newId();
  const linkKey = crypto.getRandomValues(new Uint8Array(SHARE_LINK_KEY_BYTES));
  try {
    const keys = await deriveShareKeys(recipient, linkKey, id);
    const ct = await sealShare(keys, id, secret);
    const metaCt = await sealShareMeta(u.keys, id, {
      name: secret.name,
      recipient: recipient.trim(),
      fields: secret.fields.map((f) => f.field),
      kind: secret.kind,
      env: row.env,
      context: row.context,
      linkKey: secret.kind === "request" ? b64urlEncode(linkKey) : "",
    });
    const body = { id, expires_in: expiresIn, ct: b64Encode(ct), meta_ct: b64Encode(metaCt), token_hash: b64Encode(keys.tokenHash), kind: secret.kind };
    const res = await host.api("POST", "/api/v1/shares", { body: JSON.stringify(body) });
    const refused = sessionRefused(res);
    if (refused) throw refused;
    await host.ok(res);
    return formatShareLink(origin, id, linkKey);
  } finally {
    linkKey.fill(0);
  }
}

export type OwnShare = { id: string; state: string; name: string; recipient: string; expiresAt: number; kind: ShareKind; env: string; context: string; linkKey: string };

// The account's shares by folded secret name (foldKey), from GET /shares. A share whose
// metadata does not open with this vault key is left out.
export async function ownShares(host: Api, u: Unlocked): Promise<Map<string, OwnShare[]>> {
  const res = await host.api("GET", "/api/v1/shares");
  const refused = sessionRefused(res);
  if (refused) throw refused;
  const { shares } = await host.ok<{ shares: { id: string; state: string; meta_ct: string; expires_at: number }[] }>(res);
  const out = new Map<string, OwnShare[]>();
  for (const s of shares) {
    try {
      const m = await openShareMeta(u.keys, s.id, b64Decode(s.meta_ct) ?? new Uint8Array());
      const own = { id: s.id, state: s.state, name: m.name, recipient: m.recipient, expiresAt: s.expires_at, kind: m.kind, env: m.env, context: m.context, linkKey: m.linkKey };
      out.set(foldKey(m.name), [...(out.get(foldKey(m.name)) ?? []), own]);
    } catch {
      console.warn(`skipped share ${s.id}: its metadata does not open`);
    }
  }
  return out;
}

export async function revokeShare(host: Api, id: string): Promise<void> {
  const res = await host.api("POST", `/api/v1/shares/${id}/revoke`);
  const refused = sessionRefused(res);
  if (refused) throw refused;
  await host.ok(res);
}

// The answer of an answered request, opened with the keys the owner derives
// again from the recipient's name and the link key in the meta.
export async function shareAnswer(host: Api, s: Pick<OwnShare, "id" | "recipient" | "linkKey">): Promise<SharedAnswer> {
  const res = await host.api("GET", `/api/v1/shares/${s.id}/answer`);
  const refused = sessionRefused(res);
  if (refused) throw refused;
  const { ct } = await host.ok<{ ct: string }>(res);
  const linkKey = b64urlDecode(s.linkKey) ?? new Uint8Array();
  try {
    return await openShareAnswer(await deriveShareKeys(s.recipient, linkKey, s.id), s.id, b64Decode(ct) ?? new Uint8Array());
  } finally {
    linkKey.fill(0);
  }
}

// Writes the values the owner took from an answer to the request's env and
// context (and the description, when taken) in one write, then ends the
// request, which deletes the answer on the server.
export async function takeAnswer(host: Api, u: Unlocked, s: Pick<OwnShare, "id" | "name" | "env" | "context">, fields: SharedField[], description: string | null): Promise<void> {
  const changes: Change[] = fields.map((f) => ({ op: "set", field: f.field, key: lookupKey(s.env, s.context), value: f.value }));
  if (description !== null) changes.push({ op: "describe", field: "", key: "", value: description });
  if (changes.length) await write(host, u, s.name, changes);
  await revokeShare(host, s.id);
}

const ENDED: Record<string, string> = { taken: "picked up", revoked: "revoked", destroyed: "destroyed", answered: "answered", closed: "closed" };

// The row's line for a share: the time left while open, else how it ended.
// Null from the expiry on, when the server keeps nothing of it.
export function shareTag(s: Pick<OwnShare, "state" | "recipient" | "expiresAt" | "kind">, nowS: number): string | null {
  const left = s.expiresAt - nowS;
  if (left <= 0) return null;
  const open = left >= 86400 ? `${Math.floor(left / 86400)}d` : left >= 3600 ? `${Math.floor(left / 3600)}h` : `${Math.max(1, Math.floor(left / 60))}m`;
  const request = s.kind === "request";
  const ended = request && s.state === "taken" ? "declined" : (ENDED[s.state] ?? s.state);
  return `${request ? "requested" : "shared"} → ${s.recipient} · ${s.state === "open" ? open : ended}`;
}

// ---------------------------------------------------------------------------
// Clipboard: cleared 30 s after a copy. Browsers may refuse a write without a
// recent user action in the tab, so a clear that fails is retried on the next
// pointer or key press here. `cleared` hears whether each attempt worked.

export const CLIPBOARD_S = 30;
export const REVEAL_S = 30;

// Whole seconds until a deadline, so sleep or timer throttling cannot stretch it.
export const secondsLeft = (deadline: number, now = Date.now()): number => Math.max(0, Math.ceil((deadline - now) / 1000));
let clearTimer: number | undefined;
let onCleared: ((done: boolean) => void) | undefined;
const RETRY_EVENTS = ["pointerdown", "keydown"] as const;

function clearClipboard(): void {
  clearTimer = undefined;
  navigator.clipboard.writeText("").then(
    () => onCleared?.(true),
    () => {
      for (const t of RETRY_EVENTS) window.addEventListener(t, retryClear);
      onCleared?.(false);
    },
  );
}

function retryClear(): void {
  for (const t of RETRY_EVENTS) window.removeEventListener(t, retryClear);
  clearClipboard();
}

export async function copy(value: string, cleared: (done: boolean) => void): Promise<void> {
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    throw new Error("This browser did not allow copying to the clipboard. Show the value and copy it by hand.");
  }
  for (const t of RETRY_EVENTS) window.removeEventListener(t, retryClear);
  window.clearTimeout(clearTimer);
  onCleared = cleared;
  clearTimer = window.setTimeout(clearClipboard, CLIPBOARD_S * 1000);
}

// ---------------------------------------------------------------------------
// Rows: 1 row per visible secret, sorted by entry name. Legacy field "" is
// normalized to "default" in display. A secret matches when every filter term
// appears in its name, description, field names or scopes.

export type Row = {
  id: string;
  name: string;
  description: string;
  fields: string[];
  scopes: string[];
  values: number;
  prefix: number;
};

const part = (s: string) => (s === "*" ? "" : s);
export const splitKey = (key: string) => {
  const colon = key.indexOf(":");
  return colon < 0 ? { env: part(key), context: "" } : { env: part(key.slice(0, colon)), context: part(key.slice(colon + 1)) };
};
const order = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const fieldOrder = (a: string, b: string) => (foldKey(a) === "default" ? -1 : foldKey(b) === "default" ? 1 : order(a, b));
const scopeOrder = (a: string, b: string) => (a === "*:*" ? -1 : b === "*:*" ? 1 : order(a, b));

// The list without names that fold alike (foldKey), each in its first spelling.
const uniqueFold = (list: string[]) => {
  const seen = new Map<string, string>();
  for (const x of list) if (!seen.has(foldKey(x))) seen.set(foldKey(x), x);
  return [...seen.values()];
};

// The env/context cell: "prod · tenant-a"; a context alone keeps the empty env visible as " · tenant-a".
export const envContext = (r: { env: string; context: string }) => (r.context ? `${r.env} · ${r.context}` : r.env);

const scopeLabel = (key: string, baseText = "base") => {
  if (key === "*:*") return baseText;
  const { env, context } = splitKey(key);
  if (env && context) return `${env}/${context}`;
  return env || `*/${context}`;
};

const validScopePart = (p: string) => p === "" || (!p.includes("*") && !p.includes(":") && !CONTROL_OR_SPACE.test(p));

export function rows(stored: Map<string, Revision[]>, filter: string): { rows: Row[]; secrets: number; values: number } {
  const terms = filter.toLowerCase().split(/\s+/).filter(Boolean);
  const out: Row[] = [];
  let secrets = 0;
  let values = 0;
  const grouped = entries(stored);
  for (const name of [...grouped.keys()].sort(order)) {
    const cur = current(grouped.get(name)!);
    if (!cur.visible) continue;
    secrets++;
    const variants = [...cur.values.values()];
    values += variants.length;
    const fields = uniqueFold(variants.map((x) => x.field || "default")).sort(fieldOrder);
    const scopes = uniqueFold(variants.map((x) => x.key)).sort(scopeOrder);
    const scopeText = scopes.map((k) => scopeLabel(k)).join(" ");
    const hay = [name, cur.description, ...fields, scopeText].join(" ").toLowerCase();
    if (!terms.every((t) => hay.includes(t))) continue;
    out.push({ id: foldKey(name), name, description: cur.description, fields, scopes, values: variants.length, prefix: 0 });
  }
  let before = "";
  for (const r of out) {
    r.prefix = sharedPrefix(before, r.name);
    before = r.name;
  }
  return { rows: out, secrets, values };
}

// How many leading characters of `name` repeat the name above, cut back to the last ".", "-" or "_"; never the whole name.
export function sharedPrefix(above: string, name: string): number {
  let n = 0;
  while (n < above.length && n < name.length && above[n] === name[n]) n++;
  const cut = Math.max(...[...name.slice(0, n)].map((c, i) => (/[._-]/.test(c) ? i + 1 : 0)), 0);
  return cut < name.length ? cut : 0;
}

export const rowLabel = (r: Pick<Row, "name" | "fields" | "scopes">) => {
  const scopes = r.scopes.map((k) => scopeLabel(k));
  return [r.name, r.fields.join(", "), scopes.join(", ")].filter(Boolean).join(" · ");
};

// A name as text with a line-break opportunity after each ".", "-" and "_".
const breakable = (s: string): Array<string | HTMLElement> =>
  s.split(/(?<=[._-])/).flatMap((t, i) => (i ? [document.createElement("wbr"), t] : [t]));
function nameNodes(name: string, prefix: number): Array<string | HTMLElement> {
  if (!prefix) return breakable(name);
  const dim = document.createElement("span");
  dim.className = "dim";
  dim.append(...breakable(name.slice(0, prefix)));
  return [dim, ...breakable(name.slice(prefix))];
}

// ---------------------------------------------------------------------------
// Keyboard: what a key does where the focus is. "list" is the console outside
// any input; "button" is an action button in it, which handles Enter itself.

export type Command = "filter" | "down" | "up" | "show" | "copy" | "edit" | "share" | "delete" | "new" | "ask" | "refresh" | "close" | "yes" | "no" | "first";
export type Focus = "filter" | "editor" | "list" | "button";
const LIST_KEYS: Record<string, Command> = {
  "/": "filter",
  ArrowDown: "down",
  ArrowUp: "up",
  Enter: "show",
  c: "copy",
  e: "edit",
  s: "share",
  d: "delete",
  n: "new",
  a: "ask",
  r: "refresh",
};

export function command(key: string, focus: Focus, confirming: boolean): Command | null {
  if (key === "Escape") return "close";
  if (focus === "filter") return key === "ArrowDown" || key === "Enter" ? "first" : null;
  if (focus === "editor") return null;
  if (confirming) return key === "y" ? "yes" : key === "n" ? "no" : null;
  if (focus === "button" && key === "Enter") return null;
  return LIST_KEYS[key] ?? null;
}

export type SavedCell = { field: string; key: string; value: string; legacyEmptyField: boolean };
export const cellId = (f: string, k: string) => `${foldKey(f)}\0${foldKey(k)}`;

export function savedCellsFromCurrent(cur: Current): Map<string, SavedCell> {
  const nextSaved = new Map<string, SavedCell>();
  // Collect named fields first so explicit "default" wins over legacy "" if both exist.
  const entriesList = [...cur.values.values()].sort((a, b) => (a.field === "" ? 1 : b.field === "" ? -1 : 0));
  for (const x of entriesList) {
    const dispField = x.field === "" ? "default" : x.field;
    const id = cellId(dispField, x.key);
    if (!nextSaved.has(id)) {
      nextSaved.set(id, { field: dispField, key: x.key, value: x.value, legacyEmptyField: x.field === "" });
    }
  }
  return nextSaved;
}

export function resolveScopeField(
  saved: Map<string, SavedCell>,
  draft: Map<string, { field: string; key: string; value: string }>,
  deleted: Set<string>,
  field: string,
  key: string,
): { source: "base" | "ovr" | "inherited" | "unset"; value: string | null; from?: string } {
  const getExplicit = (k: string): string | null => {
    const id = cellId(field, k);
    if (deleted.has(id)) return null;
    const d = draft.get(id);
    if (d) return d.value;
    const s = saved.get(id);
    return s ? s.value : null;
  };
  const exp = getExplicit(key);
  if (key === "*:*") return exp !== null ? { source: "base", value: exp } : { source: "unset", value: null };
  if (exp !== null) return { source: "ovr", value: exp };
  const { env, context } = splitKey(key);
  if (env && context) {
    const envVal = getExplicit(lookupKey(env, ""));
    if (envVal !== null) return { source: "inherited", value: envVal, from: env };
  }
  const baseVal = getExplicit("*:*");
  if (baseVal !== null) return { source: "inherited", value: baseVal, from: "base" };
  return { source: "unset", value: null };
}

export function buildEditorChanges(params: {
  saved: Map<string, SavedCell>;
  draft: Map<string, { field: string; key: string; value: string }>;
  deleted: Set<string>;
  savedDesc: string;
  nextDesc: string;
}): { changes: Change[]; logicalCount: number } {
  const { saved, draft, deleted, savedDesc, nextDesc } = params;
  const changes: Change[] = [];
  let logicalCount = 0;

  for (const id of deleted) {
    const s = saved.get(id);
    if (!s) continue;
    changes.push({ op: "delete", field: s.legacyEmptyField ? "" : s.field, key: s.key, value: "" });
    logicalCount++;
  }

  for (const [id, d] of draft) {
    if (deleted.has(id)) continue;
    const s = saved.get(id);
    if (s && d.value === s.value) continue;
    changes.push({ op: "set", field: d.field, key: d.key, value: d.value });
    if (s?.legacyEmptyField) {
      changes.push({ op: "delete", field: "", key: s.key, value: "" });
    }
    logicalCount++;
  }

  const trimmed = nextDesc.trim();
  if (trimmed !== savedDesc) {
    changes.push({ op: "describe", field: "", key: "", value: trimmed });
    logicalCount++;
  }

  return { changes, logicalCount };
}

// ---------------------------------------------------------------------------
// View

// Editor input ids come from a counter, so each label points at its own input.
let inputs = 0;

type PanelState = {
  kind: "view" | "edit" | "share" | "review" | "pending";
  name: string | null;
  sync?: () => void;
  dirty?: () => boolean;
  cleanup?: () => void;
};

type ShareSource = {
  name: string;
  description: string;
  env: string;
  context: string;
  editableName?: boolean;
  canShare: boolean;
  revisions?: Revision[];
};

export async function vaultView(main: HTMLElement, host: Host): Promise<void> {
  const { h, messageOf } = host;
  const body = h("div", { class: "vault-host" });
  const signInPrompt = (text?: string) => {
    body.replaceChildren(text ? h("p", { class: "ink" }, text) : "");
    host.login(body);
  };
  main.append(body);

  const unlockedNow = host.unlocked();
  if (!unlockedNow) {
    signInPrompt();
    return;
  }
  const u: Unlocked = unlockedNow;
  // False once another view replaced this one or the tab locked or switched vaults.
  const live = () => body.isConnected && host.unlocked() === u;
  // Runs a pull or write; a refused session swaps the whole view for the sign-in prompt.
  const run = async <T>(task: () => Promise<T>): Promise<T | null> => {
    try {
      const result = await task();
      return live() ? result : null;
    } catch (err) {
      if (!live()) return null;
      if (err instanceof SignInRequired) {
        signInPrompt(err.message);
        return null;
      }
      throw err;
    }
  };

  const loading = h("p", { class: "status" }, "Loading your vault …");
  body.append(loading);
  const loaded = await run(() => pull(host, u));
  if (!loaded) return;
  const v = loaded;

  let shown: Row[] = [];
  let pendingOnly: string[] = [];
  let selected: string | null = null;
  let confirming: string | null = null;
  let panel: PanelState | null = null;
  let shares = new Map<string, OwnShare[]>();
  let deleting = false;
  let leaving = false;

  const filter = h("input", {
    id: "vault-filter",
    name: "vault_filter",
    type: "search",
    placeholder: "filter secrets …",
    autocomplete: "off",
    autocorrect: "off",
    autocapitalize: "none",
    spellcheck: false,
    enterkeyhint: "search",
    "aria-label": "Filter secrets",
  });
  const refreshButton = h("button", { class: "tbtn", type: "button", title: "Refresh (r)" }, h("span", { class: "lbl" }, "Refresh"), h("span", { class: "ico", "aria-hidden": "true" }, "↻"));
  const askButton = h("button", { class: "tbtn", type: "button", title: "Request a new secret (a)" }, h("span", { class: "lbl" }, "↗ Ask"), h("span", { class: "ico", "aria-hidden": "true" }, "↗"));
  const newButton = h("button", { class: "tbtn tbtn-primary", type: "button", title: "New secret (n)" }, h("span", { class: "lbl" }, "+ New"), h("span", { class: "ico", "aria-hidden": "true" }, "+"));
  const count = h("span", { class: "meta-count" });
  const synced = h("span", { class: "meta-synced" });
  const bannerWrap = h("div", { class: "banner-wrap" });
  const list = h("ul", { class: "secret-list", role: "list", "aria-label": "Secrets" });
  const listPane = h("aside", { class: "list-pane" }, bannerWrap, list);
  const detailPane = h("section", { class: "detail-pane", "aria-label": "Secret details" });
  const splitLayout = h("div", { class: "split-layout" }, listPane, detailPane);
  const statusOut = createStatus(h);
  const root = h(
    "div",
    { class: "console-view vault-shell" },
    h("h1", { class: "visually-hidden", tabIndex: -1 }, "Vault"),
    h(
      "div",
      { class: "vault-bar" },
      h("search", { class: "prompt" }, h("label", { class: "ps1", htmlFor: filter.id }, "> ", h("span", { class: "cmd" }, "hort")), filter),
      h(
        "div",
        { class: "vault-actions" },
        h("span", { class: "meta-inline" }, count, synced),
        refreshButton,
        askButton,
        newButton,
      ),
    ),
    splitLayout,
    h(
      "div",
      { class: "foot app-foot" },
      statusOut.el,
      h(
        "div",
        { class: "hints", "aria-label": "Keyboard shortcuts" },
        ...[
          ["/", "filter"],
          ["↑↓", "select"],
          ["⏎", "open"],
          ["e", "edit"],
          ["c", "copy"],
          ["s", "share"],
          ["n", "new"],
          ["a", "ask"],
          ["esc", "back"],
          ["?", "help"],
        ].map(([k, what]) => h("span", { class: "hint-item" }, h("span", { class: "hint-key" }, k), " ", what)),
      ),
    ),
  );
  const markSynced = () => (synced.textContent = ` · synced ${formatTime(Date.now())}`);
  const active = () => root.isConnected && live();

  let countdown: number | undefined;
  const show = (text: string, kind?: "error" | "ok", visualSuffix = "") => statusOut.set(text, kind, visualSuffix);
  const say = (text: string, kind?: "error" | "ok") => {
    window.clearInterval(countdown);
    show(text, kind);
  };

  const loadShares = async (): Promise<void> => {
    try {
      const got = await run(() => ownShares(host, u));
      if (got) shares = got;
    } catch (err) {
      say(messageOf(err), "error");
    }
  };

  const rowById = (id: string | null) => shown.find((r) => r.id === id);
  const focusSelected = () => list.querySelector<HTMLElement>(".secret-row.sel")?.focus();

  const answeredShares = (): OwnShare[] => {
    const nowS = Date.now() / 1000;
    const out: OwnShare[] = [];
    for (const group of shares.values()) {
      for (const s of group) if (s.kind === "request" && s.state === "answered" && s.expiresAt > nowS) out.push(s);
    }
    return out.sort((a, b) => order(a.name, b.name) || order(a.recipient, b.recipient));
  };

  const activeSharesFor = (name: string): OwnShare[] => {
    const nowS = Date.now() / 1000;
    return (shares.get(foldKey(name)) ?? []).filter((s) => shareTag(s, nowS) !== null);
  };

  function drawBanner(): void {
    const ready = answeredShares();
    if (!ready.length) {
      bannerWrap.replaceChildren();
      bannerWrap.hidden = true;
      return;
    }
    bannerWrap.hidden = false;
    const items = h(
      "span",
      { class: "review-items" },
      ...ready.map((s) =>
        h(
          "button",
          { class: "tlink review-link", type: "button", onclick: () => void openReview(s) },
          `${s.name} (${s.recipient}) →`,
        ),
      ),
    );
    bannerWrap.replaceChildren(
      h(
        "div",
        { class: "review-banner", role: "region", "aria-label": "Answers ready to review" },
        h("span", { class: "review-dot-label" }, h("span", { class: "dot-accent", "aria-hidden": "true" }, "●"), `${ready.length} ${ready.length === 1 ? "answer" : "answers"} ready`),
        items,
      ),
    );
  }

  function drawDetailEmpty(): void {
    detailPane.className = "detail-pane";
    detailPane.replaceChildren(
      h(
        "div",
        { class: "detail-inner detail-empty" },
        h("p", { class: "empty-title" }, "Select a secret to inspect."),
        h("p", { class: "muted" }, "Press ", h("code", {}, "e"), " to edit, ", h("code", {}, "n"), " to create a new secret, or ", h("code", {}, "a"), " to request values by link."),
      ),
    );
    splitLayout.classList.remove("has-detail");
  }

  function setDetail(next: PanelState, content: HTMLElement): void {
    panel?.cleanup?.();
    panel = next;
    detailPane.className = next.kind === "view" ? "detail-pane" : "detail-pane editor";
    detailPane.replaceChildren(h("div", { class: "detail-inner" }, content));
    detailPane.scrollTop = 0;
    splitLayout.classList.add("has-detail");
  }

  function clearDetail(): void {
    panel?.cleanup?.();
    panel = null;
    drawDetailEmpty();
  }

  function draw(): void {
    drawBanner();
    panel?.sync?.();
    const result = rows(v.entries, filter.value);
    shown = result.rows;
    const terms = filter.value.toLowerCase().split(/\s+/).filter(Boolean);
    pendingOnly = [];
    for (const [folded, listShares] of shares) {
      if (current(entryOf(v.entries, listShares[0].name).revisions).visible) continue;
      const activeList = activeSharesFor(listShares[0].name);
      if (!activeList.length) continue;
      const hay = [listShares[0].name, ...activeList.map((s) => s.recipient)].join(" ").toLowerCase();
      if (terms.every((t) => hay.includes(t))) pendingOnly.push(folded);
    }
    pendingOnly.sort(order);

    const validIds = new Set([...shown.map((r) => r.id), ...pendingOnly]);
    if (selected && !validIds.has(selected)) selected = null;

    count.textContent =
      result.secrets === 0
        ? "0 secrets"
        : filter.value.trim()
          ? `${shown.length} / ${result.secrets} secrets`
          : `${result.secrets} ${result.secrets === 1 ? "secret" : "secrets"}`;
    if (v.skipped) count.textContent += ` · ${v.skipped} skipped`;

    const items: HTMLElement[] = [];
    if (result.secrets === 0 && !pendingOnly.length) {
      const add = h("button", { class: "tbtn tbtn-primary", type: "button", onclick: () => openEditor(null) }, "+ New secret");
      items.push(h("li", { class: "empty" }, h("p", {}, "No secrets yet."), h("p", {}, add)));
    } else if (!shown.length && !pendingOnly.length) {
      items.push(h("li", { class: "empty" }, h("p", {}, `No secret matches “${filter.value.trim()}”.`), h("p", {}, "Press Esc to clear the filter.")));
    }

    const tabbable = selected ?? shown[0]?.id ?? pendingOnly[0];
    for (const r of shown) items.push(rowEl(r, r.id === tabbable));
    for (const folded of pendingOnly) items.push(pendingRowEl(folded, folded === tabbable));
    list.replaceChildren(...items);
    if (!panel) drawDetailEmpty();
  }

  function rowEl(r: Row, tabbable: boolean): HTMLLIElement {
    const sel = r.id === selected;
    const activeShares = activeSharesFor(r.name);
    const answered = activeShares.find((s) => s.kind === "request" && s.state === "answered");
    const openReq = activeShares.find((s) => s.kind === "request" && s.state === "open");
    const openShareItem = activeShares.find((s) => s.kind === "share" && s.state === "open");
    const li = h("li", {
      class: `secret-row${sel ? " sel" : ""}${answered ? " has-answer" : ""}`,
      tabIndex: tabbable ? 0 : -1,
      "aria-label": rowLabel(r),
      "aria-selected": String(sel),
    });

    if (confirming === r.id) {
      const no = h("button", { class: "no", type: "button", "aria-label": `keep ${r.name}`, onclick: () => closeConfirm() }, "keep");
      const yes = h("button", { class: "yes", type: "button", "aria-label": `delete ${r.name}`, onclick: () => void deleteGuarded(() => removeEntry(r.name)) }, "delete");
      li.append(h("span", { class: "confirm" }, h("span", { class: "q" }, `Delete ${r.name}?`), no, yes));
    } else {
      const nonBase = r.scopes.filter((k) => k !== "*:*");
      let flag: HTMLElement | null = null;
      if (answered) {
        flag = h("span", { class: "sr-flag answer", title: `Answer from ${answered.recipient}` }, "● answer");
      } else if (openReq) {
        flag = h("span", { class: "sr-flag shared", title: `Requested from ${openReq.recipient}` }, "pending");
      } else if (openShareItem) {
        flag = h("span", { class: "sr-flag shared", title: `Shared with ${openShareItem.recipient}` }, "shared");
      } else if (nonBase.length > 0) {
        flag = h("span", { class: "sr-flag muted", title: nonBase.map((k) => scopeLabel(k)).join(", ") }, `${nonBase.length} ${nonBase.length === 1 ? "scope" : "scopes"}`);
      }

      li.append(
        h("span", { class: "sr-name", title: r.name }, ...nameNodes(r.name, r.prefix)),
        ...(flag ? [flag] : []),
      );
    }

    li.addEventListener("click", (e) => {
      if ((e.target as Element).closest("button")) return;
      void selectAndOpen(r.id, r.name);
    });
    li.addEventListener("focus", () => {
      if (selected === r.id || confirming) return;
      selected = r.id;
      for (const x of list.querySelectorAll(".secret-row.sel")) {
        x.classList.remove("sel");
        x.setAttribute("aria-selected", "false");
      }
      li.classList.add("sel");
      li.setAttribute("aria-selected", "true");
    });
    return li;
  }

  function pendingRowEl(folded: string, tabbable: boolean): HTMLLIElement {
    const group = activeSharesFor(folded);
    const s = group.find((x) => x.kind === "request" && x.state === "answered") ?? group[0];
    const name = s.name;
    const sel = folded === selected;
    const answered = s.kind === "request" && s.state === "answered";
    const li = h("li", {
      class: `secret-row${sel ? " sel" : ""}${answered ? " has-answer" : ""}`,
      tabIndex: tabbable ? 0 : -1,
      "aria-label": name,
      "aria-selected": String(sel),
    });
    const flagText = answered ? "● answer" : s.state === "open" ? "pending" : shareTag(s, Date.now() / 1000) ?? "";
    const flagEl = flagText ? h("span", { class: `sr-flag ${answered ? "answer" : "shared"}` }, flagText) : null;
    li.append(
      h("span", { class: "sr-name", title: name }, ...breakable(name)),
      ...(flagEl ? [flagEl] : []),
    );
    li.addEventListener("click", (e) => {
      if ((e.target as Element).closest("button")) return;
      void (async () => {
        if (!(await confirmLeave())) return;
        selected = folded;
        confirming = null;
        draw();
        if (answered) void openReview(s);
        else openPending(name);
      })();
    });
    return li;
  }

  function primaryValue(name: string): { field: string; value: string } | null {
    const cur = current(entryOf(v.entries, name).revisions);
    const variants = [...cur.values.values()];
    if (!variants.length) return null;
    const pick =
      variants.find((x) => x.key === "*:*" && (x.field === "default" || x.field === "")) ??
      variants.filter((x) => x.key === "*:*").sort((a, b) => fieldOrder(a.field || "default", b.field || "default"))[0] ??
      variants.sort((a, b) => scopeOrder(a.key, b.key) || fieldOrder(a.field || "default", b.field || "default"))[0];
    return { field: pick.field || "default", value: pick.value };
  }

  function startClipboardCountdown(label: string): void {
    const deadline = Date.now() + CLIPBOARD_S * 1000;
    const suffix = () => ` — clipboard clears in ${secondsLeft(deadline)}s`;
    say("");
    show(`Copied ${label} — clipboard clears in ${secondsLeft(deadline)}s`, "ok");
    countdown = window.setInterval(() => {
      if (secondsLeft(deadline) > 0 && active()) {
        show(`Copied ${label}`, "ok", suffix());
      } else {
        window.clearInterval(countdown);
      }
    }, 1000);
  }

  async function copySecret(name: string, item: { field: string; value: string }): Promise<void> {
    try {
      await copy(item.value, (done) => {
        if (!active()) return;
        say(done ? "Clipboard cleared." : "This browser kept the value on the clipboard; Hort clears it on your next click or key press here.", done ? "ok" : "error");
      });
    } catch (err) {
      say(messageOf(err), "error");
      return;
    }
    startClipboardCountdown(`${name} · ${item.field}`);
  }

  async function revoke(s: OwnShare): Promise<void> {
    try {
      if ((await run(() => revokeShare(host, s.id).then(() => true))) === null) return;
    } catch (err) {
      say(messageOf(err), "error");
      return;
    }
    await loadShares();
    if (panel?.name && foldKey(panel.name) === foldKey(s.name) && (panel.kind === "review" || panel.kind === "pending")) {
      if (current(entryOf(v.entries, s.name).revisions).visible) void openRead(s.name);
      else clearDetail();
    }
    draw();
    say(`Revoked the link for ${s.recipient}. It no longer opens.`, "ok");
  }

  async function selectAndOpen(id: string, name: string): Promise<void> {
    if ((panel?.kind === "view" || panel?.kind === "edit") && panel.name !== null && foldKey(panel.name) === id) {
      selected = id;
      confirming = null;
      draw();
      return;
    }
    if (!(await confirmLeave())) return;
    selected = id;
    confirming = null;
    await openRead(name);
  }

  function selectOnly(id: string | null): void {
    selected = id;
    confirming = null;
    draw();
    focusSelected();
  }

  function askDelete(id: string): void {
    selected = id;
    confirming = id;
    draw();
    list.querySelector<HTMLElement>(".confirm .no")?.focus();
  }

  function closeConfirm(): void {
    confirming = null;
    draw();
    focusSelected();
  }

  async function deleteGuarded(remove: () => Promise<void>): Promise<void> {
    if (deleting) return;
    deleting = true;
    const buttons = () => list.querySelectorAll<HTMLButtonElement>(".confirm .yes");
    for (const b of buttons()) b.disabled = true;
    try {
      await remove();
    } finally {
      deleting = false;
      for (const b of buttons()) b.disabled = false;
    }
  }

  async function removeEntry(name: string): Promise<void> {
    try {
      if (!(await run(() => write(host, u, name, [{ op: "delete-entry", field: "", key: "", value: "" }]).then(() => true)))) return;
    } catch (err) {
      say(messageOf(err), "error");
      return;
    }
    confirming = null;
    if (panel?.name && foldKey(panel.name) === foldKey(name)) clearDetail();
    selected = null;
    draw();
    focusSelected();
    say(`Deleted ${name} with all its values. Earlier values stay in history.`, "ok");
  }

  async function confirmLeave(): Promise<boolean> {
    if (!panel?.dirty?.()) return true;
    if (leaving) return false;
    leaving = true;
    try {
      const opts: ConfirmOptions = {
        title: panel.name === null ? "Discard new secret?" : `Discard unsaved changes to ${panel.name}?`,
        body: "Unsaved changes in the editor will be lost.",
        cancelLabel: "Keep editing",
        confirmLabel: "Discard",
        danger: true,
      };
      return await (host.confirm ? host.confirm(opts) : confirmDialog(h, opts));
    } finally {
      leaving = false;
    }
  }

  async function closeDetail(): Promise<void> {
    if (!(await confirmLeave())) return;
    clearDetail();
    draw();
    focusSelected();
  }

  // Env and context names used anywhere in the loaded vault.
  function usedNames(): { envs: string[]; contexts: string[] } {
    const envs: string[] = [];
    const contexts: string[] = [];
    for (const revisions of entries(v.entries).values()) {
      for (const x of current(revisions).values.values()) {
        const { env, context } = splitKey(x.key);
        if (env) envs.push(env);
        if (context) contexts.push(context);
      }
    }
    return { envs: uniqueFold(envs).sort(order), contexts: uniqueFold(contexts).sort(order) };
  }

  const text = (value = "", placeholder = "") =>
    h("input", { autocomplete: "off", autocorrect: "off", autocapitalize: "none", spellcheck: false, value, placeholder });
  const labelled = (label: string, el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement, cls?: string) => {
    el.id = `v-${++inputs}`;
    return h("div", { class: cls }, h("label", { htmlFor: el.id }, label), el);
  };

  function shareStripEl(entryName: string): HTMLElement {
    const activeList = activeSharesFor(entryName);
    const nowS = Date.now() / 1000;
    const shareItems = activeList.flatMap((s) => {
      const t = shareTag(s, nowS);
      if (!t) return [];
      const isOpen = s.state === "open";
      const isAns = s.state === "answered";
      return [
        h(
          "span",
          { class: isOpen || isAns ? "on" : undefined },
          t,
          isOpen ? h("button", { class: "tlink", type: "button", "aria-label": `revoke link for ${s.recipient}`, onclick: () => void revoke(s) }, "revoke") : null,
          isAns ? h("button", { class: "tlink", type: "button", "aria-label": `review answer from ${s.recipient}`, onclick: () => void openReview(s) }, "review →") : null,
        ),
      ];
    });
    const strip = h("div", { class: "c-share" }, ...shareItems);
    strip.hidden = shareItems.length === 0;
    return strip;
  }

  function revealTicker(revealed: Map<string, { deadline: number; timer: number }>, id: string, redrawTarget: () => void): void {
    const existing = revealed.get(id);
    if (existing) {
      window.clearInterval(existing.timer);
      revealed.delete(id);
      redrawTarget();
      return;
    }
    const next = { deadline: Date.now() + REVEAL_S * 1000, timer: 0 };
    next.timer = window.setInterval(() => {
      if (!active() || secondsLeft(next.deadline) <= 0) {
        window.clearInterval(next.timer);
        revealed.delete(id);
        if (active()) redrawTarget();
      }
    }, 1000);
    revealed.set(id, next);
    redrawTarget();
  }

  function copyFieldVal(entryLabel: string, f: string, value: string): void {
    void copy(value, (done) => {
      if (!active()) return;
      say(done ? "Clipboard cleared." : "This browser kept the value on the clipboard; Hort clears it on your next click or key press here.", done ? "ok" : "error");
    }).then(
      () => startClipboardCountdown(`${entryLabel} · ${f}`),
      (err) => say(messageOf(err), "error"),
    );
  }

  // -------------------------------------------------------------------------
  // Detail / Read Mode

  async function openRead(name: string, initialScope?: string): Promise<void> {
    if (!(await confirmLeave())) return;
    confirming = null;
    selected = foldKey(name);
    const rv = buildReadView(name, initialScope);
    setDetail({ kind: "view", name, sync: rv.sync, cleanup: rv.cleanup }, rv.el);
    draw();
  }

  function buildReadView(entryName: string, initialScope?: string): { el: HTMLElement; sync: () => void; cleanup: () => void } {
    let saved = new Map<string, SavedCell>();
    let activeKey = initialScope ?? "*:*";
    let initialPicked = Boolean(initialScope);
    const revealed = new Map<string, { deadline: number; timer: number }>();
    const clearReveals = () => {
      for (const rec of revealed.values()) window.clearInterval(rec.timer);
      revealed.clear();
    };

    const backBtn = h("button", { class: "tbtn detail-back", type: "button", onclick: () => void closeDetail() }, "← Secrets");
    const titleEl = h("h2", {}, entryName);
    const descEl = h("p", { class: "detail-desc" });
    const titleGroup = h("div", { class: "detail-title-group" }, titleEl, descEl);
    const headActions = h("div", { class: "row-actions" });
    const head = h("div", { class: "detail-head" }, backBtn, titleGroup, headActions);
    const sharesHost = h("div", {});
    const scopeRail = h("div", { class: "scope-rail", role: "tablist", "aria-label": "Scopes" });
    const kvList = h("div", { class: "kv-list" });
    const emptyNote = h("p", { class: "muted" });

    const allSaved = (): Current => current(entryOf(v.entries, entryName).revisions);

    function allFieldNames(): string[] {
      const names: string[] = [];
      for (const x of saved.values()) names.push(x.field);
      return uniqueFold(names).sort(fieldOrder);
    }

    function allScopes(): string[] {
      const keys: string[] = [];
      for (const x of saved.values()) if (x.key !== "*:*") keys.push(x.key);
      return ["*:*", ...uniqueFold(keys).sort(order)];
    }

    function scopeCount(k: string): number {
      const seen = new Set<string>();
      for (const x of saved.values()) if (foldKey(x.key) === foldKey(k)) seen.add(foldKey(x.field));
      return seen.size;
    }

    function drawHead(): void {
      const activeList = activeSharesFor(entryName);
      const answered = activeList.find((s) => s.kind === "request" && s.state === "answered");
      const reviewBtn = answered ? h("button", { class: "tbtn tbtn-primary", type: "button", onclick: () => void openReview(answered) }, "Review answer") : null;
      const editBtn = h("button", { class: "tbtn", type: "button", title: "Edit (e)", onclick: () => void openEditor(entryName, activeKey) }, "Edit");
      const shareBtn = h("button", { class: "tbtn", type: "button", title: "Share or request (s)", onclick: () => void openShare(entryName, activeKey) }, "↗ Share");
      const delBtn = h("button", { class: "tbtn danger", type: "button" }, "Delete");
      delBtn.addEventListener("click", async () => {
        if (!delBtn.classList.contains("armed")) {
          delBtn.classList.add("armed");
          delBtn.textContent = "Confirm delete";
          return;
        }
        delBtn.disabled = true;
        await removeEntry(entryName);
      });
      headActions.replaceChildren(...[reviewBtn, editBtn, shareBtn, delBtn].filter((x): x is HTMLButtonElement => x !== null));
      sharesHost.replaceChildren(shareStripEl(entryName));
    }

    function drawScopeRail(): void {
      const hadFocus = document.activeElement instanceof HTMLElement && scopeRail.contains(document.activeElement);
      const scopes = allScopes();
      if (!scopes.some((k) => foldKey(k) === foldKey(activeKey))) activeKey = "*:*";
      const tabs = scopes.map((k) => {
        const isBase = k === "*:*";
        const isSel = foldKey(k) === foldKey(activeKey);
        const cnt = isBase ? 0 : scopeCount(k);
        const label = isBase ? "* base" : `${scopeLabel(k)}${cnt ? ` (${cnt})` : ""}`;
        return h(
          "button",
          {
            class: "scope-tab",
            type: "button",
            role: "tab",
            "aria-selected": String(isSel),
            onclick: () => {
              if (foldKey(activeKey) === foldKey(k)) return;
              clearReveals();
              activeKey = k;
              drawScopeRail();
              drawFields();
            },
          },
          label,
        );
      });
      scopeRail.replaceChildren(...tabs);
      if (hadFocus) scopeRail.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]')?.focus();
    }

    function drawFields(): void {
      const activeEl = document.activeElement instanceof HTMLElement && kvList.contains(document.activeElement) ? document.activeElement : null;
      const focusKey = activeEl?.getAttribute("data-focus-key") ?? null;
      const fields = allFieldNames();
      const isBase = activeKey === "*:*";
      const emptyDraft = new Map<string, { field: string; key: string; value: string }>();
      const emptyDeleted = new Set<string>();

      if (!fields.length) {
        kvList.replaceChildren();
        emptyNote.hidden = false;
        emptyNote.textContent = "No fields stored yet. Click Edit to add fields.";
        return;
      }
      emptyNote.hidden = true;

      const items = fields.map((f) => {
        const id = cellId(f, activeKey);
        const exp = saved.get(id);
        const res = !isBase && !exp ? resolveScopeField(saved, emptyDraft, emptyDeleted, f, activeKey) : null;
        const inherited = res && res.source === "inherited" && res.value !== null && res.from ? { from: res.from, value: res.value } : null;
        const value = exp ? exp.value : inherited ? inherited.value : null;
        const isRevealed = revealed.has(id);

        let origin: HTMLElement | null = null;
        if (!isBase) {
          if (exp) origin = h("span", { class: "kv-origin ovr" }, "override");
          else if (inherited) origin = h("span", { class: "kv-origin" }, `inherited from ${inherited.from}`);
          else origin = h("span", { class: "kv-origin" }, "not set");
        }

        const keyCol = h("div", { class: "kv-key" }, h("span", { class: "kv-name" }, f), origin);
        const valCol = h("div", { class: "kv-val" });
        if (value === null) {
          valCol.append(h("span", { class: "muted" }, "—"));
        } else if (isRevealed) {
          valCol.append(h("span", { class: "c-val" }, value === "" ? "(empty)" : value));
        } else {
          valCol.append(h("span", { class: "kv-dots", "aria-label": "Hidden value" }, "••••••••••••••••"));
        }

        const showBtn =
          value !== null
            ? h(
                "button",
                {
                  class: "tbtn",
                  type: "button",
                  "aria-pressed": String(isRevealed),
                  "aria-label": `${isRevealed ? "Hide" : "Show"} ${f}`,
                  "data-focus-key": `show:${id}`,
                  onclick: () => revealTicker(revealed, id, drawFields),
                },
                isRevealed ? "Hide" : "Show",
              )
            : null;
        const copyBtn =
          value !== null
            ? h("button", { class: "tbtn", type: "button", "aria-label": `Copy ${f}`, "data-focus-key": `copy:${id}`, onclick: () => copyFieldVal(entryName, f, value) }, "Copy")
            : null;
        const overrideBtn =
          !isBase && !exp
            ? h("button", { class: "tbtn", type: "button", "aria-label": `Override ${f}`, onclick: () => void openEditor(entryName, activeKey, f) }, "Override")
            : null;

        return h(
          "div",
          { class: "kv-row" },
          keyCol,
          valCol,
          h("div", { class: "kv-act" }, showBtn, copyBtn, overrideBtn),
        );
      });
      kvList.replaceChildren(...items);
      if (focusKey) {
        for (const el of kvList.querySelectorAll<HTMLElement>("[data-focus-key]")) {
          if (el.getAttribute("data-focus-key") === focusKey) {
            el.focus();
            break;
          }
        }
      }
    }

    function sync(): void {
      const cur = allSaved();
      if (!cur.visible) return;
      saved = savedCellsFromCurrent(cur);
      descEl.textContent = cur.description;
      descEl.hidden = !cur.description.trim();

      if (!initialPicked) {
        initialPicked = true;
        const scopes = allScopes();
        const hasBase = [...saved.values()].some((x) => x.key === "*:*");
        if (!hasBase && scopes.length > 1) activeKey = scopes[1];
      }
      drawHead();
      drawScopeRail();
      drawFields();
    }

    const el = h("div", { class: "read-view" }, head, sharesHost, scopeRail, kvList, emptyNote);
    sync();
    return { el, sync, cleanup: clearReveals };
  }

  // -------------------------------------------------------------------------
  // Detail / Edit Mode

  async function openEditor(name: string | null, initialScope?: string, overrideField?: string): Promise<void> {
    if (panel?.kind === "edit" && (name === null ? panel.name === null : panel.name !== null && foldKey(panel.name) === foldKey(name))) {
      detailPane.querySelector<HTMLElement>(name ? ".kv-input input, .kv-input textarea" : "input")?.focus();
      return;
    }
    if (!(await confirmLeave())) return;
    confirming = null;
    if (name !== null) selected = foldKey(name);
    const ed = buildEditor(name, initialScope, overrideField);
    setDetail({ kind: "edit", name, sync: ed.sync, dirty: ed.dirty, cleanup: ed.cleanup }, ed.el);
    draw();
    if (overrideField) {
      detailPane.querySelector<HTMLElement>(`[data-override-field="${overrideField}"]`)?.focus();
    } else if (name === null) {
      detailPane.querySelector<HTMLElement>("input")?.focus();
    }
  }

  function buildEditor(entryName: string | null, initialScope?: string, overrideField?: string): { el: HTMLElement; sync: () => void; dirty: () => boolean; cleanup: () => void } {
    let saved = new Map<string, SavedCell>();
    let savedDesc = "";
    const draft = new Map<string, { field: string; key: string; value: string }>();
    const deleted = new Set<string>();
    const editingOverrides = new Set<string>();
    let addedScopes: string[] = [];
    let addedFields: string[] = entryName === null ? ["default"] : [];
    let activeKey = initialScope ?? "*:*";
    let addingScope = false;
    let initialScopePicked = Boolean(initialScope);

    if (overrideField && activeKey !== "*:*") {
      editingOverrides.add(cellId(overrideField, activeKey));
    }

    const revealedFields = new Map<string, { deadline: number; timer: number }>();
    const clearReveals = () => {
      for (const rec of revealedFields.values()) window.clearInterval(rec.timer);
      revealedFields.clear();
    };

    const nameInput =
      entryName === null
        ? h("input", {
            name: "secret_name",
            autocomplete: "off",
            autocorrect: "off",
            autocapitalize: "none",
            spellcheck: false,
            enterkeyhint: "next",
            required: true,
            placeholder: "e.g. stripe_api_key",
          })
        : null;
    const descInput = h("input", { name: "description", autocomplete: "off", spellcheck: true, enterkeyhint: "next", placeholder: "optional description" });
    const statusMsg = h("p", { class: "g-msg", role: "alert", "aria-live": "assertive" });
    const note = (msg: string, err = false) => {
      statusMsg.textContent = msg;
      statusMsg.classList.toggle("err", err);
    };

    const cancelEdit = () => {
      if (entryName !== null) void openRead(entryName, activeKey);
      else void closeDetail();
    };

    const backBtn = h("button", { class: "tbtn detail-back", type: "button", onclick: cancelEdit }, "← Back");
    const headActions = h("div", { class: "row-actions" });
    const headTitle = h("div", { class: "detail-title-group" }, h("span", { class: "detail-eyebrow" }, entryName ? "Editing" : "New secret"), h("h2", {}, entryName ?? "Create secret"));
    const head = h("div", { class: "detail-head" }, backBtn, headTitle, headActions);

    const sharesHost = h("div", {});
    const scopeBar = h("div", { class: "scope-rail", role: "tablist", "aria-label": "Scopes" });
    const scopeAddBar = h("div", { class: "scope-add-bar" });
    const fieldRows = h("div", { class: "kv-edit-list" });
    const savebar = h("div", { class: "savebar" });

    const allSaved = (): Current => current(entryName ? entryOf(v.entries, entryName).revisions : []);

    function allFieldNames(): string[] {
      const names: string[] = [];
      for (const [id, x] of saved) if (!deleted.has(id)) names.push(x.field);
      for (const d of draft.values()) names.push(d.field);
      for (const f of addedFields) names.push(f);
      return uniqueFold(names).sort(fieldOrder);
    }

    function allScopes(): string[] {
      const keys: string[] = [];
      for (const [id, x] of saved) if (x.key !== "*:*" && !deleted.has(id)) keys.push(x.key);
      for (const d of draft.values()) if (d.key !== "*:*") keys.push(d.key);
      for (const k of addedScopes) if (k !== "*:*") keys.push(k);
      return ["*:*", ...uniqueFold(keys).sort(order)];
    }

    function scopeOverrideCount(k: string): number {
      const seen = new Set<string>();
      for (const [id, x] of saved) if (foldKey(x.key) === foldKey(k) && !deleted.has(id)) seen.add(foldKey(x.field));
      for (const d of draft.values()) if (foldKey(d.key) === foldKey(k)) seen.add(foldKey(d.field));
      return seen.size;
    }

    function explicitCell(f: string, k: string): { value: string; isDraft: boolean; isLegacy: boolean; savedCell?: SavedCell } | null {
      const id = cellId(f, k);
      if (deleted.has(id)) return null;
      const d = draft.get(id);
      if (d) return { value: d.value, isDraft: true, isLegacy: saved.get(id)?.legacyEmptyField ?? false, savedCell: saved.get(id) };
      const s = saved.get(id);
      if (s) return { value: s.value, isDraft: false, isLegacy: s.legacyEmptyField, savedCell: s };
      return null;
    }

    function inheritedFor(f: string, k: string): { from: string; value: string } | null {
      const res = resolveScopeField(saved, draft, deleted, f, k);
      return res.source === "inherited" && res.value !== null && res.from ? { from: res.from, value: res.value } : null;
    }

    function diff(): { changes: Change[]; logicalCount: number } {
      return buildEditorChanges({ saved, draft, deleted, savedDesc, nextDesc: descInput.value });
    }

    function drawHead(): void {
      if (!entryName) {
        headActions.replaceChildren(h("button", { class: "tbtn", type: "button", onclick: () => void closeDetail() }, "Cancel"));
        sharesHost.replaceChildren();
        return;
      }
      const doneBtn = h("button", { class: "tbtn", type: "button", onclick: cancelEdit }, "Done editing");
      const shareBtn = h("button", { class: "tbtn", type: "button", onclick: () => void openShare(entryName, activeKey) }, "↗ Share");
      headActions.replaceChildren(shareBtn, doneBtn);
      sharesHost.replaceChildren(shareStripEl(entryName));
    }

    function drawSavebar(): void {
      const { logicalCount } = diff();
      if (!logicalCount) {
        savebar.replaceChildren();
        savebar.hidden = true;
        return;
      }
      savebar.hidden = false;
      const discardBtn = h("button", { class: "tbtn", type: "button" }, entryName === null ? "Cancel" : "Discard");
      const saveBtn = h("button", { class: "tbtn tbtn-primary", type: "submit" }, entryName === null ? "Create secret" : "Save changes");
      discardBtn.addEventListener("click", () => {
        if (entryName === null) return void closeDetail();
        draft.clear();
        deleted.clear();
        editingOverrides.clear();
        addedScopes = [];
        addedFields = [];
        descInput.value = savedDesc;
        note("");
        clearReveals();
        drawScopeBar();
        drawFields();
        drawSavebar();
        descInput.focus();
      });
      savebar.replaceChildren(
        h("span", { class: "sum" }, `${logicalCount} ${logicalCount === 1 ? "change" : "changes"}`),
        discardBtn,
        saveBtn,
      );
    }

    async function commitSave(saveBtn: HTMLButtonElement | null, changes: Change[]): Promise<void> {
      const targetName = entryName ?? nameInput!.value.trim();
      if (!targetName) {
        if (nameInput) setFieldInvalid(nameInput, true);
        note("Secret name is required.", true);
        nameInput?.focus();
        return;
      }
      if (!changes.length) return;
      if (saveBtn) saveBtn.disabled = true;
      note("");
      try {
        const result = await run(() => write(host, u, targetName, changes));
        if (!result) return;
        draft.clear();
        deleted.clear();
        editingOverrides.clear();
        addedScopes = [];
        addedFields = [];
        clearReveals();
        selected = foldKey(result.name);
        await openRead(result.name, activeKey);
        say(`Saved ${result.name}.`, "ok");
      } catch (err) {
        if (nameInput) setFieldInvalid(nameInput, true);
        note(messageOf(err), true);
      } finally {
        if (saveBtn) saveBtn.disabled = false;
      }
    }

    function drawScopeBar(): void {
      const hadFocus = document.activeElement instanceof HTMLElement && scopeBar.contains(document.activeElement);
      const scopes = allScopes();
      if (!scopes.some((k) => foldKey(k) === foldKey(activeKey))) activeKey = "*:*";
      const tabs = scopes.map((k) => {
        const isBase = k === "*:*";
        const isSel = foldKey(k) === foldKey(activeKey);
        const cnt = isBase ? 0 : scopeOverrideCount(k);
        const label = isBase ? "* base" : `${scopeLabel(k)}${cnt ? ` (${cnt})` : ""}`;
        return h(
          "button",
          {
            class: "scope-tab",
            type: "button",
            role: "tab",
            "aria-selected": String(isSel),
            onclick: () => {
              if (foldKey(activeKey) === foldKey(k)) return;
              clearReveals();
              activeKey = k;
              drawScopeBar();
              drawFields();
            },
          },
          label,
        );
      });
      const addScopeBtn = h(
        "button",
        {
          class: "scope-add-btn",
          type: "button",
          "aria-expanded": String(addingScope),
          onclick: () => {
            addingScope = !addingScope;
            drawScopeAddBar();
            drawScopeBar();
          },
        },
        "+ Scope",
      );
      const removeScopeBtn =
        activeKey !== "*:*"
          ? h(
              "button",
              {
                class: "tbtn danger scope-remove-btn",
                type: "button",
                "aria-label": `Remove scope ${scopeLabel(activeKey)}`,
                onclick: () => removeScope(activeKey),
              },
              "Remove scope",
            )
          : null;
      scopeBar.replaceChildren(...[...tabs, addScopeBtn, removeScopeBtn].filter((x): x is HTMLButtonElement => x !== null));
      if (hadFocus) scopeBar.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]')?.focus();
    }

    function removeScope(k: string): void {
      const fk = foldKey(k);
      for (const [id, x] of saved) {
        if (foldKey(x.key) === fk) deleted.add(id);
      }
      for (const [id, d] of [...draft]) {
        if (foldKey(d.key) === fk) draft.delete(id);
      }
      for (const id of [...editingOverrides]) {
        if (id.endsWith(`\0${fk}`)) editingOverrides.delete(id);
      }
      addedScopes = addedScopes.filter((s) => foldKey(s) !== fk);
      activeKey = "*:*";
      clearReveals();
      drawScopeBar();
      drawFields();
      drawSavebar();
      scopeBar.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]')?.focus();
    }

    function drawScopeAddBar(): void {
      if (!addingScope) {
        scopeAddBar.replaceChildren();
        scopeAddBar.hidden = true;
        return;
      }
      scopeAddBar.hidden = false;
      const envIn = text("", "env (e.g. prod)");
      const ctxIn = text("", "context (optional)");
      const errSpan = h("span", { class: "err", role: "alert", "aria-live": "assertive" });
      envIn.addEventListener("input", () => setFieldInvalid(envIn, false));
      ctxIn.addEventListener("input", () => setFieldInvalid(ctxIn, false));
      const used = usedNames();

      const suggRow = (names: string[], target: HTMLInputElement) =>
        names.length
          ? h(
              "div",
              { class: "sugg" },
              ...names.map((n) =>
                h(
                  "button",
                  {
                    type: "button",
                    onclick: () => {
                      target.value = foldKey(target.value.trim()) === foldKey(n) ? "" : n;
                    },
                  },
                  n,
                ),
              ),
            )
          : null;

      const submitScope = () => {
        const rawEnv = envIn.value.trim();
        const rawCtx = ctxIn.value.trim();
        const env = rawEnv === "*" ? "" : rawEnv;
        const ctx = rawCtx === "*" ? "" : rawCtx;
        if (!env && !ctx) {
          setFieldInvalid(envIn, true);
          errSpan.textContent = "Enter an env or context.";
          return envIn.focus();
        }
        if (!validScopePart(env) || !validScopePart(ctx)) {
          setFieldInvalid(envIn, !validScopePart(env));
          setFieldInvalid(ctxIn, !validScopePart(ctx));
          errSpan.textContent = "No ':', whitespace, control chars, or '*'.";
          return (validScopePart(env) ? ctxIn : envIn).focus();
        }
        const key = lookupKey(env, ctx);
        const existing = allScopes().find((k) => foldKey(k) === foldKey(key));
        if (!existing) addedScopes.push(key);
        activeKey = existing ?? key;
        addingScope = false;
        clearReveals();
        drawScopeAddBar();
        drawScopeBar();
        drawFields();
      };

      const addBtn = h("button", { class: "tbtn tbtn-primary", type: "button", onclick: submitScope }, "Add scope");
      const cancelBtn = h(
        "button",
        {
          class: "tbtn",
          type: "button",
          onclick: () => {
            addingScope = false;
            drawScopeAddBar();
            drawScopeBar();
            scopeBar.querySelector<HTMLElement>(".scope-add-btn")?.focus();
          },
        },
        "Cancel",
      );
      for (const inp of [envIn, ctxIn]) {
        inp.addEventListener("keydown", (e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            if (isImeComposing(e)) return;
            submitScope();
          } else if (e.key === "Escape") {
            e.stopPropagation();
            addingScope = false;
            drawScopeAddBar();
            drawScopeBar();
            scopeBar.querySelector<HTMLElement>(".scope-add-btn")?.focus();
          }
        });
      }

      const envBox = labelled("Env", envIn);
      const envSugg = suggRow(used.envs, envIn);
      if (envSugg) envBox.append(envSugg);
      const ctxBox = labelled("Context", ctxIn);
      const ctxSugg = suggRow(used.contexts, ctxIn);
      if (ctxSugg) ctxBox.append(ctxSugg);
      scopeAddBar.replaceChildren(envBox, ctxBox, h("div", { class: "row-actions" }, addBtn, cancelBtn, errSpan));
      envIn.focus();
    }

    const addName = text("", "field_name");
    addName.name = "new_field_name";
    addName.setAttribute("aria-label", "New field name");
    const addVal = h("input", {
      name: "new_field_value",
      type: "password",
      placeholder: "value",
      autocomplete: "off",
      autocorrect: "off",
      autocapitalize: "none",
      "aria-label": "New field value",
      ...notALogin,
    });
    addVal.spellcheck = false;
    const addErr = h("span", { class: "err", role: "alert", "aria-live": "assertive" });
    addName.addEventListener("input", () => setFieldInvalid(addName, false));
    const commitAddField = () => {
      const fname = addName.value.trim();
      if (!fname) {
        setFieldInvalid(addName, true);
        addErr.textContent = "Field name is required.";
        return addName.focus();
      }
      if (!FIELD_RE.test(fname)) {
        setFieldInvalid(addName, true);
        addErr.textContent = "Use lowercase letters, digits, ., _, -.";
        return addName.focus();
      }
      const id = cellId(fname, activeKey);
      if (explicitCell(fname, activeKey) !== null) {
        setFieldInvalid(addName, true);
        addErr.textContent = `Field ${fname} already exists in this scope.`;
        return addName.focus();
      }
      deleted.delete(id);
      if (!allFieldNames().some((x) => foldKey(x) === foldKey(fname))) addedFields.push(fname);
      if (addVal.value !== "" || activeKey !== "*:*" || entryName !== null) {
        draft.set(id, { field: fname, key: activeKey, value: addVal.value });
      }
      addName.value = "";
      addVal.value = "";
      addErr.textContent = "";
      drawScopeBar();
      drawFields();
      drawSavebar();
      fieldRows.querySelector<HTMLElement>(`[data-override-field="${fname}"]`)?.focus() ?? addName.focus();
    };
    const addFieldBtn = h("button", { class: "tbtn", type: "button", onclick: commitAddField }, "+ Add field");
    for (const inp of [addName, addVal]) {
      inp.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          if (isImeComposing(e)) return;
          commitAddField();
        }
      });
    }
    const addRow = h("div", { class: "kv-add-row" }, addName, addVal, h("div", { class: "kv-act" }, addFieldBtn), addErr);

    function drawFields(fallbackFocusField?: string): void {
      const activeEl = document.activeElement instanceof HTMLElement && fieldRows.contains(document.activeElement) ? document.activeElement : null;
      const focusKey = activeEl?.getAttribute("data-focus-key") ?? null;
      const fields = allFieldNames();
      const isBase = activeKey === "*:*";

      const rowsEl = fields.map((f) => {
        const id = cellId(f, activeKey);
        const exp = explicitCell(f, activeKey);
        const isEditingOverride = !isBase && editingOverrides.has(id);
        const inherited = !isBase && !exp ? inheritedFor(f, activeKey) : null;
        const isRevealed = revealedFields.has(id);

        let origin: HTMLElement | null = null;
        if (isBase) {
          if (!exp && !addedFields.some((a) => foldKey(a) === foldKey(f))) {
            origin = h("span", { class: "kv-origin" }, "scope-only");
          }
        } else if (exp || isEditingOverride) {
          origin = h("span", { class: "kv-origin ovr" }, "override");
        } else if (inherited) {
          origin = h("span", { class: "kv-origin" }, `inherited from ${inherited.from}`);
        } else {
          origin = h("span", { class: "kv-origin" }, "not set");
        }

        const editable = isBase || exp !== null || isEditingOverride;
        const currentValue = exp ? exp.value : isEditingOverride ? "" : inherited ? inherited.value : "";
        const valWrap = h("div", { class: "kv-input" });

        if (editable) {
          const multiline = currentValue.includes("\n");
          const ctrl = multiline
            ? h("textarea", {
                class: `cell${isRevealed ? "" : " masked"}`,
                name: `field_${f}`,
                rows: Math.min(8, Math.max(2, currentValue.split("\n").length)),
                value: currentValue,
                placeholder: isBase ? "enter value" : "enter override value",
                autocomplete: "off",
                autocorrect: "off",
                autocapitalize: "none",
                "aria-label": `${f} value`,
                "data-override-field": f,
                "data-focus-key": `ctrl:${id}`,
                ...notALogin,
              })
            : h("input", {
                type: isRevealed ? "text" : "password",
                name: `field_${f}`,
                value: currentValue,
                placeholder: isBase ? "enter value" : "enter override value",
                autocomplete: "off",
                autocorrect: "off",
                autocapitalize: "none",
                "aria-label": `${f} value`,
                "data-override-field": f,
                "data-focus-key": `ctrl:${id}`,
                ...notALogin,
              });
          ctrl.spellcheck = false;
          ctrl.addEventListener("input", () => {
            const s = saved.get(id);
            deleted.delete(id);
            if (s && ctrl.value === s.value) {
              draft.delete(id);
            } else if (!s && isEditingOverride && ctrl.value === "") {
              draft.delete(id);
            } else {
              draft.set(id, { field: f, key: activeKey, value: ctrl.value });
            }
            drawScopeBar();
            drawSavebar();
          });
          valWrap.append(ctrl instanceof HTMLTextAreaElement ? wrapGrowableTextarea(h, ctrl) : ctrl);
        } else {
          const disp = inherited
            ? h("span", { class: isRevealed ? "c-val" : "kv-dots" }, isRevealed ? (inherited.value === "" ? "(empty)" : inherited.value) : "••••••••••••••••")
            : h("span", { class: "muted" }, "—");
          valWrap.append(disp);
        }

        const canShow = editable || inherited !== null;
        const copyVal = editable ? currentValue : (inherited?.value ?? null);
        const showBtn = canShow
          ? h(
              "button",
              {
                class: "tbtn",
                type: "button",
                "aria-pressed": String(isRevealed),
                "aria-label": `${isRevealed ? "Hide" : "Show"} ${f}`,
                "data-focus-key": `show:${id}`,
                onclick: () => revealTicker(revealedFields, id, drawFields),
              },
              isRevealed ? "Hide" : "Show",
            )
          : null;
        const copyBtn =
          copyVal !== null && (exp !== null || inherited !== null)
            ? h("button", { class: "tbtn", type: "button", "aria-label": `Copy ${f}`, "data-focus-key": `copy:${id}`, onclick: () => copyFieldVal(entryName ?? (nameInput?.value.trim() || "secret"), f, copyVal) }, "Copy")
            : null;

        let scopeAction: HTMLButtonElement | null = null;
        if (isBase) {
          if (exp !== null || addedFields.some((a) => foldKey(a) === foldKey(f))) {
            scopeAction = h(
              "button",
              {
                class: "tbtn danger",
                type: "button",
                "aria-label": `Remove ${f}`,
                "data-focus-key": `act:${id}`,
                onclick: () => {
                  const idx = fields.indexOf(f);
                  const nextF = fields[idx + 1] ?? fields[idx - 1];
                  draft.delete(id);
                  if (saved.has(id)) deleted.add(id);
                  addedFields = addedFields.filter((a) => foldKey(a) !== foldKey(f));
                  drawFields(nextF);
                  drawSavebar();
                },
              },
              "Remove",
            );
          }
        } else if (exp !== null || isEditingOverride) {
          scopeAction = h(
            "button",
            {
              class: "tbtn",
              type: "button",
              "aria-label": `Reset ${f}`,
              "data-focus-key": `act:${id}`,
              onclick: () => {
                draft.delete(id);
                editingOverrides.delete(id);
                if (saved.has(id)) deleted.add(id);
                drawScopeBar();
                drawFields(f);
                drawSavebar();
              },
            },
            "Reset",
          );
        } else {
          scopeAction = h(
            "button",
            {
              class: "tbtn",
              type: "button",
              "aria-label": `Override ${f}`,
              "data-focus-key": `act:${id}`,
              onclick: () => {
                editingOverrides.add(id);
                drawFields();
                fieldRows.querySelector<HTMLElement>(`[data-override-field="${f}"]`)?.focus();
              },
            },
            "Override",
          );
        }

        return h(
          "div",
          { class: "kv-edit-row" },
          h("div", { class: "kv-key" }, h("span", { class: "kv-name" }, f), origin),
          valWrap,
          h("div", { class: "kv-act" }, showBtn, copyBtn, scopeAction),
        );
      });

      fieldRows.replaceChildren(...rowsEl, addRow);
      if (focusKey) {
        let restored = false;
        for (const el of fieldRows.querySelectorAll<HTMLElement>("[data-focus-key]")) {
          if (el.getAttribute("data-focus-key") === focusKey) {
            el.focus();
            restored = true;
            break;
          }
        }
        if (!restored && fallbackFocusField) {
          const nextId = cellId(fallbackFocusField, activeKey);
          fieldRows.querySelector<HTMLElement>(`[data-focus-key="act:${nextId}"], [data-override-field="${fallbackFocusField}"]`)?.focus() ?? addName.focus();
        } else if (!restored && activeEl) {
          addName.focus();
        }
      }
    }

    function sync(): void {
      const cur = allSaved();
      saved = savedCellsFromCurrent(cur);
      if (descInput.value === savedDesc) descInput.value = cur.description;
      savedDesc = cur.description;

      if (!initialScopePicked) {
        initialScopePicked = true;
        const scopes = allScopes();
        const hasBase = [...saved.values()].some((x) => x.key === "*:*");
        if (!hasBase && scopes.length > 1) activeKey = scopes[1];
      }

      drawHead();
      drawScopeBar();
      drawScopeAddBar();
      drawFields();
      drawSavebar();
    }

    descInput.addEventListener("input", drawSavebar);
    nameInput?.addEventListener("input", () => {
      setFieldInvalid(nameInput, false);
      drawSavebar();
    });

    const editForm = h(
      "form",
      { novalidate: true, ...notALogin },
      h(
        "div",
        { class: "detail-meta-fields" },
        nameInput ? labelled("Name", nameInput, "f") : null,
        labelled("Description", descInput, "f"),
      ),
      scopeBar,
      scopeAddBar,
      fieldRows,
      statusMsg,
      savebar,
    );
    editForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const { changes } = diff();
      const saveBtn = savebar.querySelector<HTMLButtonElement>('button[type="submit"]');
      void commitSave(saveBtn, changes);
    });
    const el = h("div", { class: "edit-view" }, head, sharesHost, editForm);
    el.addEventListener("keydown", (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
        const btn = savebar.querySelector<HTMLButtonElement>(".tbtn-primary");
        if (btn && !btn.disabled) {
          e.preventDefault();
          editForm.requestSubmit();
        }
      }
    });

    sync();
    return {
      el,
      sync,
      dirty: () => diff().changes.length > 0,
      cleanup: clearReveals,
    };
  }

  // -------------------------------------------------------------------------
  // Share / Request panel (Send a copy | Request values)

  async function openAskNew(): Promise<void> {
    if (!(await confirmLeave())) return;
    confirming = null;
    const panelEl = shareEl({
      name: "",
      description: "",
      env: "",
      context: "",
      editableName: true,
      canShare: false,
    });
    setDetail({ kind: "share", name: null }, panelEl);
    draw();
    detailPane.querySelector<HTMLElement>("input:not([type=checkbox])")?.focus();
  }

  async function openShare(name: string, activeScopeKey = "*:*"): Promise<void> {
    if (!(await confirmLeave())) return;
    confirming = null;
    selected = foldKey(name);
    const { env, context } = splitKey(activeScopeKey);
    const revisions = entryOf(v.entries, name).revisions;
    const cur = current(revisions);
    const hasAnyValue = cur.values.size > 0;
    const panelEl = shareEl({
      name,
      description: cur.description,
      env,
      context,
      canShare: hasAnyValue,
      revisions,
    });
    setDetail({ kind: "share", name }, panelEl);
    draw();
    detailPane.querySelector<HTMLElement>("input:not([type=checkbox])")?.focus();
  }

  function shareEl(src: ShareSource): HTMLElement {
    const revList = src.revisions ?? [];
    const cur = current(revList);
    const scopeKeys = uniqueFold(["*:*", ...[...cur.values.values()].map((x) => x.key)]).sort(scopeOrder);
    let selectedScope = scopeKeys.find((k) => foldKey(k) === foldKey(lookupKey(src.env, src.context))) ?? "*:*";

    const baseFieldNames = uniqueFold([...cur.values.values()].map((x) => x.field || "default")).sort(fieldOrder);
    const extraRequested: string[] = baseFieldNames.length ? [] : ["default"];

    const resolveField = (fieldName: string, env: string, context: string): string | null => {
      const direct = resolve(revList, fieldName, env, context);
      if (direct !== null) return direct;
      if (foldKey(fieldName) === "default") return resolve(revList, "", env, context);
      return null;
    };

    const initialCanShare = src.canShare && baseFieldNames.some((f) => {
      const { env, context } = splitKey(selectedScope);
      return resolveField(f, env, context) !== null;
    });
    let mode: ShareKind = initialCanShare ? "share" : "request";

    const backToPrev = () => (src.name ? void openRead(src.name) : void closeDetail());
    const backBtn = h("button", { class: "tbtn detail-back", type: "button", onclick: backToPrev }, "← Back");
    const title = h("h2", {});
    const cancelBtn = h("button", { class: "tbtn", type: "button", onclick: backToPrev }, "Cancel");
    const head = h("div", { class: "detail-head" }, backBtn, h("div", { class: "detail-title-group" }, title), h("div", { class: "row-actions" }, cancelBtn));

    const shareTab = h("button", { class: "scope-tab", type: "button", role: "tab" }, "Send a copy");
    const reqTab = h("button", { class: "scope-tab", type: "button", role: "tab" }, "Request values");
    const modeTabs = h("div", { class: "scope-rail", role: "tablist" }, shareTab, reqTab);
    const modeHint = h("p", { class: "e-note" });

    const secretNameInput = src.editableName ? text("", "e.g. stripe_api_key") : null;
    if (secretNameInput) {
      secretNameInput.name = "secret_name";
      secretNameInput.required = true;
      secretNameInput.addEventListener("input", () => setFieldInvalid(secretNameInput, false));
    }
    const descInput = src.editableName ? text(src.description, "optional note for recipient") : null;
    if (descInput) descInput.name = "description";

    const scopeSelect = h(
      "select",
      { id: `v-${++inputs}`, name: "scope" },
      ...scopeKeys.map((k) => h("option", { value: k, selected: foldKey(k) === foldKey(selectedScope) }, k === "*:*" ? "* base" : scopeLabel(k))),
    );
    const envOptInput = src.editableName ? text(src.env, "optional, e.g. prod") : null;
    if (envOptInput) envOptInput.name = "env";
    const ctxOptInput = src.editableName ? text(src.context, "optional, e.g. tenant-a") : null;
    if (ctxOptInput) ctxOptInput.name = "context";

    const recipient = h("input", {
      id: `v-${++inputs}`,
      name: "recipient",
      autocomplete: "off",
      autocorrect: "off",
      autocapitalize: "none",
      spellcheck: false,
      enterkeyhint: "done",
      required: true,
      placeholder: "e.g. Lars",
      ...notALogin,
    });
    recipient.addEventListener("input", () => setFieldInvalid(recipient, false));
    const expiry = h("select", { id: `v-${++inputs}`, name: "expires_in" }, ...([3600, 86400, 604800] as Expiry[]).map((s) => h("option", { value: String(s), selected: s === 86400 }, EXPIRY_LABEL[s])));

    const fieldChecks = new Map<string, boolean>();
    for (const f of [...baseFieldNames, ...extraRequested]) fieldChecks.set(foldKey(f), true);

    const fieldsBox = h("div", { class: "share-fields" });
    const addFieldRow = h("div", { class: "field-add-row" });
    const addFieldName = text("", "add field name");
    addFieldName.name = "extra_field_name";
    addFieldName.setAttribute("aria-label", "Extra field name");
    const addFieldErr = h("span", { class: "err", role: "alert", "aria-live": "assertive" });
    const err = h("span", { class: "err", role: "alert", "aria-live": "assertive" });
    addFieldName.addEventListener("input", () => setFieldInvalid(addFieldName, false));
    const createBtn = h("button", { class: "tbtn tbtn-primary", type: "submit" }, "Create link");

    const currentEnvCtx = () => {
      if (src.editableName) {
        const env = envOptInput!.value.trim();
        const context = ctxOptInput!.value.trim();
        return { env: env === "*" ? "" : env, context: context === "*" ? "" : context };
      }
      return splitKey(selectedScope);
    };

    function drawChecklist(): void {
      const { env, context } = currentEnvCtx();
      const allFields = uniqueFold([...baseFieldNames, ...extraRequested]).sort(fieldOrder);
      const rowsEls = allFields.map((f) => {
        const fk = foldKey(f);
        const val = resolveField(f, env, context);
        const hasVal = val !== null && val !== "";
        const disabled = mode === "share" && val === null;
        if (disabled) fieldChecks.set(fk, false);
        const checked = fieldChecks.get(fk) ?? !disabled;
        const box = h("input", {
          type: "checkbox",
          checked,
          disabled,
          "aria-label": f,
          onchange: () => {
            fieldChecks.set(fk, box.checked);
          },
        });
        const statusText =
          mode === "request"
            ? hasVal
              ? "pre-filled — they can check/change"
              : "empty — they fill in"
            : val !== null
              ? "included"
              : "not set in this scope";
        return h(
          "label",
          { class: "share-field-row" },
          box,
          h("span", { class: "kv-name" }, f),
          h("span", { class: "sf-status" }, statusText),
        );
      });
      fieldsBox.replaceChildren(...rowsEls);
    }

    const commitExtraField = () => {
      const fname = addFieldName.value.trim();
      if (!fname) {
        setFieldInvalid(addFieldName, true);
        addFieldErr.textContent = "Field name is required.";
        return addFieldName.focus();
      }
      if (!FIELD_RE.test(fname)) {
        setFieldInvalid(addFieldName, true);
        addFieldErr.textContent = "Use lowercase letters, digits, ., _, -.";
        return addFieldName.focus();
      }
      const fk = foldKey(fname);
      if (uniqueFold([...baseFieldNames, ...extraRequested]).some((x) => foldKey(x) === fk)) {
        setFieldInvalid(addFieldName, true);
        addFieldErr.textContent = `Field ${fname} is already listed.`;
        return addFieldName.focus();
      }
      extraRequested.push(fname);
      fieldChecks.set(fk, true);
      addFieldName.value = "";
      addFieldErr.textContent = "";
      drawChecklist();
    };
    addFieldName.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        if (isImeComposing(e)) return;
        commitExtraField();
      }
    });
    addFieldRow.append(addFieldName, h("button", { class: "tbtn", type: "button", onclick: commitExtraField }, "+ Add field"), addFieldErr);

    function syncMode(): void {
      const { env, context } = currentEnvCtx();
      const canShareHere = src.canShare && baseFieldNames.some((f) => resolveField(f, env, context) !== null);
      if (mode === "share" && !canShareHere) mode = "request";
      shareTab.disabled = !canShareHere;
      shareTab.setAttribute("aria-selected", String(mode === "share"));
      reqTab.setAttribute("aria-selected", String(mode === "request"));
      const req = mode === "request";
      title.textContent = req ? `Request ${src.name || "secret"}` : `Share ${src.name}`;
      modeHint.textContent = req
        ? "Ask someone to fill in or update values via a one-time encrypted link; you review their entry before saving."
        : "Send a one-time encrypted copy of the selected fields; the link closes once opened or deleted.";
      addFieldRow.hidden = !req;
      drawChecklist();
    }

    shareTab.addEventListener("click", () => {
      if (shareTab.disabled) return;
      mode = "share";
      syncMode();
    });
    reqTab.addEventListener("click", () => {
      mode = "request";
      syncMode();
    });
    scopeSelect.addEventListener("change", () => {
      selectedScope = scopeSelect.value;
      for (const f of baseFieldNames) {
        const { env, context } = currentEnvCtx();
        if (resolveField(f, env, context) !== null) fieldChecks.set(foldKey(f), true);
      }
      syncMode();
    });

    const form = h(
      "form",
      { novalidate: true, class: "share-form", ...notALogin },
      modeTabs,
      modeHint,
      secretNameInput ? labelled("Secret name", secretNameInput, "f") : null,
      descInput ? labelled("Purpose / description", descInput, "f") : null,
      h(
        "div",
        { class: "grid" },
        h("div", { class: "wide" }, h("label", { htmlFor: recipient.id }, "Recipient name"), recipient),
        h("div", {}, h("label", { htmlFor: expiry.id }, "Expires in"), expiry),
        src.editableName
          ? h("div", {}, labelled("Env (optional)", envOptInput!, "f"))
          : h("div", {}, h("label", { htmlFor: scopeSelect.id }, "Scope"), scopeSelect),
        src.editableName ? h("div", {}, labelled("Context (optional)", ctxOptInput!, "f")) : null,
      ),
      h("div", { class: "f" }, h("label", {}, "Fields"), fieldsBox, addFieldRow),
      h("div", { class: "e-foot" }, createBtn, err),
    );

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      err.textContent = "";
      const targetName = src.editableName ? secretNameInput!.value.trim() : src.name;
      if (!targetName) {
        if (secretNameInput) setFieldInvalid(secretNameInput, true);
        err.textContent = "Secret name is required.";
        return secretNameInput?.focus();
      }
      if (src.editableName && (targetName.length > 128 || CONTROL_OR_SPACE.test(targetName) || targetName.startsWith("-"))) {
        if (secretNameInput) setFieldInvalid(secretNameInput, true);
        err.textContent = "Secret name must be 1–128 bytes with no spaces or leading '-'.";
        return secretNameInput?.focus();
      }
      const { env, context } = currentEnvCtx();
      if (!validScopePart(env) || !validScopePart(context)) {
        err.textContent = "Env and context must not contain ':', whitespace, control chars, or '*'.";
        return (envOptInput ?? ctxOptInput)?.focus();
      }
      const rawRecipient = recipient.value.trim().replace(/\s+/g, " ");
      const normalized = normalizeShareName(recipient.value);
      if (!normalized) {
        setFieldInvalid(recipient, true);
        err.textContent = "Enter who this link is for.";
        return recipient.focus();
      }
      const allFields = uniqueFold([...baseFieldNames, ...extraRequested]).sort(fieldOrder);
      const picked: SharedField[] = [];
      for (const f of allFields) {
        if (!fieldChecks.get(foldKey(f))) continue;
        const val = resolveField(f, env, context);
        if (mode === "share" && val === null) continue;
        picked.push({ field: f || "default", value: val ?? "" });
      }
      if (!picked.length) {
        err.textContent = "Pick at least one field.";
        return;
      }

      createBtn.disabled = true;
      say("Creating link …");
      try {
        const secret: SharedSecret = {
          name: targetName,
          description: src.editableName ? descInput!.value.trim() : src.description,
          fields: picked,
          kind: mode,
        };
        const link = await run(() => createShare(host, u, location.origin, secret, recipient.value, Number(expiry.value) as Expiry, { env, context }));
        if (link === null) return;
        say("");
        form.replaceWith(createdEl(link, rawRecipient, targetName));
        await loadShares();
        draw();
      } catch (e2) {
        say("");
        err.textContent = messageOf(e2);
      } finally {
        createBtn.disabled = false;
      }
    });

    syncMode();
    return h("div", { class: "share-view-root" }, head, form);
  }

  function createdEl(link: string, recipientName: string, secretName: string): HTMLElement {
    const copyLink = h("button", { class: "tbtn tbtn-primary", type: "button" }, "Copy link");
    copyLink.addEventListener("click", async () => {
      try {
        await copy(link, (done) => active() && say(done ? "Clipboard cleared." : "This browser kept the link on the clipboard; Hort clears it on your next click or key press here.", done ? "ok" : "error"));
        say(`Link copied. The clipboard clears in ${CLIPBOARD_S}s.`, "ok");
      } catch (err) {
        say(messageOf(err), "error");
      }
    });
    const doneBtn = h(
      "button",
      {
        class: "tbtn",
        type: "button",
        onclick: () => {
          if (current(entryOf(v.entries, secretName).revisions).visible) void openRead(secretName);
          else openPending(secretName);
        },
      },
      "Done",
    );
    return h(
      "div",
      { class: "link-steps" },
      h(
        "div",
        { class: "link-step" },
        h("p", {}, h("strong", {}, "1. Send link (shown only once)")),
        h("p", { class: "c-val" }, link),
        h("div", { class: "row-actions" }, copyLink),
      ),
      h(
        "div",
        { class: "link-step" },
        h("p", {}, h("strong", {}, `2. Tell ${recipientName} to enter exact name: `), h("code", {}, recipientName)),
      ),
      h("p", { class: "e-note" }, "End-to-end encrypted in your browser. The key lives in the link #fragment + recipient name; the server sees ciphertext only, and five wrong names destroy the link."),
      h("div", { class: "e-foot" }, doneBtn),
    );
  }

  // -------------------------------------------------------------------------
  // Review & Pending panels

  function openPending(name: string): void {
    const listShares = activeSharesFor(name);
    const backBtn = h("button", { class: "tbtn detail-back", type: "button", onclick: () => void closeDetail() }, "← Secrets");
    const head = h(
      "div",
      { class: "detail-head" },
      backBtn,
      h("div", { class: "detail-title-group" }, h("span", { class: "detail-eyebrow" }, "Pending request"), h("h2", {}, name)),
      h("div", { class: "row-actions" }, h("button", { class: "tbtn", type: "button", onclick: () => void openEditor(name) }, "Add values")),
    );
    const nowS = Date.now() / 1000;
    const items = listShares.map((s) =>
      h(
        "div",
        { class: "kv-row" },
        h("div", { class: "kv-key" }, h("span", { class: "kv-name" }, s.recipient), h("span", { class: "kv-origin" }, s.env || s.context ? scopeLabel(lookupKey(s.env, s.context)) : "* base")),
        h("div", { class: "kv-val muted" }, shareTag(s, nowS) ?? ""),
        h(
          "div",
          { class: "kv-act" },
          s.state === "answered" ? h("button", { class: "tbtn tbtn-primary", type: "button", "aria-label": `Review answer from ${s.recipient}`, onclick: () => void openReview(s) }, "Review →") : null,
          s.state === "open" ? h("button", { class: "tbtn danger", type: "button", "aria-label": `Revoke link for ${s.recipient}`, onclick: () => void revoke(s) }, "Revoke") : null,
        ),
      ),
    );
    setDetail({ kind: "pending", name }, h("div", {}, head, h("div", { class: "kv-list" }, ...items)));
    draw();
  }

  async function openReview(s: OwnShare): Promise<void> {
    if (!(await confirmLeave())) return;
    confirming = null;
    selected = foldKey(s.name);
    let hideTimer: number | undefined;
    const backBtn = h("button", { class: "tbtn detail-back", type: "button", onclick: () => void closeDetail() }, "← Secrets");
    const head = h("div", { class: "detail-head" }, backBtn, h("div", { class: "detail-title-group" }, h("span", { class: "detail-eyebrow" }, `Answer from ${s.recipient}`), h("h2", {}, s.name)));
    const bodyBox = h("p", { class: "status" }, "Opening the answer …");
    const container = h("div", {}, head, bodyBox);
    setDetail({ kind: "review", name: s.name, cleanup: () => window.clearTimeout(hideTimer) }, container);
    draw();

    void (async () => {
      let answer: SharedAnswer | null;
      try {
        answer = await run(() => shareAnswer(host, s));
      } catch (e) {
        if (container.isConnected) bodyBox.textContent = messageOf(e);
        return;
      }
      if (!answer || !container.isConnected) return;
      bodyBox.replaceWith(reviewForm(s, answer, (t) => (hideTimer = t)));
    })();
  }

  function reviewForm(s: OwnShare, answer: SharedAnswer, onTimer: (t: number | undefined) => void): HTMLElement {
    const revisions = entryOf(v.entries, s.name).revisions;
    const cur = current(revisions);
    const savedDesc = cur.description;
    type Line = { label: string; now: string | null; got: string; box: HTMLInputElement; secret: boolean; field?: string; hadLegacy?: boolean };

    const lines: Line[] = answer.fields.map((f) => {
      const targetField = f.field || "default";
      const direct = resolve(revisions, targetField, s.env, s.context);
      const legacy = direct === null ? resolve(revisions, "", s.env, s.context) : null;
      const now = direct ?? legacy;
      const box = h("input", { type: "checkbox", checked: f.value !== "" && f.value !== now, disabled: f.value === "", "aria-label": `take ${targetField}` });
      return { label: targetField, now, got: f.value, box, secret: true, field: targetField, hadLegacy: legacy !== null };
    });
    if (answer.description !== "" && answer.description !== savedDesc) {
      const box = h("input", { type: "checkbox", checked: savedDesc === "", "aria-label": "take description" });
      lines.push({ label: "description", now: savedDesc || null, got: answer.description, box, secret: false });
    }

    let shownValues = false;
    let hideTimer: number | undefined;
    const cell = (value: string | null, secret: boolean) =>
      value === null
        ? h("span", { class: "muted" }, "(none)")
        : value === ""
          ? h("span", { class: "muted" }, "(empty)")
          : secret && !shownValues
            ? h("span", { class: "muted" }, "••••••••")
            : h("span", { class: "c-val" }, value);

    const tbody = h("tbody", {});
    const drawLines = () =>
      tbody.replaceChildren(
        ...lines.map((l) =>
          h(
            "tr",
            {},
            h("th", { scope: "row", class: "g-scope" }, l.label),
            h("td", { class: "val", "data-label": "current" }, cell(l.now, l.secret)),
            h("td", { class: "val", "data-label": "answer" }, cell(l.got, l.secret)),
            h("td", { class: "g-act" }, h("label", { class: "check" }, l.box, "Take")),
          ),
        ),
      );
    drawLines();

    const showButton = h("button", { class: "tbtn", type: "button", "aria-pressed": "false" }, "Show values");
    showButton.addEventListener("click", () => {
      window.clearTimeout(hideTimer);
      shownValues = !shownValues;
      showButton.textContent = shownValues ? "Hide values" : "Show values";
      showButton.setAttribute("aria-pressed", String(shownValues));
      if (shownValues) hideTimer = window.setTimeout(() => showButton.click(), REVEAL_S * 1000);
      onTimer(hideTimer);
      drawLines();
    });

    const err = h("span", { class: "err", role: "alert", "aria-live": "assertive" });
    const takeBtn = h("button", { class: "tbtn tbtn-primary", type: "button" });
    const declineBtn = h("button", { class: "tbtn danger", type: "button" }, "Decline");
    const cancelBtn = h("button", { class: "tbtn", type: "button", onclick: () => void closeDetail() }, "Close");

    const updateCount = () => {
      const n = lines.filter((l) => l.box.checked).length;
      takeBtn.textContent = n ? `Take ${n} & close` : "Close without taking";
    };
    for (const l of lines) l.box.addEventListener("change", updateCount);
    updateCount();

    const finish = async (task: () => Promise<void>, doneMsg: string) => {
      takeBtn.disabled = declineBtn.disabled = true;
      err.textContent = "";
      try {
        if ((await run(() => task().then(() => true))) === null) return;
      } catch (e) {
        err.textContent = messageOf(e);
        takeBtn.disabled = declineBtn.disabled = false;
        return;
      }
      window.clearTimeout(hideTimer);
      onTimer(undefined);
      await loadShares();
      if (current(entryOf(v.entries, s.name).revisions).visible) await openRead(s.name);
      else clearDetail();
      draw();
      say(doneMsg, "ok");
    };

    takeBtn.addEventListener("click", () => {
      const taken = lines.filter((l) => l.box.checked);
      const fields = taken.flatMap((l) => (l.field === undefined ? [] : [{ field: l.field, value: l.got }]));
      const description = taken.find((l) => l.field === undefined)?.got ?? null;
      const legacyDeletes: Change[] = taken
        .filter((l) => l.hadLegacy && l.field === "default")
        .map(() => ({ op: "delete" as const, field: "", key: lookupKey(s.env, s.context), value: "" }));

      void finish(async () => {
        if (legacyDeletes.length) {
          const changes: Change[] = [
            ...fields.map((f) => ({ op: "set" as const, field: f.field, key: lookupKey(s.env, s.context), value: f.value })),
            ...legacyDeletes,
            ...(description !== null ? [{ op: "describe" as const, field: "", key: "", value: description }] : []),
          ];
          if (changes.length) await write(host, u, s.name, changes);
          await revokeShare(host, s.id);
        } else {
          await takeAnswer(host, u, s, fields, description);
        }
      }, taken.length ? `Took ${taken.length} from ${s.recipient} into ${s.name}. The answer is deleted.` : "Closed. The answer is deleted.");
    });

    declineBtn.addEventListener("click", () => void finish(() => revokeShare(host, s.id), `Declined the answer from ${s.recipient}. It is deleted.`));

    const scopeText = envContext(s) ? `Scope: ${scopeLabel(lookupKey(s.env, s.context))}. ` : "Scope: * base. ";
    const tableCapId = `review-table-${++inputs}`;
    return h(
      "div",
      {},
      h("div", { class: "grid-bar" }, h("h3", {}, "Answer"), showButton),
      h(
        "div",
        { class: "table-wrapper", tabIndex: 0, role: "region", "aria-labelledby": tableCapId },
        h(
          "table",
          { class: "vgrid" },
          h("caption", { id: tableCapId, class: "visually-hidden" }, `Requested fields for ${s.name}`),
          h("thead", {}, h("tr", {}, h("th", { scope: "col", class: "dim" }, "Field"), h("th", { scope: "col", class: "dim" }, "Current"), h("th", { scope: "col", class: "dim" }, "Answer"), h("th", { scope: "col", class: "dim" }, "Take"))),
          tbody,
        ),
      ),
      h("p", { class: "e-note" }, `${scopeText}Nothing is saved until you take it.`),
      h("div", { class: "e-foot" }, takeBtn, declineBtn, cancelBtn, err),
    );
  }

  // -------------------------------------------------------------------------
  // Refresh & Keyboard

  async function refresh(): Promise<void> {
    refreshButton.disabled = true;
    synced.textContent = " · refreshing …";
    try {
      if ((await run(() => pull(host, u))) === null) return;
      await loadShares();
      draw();
      markSynced();
    } catch (err) {
      synced.textContent = "";
      say(messageOf(err), "error");
    } finally {
      refreshButton.disabled = false;
    }
  }

  function closePanelBack(inFilter: boolean): void {
    if (confirming) return closeConfirm();
    if (panel && (panel.kind === "edit" || panel.kind === "share" || panel.kind === "review" || panel.kind === "pending")) {
      const targetName = panel.name;
      if (targetName && current(entryOf(v.entries, targetName).revisions).visible) {
        void openRead(targetName);
        return;
      }
      return void closeDetail();
    }
    if (panel) return void closeDetail();
    if (inFilter && filter.value) {
      filter.value = "";
      draw();
    } else if (inFilter) filter.blur();
    else if (selected) selectOnly(null);
  }

  function onKey(e: KeyboardEvent): void {
    if (!active()) return document.removeEventListener("keydown", onKey);
    if (e.metaKey || e.ctrlKey || e.altKey || e.defaultPrevented) return;
    if (e.key === "Enter" && isImeComposing(e)) return;
    const t = e.target as HTMLElement;
    if (t !== document.body && !root.contains(t)) return;
    const focus: Focus =
      t === filter
        ? "filter"
        : t.closest(".detail-pane.editor") || t.matches("input, textarea, select")
          ? "editor"
          : t.closest("button")
            ? "button"
            : "list";
    const cmd = command(e.key, focus, confirming !== null);
    if (!cmd) return;
    e.preventDefault();
    const listIds = [...shown.map((r) => r.id), ...pendingOnly];
    const i = selected ? listIds.indexOf(selected) : -1;
    const selRow = rowById(selected);

    switch (cmd) {
      case "close":
        return closePanelBack(focus === "filter");
      case "first": {
        const firstId = listIds[0];
        if (!firstId) return;
        const r = rowById(firstId);
        if (r) void selectAndOpen(r.id, r.name);
        else selectOnly(firstId);
        focusSelected();
        return;
      }
      case "filter":
        filter.focus();
        return filter.select();
      case "down": {
        if (!listIds.length) return;
        const nextId = listIds[Math.min(i + 1, listIds.length - 1)];
        const r = rowById(nextId);
        if (r) void selectAndOpen(r.id, r.name);
        else selectOnly(nextId);
        focusSelected();
        return;
      }
      case "up": {
        if (i <= 0) return filter.focus();
        const prevId = listIds[i - 1];
        const r = rowById(prevId);
        if (r) void selectAndOpen(r.id, r.name);
        else selectOnly(prevId);
        focusSelected();
        return;
      }
      case "new":
        return void openEditor(null);
      case "ask":
        return void openAskNew();
      case "refresh":
        return void refresh();
      case "yes":
        return void (selRow && deleteGuarded(() => removeEntry(selRow.name)));
      case "no":
        return closeConfirm();
    }
    if (!selRow) return;
    if (cmd === "show") {
      void openRead(selRow.name).then(() => detailPane.querySelector<HTMLElement>(".kv-act button, .detail-head button")?.focus());
      return;
    }
    if (cmd === "edit") {
      void openEditor(selRow.name).then(() => detailPane.querySelector<HTMLElement>(".kv-input input, .kv-input textarea, .kv-act button")?.focus());
      return;
    }
    if (cmd === "delete") return askDelete(selRow.id);
    if (cmd === "share") return void openShare(selRow.name);
    if (cmd === "copy") {
      const val = primaryValue(selRow.name);
      if (val) void copySecret(selRow.name, val);
    }
  }

  filter.addEventListener("input", () => {
    confirming = null;
    draw();
  });
  newButton.addEventListener("click", () => void openEditor(null));
  askButton.addEventListener("click", () => void openAskNew());
  refreshButton.addEventListener("click", () => void refresh());
  document.addEventListener("keydown", onKey);

  body.replaceChildren(root);
  markSynced();
  draw();
  if (host.notice) say(host.notice.text, host.notice.kind);
  await loadShares();
  if (active()) draw();
}
