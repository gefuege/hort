// The /vault data path against a fake server (refused sessions, and a write
// that a fresh pull reads back), 1-row-per-secret list and filter, scope
// resolution + legacy "" -> "default" migration, and keyboard commands.
import { beforeEach, describe, expect, it } from "vitest";
import { b64Decode } from "../src/wire";
import { current, deriveAccountKeys, entryOf, history, resolve, type Op, type Revision } from "../web/vault-core";
import {
  buildEditorChanges,
  cellId,
  command,
  envContext,
  forgetVault,
  pull,
  resolveScopeField,
  rowLabel,
  rows,
  savedCellsFromCurrent,
  secondsLeft,
  sharedPrefix,
  SignInRequired,
  write,
  type Host,
} from "../web/vault-view";
import { createStatus, isImeComposing, type HFn } from "../web/ui";

async function unlockedVault() {
  const accountId = crypto.getRandomValues(new Uint8Array(16));
  return { accountId, keys: await deriveAccountKeys(crypto.getRandomValues(new Uint8Array(32)), accountId) };
}

// Stores pushed envelopes and serves them as pages, like POST/GET /revisions.
function fakeServer(refuse?: number) {
  const rows: { seq: number; id: string; ct: string }[] = [];
  let posts = 0;
  const host: Pick<Host, "api" | "ok"> = {
    async api(method, path, o) {
      if (refuse) return new Response("refused", { status: refuse });
      if (method === "POST") {
        posts++;
        const { revisions } = JSON.parse(o!.body!) as { revisions: { id: string; ct: string }[] };
        for (const r of revisions) rows.push({ seq: rows.length + 1, ...r });
        return Response.json({ accepted: revisions.map((r) => r.id), duplicate: [] });
      }
      const after = Number(new URL(path, "https://hort.test").searchParams.get("after"));
      const page = rows.filter((r) => r.seq > after);
      return Response.json({ revisions: page, cursor: page.at(-1)?.seq ?? after, more: false });
    },
    async ok<T>(res: Response) {
      if (!res.ok) throw new Error(await res.text());
      return (await res.json()) as T;
    },
  };
  return { host, rows, posts: () => posts };
}

beforeEach(forgetVault);

describe("vault-view", () => {
  it("turns 401 and 409 into a sign-in prompt and writes nothing", async () => {
    const u = await unlockedVault();
    for (const status of [401, 409]) {
      forgetVault();
      await expect(pull(fakeServer(status).host, u)).rejects.toBeInstanceOf(SignInRequired);
      await expect(write(fakeServer(status).host, u, "db", [{ op: "set", field: "default", key: "*:*", value: "v" }])).rejects.toBeInstanceOf(SignInRequired);
    }
    await expect(pull(fakeServer(409).host, u)).rejects.toThrow("signed in to a different account");
  });

  it("writes set and describe with the Append rule and reads them back in a fresh pull", async () => {
    const u = await unlockedVault();
    const { host, rows } = fakeServer();
    await write(host, u, "api", [{ op: "set", field: "token", key: "prod:*", value: "" }]);
    await write(host, u, "api", [
      { op: "set", field: "token", key: "prod:*", value: "second" },
      { op: "describe", field: "", key: "", value: "API token" },
    ]);
    expect(rows.length).toBe(3);
    expect(rows.every((r) => b64Decode(r.ct) !== null)).toBe(true);

    forgetVault(); // another tab: full pull from cursor 0
    const v = await pull(host, u);
    const revisions = v.entries.get("api")!;
    expect(resolve(revisions, "token", "prod", "")).toBe("second");
    expect(current(revisions).description).toBe("API token");
    const times = revisions.map((r) => r.recordedAt!);
    expect(times[1] > times[0] && times[2] > times[1]).toBe(true);
  });

  it("writes with another spelling land on the existing entry and key, keeping the first spelling", async () => {
    const u = await unlockedVault();
    const { host } = fakeServer();
    await write(host, u, "DHL-Developer-Portal", [{ op: "set", field: "token", key: "Prod:Heine", value: "first" }]);
    await write(host, u, "dhl-developer-portal", [{ op: "set", field: "TOKEN", key: "prod:HEINE", value: "second" }]);
    forgetVault();
    const v = await pull(host, u);
    expect([...v.entries.keys()]).toEqual(["DHL-Developer-Portal"]);
    const revisions = v.entries.get("DHL-Developer-Portal")!;
    expect(revisions.map((r) => [r.field, r.key])).toEqual([["token", "Prod:Heine"], ["token", "Prod:Heine"]]);
    expect(resolve(revisions, "Token", "PROD", "heine")).toBe("second");
    await write(host, u, "DHL-DEVELOPER-PORTAL", [{ op: "delete", field: "token", key: "prod:heine", value: "" }]);
    expect(current(entryOf(v.entries, "dhl-developer-portal").revisions).values.size).toBe(0);
  });

  it("spells env and context like the entry across fields and partner parts", async () => {
    const u = await unlockedVault();
    const { host } = fakeServer();
    await write(host, u, "X", [{ op: "set", field: "password", key: "PROD:Heine", value: "v" }]);
    await write(host, u, "x", [{ op: "set", field: "password", key: "prod:x", value: "v" }]);
    const saved = await write(host, u, "x", [{ op: "set", field: "user", key: "dev:heine", value: "v" }]);
    expect([saved.name, saved.written[0].key]).toEqual(["X", "dev:Heine"]);
    forgetVault();
    const result = rows((await pull(host, u)).entries, "");
    expect(result.rows).toHaveLength(1);
    expect(result.rows[0]).toMatchObject({ name: "X", fields: ["password", "user"], scopes: ["PROD:Heine", "PROD:x", "dev:Heine"], values: 3 });
  });

  it("sends a batch of set, delete and describe changes as one write", async () => {
    const u = await unlockedVault();
    const { host, rows, posts } = fakeServer();
    await write(host, u, "erp", [
      { op: "set", field: "url", key: "*:*", value: "https://test" },
      { op: "set", field: "token", key: "*:*", value: "t0" },
      { op: "set", field: "token", key: "prod:*", value: "t1" },
    ]);
    expect(posts()).toBe(1);

    await write(host, u, "erp", [
      { op: "set", field: "token", key: "staging:otto", value: "new" },
      { op: "set", field: "token", key: "*:*", value: "changed" },
      { op: "delete", field: "token", key: "prod:*", value: "" },
      { op: "describe", field: "", key: "", value: "ERP API" },
    ]);
    expect(posts()).toBe(2);
    expect(rows.length).toBe(7);

    const c = current((await pull(host, u)).entries.get("erp")!);
    expect(c.description).toBe("ERP API");
    expect([...c.values.values()].map((x) => `${x.field}|${x.key}|${x.value}`).sort()).toEqual(["token|*:*|changed", "token|staging:otto|new", "url|*:*|https://test"]);
  });

  it("refuses an invalid write before anything is sent", async () => {
    const u = await unlockedVault();
    const { host, rows } = fakeServer();
    await expect(write(host, u, "has space", [{ op: "set", field: "default", key: "*:*", value: "v" }])).rejects.toThrow("does not meet the rules");
    await expect(write(host, u, "db", [{ op: "set", field: "default", key: "a:b:c", value: "v" }])).rejects.toThrow("env and context");
    expect(rows).toEqual([]);
  });

  it("migrates a legacy empty field to default atomically on edit and save", async () => {
    const u = await unlockedVault();
    const { host, posts } = fakeServer();
    await write(host, u, "npm", [{ op: "set", field: "", key: "*:*", value: "legacy-token" }]);
    forgetVault();
    const v = await pull(host, u);
    const cur = current(v.entries.get("npm")!);
    const saved = savedCellsFromCurrent(cur);
    expect(saved.get(cellId("default", "*:*"))).toEqual({ field: "default", key: "*:*", value: "legacy-token", legacyEmptyField: true });

    const draft = new Map([[cellId("default", "*:*"), { field: "default", key: "*:*", value: "rotated-token" }]]);
    const { changes, logicalCount } = buildEditorChanges({ saved, draft, deleted: new Set(), savedDesc: "", nextDesc: "" });
    expect(logicalCount).toBe(1);
    expect(changes).toEqual([
      { op: "set", field: "default", key: "*:*", value: "rotated-token" },
      { op: "delete", field: "", key: "*:*", value: "" },
    ]);

    const beforePosts = posts();
    await write(host, u, "npm", changes);
    expect(posts()).toBe(beforePosts + 1);

    forgetVault();
    const v2 = await pull(host, u);
    const revs = v2.entries.get("npm")!;
    expect(resolve(revs, "default", "", "")).toBe("rotated-token");
    expect(resolve(revs, "", "", "")).toBeNull();
    expect(rows(v2.entries, "").rows[0].fields).toEqual(["default"]);
  });

  it("resolves scope inheritance and builds delete changes for legacy and named fields", () => {
    const cur = current([
      { id: "1", recordedAt: 1n, op: "set", field: "", key: "*:*", value: "base-pw" },
      { id: "2", recordedAt: 2n, op: "set", field: "default", key: "prod:*", value: "prod-pw" },
      { id: "3", recordedAt: 3n, op: "set", field: "api_key", key: "*:*", value: "base-key" },
      { id: "4", recordedAt: 4n, op: "set", field: "api_key", key: "prod:tenant-a", value: "tenant-key" },
    ]);
    const saved = savedCellsFromCurrent(cur);
    const draft = new Map<string, { field: string; key: string; value: string }>();
    const deleted = new Set<string>();

    expect(resolveScopeField(saved, draft, deleted, "default", "*:*")).toEqual({ source: "base", value: "base-pw" });
    expect(resolveScopeField(saved, draft, deleted, "default", "prod:*")).toEqual({ source: "ovr", value: "prod-pw" });
    expect(resolveScopeField(saved, draft, deleted, "default", "prod:tenant-a")).toEqual({ source: "inherited", value: "prod-pw", from: "prod" });
    expect(resolveScopeField(saved, draft, deleted, "api_key", "prod:tenant-a")).toEqual({ source: "ovr", value: "tenant-key" });
    expect(resolveScopeField(saved, draft, deleted, "api_key", "staging:*")).toEqual({ source: "inherited", value: "base-key", from: "base" });
    expect(resolveScopeField(saved, draft, deleted, "missing", "staging:*")).toEqual({ source: "unset", value: null });

    // Resetting prod:* default override and removing legacy base default field:
    deleted.add(cellId("default", "prod:*"));
    deleted.add(cellId("default", "*:*"));
    const { changes } = buildEditorChanges({ saved, draft, deleted, savedDesc: "", nextDesc: "" });
    expect(changes).toEqual([
      { op: "delete", field: "default", key: "prod:*", value: "" },
      { op: "delete", field: "", key: "*:*", value: "" },
    ]);
  });
});

let seq = 0n;
const rev = (op: Op, field = "", key = "", value = ""): Revision => ({ id: `r${++seq}`, recordedAt: seq, op, field, key, value });

describe("legacy duplicates", () => {
  // An older Hort could store env TEST next to env test, and the name in two spellings.
  const stored = new Map<string, Revision[]>([
    ["DHL-Developer-Portal", [rev("set", "api-secret", "TEST:*", "older")]],
    ["dhl-developer-portal", [rev("set", "api-secret", "test:*", "newest")]],
  ]);

  it("shows one row with the first spelling and the newest value", () => {
    const result = rows(stored, "");
    expect(result.secrets).toBe(1);
    expect(result.rows.map((r) => [r.name, r.fields, r.scopes, r.values])).toEqual([["DHL-Developer-Portal", ["api-secret"], ["TEST:*"], 1]]);
  });

  it("keeps the older value in the history and resolves in any case", () => {
    const entry = entryOf(stored, "DHL-DEVELOPER-PORTAL");
    expect(entry.name).toBe("DHL-Developer-Portal");
    expect(history(entry.revisions).map((r) => r.value)).toEqual(["older", "newest"]);
    expect(resolve(entry.revisions, "API-Secret", "Test", "")).toBe("newest");
  });
});

describe("vault rows", () => {
  const entries = new Map<string, Revision[]>([
    ["stripe", [rev("set", "secret_key", "prod:tenant-a", "a"), rev("set", "secret_key", "staging:*", "s"), rev("describe", "", "", "Payments")]],
    ["db", [rev("set", "password", "prod:*", "p"), rev("set", "username", "*:*", "u")]],
    ["npm", [rev("set", "", "*:*", "n")]],
    ["notes", [rev("describe", "", "", "only a description")]],
    ["gone", [rev("set", "", "*:*", "x"), rev("delete-entry")]],
  ]);

  it("finds the prefix a name shares with the name above, cut at a separator and never the whole name", () => {
    expect(sharedPrefix("aaas-cert.api-key", "aaas-cert.auth-flow")).toBe(10);
    expect(sharedPrefix("delife.mssql2019.snapshot.password", "delife.mssql2019.snapshot.user")).toBe(26);
    expect(sharedPrefix("APP_BASE_URL", "MAIL_FROM")).toBe(0);
    expect(sharedPrefix("stripe", "stripe_key")).toBe(0);
    expect(sharedPrefix("stripe.key", "stripe")).toBe(0);
    expect(sharedPrefix("", "npm")).toBe(0);
  });

  it("marks the shared prefix on each secret row", () => {
    const e = new Map<string, Revision[]>([
      ["aaas-cert.api-key", [rev("set", "default", "*:*", "a")]],
      ["aaas-cert.auth-flow", [rev("set", "default", "*:*", "b"), rev("set", "x", "*:*", "c")]],
    ]);
    expect(rows(e, "").rows.map((x) => x.prefix)).toEqual([0, 10]);
    expect(rows(e, "auth").rows.map((x) => x.prefix)).toEqual([0]);
  });

  it("combines env and context in one label, an empty env staying empty", () => {
    expect(envContext({ env: "prod", context: "delife" })).toBe("prod · delife");
    expect(envContext({ env: "prod", context: "" })).toBe("prod");
    expect(envContext({ env: "", context: "tenant-a" })).toBe(" · tenant-a");
    expect(envContext({ env: "", context: "" })).toBe("");
  });

  it("lists one row per visible secret with normalized field names and scopes", () => {
    const r = rows(entries, "");
    expect(r.secrets).toBe(4);
    expect(r.values).toBe(5);
    expect(r.rows.map((x) => [x.name, x.fields, x.scopes, x.values])).toEqual([
      ["db", ["password", "username"], ["*:*", "prod:*"], 2],
      ["notes", [], [], 0],
      ["npm", ["default"], ["*:*"], 1],
      ["stripe", ["secret_key"], ["prod:tenant-a", "staging:*"], 2],
    ]);
    expect(rowLabel(r.rows[0])).toBe("db · password, username · base, prod");
    expect(rowLabel(r.rows[2])).toBe("npm · default · base");
    expect(rowLabel(r.rows[3])).toBe("stripe · secret_key · prod/tenant-a, staging");
    expect(rowLabel({ name: "apple", fields: ["app_specific_password"], scopes: ["*:*", "*:gf", "*:leitstand"] })).toBe(
      "apple · app_specific_password · base, */gf, */leitstand",
    );
  });

  it("matches secrets by name, description, field names or scopes", () => {
    expect(rows(entries, "username").rows.map((r) => r.name)).toEqual(["db"]);
    expect(rows(entries, "prod").rows.map((r) => r.name)).toEqual(["db", "stripe"]);
    expect(rows(entries, "payments staging").rows.map((r) => r.name)).toEqual(["stripe"]);
    expect(rows(entries, "DB").rows.map((r) => r.name)).toEqual(["db"]);
    expect(rows(entries, "default").rows.map((r) => r.name)).toEqual(["npm"]);
    expect(rows(entries, "tenant-a").rows.map((r) => r.name)).toEqual(["stripe"]);
    expect(rows(entries, "nothing-like-this").rows).toEqual([]);
  });
});

describe("vault keys", () => {
  it("maps keys by focus: list shortcuts, filter hand-off, editor typing, inline confirm", () => {
    expect(["/", "ArrowDown", "ArrowUp", "Enter", "c", "e", "s", "d", "n", "a", "r"].map((k) => command(k, "list", false))).toEqual([
      "filter",
      "down",
      "up",
      "show",
      "copy",
      "edit",
      "share",
      "delete",
      "new",
      "ask",
      "refresh",
    ]);
    expect(command("s", "editor", false)).toBeNull();
    expect(command("s", "list", true)).toBeNull();
    expect(command("x", "list", false)).toBeNull();
    expect(command("ArrowDown", "filter", false)).toBe("first");
    expect(command("Enter", "filter", false)).toBe("first");
    expect(command("n", "filter", false)).toBeNull();
    expect(command("c", "editor", false)).toBeNull();
    expect(command("Enter", "button", false)).toBeNull();
    expect(command("c", "button", false)).toBe("copy");
    expect([command("y", "list", true), command("a", "list", true), command("n", "list", true), command("c", "list", true)]).toEqual(["yes", null, "no", null]);
    expect(command("a", "list", false)).toBe("ask");
    expect(command("a", "editor", true)).toBeNull();
    for (const focus of ["list", "filter", "editor", "button"] as const) expect(command("Escape", focus, true)).toBe("close");
  });
});

describe("secondsLeft", () => {
  it("counts down to a deadline from the clock, not from ticks", () => {
    expect(secondsLeft(30_000, 0)).toBe(30);
    expect(secondsLeft(30_000, 29_001)).toBe(1);
    expect(secondsLeft(30_000, 30_000)).toBe(0);
    expect(secondsLeft(30_000, 95_000)).toBe(0);
  });
});

describe("ui accessibility helpers", () => {
  it("detects IME composition across standard isComposing and Safari keyCode 229", () => {
    expect(isImeComposing({ isComposing: true, keyCode: 13 } as KeyboardEvent)).toBe(true);
    expect(isImeComposing({ isComposing: false, keyCode: 229 } as KeyboardEvent)).toBe(true);
    expect(isImeComposing({ isComposing: false, keyCode: 13 } as KeyboardEvent)).toBe(false);
  });

  it("separates polite status from assertive alert, hides rapid visual suffix, and deduplicates VoiceOver repeats", () => {
    type NodeStub = {
      tag: string;
      attrs: Record<string, string>;
      className: string;
      textContent: string;
      children: (NodeStub | string)[];
      setAttribute: (k: string, v: string) => void;
    };
    const h: HFn = ((tag: string, props: Record<string, unknown> = {}, ...children: unknown[]) => {
      const attrs: Record<string, string> = {};
      let className = "";
      for (const [k, v] of Object.entries(props)) {
        if (k === "class") className = String(v);
        else if (v !== undefined && v !== false) attrs[k] = String(v);
      }
      return {
        tag,
        attrs,
        className,
        textContent: "",
        children: children as (NodeStub | string)[],
        setAttribute(k: string, v: string) {
          attrs[k] = v;
        },
      };
    }) as unknown as HFn;

    const status = createStatus(h);
    const [polite, assertive, visual] = (status.el as unknown as NodeStub).children as NodeStub[];
    expect(polite.attrs.role).toBe("status");
    expect(assertive.attrs.role).toBe("alert");
    expect(visual.attrs["aria-hidden"]).toBe("true");

    status.set("Copied.", "ok", " · clears in 30s");
    expect(polite.textContent).toBe("Copied.");
    expect(assertive.textContent).toBe("");
    expect(visual.textContent).toBe(" · clears in 30s");

    status.set("Copied.", "ok", " · clears in 29s");
    expect(polite.textContent).toBe("Copied.\u00A0");
    expect(visual.textContent).toBe(" · clears in 29s");

    status.set("Failed", "error");
    expect(polite.textContent).toBe("");
    expect(visual.textContent).toBe("");
    expect(assertive.textContent).toBe("Failed");
  });
});
