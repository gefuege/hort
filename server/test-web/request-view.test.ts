// /r/<id>: the one write that answers a request, for a request of several
// fields and for the single-field form an older Hort creates.
import { afterEach, describe, expect, it, vi } from "vitest";
import requestVectors from "../../spec/vectors/request.json";
import keyVectors from "../../spec/vectors/keys.json";
import { b64Decode, b64Encode, hexDecode } from "../src/wire";
import { fulfill, requestView, type Host } from "../web/request-view";
import { current, deriveAccountKeys, openRequestMeta, openRevision, resolve, sealRevision, type Revision } from "../web/vault-core";

const hex = (s: string) => hexDecode(s, s.length / 2)!;

// Records every call; answers fulfill with 200.
function fakeServer() {
  const calls: { method: string; path: string; body?: string }[] = [];
  const host: Pick<Host, "api" | "ok"> = {
    async api(method, path, o) {
      calls.push({ method, path, body: o?.body });
      return Response.json({ accepted: [], duplicate: [] });
    },
    async ok<T>(res: Response) {
      return (await res.json()) as T;
    },
  };
  return { host, calls };
}

async function vectorRequest(i: number) {
  const v = requestVectors.vectors.meta[i];
  const keys = await deriveAccountKeys(hex(keyVectors.vectors[0].vk_hex), hex(v.account_id_hex));
  return { keys, id: v.request_id, meta: await openRequestMeta(keys, v.request_id, b64Decode(v.meta_ct_base64)!) };
}

async function sent(keys: Awaited<ReturnType<typeof deriveAccountKeys>>, body: string) {
  const { revisions } = JSON.parse(body) as { revisions: { id: string; ct: string }[] };
  return Promise.all(revisions.map(async (r) => openRevision(keys, r.id, b64Decode(r.ct)!)));
}

describe("request-view fulfill", () => {
  it("stores every field of a request in one write", async () => {
    const { keys, id, meta } = await vectorRequest(0);
    expect(meta.fields).toEqual(["client_id", "secret"]);
    const { host, calls } = fakeServer();
    await fulfill(host, keys, id, meta, new Map(), ["cid-1", "sec-1"]);
    expect(calls.map((c) => [c.method, c.path])).toEqual([["POST", `/api/v1/requests/${id}/fulfill`]]);
    const opened = await sent(keys, calls[0].body!);
    const revisions: Revision[] = opened.map((o) => o.revision);
    expect(opened.every((o) => o.name === "stripe")).toBe(true);
    expect(revisions.map((r) => [r.op, r.field, r.key])).toEqual([["set", "client_id", "prod:*"], ["set", "secret", "prod:*"], ["describe", "", ""]]);
    expect(resolve(revisions, "client_id", "prod", "")).toBe("cid-1");
    expect(resolve(revisions, "SECRET", "prod", "")).toBe("sec-1");
    expect(current(revisions).description).toBe("Payments for the shop");
  });

  it("answers a single-field request of an older Hort, normalizing empty field to default", async () => {
    const { keys, id, meta } = await vectorRequest(1);
    expect(meta.fields).toEqual([""]);
    const { host, calls } = fakeServer();
    await fulfill(host, keys, id, meta, new Map(), ["key-1"]);
    const revisions = (await sent(keys, calls[0].body!)).map((o) => o.revision);
    expect(revisions.map((r) => [r.op, r.field, r.key])).toEqual([["set", "default", "prod:*"], ["describe", "", ""]]);
    expect(resolve(revisions, "default", "prod", "")).toBe("key-1");
  });

  it("sends nothing when a value breaks the write rules", async () => {
    const { keys, id, meta } = await vectorRequest(0);
    const { host, calls } = fakeServer();
    await expect(fulfill(host, keys, id, meta, new Map(), ["ok", "x".repeat(70_000)])).rejects.toThrow();
    expect(calls).toEqual([]);
  });
});

type FakeEl = {
  tag: string;
  className: string;
  textContent: string;
  id: string;
  type: string;
  value: string;
  hidden: boolean;
  disabled: boolean;
  checked: boolean;
  htmlFor: string;
  isConnected: boolean;
  attrs: Record<string, string>;
  children: (FakeEl | string)[];
  listeners: Record<string, ((e: unknown) => unknown)[]>;
  append: (...nodes: unknown[]) => void;
  replaceChildren: (...nodes: unknown[]) => void;
  addEventListener: (ev: string, fn: (e: unknown) => unknown) => void;
  setAttribute: (k: string, v: string) => void;
  focus: () => void;
  click: () => void;
};

function createFakeDom() {
  const mk = (tag: string, props: Record<string, unknown> = {}, ...children: unknown[]): FakeEl => {
    const el: FakeEl = {
      tag,
      className: "",
      textContent: "",
      id: "",
      type: "",
      value: "",
      hidden: false,
      disabled: false,
      checked: false,
      htmlFor: "",
      isConnected: true,
      attrs: {},
      children: [],
      listeners: {},
      append(...nodes) {
        for (const n of nodes) if (n !== null && n !== false && n !== undefined) this.children.push(n as FakeEl | string);
      },
      replaceChildren(...nodes) {
        this.children = [];
        this.append(...nodes);
      },
      addEventListener(ev, fn) {
        (this.listeners[ev] ??= []).push(fn);
      },
      setAttribute(k, v) {
        this.attrs[k] = v;
      },
      focus() {},
      click() {
        for (const fn of this.listeners.click ?? []) fn({ preventDefault() {} });
      },
    };
    for (const [k, v] of Object.entries(props)) {
      if (v === undefined || v === false) continue;
      if (k === "class") el.className = String(v);
      else if (k === "id" || k === "type" || k === "value" || k === "hidden" || k === "disabled" || k === "checked" || k === "htmlFor") (el as Record<string, unknown>)[k] = v;
      else el.attrs[k] = String(v);
    }
    el.append(...children);
    return el;
  };
  const walk = (root: FakeEl, pred: (el: FakeEl) => boolean, out: FakeEl[] = []): FakeEl[] => {
    if (pred(root)) out.push(root);
    for (const c of root.children) if (typeof c !== "string") walk(c, pred, out);
    return out;
  };
  const textOf = (el: FakeEl | string): string => (typeof el === "string" ? el : el.textContent + el.children.map(textOf).join(""));
  return { mk, walk, textOf };
}

describe("requestView DOM behavior", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("renders guided field cards with new/replace badges, show/hide + multi-line toggles, and stores normalized fields", async () => {
    const { keys, id, meta } = await vectorRequest(0);
    const v = requestVectors.vectors.meta[0];
    const existingRev: Revision = { id: "00112233445566778899aabbccddeeff", recordedAt: 1n, op: "set", field: "client_id", key: "prod:*", value: "old-cid" };
    const existingCt = b64Encode(await sealRevision(keys, meta.name, existingRev));
    const fulfilledBodies: string[] = [];
    let doneText: string | undefined;

    vi.stubGlobal("document", { addEventListener() {}, removeEventListener() {} });

    const dom = createFakeDom();
    const main = dom.mk("main");
    const host: Host = {
      h: dom.mk as unknown as Host["h"],
      messageOf: (e) => (e instanceof Error ? e.message : String(e)),
      async api(method, path, o) {
        if (path === `/api/v1/requests/${id}`) return Response.json({ status: "pending", meta_ct: v.meta_ct_base64, revision_ids: [] });
        if (path.startsWith("/api/v1/revisions")) {
          const after = Number(new URL(path, "https://hort.test").searchParams.get("after"));
          const revs = after === 0 ? [{ id: existingRev.id, ct: existingCt }] : [];
          return Response.json({ revisions: revs, cursor: 1, more: false });
        }
        if (method === "POST" && path === `/api/v1/requests/${id}/fulfill`) {
          fulfilledBodies.push(o!.body!);
          return Response.json({ accepted: [], duplicate: [] });
        }
        return new Response("not found", { status: 404 });
      },
      async ok<T>(res: Response) {
        if (!res.ok) throw new Error(await res.text());
        return (await res.json()) as T;
      },
      keys: () => keys,
      sessionLost: () => {},
      login: () => {},
      done: (text) => {
        doneText = text;
      },
    };

    await requestView(main as unknown as HTMLElement, host, `/r/${id}`);

    const text = dom.textOf(main);
    expect(text).toContain("> your coding agent needs a secret");
    expect(dom.walk(main, (e) => e.className.includes("guide-box"))).toHaveLength(1);
    expect(dom.walk(main, (e) => e.className.includes("trust-box"))).toHaveLength(1);

    const badges = dom.walk(main, (e) => e.className.includes("fc-badge")).map((e) => [e.className, dom.textOf(e)]);
    expect(badges).toEqual([
      ["fc-badge replace", "replaces current value — history kept"],
      ["fc-badge new", "new field"],
    ]);

    const firstInput = dom.walk(main, (e) => e.id === "f-value-0")[0];
    const secondInput = dom.walk(main, (e) => e.id === "f-value-1")[0];
    const secondMulti = dom.walk(main, (e) => e.id === "f-value-multi-1")[0];
    const secondLabel = dom.walk(main, (e) => e.tag === "label" && e.htmlFor === "f-value-1")[0];
    expect(secondLabel.id).toBe("f-label-1");
    expect(secondMulti.attrs["aria-labelledby"]).toBe("f-label-1");
    const showButtons = dom.walk(main, (e) => e.tag === "button" && dom.textOf(e) === "show");
    expect(showButtons[0].attrs["aria-label"]).toBe("show client_id");
    expect(firstInput.type).toBe("password");
    showButtons[0].click();
    expect(firstInput.type).toBe("text");
    expect(showButtons[0].textContent).toBe("hide");
    expect(showButtons[0].attrs["aria-label"]).toBe("hide client_id");

    // Multi-line toggle moves typed text to textarea and hides the password-field show button.
    firstInput.value = "new-cid";
    secondInput.value = "line1";
    const multiCheck = dom.walk(main, (e) => e.id === "f-multiline-1")[0];
    multiCheck.checked = true;
    multiCheck.listeners.change[0]({});
    expect(secondInput.hidden).toBe(true);
    expect(secondMulti.hidden).toBe(false);
    expect(secondMulti.value).toBe("line1");
    expect(showButtons[1].hidden).toBe(true);
    secondMulti.value = "line1\nline2";

    await dom.walk(main, (e) => e.tag === "form")[0].listeners.submit[0]({ preventDefault() {} });
    expect(doneText).toBe('Stored. Your agent can read "stripe" now.');
    const storedRevs = (await sent(keys, fulfilledBodies[0])).map((o) => o.revision);
    expect(storedRevs.find((r) => r.field === "secret")?.value).toBe("line1\nline2");
  });
});
