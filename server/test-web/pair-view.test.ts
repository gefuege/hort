import { describe, expect, it, vi } from "vitest";
import { b64urlEncode, concat, hexDecode, str } from "../src/wire";
import { parsePairingToken } from "../web/pair-core";
import { pairingView, type Host } from "../web/pair-view";

const pub = hexDecode("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 65)!;
const tokenOf = (meta = { name: "work-laptop", action: "enroll", account: "" }) => b64urlEncode(concat([pub, str(JSON.stringify(meta))]));

// Small DOM surface used by the pairing form, with real event handlers and no automatic clicks.
class Element {
  children: (Element | string)[] = [];
  listeners: Record<string, ((e: { preventDefault: () => void }) => unknown)[]> = {};
  attrs: Record<string, unknown> = {};
  isConnected = true;
  value = "";
  textContent = "";
  disabled = false;
  className = "";
  id = "";
  constructor(public tag: string) {}
  append(...nodes: (Element | string | null | undefined | false)[]) { this.children.push(...nodes.filter((n): n is Element | string => n !== null && n !== undefined && n !== false)); }
  replaceChildren(...nodes: (Element | string | null | undefined | false)[]) { this.children = []; this.append(...nodes); }
  setAttribute(name: string, value: string) { this.attrs[name] = value; }
  addEventListener(name: string, fn: (e: { preventDefault: () => void }) => unknown) { (this.listeners[name] ??= []).push(fn); }
  focus() {}
  fire(event: string) { for (const fn of this.listeners[event] ?? []) fn({ preventDefault() {} }); }
  all(): Element[] { return [this, ...this.children.flatMap((c) => typeof c === "string" ? [] : c.all())]; }
  text(): string { return this.textContent + this.children.map((c) => typeof c === "string" ? c : c.text()).join(" "); }
}
const h = (tag: string, props: Record<string, unknown> = {}, ...children: (Element | string | null | undefined | false)[]) => {
  const el = new Element(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value as (e: { preventDefault: () => void }) => unknown);
    else if (key in el) (el as unknown as Record<string, unknown>)[key] = value;
    else el.attrs[key] = value;
  }
  el.append(...children);
  return el;
};
const vault = () => ({ accountId: new Uint8Array(16), vk: new Uint8Array(32).fill(7) });
async function setup(overrides: Partial<Host> = {}) {
  const body = new Element("div");
  const u = vault();
  const api = vi.fn(async () => new Response(null, { status: 204 }));
  const host: Host = { h: h as unknown as Host["h"], api, messageOf: (err) => (err as Error).message, unlocked: () => u, token: tokenOf(), origin: "https://hort.pm", open: vi.fn(), close: vi.fn(), unlock: vi.fn(), sessionLost: vi.fn(), ...overrides };
  await pairingView(body as unknown as HTMLElement, host);
  const code = body.all().find((el) => el.attrs.name === "pairing_code");
  const approval = body.all().find((el) => el.tag === "form");
  return { body, host, api, code, approval };
}

describe("pairing approval", () => {
  it("requires a correct terminal code and an explicit submit, without extra instructions on the request", async () => {
    const { body, host, api, code, approval } = await setup();
    expect(api).not.toHaveBeenCalled();
    expect(body.text()).toContain("work-laptop");
    expect(body.text()).toContain("every secret");
    expect(body.text()).toContain("Never enter a code supplied by another person");
    expect(body.text()).not.toContain("Copy command");
    expect(body.all().some((el) => el.attrs.name === "pairing_link")).toBe(false);
    code!.value = "000000";
    approval!.fire("submit");
    expect(api).not.toHaveBeenCalled();
    expect(body.text()).toContain("does not match");
    code!.value = (await parsePairingToken(tokenOf())).code;
    expect(api).not.toHaveBeenCalled();
    approval!.fire("submit");
    await vi.waitFor(() => expect(host.close).toHaveBeenCalledWith("Approved “work-laptop”. Finish in your terminal.", "ok"));
    expect(api).toHaveBeenCalledOnce();
    const call = api.mock.calls[0] as unknown as [string, string, { body: string }];
    expect(call.slice(0, 2)).toEqual(["POST", "/api/v1/pair/approve"]);
    expect(Object.keys(JSON.parse(call[2].body)).sort()).toEqual(["box", "id"]);
  });

  it("blocks locked vaults and unlock requests for another account", async () => {
    const locked = await setup({ unlocked: () => null });
    expect(locked.code).toBeUndefined();
    expect(locked.api).not.toHaveBeenCalled();
    expect(locked.body.text()).toContain("Sign in and unlock");
    const wrong = await setup({ token: tokenOf({ name: "other-device", action: "unlock", account: "00000000000000000000000004" }) });
    expect(wrong.code).toBeUndefined();
    expect(wrong.body.text()).toContain("belongs to account");
    expect(wrong.api).not.toHaveBeenCalled();
  });

  it("declines locally without transferring vault access", async () => {
    const { body, host, api } = await setup();
    body.all().find((el) => el.tag === "button" && el.text() === "Decline")!.fire("click");
    expect(host.close).toHaveBeenCalledWith("Device request declined. No vault access was granted.");
    expect(api).not.toHaveBeenCalled();
  });

  it("shows expiry and duplicate approval without ending a valid session", async () => {
    for (const status of [410, 409]) {
      const { body, host, code, approval } = await setup({ api: vi.fn(async () => new Response(status === 409 ? "pairing already approved" : "pairing expired or consumed", { status })) });
      code!.value = (await parsePairingToken(tokenOf())).code;
      approval!.fire("submit");
      await vi.waitFor(() => expect(body.text()).toContain(status === 410 ? "expired" : "already approved"));
      expect(host.sessionLost).not.toHaveBeenCalled();
      expect(host.close).not.toHaveBeenCalled();
    }
  });

  it("uses this server in copyable enrollment instructions", async () => {
    const { body } = await setup({ token: null, origin: "https://vault.example" });
    expect(body.text()).toContain("hort enroll --server https://vault.example");
    expect(body.all().some((el) => el.attrs.name === "pairing_link")).toBe(true);
  });
});
