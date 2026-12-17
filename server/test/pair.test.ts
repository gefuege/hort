import { env, exports } from "cloudflare:workers";
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { consumeChallenge, issueChallenge } from "../src/challenge";
import api from "../src/index";
import { b64urlEncode } from "../src/wire";
import { call, created, random, randomFixture, randomIp } from "./helpers";
import { session, sessionFetch } from "./passkey";

const path = (operation: string) => `/api/v1/pair/${operation}`;
const id = () => b64urlEncode(random(32));
const box = () => b64urlEncode(random(141));
const post = (operation: string, body: unknown, headers: Record<string, string> = {}) =>
  exports.default.fetch(new Request(`https://hort.test${path(operation)}`, {
    method: "POST", body: JSON.stringify(body), headers: { "CF-Connecting-IP": randomIp(), ...headers },
  }));
const approve = (cookie: string, pairing: string, sealed = box(), headers: Record<string, string> = {}) =>
  sessionFetch(cookie, "POST", path("approve"), { id: pairing, box: sealed }, headers);
const storage = (pairing: string) => runInDurableObject(env.CHALLENGE.getByName(`pair:${pairing}`), (_i, state) => [...state.storage.kv.list()]);

async function signedIn() {
  const fixture = await created(await randomFixture());
  return { fixture, cookie: await session(fixture) };
}

describe("browser pairing relay", () => {
  afterEach(() => vi.useRealTimers());

  it("starts empty, returns one opaque box once, and blocks replays until expiry", async () => {
    const { fixture, cookie } = await signedIn();
    const pairing = id();
    const sealed = box();
    expect((await post("start", { id: pairing })).status).toBe(201);
    expect((await post("start", { id: pairing })).status).toBe(409);
    expect((await approve(cookie, pairing, sealed)).status).toBe(204);
    expect((await approve(cookie, pairing, sealed)).status).toBe(409);
    const response = await post("poll", { id: pairing });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ box: sealed });
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect((await post("poll", { id: pairing })).status).toBe(410);
    expect((await approve(cookie, pairing, sealed)).status).toBe(410);
    expect((await post("start", { id: pairing })).status).toBe(409);
    const stored = JSON.stringify(await storage(pairing));
    expect(stored).not.toContain(sealed);
    expect(stored).not.toContain(fixture.account);
    expect(stored).not.toContain(cookie.split("=")[1]);
  });

  it("enforces two seconds between polls without extending the five minute expiry", async () => {
    const pairing = id();
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() });
    expect((await post("start", { id: pairing })).status).toBe(201);
    const pending = await post("poll", { id: pairing });
    expect(pending.status).toBe(204);
    expect(pending.headers.get("Retry-After")).toBe("2");
    expect(pending.headers.get("Cache-Control")).toBe("no-store");
    const fast = await post("poll", { id: pairing });
    expect(fast.status).toBe(429);
    expect(fast.headers.get("Retry-After")).toBe("2");
    vi.setSystemTime(Date.now() + 2000);
    expect((await post("poll", { id: pairing })).status).toBe(204);
    vi.setSystemTime(Date.now() + 298000);
    expect((await post("poll", { id: pairing })).status).toBe(410);
    expect((await post("start", { id: pairing })).status).toBe(410);
    expect(await runDurableObjectAlarm(env.CHALLENGE.getByName(`pair:${pairing}`))).toBe(true);
    expect(await storage(pairing)).toEqual([]);
    expect((await post("poll", { id: pairing })).status).toBe(410);
  });

  it("expires an approved box and deletes its ciphertext at the alarm", async () => {
    const { cookie } = await signedIn();
    const pairing = id();
    await post("start", { id: pairing });
    await approve(cookie, pairing);
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() + 300000 });
    expect((await post("poll", { id: pairing })).status).toBe(410);
    expect((await approve(cookie, pairing)).status).toBe(410);
    expect(await runDurableObjectAlarm(env.CHALLENGE.getByName(`pair:${pairing}`))).toBe(true);
    expect(await storage(pairing)).toEqual([]);
  });

  it("requires a live web session, same origin and CSRF; signatures alone cannot approve", async () => {
    const { fixture, cookie } = await signedIn();
    const pairing = id();
    const body = { id: pairing, box: box() };
    await post("start", { id: pairing });
    expect((await post("approve", body)).status).toBe(401);
    expect((await approve(cookie, pairing, body.box, { "Hort-CSRF": "" })).status).toBe(403);
    expect((await approve(cookie, pairing, body.box, { Origin: "https://evil.test" })).status).toBe(403);
    expect((await approve(cookie, pairing, body.box, { "Hort-Account": "different" })).status).toBe(409);
    expect((await approve(cookie.slice(0, -3) + "AAA", pairing, body.box)).status).toBe(401);
    expect((await call({ account: fixture.account, device: fixture.deviceId, key: fixture.device,
      method: "POST", path: path("approve"), body: JSON.stringify(body) })).status).toBe(401);
    expect((await approve(cookie, pairing, body.box)).status).toBe(204);
    const other = id();
    await post("start", { id: other });
    expect((await sessionFetch(cookie, "DELETE", "/api/v1/session")).status).toBe(204);
    expect((await approve(cookie, other)).status).toBe(401);
    expect((await post("poll", { id: other })).status).toBe(204);
  });

  it("rejects expired sessions even for a newly started pairing", async () => {
    const { cookie } = await signedIn();
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() + 31 * 86400000 });
    const pairing = id();
    await post("start", { id: pairing });
    expect((await approve(cookie, pairing)).status).toBe(401);
  });

  it("returns gone for a missing ID and isolates pairing from WebAuthn challenges", async () => {
    const { cookie } = await signedIn();
    const challenge = await issueChallenge(env, "login");
    expect((await post("poll", { id: challenge })).status).toBe(410);
    expect((await approve(cookie, challenge)).status).toBe(410);
    expect((await post("start", { id: challenge })).status).toBe(201);
    expect(await consumeChallenge(env, challenge, "login")).toBe(true);
    expect((await post("poll", { id: challenge })).status).toBe(204);
  });

  it("starts, approves and consumes atomically under concurrent calls", async () => {
    const { cookie } = await signedIn();
    const pairing = id();
    const starts = await Promise.all(Array.from({ length: 4 }, () => post("start", { id: pairing })));
    expect(starts.map((r) => r.status).sort()).toEqual([201, 409, 409, 409]);
    const approvals = await Promise.all(Array.from({ length: 4 }, () => approve(cookie, pairing)));
    expect(approvals.map((r) => r.status).sort()).toEqual([204, 409, 409, 409]);
    const polls = await Promise.all(Array.from({ length: 4 }, () => post("poll", { id: pairing })));
    expect(polls.map((r) => r.status).sort()).toEqual([200, 410, 410, 410]);
  });

  it("rejects malformed or noncanonical IDs, boxes, extra fields and methods", async () => {
    const valid = id();
    for (const invalid of [null, 1, [], {}, "", "x", b64urlEncode(random(31)), valid + "=", "_".repeat(43)]) {
      for (const operation of ["start", "poll"]) expect((await post(operation, { id: invalid })).status).toBe(400);
    }
    expect((await post("start", { id: valid, a: 0 })).status).toBe(400);
    expect((await post("start", [valid])).status).toBe(400);
    for (const invalid of [null, 5, [], "", b64urlEncode(random(140)), box() + "="]) {
      expect((await post("approve", { id: valid, box: invalid })).status).toBe(400);
    }
    for (const operation of ["start", "approve", "poll"]) {
      const response = await exports.default.fetch(new Request(`https://hort.test${path(operation)}`));
      expect(response.status).toBe(405);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
    }
  });

  it("bounds declared and streamed request bodies before a relay is created", async () => {
    for (const operation of ["start", "approve", "poll"]) {
      for (const headers of [{}, { "Content-Length": "1024" }] as Record<string, string>[]) {
        const response = await exports.default.fetch(new Request(`https://hort.test${path(operation)}`, {
          method: "POST", body: " ".repeat(1024), headers: { "CF-Connecting-IP": randomIp(), ...headers },
        }));
        expect(response.status).toBe(413);
        expect(response.headers.get("Cache-Control")).toBe("no-store");
      }
    }
  });

  it("returns uncached internal errors without logging pairing data", async () => {
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const body = new ReadableStream<Uint8Array>({
        start(controller) { controller.error(new Error(box())); },
      });
      const response = await api.fetch(new Request(`https://hort.test${path("approve")}`, {
        method: "POST", body, headers: { "CF-Connecting-IP": randomIp() },
      }), env);
      expect(response.status).toBe(500);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      expect(logged).not.toHaveBeenCalled();
    } finally {
      logged.mockRestore();
    }
  });

  it("rate limits starts and relay calls per IP", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: Date.now() });
    const startIp = randomIp();
    for (let n = 0; n < 10; n++) expect((await post("start", { id: id() }, { "CF-Connecting-IP": startIp })).status).toBe(201);
    const limited = await post("start", { id: id() }, { "CF-Connecting-IP": startIp });
    expect(limited.status).toBe(429);
    expect(limited.headers.get("Retry-After")).toBe("60");
    const pollIp = randomIp();
    const missing = id();
    for (let n = 0; n < 90; n++) expect((await post("poll", { id: missing }, { "CF-Connecting-IP": pollIp })).status).toBe(410);
    expect((await post("poll", { id: missing }, { "CF-Connecting-IP": pollIp })).status).toBe(429);
  });
});
