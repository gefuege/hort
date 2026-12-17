import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import npmPackage from "../../npm/package.json";
import { ciphertext, MAX_ENVELOPE_BYTES, SESSION_COOKIE, SHARE_GONE, type RelyingParty, type SessionAuth } from "./account";
import { issueChallenge, pairStub } from "./challenge";
import { fail, json, parseObject } from "./http";
import { INVITE_INVALID, invitationsStub } from "./invitations";
import { rateLimit } from "./rate-limiter";
import { shareStub } from "./share";
import { accountIdDecode, accountIdEncode, b64Decode, b64urlDecode, hexDecode, hexEncode, sha256, type Signed } from "./wire";

export { Account } from "./account";
export { Challenge } from "./challenge";
export { Invitations } from "./invitations";
export { RateLimiter } from "./rate-limiter";
export { Share } from "./share";

// Contract §6.2 and §6.6.
const MAX_CLOCK_SKEW_SECONDS = 300;
const MAX_BODY_BYTES = 64 * 1024;
// A fulfil carries a set revision per requested field (at most 16) and a
// describe revision, each up to a 64 KiB envelope, base64-encoded in JSON with
// its ID (64 bytes cover the ID and the JSON around each entry and the list).
const MAX_FULFILL_BODY_BYTES = (16 + 1) * (Math.ceil(MAX_ENVELOPE_BYTES / 3) * 4 + 64) + 64;
const FULFILL_TOO_LARGE = `request body exceeds ${Math.floor(MAX_FULFILL_BODY_BYTES / 1024)} KiB`;
// A push carries up to 500 envelopes of up to 64 KiB each; the client splits
// larger batches by this size (contract §6.6).
const MAX_PUSH_BODY_BYTES = 4 * 1024 * 1024;
// A share create carries a ciphertext of up to 64 KiB and meta_ct, base64 in
// JSON; an answer only its ciphertext.
const MAX_SHARE_BODY_BYTES = 128 * 1024;

type Bindings = Env & { ADMIN_TOKEN?: string };

function accountStub(env: Env, accountId: string) {
  return env.ACCOUNT.jurisdiction("eu").getByName(accountId);
}

// Rate-limit key: IPv4 as is, IPv6 reduced to its /64 so rotating addresses
// inside one allocation shares a bucket. IPv4-mapped IPv6 counts as IPv4.
function clientIp(request: Request): string {
  const raw = request.headers.get("CF-Connecting-IP");
  if (!raw) return "unknown";
  const ip = raw.toLowerCase();
  if (!ip.includes(":")) return ip;
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return mapped[1];
  const [head, tail, extra] = ip.split("::");
  if (extra !== undefined) return ip;
  const groups = (part: string) => (part ? part.split(":") : []);
  const front = groups(head);
  const back = groups(tail ?? "");
  const all = tail === undefined ? front : [...front, ...Array<string>(Math.max(0, 8 - front.length - back.length)).fill("0"), ...back];
  if (all.length < 4 || all.some((g, i) => i < 4 && !/^[0-9a-f]{1,4}$/.test(g))) return ip;
  return `${all.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(":")}::/64`;
}

// Reads at most max bytes from the stream and cancels it beyond that.
async function readBody(request: Request, max = MAX_BODY_BYTES): Promise<Uint8Array | null> {
  if (!request.body) return new Uint8Array();
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.length;
    if (length > max) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const body = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.length;
  }
  return body;
}

async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  return crypto.subtle.timingSafeEqual(ha, hb);
}

// Stateless checks of the signature headers (contract §6.2) and reading the
// exact body bytes. Key lookup and verification happen in the account DO.
async function readSigned(request: Request, url: URL, kind: "ak" | "device", maxBody = MAX_BODY_BYTES): Promise<Signed | Response> {
  const h = request.headers;
  const accountId = h.get("Hort-Account") ?? "";
  if (!accountIdDecode(accountId)) return fail(400, "invalid Hort-Account header");
  const device = h.get("Hort-Device") ?? "";
  if (kind === "ak" && device !== "ak") return fail(401, "this endpoint requires an account key signature (Hort-Device: ak)");
  if (kind === "device" && !hexDecode(device, 16)) return fail(401, "this endpoint requires a device signature");
  const ts = h.get("Hort-Timestamp") ?? "";
  if (!/^[0-9]{1,12}$/.test(ts)) return fail(400, "invalid Hort-Timestamp header");
  const timestamp = Number(ts);
  if (Math.abs(Math.floor(Date.now() / 1000) - timestamp) > MAX_CLOCK_SKEW_SECONDS) {
    return fail(401, "request timestamp is more than 300 s off the server clock; check the device clock");
  }
  const signature = b64Decode(h.get("Hort-Signature") ?? "");
  if (!signature || signature.length !== 64) return fail(400, "invalid Hort-Signature header");
  const tooLarge = `request body exceeds ${maxBody / 1024} KiB`;
  if (Number(h.get("Content-Length") ?? 0) > maxBody) return fail(413, tooLarge);
  const body = await readBody(request, maxBody);
  if (!body) return fail(413, tooLarge);
  return { accountId, device, method: request.method, pathWithQuery: url.pathname + url.search, timestamp, signature, body };
}

// Browser session (contract §5.5): the __Host-hort cookie names the account
// and carries a random token; the account DO stores only its SHA-256.
// State-changing calls also need Hort-CSRF: 1, which a cross-origin page
// cannot send without a preflight, and an Origin equal to the site origin.
// The web app names the vault it has unlocked in Hort-Account; a session of
// another account is refused, so nothing is read from or written to the wrong
// account. Without the header the cookie alone decides. Sign-out skips the
// check: it only ends the cookie's own session.
async function readSession(request: Request, url: URL, write: boolean, bindAccount = true): Promise<SessionAuth | Response> {
  const cookie = (request.headers.get("Cookie") ?? "").split(/;\s*/).find((c) => c.startsWith(`${SESSION_COOKIE}=`));
  const [accountId, token] = (cookie?.slice(SESSION_COOKIE.length + 1) ?? "").split(".");
  const tokenBytes = token ? b64urlDecode(token) : null;
  if (!accountId || !accountIdDecode(accountId) || !tokenBytes || tokenBytes.length !== 32) {
    return fail(401, "this endpoint requires a device signature or a passkey session");
  }
  if (write) {
    if (request.headers.get("Hort-CSRF") !== "1") return fail(403, "missing Hort-CSRF header");
    if (request.headers.get("Origin") !== url.origin) return fail(403, "cross-origin request refused");
  }
  const claimed = request.headers.get("Hort-Account");
  if (bindAccount && claimed !== null && claimed !== accountId) return fail(409, "signed in to a different account");
  return { accountId, session: hexEncode(await sha256(tokenBytes)) };
}

// Device signature when the request carries one, otherwise a session.
function deviceOrSession(request: Request, url: URL, write: boolean): Promise<Signed | SessionAuth | Response> {
  return request.headers.has("Hort-Signature") ? readSigned(request, url, "device") : readSession(request, url, write);
}

// Operator calls (README "Invitations"): Hort-Admin-Token equal to the
// ADMIN_TOKEN secret, rate-limited per IP before the comparison. Without the
// secret, registration is open and there are no invitations.
async function checkAdmin(request: Request, env: Bindings): Promise<Response | null> {
  const limited = await rateLimit(env, "admin", clientIp(request));
  if (limited) return limited;
  if (!env.ADMIN_TOKEN) return fail(404, "this server has no ADMIN_TOKEN; registration is open to anyone");
  const token = request.headers.get("Hort-Admin-Token");
  if (!token || !(await constantTimeEqual(token, env.ADMIN_TOKEN))) return fail(403, "invalid admin token");
  return null;
}

const relyingParty = (url: URL): RelyingParty => ({ origin: url.origin, id: url.hostname });

async function route(request: Request, env: Bindings): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;
  let m: RegExpMatchArray | null;

  // The landing page. Typed or opened from a bookmark (Sec-Fetch-Site: none)
  // in a browser with a session, hort.pm goes straight to the vault; a link
  // inside the site still shows the landing page.
  if (path === "/") {
    const cookie = (request.headers.get("Cookie") ?? "").split(/;\s*/).find((c) => c.startsWith(`${SESSION_COOKIE}=`));
    if (method === "GET" && request.headers.get("Sec-Fetch-Site") === "none" && cookie && cookie.length > SESSION_COOKIE.length + 1) {
      return new Response(null, { status: 302, headers: { Location: "/vault", "Cache-Control": "no-store" } });
    }
    return env.ASSETS.fetch(request);
  }

  if ((m = path.match(/^\/api\/v1\/pair\/(start|approve|poll)$/))) {
    if (method !== "POST") return fail(405, "method not allowed");
    const operation = m[1];
    const limited = await rateLimit(env, operation === "start" ? "pairStart" : "pair", clientIp(request));
    if (limited) return limited;
    const max = operation === "approve" ? 256 : 64;
    if (Number(request.headers.get("Content-Length") ?? 0) > max) return fail(413, "pairing request body too large");
    const bytes = await readBody(request, max);
    if (!bytes) return fail(413, "pairing request body too large");
    const body = parseObject(bytes, operation === "approve" ? ["id", "box"] : ["id"]);
    const id = body?.id;
    if (typeof id !== "string" || b64urlDecode(id)?.length !== 32) return fail(400, "id must be unpadded base64url of 32 bytes");
    if (operation === "approve") {
      const box = body?.box;
      if (typeof box !== "string" || b64urlDecode(box)?.length !== 141) return fail(400, "box must be unpadded base64url of 141 bytes");
      const session = await readSession(request, url, true);
      if (session instanceof Response) return session;
      return accountStub(env, session.accountId).approvePair(session, id, box);
    }
    const stub = pairStub(env, id);
    return operation === "start" ? stub.pairStart() : stub.pairPoll();
  }

  if (path === "/api/v1/accounts") {
    if (method !== "POST") return fail(405, "method not allowed");
    // With ADMIN_TOKEN set, registration needs an invitation code; the
    // account DO spends it only after the AK signature verified.
    let invite: Uint8Array | null = null;
    if (env.ADMIN_TOKEN) {
      const code = request.headers.get("Hort-Invite");
      if (!code) return fail(403, "registration on this server needs an invitation; run hort sync --invite CODE with the code from your invite link (hort init --invite CODE for a new vault)");
      invite = hexDecode(code, 16);
      if (!invite) return fail(403, INVITE_INVALID);
    }
    const req = await readSigned(request, url, "ak");
    if (req instanceof Response) return req;
    const limited = await rateLimit(env, "create", clientIp(request));
    if (limited) return limited;
    return accountStub(env, req.accountId).createAccount(req, invite && (await sha256(invite)));
  }

  if (path === "/api/v1/invitations") {
    if (method !== "POST" && method !== "GET") return fail(405, "method not allowed");
    const denied = await checkAdmin(request, env);
    if (denied) return denied;
    return method === "POST" ? invitationsStub(env).create() : invitationsStub(env).list();
  }

  if ((m = path.match(/^\/api\/v1\/invitations\/([^/]+)\/revoke$/))) {
    if (method !== "POST") return fail(405, "method not allowed");
    const denied = await checkAdmin(request, env);
    if (denied) return denied;
    if (!hexDecode(m[1], 4)) return fail(404, "invitation not found");
    return invitationsStub(env).revoke(m[1]);
  }

  if ((m = path.match(/^\/api\/v1\/accounts\/([^/]+)\/slot$/))) {
    if (method !== "GET") return fail(405, "method not allowed");
    const accountId = m[1];
    if (!accountIdDecode(accountId)) return fail(404, "account not found");
    const limited = await rateLimit(env, "slot", `${clientIp(request)}:${accountId}`);
    if (limited) return limited;
    return accountStub(env, accountId).getSlot();
  }

  if (path === "/api/v1/devices") {
    if (method === "POST") {
      const req = await readSigned(request, url, "ak");
      if (req instanceof Response) return req;
      return accountStub(env, req.accountId).enrollDevice(req);
    }
    if (method === "GET") {
      const req = await deviceOrSession(request, url, false);
      if (req instanceof Response) return req;
      return accountStub(env, req.accountId).listDevices(req, relyingParty(url));
    }
    return fail(405, "method not allowed");
  }

  // A device ID is 16 bytes of hex, a passkey ID the 32-byte credential hash.
  if ((m = path.match(/^\/api\/v1\/devices\/([^/]+)$/))) {
    if (method !== "DELETE") return fail(405, "method not allowed");
    const id = m[1];
    if (!hexDecode(id, 16) && !hexDecode(id, 32)) return fail(404, "device not found");
    const req = await deviceOrSession(request, url, true);
    if (req instanceof Response) return req;
    return accountStub(env, req.accountId).revokeDevice(req, id);
  }

  if ((m = path.match(/^\/api\/v1\/slots\/([^/]+)$/))) {
    if (method !== "PUT") return fail(405, "method not allowed");
    const req = await readSigned(request, url, "ak");
    if (req instanceof Response) return req;
    return accountStub(env, req.accountId).putSlot(req, m[1]);
  }

  if (path === "/api/v1/revisions") {
    if (method === "POST") {
      if (request.headers.has("Hort-Signature")) {
        const req = await readSigned(request, url, "device", MAX_PUSH_BODY_BYTES);
        if (req instanceof Response) return req;
        return accountStub(env, req.accountId).pushRevisions(req, req.body);
      }
      const session = await readSession(request, url, true);
      if (session instanceof Response) return session;
      if (Number(request.headers.get("Content-Length") ?? 0) > MAX_PUSH_BODY_BYTES) return fail(413, "request body exceeds 4096 KiB");
      const body = await readBody(request, MAX_PUSH_BODY_BYTES);
      if (!body) return fail(413, "request body exceeds 4096 KiB");
      return accountStub(env, session.accountId).pushRevisions(session, body);
    }
    if (method === "GET") {
      const q = url.search.match(/^\?after=(0|[1-9][0-9]{0,14})(?:&limit=([1-9][0-9]{0,2}))?$/);
      const limit = q ? Number(q[2] ?? 500) : 0;
      if (!q || limit > 500) return fail(400, "query must be ?after=SEQ with an optional &limit=1..500");
      const req = await deviceOrSession(request, url, false);
      if (req instanceof Response) return req;
      return accountStub(env, req.accountId).listRevisions(req, Number(q[1]), limit);
    }
    return fail(405, "method not allowed");
  }

  if (path === "/api/v1/requests") {
    if (method === "POST") {
      const req = await readSigned(request, url, "device");
      if (req instanceof Response) return req;
      return accountStub(env, req.accountId).createRequest(req);
    }
    if (method === "GET") {
      if (url.search !== "?status=pending") return fail(400, "only ?status=pending is supported");
      const req = await deviceOrSession(request, url, false);
      if (req instanceof Response) return req;
      return accountStub(env, req.accountId).listPendingRequests(req);
    }
    return fail(405, "method not allowed");
  }

  if ((m = path.match(/^\/api\/v1\/requests\/([^/]+)$/))) {
    if (method !== "GET") return fail(405, "method not allowed");
    if (!hexDecode(m[1], 16)) return fail(404, "request not found");
    const req = await deviceOrSession(request, url, false);
    if (req instanceof Response) return req;
    return accountStub(env, req.accountId).getRequest(req, m[1]);
  }

  if ((m = path.match(/^\/api\/v1\/requests\/([^/]+)\/(decline|fulfill)$/))) {
    if (method !== "POST") return fail(405, "method not allowed");
    if (!hexDecode(m[1], 16)) return fail(404, "request not found");
    if (m[2] === "fulfill") {
      if (request.headers.has("Hort-Signature")) return fail(401, "fulfilling a request requires a passkey session");
      const session = await readSession(request, url, true);
      if (session instanceof Response) return session;
      if (Number(request.headers.get("Content-Length") ?? 0) > MAX_FULFILL_BODY_BYTES) return fail(413, FULFILL_TOO_LARGE);
      const body = await readBody(request, MAX_FULFILL_BODY_BYTES);
      if (!body) return fail(413, FULFILL_TOO_LARGE);
      return accountStub(env, session.accountId).fulfillRequest(session, m[1], body);
    }
    const req = await deviceOrSession(request, url, true);
    if (req instanceof Response) return req;
    return accountStub(env, req.accountId).declineRequest(req, m[1]);
  }

  if (path === "/api/v1/shares") {
    if (method === "POST") {
      if (request.headers.has("Hort-Signature")) {
        const req = await readSigned(request, url, "device", MAX_SHARE_BODY_BYTES);
        if (req instanceof Response) return req;
        return accountStub(env, req.accountId).createShare(req, req.body);
      }
      const session = await readSession(request, url, true);
      if (session instanceof Response) return session;
      if (Number(request.headers.get("Content-Length") ?? 0) > MAX_SHARE_BODY_BYTES) return fail(413, "request body exceeds 128 KiB");
      const body = await readBody(request, MAX_SHARE_BODY_BYTES);
      if (!body) return fail(413, "request body exceeds 128 KiB");
      return accountStub(env, session.accountId).createShare(session, body);
    }
    if (method === "GET") {
      const req = await deviceOrSession(request, url, false);
      if (req instanceof Response) return req;
      return accountStub(env, req.accountId).listShares(req);
    }
    return fail(405, "method not allowed");
  }

  if ((m = path.match(/^\/api\/v1\/shares\/([^/]+)\/revoke$/))) {
    if (method !== "POST") return fail(405, "method not allowed");
    if (!hexDecode(m[1], 16)) return fail(404, "share not found");
    const req = await deviceOrSession(request, url, true);
    if (req instanceof Response) return req;
    return accountStub(env, req.accountId).revokeShare(req, m[1]);
  }

  // The owner reads the answer of an answered request.
  if ((m = path.match(/^\/api\/v1\/shares\/([^/]+)\/answer$/)) && method === "GET") {
    if (!hexDecode(m[1], 16)) return fail(404, "share not found");
    const req = await deviceOrSession(request, url, false);
    if (req instanceof Response) return req;
    return accountStub(env, req.accountId).shareAnswer(req, m[1]);
  }

  // Recipient endpoints: no account, the access token alone. Unknown, ended
  // and expired shares get one answer, and nothing names the account.
  if ((m = path.match(/^\/api\/v1\/shares\/([^/]+)(\/open|\/answer)?$/))) {
    const take = m[2] === undefined;
    if (take ? method !== "DELETE" : method !== "POST") return fail(405, "method not allowed");
    const limited = await rateLimit(env, "share", clientIp(request));
    if (limited) return limited;
    const token = b64Decode(request.headers.get("Hort-Share-Token") ?? "");
    if (!token || token.length !== 32) return fail(400, "Hort-Share-Token must be base64 of 32 bytes");
    // An answer's body is checked before any lookup, alike for every link.
    let answer: Uint8Array | null = null;
    if (m[2] === "/answer") {
      if (Number(request.headers.get("Content-Length") ?? 0) > MAX_SHARE_BODY_BYTES) return fail(413, "request body exceeds 128 KiB");
      const body = await readBody(request, MAX_SHARE_BODY_BYTES);
      if (!body) return fail(413, "request body exceeds 128 KiB");
      const o = parseObject(body, ["ct"]);
      answer = o ? ciphertext(o.ct, MAX_ENVELOPE_BYTES) : null;
      if (!answer) return fail(400, "body must be {ct} with ct base64 of 28 bytes to 64 KiB");
    }
    const id = m[1];
    const account = hexDecode(id, 16) ? await shareStub(env, id).account() : null;
    if (!account) return fail(404, SHARE_GONE);
    const stub = accountStub(env, account);
    return answer ? stub.answerShare(id, await sha256(token), answer) : stub.openShare(id, await sha256(token), take);
  }

  if (path === "/api/v1/webauthn/register/options" || path === "/api/v1/webauthn/register/verify") {
    if (method !== "POST") return fail(405, "method not allowed");
    const req = await readSigned(request, url, "ak");
    if (req instanceof Response) return req;
    const stub = accountStub(env, req.accountId);
    return path.endsWith("/options") ? stub.registerOptions(req, relyingParty(url)) : stub.registerVerify(req, relyingParty(url));
  }

  if (path === "/api/v1/webauthn/login/options") {
    if (method !== "POST") return fail(405, "method not allowed");
    const limited = await rateLimit(env, "login", clientIp(request));
    if (limited) return limited;
    const challenge = await issueChallenge(env, "login");
    return json(200, { challenge, rpId: url.hostname, userVerification: "required", timeout: 300_000 });
  }

  if (path === "/api/v1/webauthn/login/verify") {
    if (method !== "POST") return fail(405, "method not allowed");
    const limited = await rateLimit(env, "login", clientIp(request));
    if (limited) return limited;
    const body = await readBody(request);
    if (!body) return fail(413, "request body exceeds 64 KiB");
    let response: AuthenticationResponseJSON;
    try {
      response = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(body));
    } catch {
      return fail(400, "body must be a WebAuthn authentication response");
    }
    const handle = typeof response?.response?.userHandle === "string" ? b64urlDecode(response.response.userHandle) : null;
    if (!handle || handle.length !== 16) return fail(401, "passkey not recognized or revoked");
    return accountStub(env, accountIdEncode(handle)).loginVerify(response, relyingParty(url));
  }

  if (path === "/api/v1/session") {
    if (method !== "DELETE") return fail(405, "method not allowed");
    const session = await readSession(request, url, true, false);
    if (session instanceof Response) return session;
    const res = await accountStub(env, session.accountId).logout(session);
    const cleared = new Response(res.body, res);
    cleared.headers.set("Set-Cookie", `${SESSION_COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict`);
    cleared.headers.set("Clear-Site-Data", '"cookies", "cache"');
    return cleared;
  }

  // The web app's unlock key of this session (README "Passkeys and sessions").
  if (path === "/api/v1/session/unlock-key") {
    if (method !== "PUT" && method !== "GET" && method !== "DELETE") return fail(405, "method not allowed");
    const session = await readSession(request, url, method !== "GET");
    if (session instanceof Response) return session;
    const stub = accountStub(env, session.accountId);
    let res: Response;
    if (method === "GET") res = await stub.getUnlockKey(session);
    else if (method === "DELETE") res = await stub.deleteUnlockKey(session);
    else {
      const body = await readBody(request);
      if (!body) return fail(413, "request body exceeds 64 KiB");
      res = await stub.putUnlockKey(session, body);
    }
    // The key must not outlive the session in the browser's HTTP cache.
    const uncached = new Response(res.body, res);
    uncached.headers.set("Cache-Control", "no-store");
    return uncached;
  }

  return fail(404, "not found");
}

export default {
  async fetch(request, env): Promise<Response> {
    let response: Response;
    try {
      response = await route(request, env);
    } catch (err) {
      if (!new URL(request.url).pathname.startsWith("/api/v1/pair/")) console.error(err);
      response = fail(500, "internal error");
    }
    if (!new URL(request.url).pathname.startsWith("/api/")) return response;
    // The current release for the CLI's update hint; every /api/* answer carries it.
    const stated = new Response(response.body, response);
    stated.headers.set("Hort-Latest", npmPackage.version);
    if (new URL(request.url).pathname.startsWith("/api/v1/pair/")) stated.headers.set("Cache-Control", "no-store");
    return stated;
  },
} satisfies ExportedHandler<Bindings>;
