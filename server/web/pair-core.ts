// Pairing links contain the CLI's public key and display details, never a vault key.
import { accountIdDecode, accountIdEncode, b64urlDecode, b64urlEncode, concat, sha256, str } from "../src/wire";
import { aesKey, hkdf } from "./vault-core";

export type Pairing = {
  name: string;
  action: "enroll" | "unlock";
  account: string;
  publicKey: CryptoKey;
  hash: Uint8Array;
  id: string;
  code: string;
};

export async function parsePairingToken(token: string): Promise<Pairing> {
  const raw = token.length <= 2048 ? b64urlDecode(token) : null;
  if (!raw || raw.length <= 65 || raw[0] !== 4) throw new Error("This pairing link is invalid. Copy a fresh link from your terminal.");
  try {
    const meta: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw.subarray(65)));
    if (!meta || typeof meta !== "object" || Array.isArray(meta)) throw new Error();
    const m = meta as Record<string, unknown>;
    if (Object.keys(m).sort().join(",") !== "account,action,name" || typeof m.name !== "string" || str(m.name).length < 1 || str(m.name).length > 64 || /[\u0000-\u001f\u007f]/.test(m.name)) throw new Error();
    if (m.action !== "enroll" && m.action !== "unlock") throw new Error();
    if (typeof m.account !== "string") throw new Error();
    const account = accountIdDecode(m.account);
    if (m.action === "enroll" ? m.account !== "" : !account || accountIdEncode(account) !== m.account) throw new Error();
    const publicKey = await crypto.subtle.importKey("raw", raw.subarray(0, 65) as BufferSource, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const hash = await sha256(raw);
    const code = String(new DataView(hash.buffer, hash.byteOffset, hash.byteLength).getUint32(0) % 1_000_000).padStart(6, "0");
    return { name: m.name, action: m.action, account: m.account, publicKey, hash, id: b64urlEncode(hash), code };
  } catch {
    throw new Error("This pairing link is invalid. Copy a fresh link from your terminal.");
  }
}

export function pairingTokenFromLink(input: string, origin: string): string {
  try {
    const url = new URL(input.trim());
    if (url.origin !== origin || url.pathname !== "/devices" || url.search || !/^#pair=[A-Za-z0-9_-]+$/.test(url.hash)) throw new Error();
    return url.hash.slice(6);
  } catch {
    throw new Error("Paste the full pairing link from your terminal for this Hort server.");
  }
}

// Called before any asynchronous startup work; the token stays only in this tab's memory.
export function takePairingFragment(loc: Pick<Location, "pathname" | "search" | "hash">, history: Pick<History, "replaceState">): string | null {
  if (loc.pathname !== "/devices" || !loc.hash.startsWith("#pair=")) return null;
  const token = loc.hash.slice(6);
  history.replaceState(null, "", loc.pathname + loc.search);
  return token;
}

// Wire format consumed by the Go CLI: browser public key || nonce || ciphertext.
export async function sealPairing(pair: Pairing, accountId: Uint8Array, vk: Uint8Array): Promise<string> {
  if (accountId.length !== 16 || vk.length !== 32) throw new Error("The vault cannot be paired.");
  if (pair.action === "unlock" && pair.account !== accountIdEncode(accountId)) throw new Error("This device belongs to another account. Sign in to that account to unlock it.");
  const ephemeral = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: pair.publicKey }, ephemeral.privateKey, 256));
  const plain = concat([accountId, vk]);
  let key: Uint8Array | undefined;
  try {
    key = await hkdf(shared, pair.hash, "hort/pair/v1");
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: pair.hash as BufferSource }, await aesKey(key), plain as BufferSource));
    const pub = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
    return b64urlEncode(concat([pub, nonce, ciphertext]));
  } finally {
    shared.fill(0);
    plain.fill(0);
    key?.fill(0);
  }
}
