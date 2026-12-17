import { describe, expect, it, vi } from "vitest";
import { accountIdEncode, b64urlDecode, b64urlEncode, concat, hexDecode, str } from "../src/wire";
import { parsePairingToken, pairingTokenFromLink, sealPairing, takePairingFragment } from "../web/pair-core";

const generator = hexDecode("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 65)!;
const tokenOf = (meta: unknown, pub = generator) => b64urlEncode(concat([pub, str(JSON.stringify(meta))]));
const meta = { name: "work-laptop", action: "enroll", account: "" };

describe("browser pairing", () => {
  it("binds the comparison code and relay ID to all token bytes", async () => {
    const pair = await parsePairingToken(tokenOf(meta));
    expect(pair).toMatchObject({ name: meta.name, action: "enroll", account: "", id: "l1vbt4nlBelm6ftCqsjE2s2Wwm0OVgHsSCk4Vh75llA", code: "379639" });
    const renamed = await parsePairingToken(tokenOf({ ...meta, name: "other-device" }));
    expect(renamed.id).not.toBe(pair.id);
    expect(renamed.code).not.toBe(pair.code);
  });

  it("rejects malformed keys, encoding, names, actions and account IDs", async () => {
    const bad = [
      "", tokenOf(meta) + "=", "a".repeat(2049),
      tokenOf(meta, new Uint8Array(65).fill(4)),
      tokenOf({ ...meta, name: "" }), tokenOf({ ...meta, name: "ö".repeat(33) }), tokenOf({ ...meta, name: "bad\nname" }),
      tokenOf({ ...meta, action: "delete" }), tokenOf({ ...meta, account: accountIdEncode(new Uint8Array(16)) }),
      tokenOf({ ...meta, action: "unlock" }), tokenOf({ ...meta, action: "unlock", account: "invalid" }),
      tokenOf({ ...meta, extra: true }), tokenOf([]),
      b64urlEncode(concat([generator, new Uint8Array([0xff])])),
    ];
    for (const token of bad) await expect(parsePairingToken(token)).rejects.toThrow("invalid");
  });

  it("accepts only a full link for this server and removes a received fragment synchronously", () => {
    const token = tokenOf(meta);
    const origin = "https://hort.example";
    expect(pairingTokenFromLink(` ${origin}/devices#pair=${token} `, origin)).toBe(token);
    for (const input of [`https://other.example/devices#pair=${token}`, `${origin}/vault#pair=${token}`, `${origin}/devices?x=1#pair=${token}`, `${origin}/devices#pair=${token}&other=1`, token]) {
      expect(() => pairingTokenFromLink(input, origin)).toThrow("full pairing link");
    }
    const replaceState = vi.fn();
    expect(takePairingFragment({ pathname: "/devices", search: "", hash: `#pair=${token}` }, { replaceState })).toBe(token);
    expect(replaceState).toHaveBeenCalledExactlyOnceWith(null, "", "/devices");
    expect(takePairingFragment({ pathname: "/vault", search: "", hash: `#pair=${token}` }, { replaceState })).toBeNull();
  });

  it("seals exactly account ID and vault key for the CLI's P-256 private key", async () => {
    const cli = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const pub = new Uint8Array(await crypto.subtle.exportKey("raw", cli.publicKey));
    const account = crypto.getRandomValues(new Uint8Array(16));
    const vk = crypto.getRandomValues(new Uint8Array(32));
    const pair = await parsePairingToken(tokenOf({ ...meta, action: "unlock", account: accountIdEncode(account) }, pub));
    const box = b64urlDecode(await sealPairing(pair, account, vk))!;
    expect(box.length).toBe(65 + 12 + 48 + 16);
    const browserPub = await crypto.subtle.importKey("raw", box.subarray(0, 65) as BufferSource, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const secret = await crypto.subtle.deriveBits({ name: "ECDH", public: browserPub }, cli.privateKey, 256);
    const hkdf = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
    const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: pair.hash as BufferSource, info: str("hort/pair/v1") as BufferSource }, hkdf, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    const decrypt = (bytes: Uint8Array, aad = pair.hash) => crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.subarray(65, 77) as BufferSource, additionalData: aad as BufferSource }, key, bytes.subarray(77) as BufferSource);
    expect(new Uint8Array(await decrypt(box))).toEqual(concat([account, vk]));
    expect(vk.some((b) => b !== 0)).toBe(true);
    expect(await sealPairing(pair, account, vk)).not.toBe(b64urlEncode(box));
    const changed = box.slice(); changed[80] ^= 1;
    await expect(decrypt(changed)).rejects.toThrow();
    await expect(decrypt(box, new Uint8Array(32))).rejects.toThrow();
    await expect(sealPairing(pair, new Uint8Array(16), vk)).rejects.toThrow("another account");
    await expect(sealPairing(pair, account, new Uint8Array(31))).rejects.toThrow("cannot be paired");
  });
});
