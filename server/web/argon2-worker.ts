// Web Worker entry point for Argon2id key stretching so t=3, m=64 MiB, p=4
// never blocks the main UI thread.
import { argon2id } from "./argon2-impl";
import type { ArgonParams } from "./vault-core";

type WorkerRequest = { id: number; password: Uint8Array; salt: Uint8Array; params: ArgonParams };

self.addEventListener("message", async (e: MessageEvent<WorkerRequest>) => {
  const { id, password, salt, params } = e.data;
  try {
    const out = await argon2id(password, salt, params);
    password.fill(0);
    (self as unknown as { postMessage: (msg: unknown, transfer?: Transferable[]) => void }).postMessage(
      { id, ok: true, out },
      [out.buffer],
    );
  } catch (err) {
    password.fill(0);
    (self as unknown as { postMessage: (msg: unknown) => void }).postMessage({
      id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
});
