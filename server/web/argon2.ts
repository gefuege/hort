// Runs Argon2id off the main thread in a module Web Worker when available,
// falling back to a dynamic import in non-Worker runtimes (such as Node tests).
import type { ArgonParams } from "./vault-core";

const WORKER_PATH = "/js/argon2-worker.js";

type WorkerPolicy = { createScriptURL: (url: string) => unknown };
type WorkerReply = { id: number; ok: true; out: Uint8Array } | { id: number; ok: false; error: string };

let policy: WorkerPolicy | null = null;
let worker: Worker | null = null;
let nextId = 0;
const pending = new Map<number, { resolve: (out: Uint8Array) => void; reject: (err: Error) => void }>();

function workerUrl(): string {
  const tt = (globalThis as { trustedTypes?: { createPolicy?: (name: string, rules: { createScriptURL: (u: string) => string }) => WorkerPolicy } }).trustedTypes;
  if (!tt?.createPolicy) return WORKER_PATH;
  policy ??= tt.createPolicy("hort-worker", {
    createScriptURL(url: string) {
      if (url !== WORKER_PATH) throw new TypeError(`Blocked worker URL: ${url}`);
      return url;
    },
  });
  return policy.createScriptURL(WORKER_PATH) as string;
}

function getWorker(): Worker {
  if (worker) return worker;
  const w = new Worker(workerUrl(), { type: "module" });
  w.addEventListener("message", (e: MessageEvent<WorkerReply>) => {
    const req = pending.get(e.data.id);
    if (!req) return;
    pending.delete(e.data.id);
    if (e.data.ok) req.resolve(e.data.out);
    else req.reject(new Error(e.data.error));
  });
  w.addEventListener("error", (e) => {
    const err = new Error(e.message || "Argon2 worker failed");
    for (const req of pending.values()) req.reject(err);
    pending.clear();
    worker = null;
  });
  worker = w;
  return w;
}

export async function argon2id(password: Uint8Array, salt: Uint8Array, p: ArgonParams): Promise<Uint8Array> {
  if (typeof Worker !== "undefined") {
    const pw = password.slice();
    const s = salt.slice();
    const id = ++nextId;
    return new Promise<Uint8Array>((resolve, reject) => {
      pending.set(id, { resolve, reject });
      try {
        getWorker().postMessage({ id, password: pw, salt: s, params: p }, [pw.buffer, s.buffer]);
      } catch (err) {
        pending.delete(id);
        pw.fill(0);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }
  const impl = await import("./argon2-impl");
  return impl.argon2id(password, salt, p);
}
