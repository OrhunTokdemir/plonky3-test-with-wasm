// Web Worker and HTTP helpers that never hang silently and always say what went wrong.

export type Reply = { ok: boolean; ms: number; error?: string; [k: string]: any };

const pending = new WeakMap<Worker, Set<(e: Error) => void>>();

export function spawn(): Worker {
  return new Worker("/worker.js", { type: "module" });
}

/**
 * Terminate a worker and reject every call still waiting on it. Terminating is always our own
 * decision (the user stopped, or the work no longer needs the worker), never a failure, so the
 * waiting calls get a `CancelledError`: they are not logged as errors (no console.error, no Next.js
 * error overlay in development).
 */
export function terminate(w: Worker, reason = "cancelled") {
  w.terminate();
  const set = pending.get(w);
  if (set) for (const reject of [...set]) reject(new CancelledError(reason));
}

let nextId = 0;
/** Send one command to a worker. Rejects on a worker-reported error, a crash, or termination. */
export function call(w: Worker, msg: object, transfer: Transferable[] = []): Promise<Reply> {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    let set = pending.get(w);
    if (!set) pending.set(w, (set = new Set()));
    const fail = (e: Error) => {
      cleanup();
      reject(e);
    };
    const onMsg = (e: MessageEvent<Reply & { id: number }>) => {
      if (e.data?.id !== id) return;
      cleanup();
      if (e.data.ok) resolve(e.data);
      else reject(new Error(e.data.error || "worker reported an unknown error"));
    };
    const onErr = (e: ErrorEvent) => {
      e.preventDefault();
      fail(new Error(`worker crashed: ${e.message || "unknown error (wasm trap or out of memory?)"}`));
    };
    const onMsgErr = () => fail(new Error("worker reply could not be deserialized"));
    function cleanup() {
      w.removeEventListener("message", onMsg);
      w.removeEventListener("error", onErr);
      w.removeEventListener("messageerror", onMsgErr);
      set!.delete(fail);
    }
    set.add(fail);
    w.addEventListener("message", onMsg);
    w.addEventListener("error", onErr);
    w.addEventListener("messageerror", onMsgErr);
    w.postMessage({ id, ...msg }, transfer);
  });
}

export class HttpError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = "HttpError";
  }
}

/** Fetch JSON, failing with the status and a body excerpt when the reply is not JSON. */
export async function fetchJson(url: string, init?: RequestInit): Promise<{ status: number; body: any }> {
  const res = await fetch(url, { cache: "no-store", ...init });
  const text = await res.text();
  const ct = res.headers.get("content-type") || "";
  if (!ct.includes("json")) {
    throw new HttpError(`HTTP ${res.status} ${res.statusText}: expected JSON, got ${ct || "no content type"}: ${text.slice(0, 200)}`, res.status);
  }
  try {
    return { status: res.status, body: JSON.parse(text) };
  } catch {
    throw new HttpError(`HTTP ${res.status}: invalid JSON: ${text.slice(0, 200)}`, res.status);
  }
}

export function errText(e: unknown): string {
  if (e instanceof Error) return e.name && e.name !== "Error" ? `${e.name}: ${e.message}` : e.message || e.name;
  return String(e);
}

/**
 * Run `fn`; on failure rethrow as `"<label>: <cause>"`. The page's console shows the failure in red
 * (action() logs it); the browser console gets the original with its stack as a warning only: many
 * failures are expected (attacks that must be rejected, a server job that failed), and
 * console.error would open the Next.js error overlay in development.
 */
export async function step<T>(label: string, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof CancelledError) throw e;
    console.warn(`[voter_stark] ${label} failed`, e);
    const err = new Error(`${label}: ${errText(e)}`);
    (err as any).cause = e;
    throw err;
  }
}

export class CancelledError extends Error {
  constructor(reason = "stopped by you") {
    super(reason);
    this.name = "CancelledError";
  }
}

export const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
