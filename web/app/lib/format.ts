export function fmtMs(ms: number | undefined | null): string {
  if (ms == null || !Number.isFinite(ms)) return "–";
  if (ms < 1000) return `${ms.toFixed(ms < 10 ? 1 : 0)} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  const m = Math.floor(s / 60);
  return `${m}m ${Math.round(s - m * 60)}s`;
}

export function fmtBytes(bytes: number | undefined | null): string {
  if (bytes == null || !Number.isFinite(bytes)) return "–";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
}

export const fmtNum = (x: number | undefined | null, digits = 1) => (x == null || !Number.isFinite(x) ? "–" : x.toFixed(digits));

export function clock(at: number): string {
  const d = new Date(at);
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

export const hexDigest = (xs: number[]) => xs.map((x) => x.toString(16).padStart(8, "0")).join("");
export const shortHex = (xs: number[]) => hexDigest(xs.slice(0, 2)) + "…";

export type Stats = { avg: number; min: number; max: number; n: number };
export function stats(xs: number[]): Stats | null {
  if (!xs.length) return null;
  return { avg: xs.reduce((a, b) => a + b, 0) / xs.length, min: Math.min(...xs), max: Math.max(...xs), n: xs.length };
}

export function stamp(at: number): string {
  const d = new Date(at);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}
