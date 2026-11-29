// Rough time and memory estimates, from measurements on an 8-core laptop (i7-1165G7, 32 GB).
// Shown before a run so nobody starts a 7-minute, 9 GB job by accident.

/** Server aggregation job, end to end (aggregate + derive key + verify), seconds. */
export const AGG_SECONDS: Record<number, number> = { 1: 30, 2: 60, 3: 130, 4: 200, 5: 400 };
/** Peak RAM of the native aggregator, GB. */
export const AGG_RAM_GB: Record<number, number> = { 1: 0.6, 2: 1.2, 3: 2.3, 4: 4.7, 5: 9.4 };
/** One ballot proof in one browser worker, seconds. */
export const PROVE_SECONDS = 1.1;

export const voters = (depth: number) => 2 ** depth;

export function proveSeconds(depth: number, workers: number): number {
  return Math.ceil(voters(depth) / Math.max(1, workers)) * PROVE_SECONDS + 1;
}

/** Whole guided run: setup + prove all + aggregate + receipts. */
export function runSeconds(depth: number, workers: number): number {
  return 1 + proveSeconds(depth, workers) + (AGG_SECONDS[depth] ?? 400) + 1;
}

export function fmtEstimate(seconds: number): string {
  if (seconds < 60) return `≈${Math.max(5, Math.round(seconds / 5) * 5)} s`;
  const m = seconds / 60;
  return `≈${m < 10 ? m.toFixed(1) : Math.round(m)} min`;
}

export type Preset = { id: string; label: string; depth: number; note: string };
export const RUN_PRESETS: Preset[] = [
  { id: "quick", label: "Quick", depth: 1, note: "2 voters: checks that everything works" },
  { id: "standard", label: "Standard", depth: 3, note: "8 voters: the usual benchmark" },
  { id: "large", label: "Large", depth: 4, note: "16 voters" },
  { id: "max", label: "Maximum", depth: 5, note: "32 voters: needs a lot of server memory" },
];
