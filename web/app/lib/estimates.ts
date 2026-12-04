// Rough time and memory estimates, from measurements on an 8-core laptop (i7-1165G7, 32 GB) with the
// standard AVX2 build (x86-64-v3, .cargo/config.toml). The AVX-512 build is about 1.4x faster, the
// generic build (`--cpu generic`) about 5.5x slower (GENERIC_SLOWDOWN; the server's time limit allows for it).
// Shown before a run so nobody starts a multi-hour, many-GB job by accident. Used by the page
// and by the server's job runner (api/aggregate/jobs.ts) for default time limits.
//
// Aggregation splits the ballots into groups of `2^groupDepth` slots (at most 32), proves each
// group, then optionally merges the group proofs pairwise into one. Proving a ballot in the
// browser hardly depends on the tree depth (the trace is always 256 rows).

/** Mirrors `MAX_GROUP_DEPTH` / `MAX_TURNOUT_DEPTH` in src/tree.rs (the wasm ping reports them too). */
export const MAX_GROUP_DEPTH = 5;
export const MAX_TURNOUT = 1 << 10;
/** Default server memory budget (GB): leaves room for the OS and a browser on a 32 GB machine. */
export const DEFAULT_BUDGET_GB = 24;

/** Peak RAM of proving one group, by group depth (GB). Mirrors `GROUP_RAM_GB` in src/election.rs. */
export const GROUP_RAM_GB: Record<number, number> = { 1: 0.6, 2: 1.2, 3: 2.3, 4: 4.7, 5: 9.4 };
/** Peak RAM of merging (GB; 1.66 measured for one 2→1 merge, 2.39 for a 4→2→1 tree). Mirrors `MERGE_RAM_GB` in src/election.rs. */
export const MERGE_RAM_GB = 2.4;
const RAM_HEADROOM_GB = 0.5;

/** Building and committing the group circuit (also what an independent verifier pays to derive its key), s. AVX2, measured: 0.8 / 1.5 / 3 / 6.3 / 13 s. */
export const GROUP_BUILD_SECONDS: Record<number, number> = { 1: 1, 2: 2, 3: 3, 4: 7, 5: 13 };
/** Proving one group (single-threaded), s. AVX2, measured: 3 / 6 / 13 / 24 s; depth 5: 50 s alone, 54–55 s with two at once (the slower figure is used). */
export const GROUP_PROVE_SECONDS: Record<number, number> = { 1: 3, 2: 6, 3: 13, 4: 25, 5: 55 };
/** One 2→1 merge (build on first use of a shape, prove, verify), s; ≈12 s measured (AVX2). */
export const MERGE_SECONDS = 15;
/** Checking one merged proof in an independent verifier (key rebuilt per shape), s; 1.8 s measured. */
export const MERGE_VERIFY_SECONDS = 3;
/** How much slower the generic build (`--cpu generic`, no vector code) is than the AVX2 build: 5.4–5.5x measured. */
export const GENERIC_SLOWDOWN = 6;
/**
 * Server time per build, relative to AVX2 (`simd` from `aggregator --build-info`): AVX-512 38 s vs 55 s per 32-slot
 * group; generic 108 s vs 19.6 s for the CLI election (measured on an i7-1165G7).
 */
export const BUILD_FACTOR: Record<string, number> = { avx512: 0.7, avx2: 1, none: 5.5 };
/** The build the page's server runs (set from /api/info); unknown = AVX2 figures. */
let currentBuild: string | null = null;
export function setAggregatorBuild(simd: string | null | undefined) {
  currentBuild = simd ?? null;
}
/** The build the estimates are for (null: unknown, AVX2 figures). */
export const aggregatorBuildForEstimates = () => currentBuild;
const factorOf = (simd: string | null | undefined) => BUILD_FACTOR[simd ?? "avx2"] ?? 1;
/** One ballot proof in one browser worker, seconds. */
export const PROVE_SECONDS = 1.1;

export const voters = (depth: number) => 2 ** depth;

/** Smallest group depth that holds `n` ballots (at least 1). Mirrors `group_depth_for`. */
export const groupDepthFor = (n: number) => Math.max(1, Math.ceil(Math.log2(Math.max(1, n))));

export type AggPlan = {
  turnout: number;
  groupDepth: number;
  groups: number;
  /** Groups proven at the same time. */
  parallel: number;
  merge: boolean;
  /** Merge levels (0 without merge or with one group). */
  mergeLevels: number;
  /** Whole server job (prove groups, merge, independent verification), s. */
  seconds: number;
  /** Peak server RAM (GB). */
  ramGb: number;
};

/**
 * What the aggregator will do for `turnout` ballots under `budgetGb`: mirrors
 * `options_for_budget` and `Plan::new` in src/election.rs. `merge: false` forces separate group proofs.
 * `groupsAtOnce` (the request's `parallel`) proves fewer groups at once than the budget allows: cooler, slower.
 */
export function aggPlan(turnout: number, budgetGb = DEFAULT_BUDGET_GB, cores = 8, merge = true, groupsAtOnce: number | null = null, simd: string | null = currentBuild, maxGroupDepth: number | null = null): AggPlan {
  const n = Math.max(1, Math.min(turnout, MAX_TURNOUT));
  const room = budgetGb - RAM_HEADROOM_GB;
  let maxGd = 1;
  for (let d = MAX_GROUP_DEPTH; d >= 1; d--) {
    if (GROUP_RAM_GB[d] <= room) {
      maxGd = d;
      break;
    }
  }
  const groupDepth = Math.min(groupDepthFor(n), maxGd, maxGroupDepth ?? MAX_GROUP_DEPTH);
  const groups = Math.ceil(n / 2 ** groupDepth);
  const most = Math.max(1, Math.min(Math.floor(room / GROUP_RAM_GB[groupDepth]), Math.max(1, cores), groups));
  const parallel = groupsAtOnce ? Math.max(1, Math.min(groupsAtOnce, most)) : most;
  const doMerge = merge && MERGE_RAM_GB <= room && groups > 1;
  const mergeLevels = doMerge ? Math.ceil(Math.log2(groups)) : 0;
  const build = GROUP_BUILD_SECONDS[groupDepth];
  const prove = Math.ceil(groups / parallel) * GROUP_PROVE_SECONDS[groupDepth];
  const verify = build + groups;
  const mergeS = doMerge ? (groups - 1) * (MERGE_SECONDS + MERGE_VERIFY_SECONDS) : 0;
  return {
    turnout: n, groupDepth, groups, parallel, merge: doMerge, mergeLevels,
    seconds: Math.round((build + prove + verify + mergeS) * factorOf(simd)) + 3,
    ramGb: Math.max(GROUP_RAM_GB[groupDepth] * parallel, doMerge ? MERGE_RAM_GB : 0),
  };
}

/** Server aggregation job for `turnout` ballots, end to end, s. */
export const aggSeconds = (turnout: number, budgetGb = DEFAULT_BUDGET_GB, groupsAtOnce: number | null = null, simd: string | null = currentBuild) =>
  aggPlan(turnout, budgetGb, 8, true, groupsAtOnce, simd).seconds;

export function proveSeconds(ballots: number, workers: number): number {
  return Math.ceil(ballots / Math.max(1, workers)) * PROVE_SECONDS + 1;
}

/** Whole guided run: setup + prove all + aggregate + receipts. */
export function runSeconds(turnout: number, workers: number, budgetGb = DEFAULT_BUDGET_GB, groupsAtOnce: number | null = null): number {
  return 1 + proveSeconds(turnout, workers) + aggSeconds(turnout, budgetGb, groupsAtOnce) + 1;
}

/** "32 groups of 32 · 2 at once · merge 32→16→8→4→2→1" */
export function planText(p: AggPlan): string {
  const parts = [p.groups === 1 ? `1 group of ${2 ** p.groupDepth} slots` : `${p.groups} groups of ${2 ** p.groupDepth}`];
  if (p.groups > 1) parts.push(`${p.parallel} at once`);
  if (p.groups > 1) {
    if (p.merge) {
      const lv = [p.groups];
      while (lv[lv.length - 1] > 1) lv.push(Math.ceil(lv[lv.length - 1] / 2));
      parts.push(`merge ${lv.join("→")}`);
    } else parts.push("no merge (separate group proofs)");
  }
  return parts.join(" · ");
}

export function fmtEstimate(seconds: number): string {
  if (seconds < 60) return `≈${Math.max(5, Math.round(seconds / 5) * 5)} s`;
  const m = seconds / 60;
  if (m < 90) return `≈${m < 10 ? m.toFixed(1) : Math.round(m)} min`;
  return `≈${(m / 60).toFixed(1)} h`;
}

export type Preset = { id: string; label: string; depth: number; turnout: number; note: string };
export const RUN_PRESETS: Preset[] = [
  { id: "quick", label: "Quick", depth: 1, turnout: 2, note: "2 voters: checks that everything works" },
  { id: "standard", label: "Standard", depth: 3, turnout: 8, note: "8 voters: the usual benchmark" },
  { id: "group", label: "One full group", depth: 5, turnout: 32, note: "32 voters: the largest single group" },
  { id: "groups", label: "Several groups", depth: 10, turnout: 128, note: "1024 registered, 128 vote: 4 groups, merged" },
  { id: "max", label: "Maximum", depth: 10, turnout: 1024, note: "1024 voters, all vote: 32 groups, ≈30 min" },
];
