// Distributions of measured times for the reports and the Run steps: summary statistics, histogram
// bins, a trend over the run, and the derived metrics of ballot proving and of the aggregation.
// Pure functions, no DOM: report.ts draws them, xlsx.ts lists them.

export type Dist = { n: number; min: number; max: number; avg: number; median: number; p90: number; p99: number; sd: number; cv: number; sum: number };

/** Nearest-rank percentile of sorted values (p in 0..100): no interpolation, easy to check by hand. */
export function percentile(sorted: number[], p: number): number {
  if (!sorted.length) return NaN;
  const rank = Math.max(1, Math.ceil((p / 100) * sorted.length));
  return sorted[Math.min(rank, sorted.length) - 1];
}

export function dist(values: number[]): Dist | null {
  const xs = values.filter((v) => Number.isFinite(v));
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const sum = s.reduce((a, b) => a + b, 0);
  const avg = sum / s.length;
  const sd = Math.sqrt(s.reduce((a, b) => a + (b - avg) ** 2, 0) / s.length);
  return { n: s.length, min: s[0], max: s[s.length - 1], avg, median: percentile(s, 50), p90: percentile(s, 90), p99: percentile(s, 99), sd, cv: avg ? sd / avg : 0, sum };
}

export type Bin = { from: number; to: number; count: number };

/** Histogram from this many values on; fewer are shown as a table or a summary line. */
export const MIN_HISTOGRAM = 8;

/** Bins of a "nice" width (1, 2 or 5 × 10^k) giving about 12–20 bins over [min, max]. */
export function bins(values: number[], target = 16): Bin[] {
  const xs = values.filter((v) => Number.isFinite(v));
  if (!xs.length) return [];
  const lo = Math.min(...xs);
  const hi = Math.max(...xs);
  if (hi === lo) return [{ from: lo, to: lo, count: xs.length }];
  const raw = (hi - lo) / target;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const width = [1, 2, 5, 10].map((m) => m * mag).find((w) => (hi - lo) / w <= target * 1.25) ?? 10 * mag;
  const start = Math.floor(lo / width) * width;
  const n = Math.max(1, Math.floor((hi - start) / width) + 1);
  const out: Bin[] = Array.from({ length: n }, (_, i) => ({ from: start + i * width, to: start + (i + 1) * width, count: 0 }));
  for (const x of xs) out[Math.min(n - 1, Math.floor((x - start) / width))].count++;
  return out;
}

export type Trend = { points: { at: number; avg: number }[]; first: number; last: number; change: number };

/**
 * Values in the order they finished, `at` = when each finished (ms from the start): the average per
 * time bucket, and the first 10 % against the last 10 % (`change` = last / first − 1).
 */
export function trend(rows: { at: number; v: number }[], buckets = 30): Trend | null {
  if (rows.length < 20) return null;
  const s = [...rows].sort((a, b) => a.at - b.at);
  const tenth = Math.max(1, Math.round(s.length / 10));
  const mean = (xs: { v: number }[]) => xs.reduce((a, b) => a + b.v, 0) / xs.length;
  const first = mean(s.slice(0, tenth));
  const last = mean(s.slice(-tenth));
  const per = Math.max(1, Math.ceil(s.length / buckets));
  const points: Trend["points"] = [];
  for (let i = 0; i < s.length; i += per) {
    const chunk = s.slice(i, i + per);
    points.push({ at: chunk[chunk.length - 1].at, avg: mean(chunk) });
  }
  return { points, first, last, change: first ? last / first - 1 : 0 };
}

// ---------------------------------------------------------------------------------------------
// Ballot proving (browser)

export type BallotInput = { voter: number; worker: number; proveMs: number; verifyMs: number; kib: number; result: string; doneMs?: number };

export type ProvingMetrics = {
  accepted: number;
  notAccepted: number;
  prove: Dist | null;
  verify: Dist | null;
  kib: Dist | null;
  /**
   * Sum of all prove times. Measured while `workers` proved at once, so each proof is slower than
   * on one worker alone: this is the CPU time spent, not what one device would need.
   */
  workMs: number;
  wallMs: number;
  workers: number;
  /** work / wall: proofs in flight on average; and that divided by the worker count (busy share). */
  inFlight: number | null;
  busy: number | null;
  perWorker: { worker: number; ballots: number; avgMs: number }[];
  /** First ballot of each worker (wasm compile, JIT) against all later ones; needs the finish order. */
  warmup: { firstAvgMs: number; restAvgMs: number } | null;
  trend: Trend | null;
  bins: Bin[];
};

const isOk = (r: string) => r === "Ok(())";

export function provingMetrics(ballots: BallotInput[], wallMs: number, workers: number): ProvingMetrics {
  const ok = ballots.filter((b) => isOk(b.result));
  const prove = dist(ok.map((b) => b.proveMs));
  const workMs = prove?.sum ?? 0;
  const inFlight = wallMs > 0 && workMs > 0 ? workMs / wallMs : null;
  const byWorker = new Map<number, BallotInput[]>();
  for (const b of ok) byWorker.set(b.worker, [...(byWorker.get(b.worker) ?? []), b]);
  const perWorker = [...byWorker.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([worker, xs]) => ({ worker, ballots: xs.length, avgMs: xs.reduce((a, b) => a + b.proveMs, 0) / xs.length }));
  let warmup: ProvingMetrics["warmup"] = null;
  const timed = ok.filter((b) => b.doneMs != null);
  if (timed.length === ok.length && ok.length > byWorker.size) {
    const first: number[] = [];
    const rest: number[] = [];
    for (const xs of byWorker.values()) {
      const s = [...xs].sort((a, b) => a.doneMs! - b.doneMs!);
      first.push(s[0].proveMs);
      rest.push(...s.slice(1).map((b) => b.proveMs));
    }
    const avg = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length;
    if (rest.length) warmup = { firstAvgMs: avg(first), restAvgMs: avg(rest) };
  }
  return {
    accepted: ok.length,
    notAccepted: ballots.length - ok.length,
    prove,
    verify: dist(ok.map((b) => b.verifyMs)),
    kib: dist(ok.map((b) => b.kib)),
    workMs,
    wallMs,
    workers,
    inFlight,
    busy: inFlight != null && workers > 0 ? Math.min(1, inFlight / workers) : null,
    perWorker,
    warmup,
    trend: timed.length === ok.length ? trend(ok.map((b) => ({ at: b.doneMs!, v: b.proveMs }))) : null,
    bins: ok.length >= MIN_HISTOGRAM ? bins(ok.map((b) => b.proveMs)) : [],
  };
}

// ---------------------------------------------------------------------------------------------
// Aggregation (server)

export type GroupRow = { index: number; ballots: number; proveMs: number; proofBytes: number; resumed: boolean };
export type MergeRow = { level: number; index: number; carried: boolean; buildMs?: number; proveMs?: number; verifyMs?: number; proofBytes: number };
export type StagePart = { part: string; ms: number };

export type AggMetrics = {
  /** Groups proven in this job (resumed ones excluded). */
  groups: Dist | null;
  groupsResumed: number;
  groupBins: Bin[];
  /** Sum of group prove times / wall time of the prove stage: groups proven at a time on average. */
  groupsInFlight: number | null;
  merges: Dist | null;
  mergeBins: Bin[];
  mergeBuildMs: number | null;
  levels: { level: number; merges: number; carried: number; sumMs: number; avgMs: number; maxMs: number; buildMs: number; proofBytes: number }[];
  /** Where the job's time went, from its stage lines. */
  parts: StagePart[];
};

/** Stage line → part of the job. Order of the parts in the timeline. */
const PARTS: [RegExp, string][] = [
  [/^(building the group circuit)/, "build circuit"],
  [/^(proving groups|group \d+\/\d+)/, "prove groups"],
  [/^(merging group proofs|merge level)/, "merge"],
  [/^deriving verifier key/, "derive key"],
  [/^verifying/, "verify"],
  [/^trying forged/, "attack checks"],
  [/^saving/, "save"],
];
export const PART_ORDER = ["prepare", ...PARTS.map(([, p]) => p), "other"];

export function stageParts(stages: { stage: string; durationS: number | null }[]): StagePart[] {
  const sums = new Map<string, number>();
  let seenWork = false;
  for (const s of stages) {
    if (s.durationS == null) continue;
    const hit = PARTS.find(([re]) => re.test(s.stage));
    if (hit) seenWork = true;
    const part = hit ? hit[1] : seenWork ? "other" : "prepare";
    sums.set(part, (sums.get(part) ?? 0) + s.durationS * 1000);
  }
  return PART_ORDER.filter((p) => (sums.get(p) ?? 0) >= 100).map((p) => ({ part: p, ms: sums.get(p)! }));
}

export function aggMetrics(groups: GroupRow[], merges: MergeRow[], stages: { stage: string; durationS: number | null }[]): AggMetrics {
  const proven = groups.filter((g) => !g.resumed);
  const groupDist = dist(proven.map((g) => g.proveMs));
  const parts = stageParts(stages);
  const proveWall = parts.find((p) => p.part === "prove groups")?.ms ?? 0;
  const timed = merges.filter((m) => !m.carried && m.proveMs != null);
  const levels = [...new Set(merges.map((m) => m.level))].sort((a, b) => a - b).map((level) => {
    const at = merges.filter((m) => m.level === level);
    const done = at.filter((m) => !m.carried && m.proveMs != null);
    const times = done.map((m) => m.proveMs!);
    return {
      level,
      merges: at.filter((m) => !m.carried).length,
      carried: at.filter((m) => m.carried).length,
      sumMs: times.reduce((a, b) => a + b, 0),
      avgMs: times.length ? times.reduce((a, b) => a + b, 0) / times.length : 0,
      maxMs: times.length ? Math.max(...times) : 0,
      buildMs: done.reduce((a, m) => a + (m.buildMs ?? 0), 0),
      proofBytes: at.reduce((a, m) => a + m.proofBytes, 0) / Math.max(1, at.length),
    };
  });
  return {
    groups: groupDist,
    groupsResumed: groups.length - proven.length,
    groupBins: proven.length >= MIN_HISTOGRAM ? bins(proven.map((g) => g.proveMs)) : [],
    groupsInFlight: groupDist && proveWall > 0 && proven.length > 1 ? groupDist.sum / proveWall : null,
    merges: dist(timed.map((m) => m.proveMs!)),
    mergeBins: timed.length >= MIN_HISTOGRAM ? bins(timed.map((m) => m.proveMs!)) : [],
    mergeBuildMs: timed.length ? timed.reduce((a, m) => a + (m.buildMs ?? 0), 0) : null,
    levels,
    parts,
  };
}
