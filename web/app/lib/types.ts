// Session state of the benchmark page. The page keeps it in a ref and re-renders on `notify()`.

export type Stage = "setup" | "ballots" | "aggregation" | "receipts" | "attacks" | "server";
export type LogLevel = "info" | "warn" | "error";
export type LogLine = { at: number; stage: Stage; level: LogLevel; text: string };

/**
 * CPU settings of a server aggregation (web/app/api/aggregate/jobs.ts, platform.ts). The thermal
 * guard is experimental and opt-in: it holds the CPU's average temperature at `lowerC` by running
 * the aggregator only part of each second, and stops it completely at `upperC`. All four can change
 * while the job runs (PATCH), except that low priority can only be switched on (raising a
 * process's priority again needs admin rights).
 */
export type CpuSettings = { lowPriority: boolean; thermalGuard: boolean; lowerC: number; upperC: number };
export const DEFAULT_CPU: CpuSettings = { lowPriority: true, thermalGuard: false, lowerC: 85, upperC: 95 };
/** Limits the server accepts (route.ts, PATCH) and the inputs use: lowerC in lowerMin..=lowerMax, upperC in lowerC+gap..=upperMax. */
export const CPU_LIMITS = { lowerMin: 60, lowerMax: 95, upperMax: 100, gap: 5 };
/** Check settings (from a request or a PATCH merged onto the current ones); an error message or null. */
export function cpuError(c: CpuSettings): string | null {
  const { lowerMin, lowerMax, upperMax, gap } = CPU_LIMITS;
  if (typeof c.lowPriority !== "boolean" || typeof c.thermalGuard !== "boolean") return "cpu.lowPriority and cpu.thermalGuard must be booleans";
  if (!Number.isInteger(c.lowerC) || c.lowerC < lowerMin || c.lowerC > lowerMax) return `cpu.lowerC must be an integer in ${lowerMin}..=${lowerMax}`;
  if (!Number.isInteger(c.upperC) || c.upperC < c.lowerC + gap || c.upperC > upperMax) return `cpu.upperC must be an integer in ${c.lowerC + gap}..=${upperMax} (at least ${gap} °C above lowerC)`;
  return null;
}
export type CpuProfile = "normal" | "cool" | "performance" | "custom";
export function cpuProfile(c: CpuSettings): CpuProfile {
  const std = c.lowerC === DEFAULT_CPU.lowerC && c.upperC === DEFAULT_CPU.upperC;
  if (c.lowPriority && !c.thermalGuard && std) return "normal";
  if (c.lowPriority && c.thermalGuard && std) return "cool";
  if (!c.lowPriority && !c.thermalGuard && std) return "performance";
  return "custom";
}
export const CPU_PROFILES: Record<Exclude<CpuProfile, "custom">, CpuSettings> = {
  normal: { ...DEFAULT_CPU },
  cool: { ...DEFAULT_CPU, thermalGuard: true },
  performance: { ...DEFAULT_CPU, lowPriority: false },
};
/** "low priority · thermal guard off", "thermal guard (experimental) 85/95 °C · low priority", … */
export function cpuSummary(c: CpuSettings): string {
  return [c.thermalGuard ? `thermal guard (experimental): holds ${c.lowerC} °C, stops at ${c.upperC} °C` : "thermal guard off", c.lowPriority ? "low priority" : "normal priority"].join(" · ");
}

/** One temperature reading as `/api/thermal` returns it. */
export type ThermalReading =
  | { ok: true; at: number; pkg: number; sensor: string; cores: { label: string; c: number }[]; critC: number | null }
  | { ok: false; at: number; reason: string; detail: string; text: string };

export type ElectionState = {
  depth: number;
  voters: number;
  electionId: number;
  root: number[];
  rootSignature: number[];
  /** Flattened voter secrets (2^depth x 8); demo only: real voters keep their own. */
  secrets: number[];
  /** Flattened Merkle leaves H(secret) (2^depth x 8). */
  leaves: number[];
  /** Registrar's ML-DSA-65 public key (1952 bytes), part of the election package. */
  registrarKey: number[];
  /** SHA-256 of `registrarKey` (hex): what the registrar publishes on a trusted channel. */
  fingerprint: string;
  /** The voters who vote in this run (sorted voter indices, spread over the tree). */
  participants: number[];
  /** Merkle path (`9 * depth` u32s) of each participant, by voter index; handed only to that voter. */
  paths: Record<number, number[]>;
  setupMs: number;
  createdAt: number;
};

export type BallotRow = {
  voter: number; vote: number; worker: number; proveMs: number; verifyMs: number; kib: number; result: string;
  /** When this ballot was accepted, ms after proving started (finish order; newer runs only). */
  doneMs?: number;
  /** The voter device's check of the election package before proving: "Ok(())" or the refusal. */
  rootCheck?: string;
};

export type BallotsState = {
  rows: Record<number, BallotRow>;
  /** Voters currently being proven. */
  proving: number[];
  workers: number;
  startedAt?: number;
  wallMs?: number;
  tally: number[];
};

/** One row of the group-size sweep: one election of `2^depth` voters, all voting, in one group. */
export type SweepRow = {
  depth: number; voters: number; proveWallMs: number; aggregateMs: number; deriveMs: number; verifyMs: number; jobMs: number;
  proofBytes: number; peakRssKb?: number; verify: string;
  /** Aggregator build of the row (avx512 | avx2 | none; older reports lack it). */
  simd?: string;
  /** Peak RAM per stage (KiB). */
  ram?: AggRam;
};

export type TestStatus = "pass" | "fail" | "error" | "running" | "skipped";
export type TestResult = { status: TestStatus; detail: string; ms: number; at: number };

export type BenchRow = {
  label: string; workers: number; ballots: number; wallMs: number; proofsPerSec: number; proveAvgMs: number; verifyAvgMs: number;
  /** Tree depth of the throwaway election (older reports lack it) and its setup time. */
  depth?: number; setupMs?: number;
};

/** Peak RAM of each aggregation stage, KiB (Linux only). */
export type AggRam = { proveKb?: number; mergeKb?: number; deriveKb?: number; verifyKb?: number; mergeVerifyKb?: number };
export type AggGroup = { statement: number[]; ballots: number; proofFile: string; proofBytes: number; proveMs: number; resumed: boolean };
/** One node of the merge tree; the times are absent in results of older aggregators. */
export type AggMergeNode = { statement: number[]; proofFile: string; proofBytes: number; carried?: boolean; buildMs?: number; proveMs?: number; verifyMs?: number };

/** Native aggregator output (src/bin/aggregator.rs). */
export type AggResult = {
  ok: boolean;
  depth: number;
  /** Ballots aggregated. Older results lack it (then all `2^depth`). */
  turnout?: number;
  /** Group size `2^groupDepth`; number of groups = groups.length. */
  groupDepth?: number;
  parallel?: number;
  merge?: boolean;
  /** Vector instructions the aggregator was built with: avx512 | avx2 | none (newer builds). */
  build?: { simd: string };
  budgetGb?: number;
  /** Budget the request asked for; `budgetGb` is lower when the server had less memory free. */
  budgetRequestedGb?: number;
  freeMemGb?: number;
  /** Building the group circuit and proving every group (wall time). */
  aggregateMs: number;
  buildMs?: number;
  deriveMs: number;
  verifyMs: number;
  peakRssKb?: number;
  ram?: AggRam;
  verify: string;
  groups?: AggGroup[];
  /** `levels[0]` are the merges of groups; the last level holds the single root proof. */
  merged?: { levels: AggMergeNode[][]; mergeMs: number; deriveVerifyMs: number; verify: string };
  proofBytes: number;
  proofFile: string;
  proofDir?: string;
  ballotDir: string;
  ballotFiles: string[];
  statement: number[];
  /** Receipt path of request ballot i, in its group's receipt tree. */
  receipts: number[][];
  /** Group of request ballot i. */
  receiptGroups?: number[];
  /** Receipt roots of the groups, in order; they fold to the statement's receipt commitment. */
  groupRoots?: number[][];
  attacks?: { name: string; rejected: boolean; detail: string }[];
};

export type JobState = {
  jobId: string;
  purpose: "aggregate" | "attack";
  status: string;
  stage: string;
  stages: { name: string; at: number }[];
  createdAt?: number;
  startedAt?: number;
  finishedAt?: number;
  elapsedMs: number;
  retries: number;
  error?: string;
  /** OS process id of the aggregator on the server, while it runs. */
  pid?: number;
  /** Server time limit (ms from start; null = none) and the resulting deadline. */
  limitMs?: number | null;
  deadlineAt?: number | null;
  keepAlive?: boolean;
  /** CPU settings of the job and what the thermal guard did (see `CpuSettings`, jobs.ts `Job`). */
  cpu?: CpuSettings;
  cpuTempC?: number | null;
  cpuTempAvgC?: number | null;
  cpuSensor?: string | null;
  cores?: { label: string; c: number }[];
  critC?: number | null;
  thermalNote?: string | null;
  duty?: number;
  /** Set while the guard holds the aggregator stopped at the upper limit. */
  paused?: { since: number; tempC: number } | null;
  stoppedMs?: number;
  hardStops?: number;
  runShare?: number;
  tempSeries?: { at: number; pkg: number; max: number }[];
  /** Vector code of the aggregator that runs the job (older servers lack it), and its expected run time (ms). */
  build?: { simd: string } | null;
  expectedMs?: number;
  /** Thermal guard unavailable when the job started (the user chose to start anyway). */
  guardUnavailable?: string;
};

export type AggState = JobState & { ballotBoxTally: number[]; loaded?: boolean; result?: AggResult };

export type ReceiptRow = { voter: number; vote: number; ok: boolean | null; ms: number };

export type AttackStage = "ballots" | "batch" | "aggregate" | "receipts" | "package";
export type AttackRow = {
  id: number;
  at: number;
  stage: AttackStage;
  attack: string;
  expected: string;
  /** null while the attempt is still running. */
  rejected: boolean | null;
  result: string;
};

export type AppState = {
  election?: ElectionState;
  ballots: BallotsState;
  benchmark: BenchRow[];
  /** Depth sweep rows (benchmark session only). */
  sweep: SweepRow[];
  agg?: AggState;
  /** Status of the batch-attack server job currently running, if any. */
  attackJob?: JobState;
  receipts?: ReceiptRow[];
  attacks: AttackRow[];
  log: LogLine[];
  /** Label of the action currently running (one at a time), or null. */
  busy: string | null;
};

/** `aggregator --build-info`: the vector code of the server's aggregator and what its CPU supports. */
export type AggregatorBuild = { simd: string; cpu: { avx2: boolean; avx512: boolean } } | { error: string };

/** "AVX-512", "AVX2", "generic (no vector code)". */
export function simdLabel(simd: string | null | undefined): string {
  return simd === "avx512" ? "AVX-512" : simd === "avx2" ? "AVX2" : simd === "none" ? "generic (no vector code)" : "unknown";
}

export type ServerInfo = {
  cpuModel: string;
  logicalCores: number;
  totalMemBytes: number;
  freeMemBytes: number;
  os: string;
  arch: string;
  node: string;
  aggregatorBuiltAt: string | null;
  /** The aggregator's build (older servers lack it). */
  aggregatorBuild?: AggregatorBuild;
  gitCommit: string | null;
  /** Release version (release package only). */
  version?: string | null;
  /** CPU temperature now and the sensor it comes from (null: no reading; see /api/thermal for why). */
  cpuTempC?: number | null;
  thermalSensor?: string | null;
};

// Aggregate statement layout (see `agg_pv` in src/aggregate.rs): [initial state, final state, count],
// a state being key[2] ‖ root[8] ‖ election id ‖ tally[3] ‖ receipt commitment[8].
export const AGG_PV = { KEY: 0, ROOT: 2, ELECTION_ID: 10, TALLY: 11, ACC: 14, STATE: 22, FINAL: 22, COUNT: 44, LEN: 45 } as const;
const fin = (st: number[], at: number, n: number) => st.slice(AGG_PV.FINAL + at, AGG_PV.FINAL + at + n);
/** Readable parts of an election statement (its final state; the initial tally is 0). */
export const statementParts = (st: number[]) => ({
  root: fin(st, AGG_PV.ROOT, 8),
  electionId: st[AGG_PV.FINAL + AGG_PV.ELECTION_ID],
  tally: fin(st, AGG_PV.TALLY, 3),
  commitment: fin(st, AGG_PV.ACC, 8),
  count: st[AGG_PV.COUNT],
});
export const NUM_CANDIDATES = 3;
/** BabyBear modulus: every u32 handed to wasm/JSON must be below it. */
export const FIELD_P = 2013265921;

export function emptyBallots(): BallotsState {
  return { rows: {}, proving: [], workers: 0, tally: [] };
}

export function emptyState(): AppState {
  return { ballots: emptyBallots(), benchmark: [], sweep: [], attacks: [], log: [], busy: null };
}
