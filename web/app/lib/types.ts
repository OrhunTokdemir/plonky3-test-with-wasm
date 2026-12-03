// Session state of the benchmark page. The page keeps it in a ref and re-renders on `notify()`.

export type Stage = "setup" | "ballots" | "aggregation" | "receipts" | "attacks" | "server";
export type LogLevel = "info" | "warn" | "error";
export type LogLine = { at: number; stage: Stage; level: LogLevel; text: string };

/**
 * CPU protection of a server aggregation (web/app/api/aggregate/platform.ts, jobs.ts): pause the
 * aggregator while the CPU is at or above `pauseAtC` (resume at `resumeAtC`), and run it at low
 * priority. Both off = "High performance".
 */
export type CpuSettings = { lowPriority: boolean; thermalGuard: boolean; pauseAtC: number; resumeAtC: number };
export const DEFAULT_CPU: CpuSettings = { lowPriority: true, thermalGuard: true, pauseAtC: 90, resumeAtC: 75 };
/** Limits the server accepts (route.ts) and the setup inputs use. */
export const CPU_LIMITS = { pauseMin: 60, pauseMax: 100, resumeMin: 40, gap: 5 };
export type CpuProfile = "protected" | "performance" | "custom";
export function cpuProfile(c: CpuSettings): CpuProfile {
  if (!c.lowPriority && !c.thermalGuard) return "performance";
  if (c.lowPriority && c.thermalGuard && c.pauseAtC === DEFAULT_CPU.pauseAtC && c.resumeAtC === DEFAULT_CPU.resumeAtC) return "protected";
  return "custom";
}
/** "pauses above 90 °C · low priority", "High performance (no CPU protection)", … */
export function cpuSummary(c: CpuSettings): string {
  const parts = [c.thermalGuard ? `pauses at ${c.pauseAtC} °C` : "", c.lowPriority ? "low priority" : ""].filter(Boolean);
  return parts.length ? parts.join(" · ") : "High performance (no CPU protection)";
}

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
export type AggMergeNode = { statement: number[]; proofFile: string; proofBytes: number };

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
  /** CPU protection of the job, and what it did (see `CpuSettings`). */
  cpu?: CpuSettings;
  cpuTempC?: number | null;
  cpuSensor?: string | null;
  /** Set while the thermal guard holds the aggregator paused. */
  paused?: { since: number; tempC: number } | null;
  pausedMs?: number;
  pauses?: number;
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

export type ServerInfo = {
  cpuModel: string;
  logicalCores: number;
  totalMemBytes: number;
  freeMemBytes: number;
  os: string;
  arch: string;
  node: string;
  aggregatorBuiltAt: string | null;
  gitCommit: string | null;
  /** Release version (release package only). */
  version?: string | null;
  /** CPU temperature now and the sensor it comes from (null: no sensor, the thermal guard is unavailable). */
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
