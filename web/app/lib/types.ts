// Session state of the benchmark page. The page keeps it in a ref and re-renders on `notify()`.

export type Stage = "setup" | "ballots" | "aggregation" | "receipts" | "attacks" | "server";
export type LogLevel = "info" | "warn" | "error";
export type LogLine = { at: number; stage: Stage; level: LogLevel; text: string };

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
  /** Each voter's Merkle path (`9 * depth` u32s), handed only to that voter. */
  paths: number[][];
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

export type SweepRow = {
  depth: number; voters: number; proveWallMs: number; aggregateMs: number; deriveMs: number; verifyMs: number; jobMs: number;
  proofBytes: number; peakRssKb?: number; verify: string;
};

export type TestStatus = "pass" | "fail" | "error" | "running" | "skipped";
export type TestResult = { status: TestStatus; detail: string; ms: number; at: number };

export type BenchRow = { label: string; workers: number; ballots: number; wallMs: number; proofsPerSec: number; proveAvgMs: number; verifyAvgMs: number };

/** Native aggregator output (src/bin/aggregator.rs). */
export type AggResult = {
  ok: boolean;
  depth: number;
  aggregateMs: number;
  deriveMs: number;
  verifyMs: number;
  peakRssKb?: number;
  verify: string;
  proofBytes: number;
  proofFile: string;
  ballotDir: string;
  ballotFiles: string[];
  statement: number[];
  receipts: number[][];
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
};

// Aggregate statement layout (see `agg_pv` in src/aggregate.rs).
export const AGG_PV = { ELIGIBILITY_ROOT: 0, ELECTION_ID: 8, RECEIPT_ROOT: 9, TALLY: 17 } as const;
export const NUM_CANDIDATES = 3;
/** BabyBear modulus: every u32 handed to wasm/JSON must be below it. */
export const FIELD_P = 2013265921;

export function emptyBallots(): BallotsState {
  return { rows: {}, proving: [], workers: 0, tally: [] };
}

export function emptyState(): AppState {
  return { ballots: emptyBallots(), benchmark: [], sweep: [], attacks: [], log: [], busy: null };
}
