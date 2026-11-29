// The stages of the demo, each an independent async action on a `Session`:
//   setup (registrar + Merkle tree, wasm) → ballots (prove + verify, wasm workers)
//   → aggregation (native, background server job) → receipts (wasm),
// plus the attacks of the security test suite (lib/tests.ts, run by lib/suite.ts) and the
// benchmarks. Actions mutate `S.state` and call `S.notify()`.

import { TESTS, type BallotAttack, type BatchAttack, type PackageAttack, type ReceiptAttack } from "./tests";
import { fmtMs } from "./format";
import {
  AGG_PV, FIELD_P, NUM_CANDIDATES, emptyBallots, type AggResult, type AppState, type AttackRow, type AttackStage,
  type BenchRow, type ElectionState, type JobState, type LogLevel, type Stage, type SweepRow,
} from "./types";
import { CancelledError, HttpError, call, errText, fetchJson, sleep, spawn, step, terminate } from "./workers";

export const POLL_MS = 2000;
export const MAX_POLL_RETRIES = 10;

// ---------------------------------------------------------------------------------------------
// Server jobs this page is watching, so they can be stopped (Stop button, Cancel, page close).

/** "Keep running if I close this page": sent with every new job. */
export const jobOptions = { keepAlive: false };
const activeJobs = new Map<string, JobState>();
const jobListeners = new Set<() => void>();
const jobsChanged = () => jobListeners.forEach((f) => f());
export function onJobsChanged(f: () => void) {
  jobListeners.add(f);
  return () => void jobListeners.delete(f);
}
/** Jobs that are queued or running right now. */
export const runningJobs = () => [...activeJobs.values()].filter((j) => j.status === "queued" || j.status === "running");

/** Stop a server job (DELETE); the server kills the aggregator process. */
export async function stopJob(jobId: string): Promise<string> {
  const { status, body } = await fetchJson(`/api/aggregate/${jobId}`, { method: "DELETE" });
  return body.ok ? `stop requested (pid ${body.pid ?? "–"}, status ${body.status})` : `HTTP ${status}: ${body.error}`;
}

/** Extend or remove a job's time limit, or change keep-alive. */
export async function updateServerJob(jobId: string, change: { extendMinutes?: number; noLimit?: boolean; keepAlive?: boolean }) {
  const { status, body } = await fetchJson(`/api/aggregate/${jobId}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(change) });
  if (!body.ok) throw new Error(`HTTP ${status}: ${body.error}`);
  const job = activeJobs.get(jobId);
  if (job) Object.assign(job, { limitMs: body.limitMs, deadlineAt: body.deadlineAt, keepAlive: body.keepAlive });
  jobsChanged();
}

/** Page is closing: ask the server to stop every job that is not kept alive. */
export function beaconStopJobs() {
  for (const j of runningJobs()) if (!j.keepAlive) navigator.sendBeacon(`/api/aggregate/${j.jobId}/stop`);
}

type BallotData = { nullifier: Uint32Array | number[]; proof: Uint8Array; vote: number };
type Foreign = { depth: number; electionId: number; root: number[]; rootSignature: number[]; registrarKey: number[]; paths: number[][]; ballot: BallotData };

/** What a voter device receives over a possibly hostile channel. */
export type ElectionPackage = { electionId: number; depth: number; root: number[]; rootSignature: number[]; registrarKey: number[] };
/** What the registrar publishes on a trusted channel (e.g. the official election website). */
export type Pinned = { fingerprint: string; electionId: number };

type SetupReply = { electionId: number; depth: number; root: number[]; rootSignature: number[]; registrarKey: number[]; fingerprint: string; paths: number[][]; secrets: Uint32Array };
const pkgOf = (r: SetupReply | ElectionState): ElectionPackage => ({ electionId: r.electionId, depth: r.depth, root: r.root, rootSignature: r.rootSignature, registrarKey: r.registrarKey });
const pinnedOf = (r: SetupReply | ElectionState): Pinned => ({ fingerprint: r.fingerprint, electionId: r.electionId });
const secretOf = (secrets: ArrayLike<number>, voter: number) => Array.from(secrets).slice(voter * 8, voter * 8 + 8);

/** Plain-language text for a voter device's refusal code. */
export const REFUSAL: Record<string, string> = {
  "Err(NotOfficialRegistrar)": "the key is not the registrar key that was published",
  "Err(WrongElection)": "the package is for another election",
  "Err(BadRootSignature)": "the registrar's signature does not match (election id, depth, root)",
  "Err(MalformedSignature)": "the signature is not a valid ML-DSA-65 signature",
  "Err(MalformedKey)": "the registrar key is not a valid ML-DSA-65 key",
  "Err(UnsupportedDepth)": "unsupported tree depth",
  "Err(NotInVoterList)": "the voter's own registration is not in the signed voter list",
  "Err(NonCanonical)": "malformed numbers in the package",
};
export const refusalText = (code: string) => (REFUSAL[code] ? `${code}: ${REFUSAL[code]}` : code);

export type Session = {
  state: AppState;
  notify: () => void;
  /** Coordinator worker holding the wasm `Election` (registrar + ballot box) for this session. */
  coord?: Worker;
  /** Accepted ballots (proof bytes) by voter, for aggregation. */
  data: Record<number, BallotData>;
  /** Cached valid ballots from other elections (key: depth), for cross-election attacks. */
  foreign: Record<number, Foreign>;
  cancelled: boolean;
  workers: Set<Worker>;
  attackSeq: number;
};

export function newSession(state: AppState, notify: () => void): Session {
  return { state, notify, data: {}, foreign: {}, cancelled: false, workers: new Set(), attackSeq: 0 };
}

export function log(S: Session, stage: Stage, text: string, level: LogLevel = "info", at = Date.now()) {
  S.state.log.push({ at, stage, level, text });
  S.notify();
}

/** Run one user action at a time; errors are logged (with the step that failed) and re-thrown. */
export async function action<T>(S: Session, label: string, stage: Stage, fn: () => Promise<T>): Promise<T | undefined> {
  if (S.state.busy) return undefined;
  S.state.busy = label;
  S.cancelled = false;
  S.notify();
  try {
    return await fn();
  } catch (e) {
    if (e instanceof CancelledError) log(S, stage, `${label}: cancelled`, "warn");
    else log(S, stage, `${label} failed: ${errText(e)}`, "error");
    for (const a of S.state.attacks) if (a.rejected === null && !a.result.startsWith("could not run")) a.result = `could not run: ${errText(e)}`;
    return undefined;
  } finally {
    for (const w of [...S.workers]) if (w !== S.coord) release(S, w);
    S.state.busy = null;
    S.notify();
  }
}

export function cancel(S: Session) {
  S.cancelled = true;
  for (const w of [...S.workers]) if (w !== S.coord) terminate(w, "cancelled by user");
  const jobs = runningJobs();
  log(S, "setup", `cancel requested: browser workers stopped${jobs.length ? `; stopping ${jobs.length} server job(s)` : ""}`, "warn");
  for (const j of jobs) stopJob(j.jobId).then((m) => log(S, "server", `job ${j.jobId.slice(0, 8)}: ${m}`, "warn")).catch((e) => log(S, "server", `could not stop job ${j.jobId}: ${errText(e)}`, "error"));
}

function checkCancel(S: Session) {
  if (S.cancelled) throw new CancelledError();
}

function worker(S: Session): Worker {
  const w = spawn();
  S.workers.add(w);
  return w;
}

function release(S: Session, w: Worker) {
  terminate(w, "worker released");
  S.workers.delete(w);
}

const ok = (result: string) => result === "Ok(())";
function info(group: "ballot" | "batch" | "receipt" | "package", kind: string) {
  const t = TESTS.find((x) => x.group === group && "kind" in x && x.kind === kind)!;
  return { label: t.title, expected: t.expected };
}
const short = (s: string, n = 160) => (s.length > n ? s.slice(0, n) + "…" : s);
const voteFor = (pattern: string, voter: number) => (pattern === "zero" ? 0 : pattern === "random" ? Math.floor(Math.random() * NUM_CANDIDATES) : voter % NUM_CANDIDATES);

function randomDigest(): number[] {
  const out = new Uint32Array(8);
  crypto.getRandomValues(out);
  return Array.from(out, (x) => x % FIELD_P);
}

// ---------------------------------------------------------------------------------------------
// 1. Setup

export async function createElection(S: Session, depth: number) {
  if (S.coord) release(S, S.coord);
  S.coord = undefined;
  S.data = {};
  S.foreign = {};
  const st = S.state;
  st.election = undefined;
  st.ballots = emptyBallots();
  st.agg = undefined;
  st.attackJob = undefined;
  st.receipts = undefined;
  st.attacks = [];
  S.notify();
  const coord = worker(S);
  const ping = await step("load wasm", () => call(coord, { cmd: "ping" }));
  log(S, "setup", `wasm loaded in the coordinator worker (${fmtMs(ping.ms)})`);
  const r = await step(`create depth-${depth} election`, () => call(coord, { cmd: "setup", depth }));
  S.coord = coord;
  const voters = 2 ** r.depth;
  st.election = {
    depth: r.depth, voters, electionId: r.electionId, root: r.root, rootSignature: r.rootSignature,
    secrets: Array.from(r.secrets as Uint32Array), leaves: Array.from(r.leaves as Uint32Array),
    registrarKey: r.registrarKey, fingerprint: r.fingerprint, paths: r.paths, setupMs: r.ms, createdAt: Date.now(),
  };
  log(S, "setup", `registered ${voters} voters in a depth-${r.depth} Poseidon2 Merkle tree; ML-DSA-65 signed (election ${r.electionId}, depth, root) in ${fmtMs(r.ms)}`);
  log(S, "setup", `published registrar key fingerprint (SHA-256 of the ML-DSA-65 public key): ${r.fingerprint}`);
}

// ---------------------------------------------------------------------------------------------
// 2. Ballots

/** Prove + submit every voter that has no accepted ballot yet, on `workers` parallel workers. */
export async function proveAll(S: Session, workers: number, pattern: string) {
  const e = S.state.election;
  if (!e || !S.coord) throw new Error("create an election first");
  const coord = S.coord;
  const b = S.state.ballots;
  const todo = Array.from({ length: e.voters }, (_, v) => v).filter((v) => !b.rows[v] || !ok(b.rows[v].result));
  if (!todo.length) {
    log(S, "ballots", "every voter already has an accepted ballot");
    return;
  }
  const n = Math.max(1, Math.min(workers, todo.length));
  const pool = Array.from({ length: n }, () => worker(S));
  await step("load wasm in prover workers", () => Promise.all(pool.map((w) => call(w, { cmd: "ping" }))));
  log(S, "ballots", `proving ${todo.length} ballot(s) on ${n} worker(s)`);
  b.workers = n;
  b.proving = [];
  const t0 = performance.now();
  b.startedAt = t0;
  let next = 0;
  await Promise.all(
    pool.map(async (w, wi) => {
      while (next < todo.length) {
        checkCancel(S);
        const voter = todo[next++];
        const vote = voteFor(pattern, voter);
        b.proving = [...b.proving, voter];
        S.notify();
        // Each voter device gets only the election package, the published fingerprint, and its own
        // secret and path; it checks the package before proving.
        const p = await step(`prove voter ${voter}`, () => call(w, { cmd: "prove", pkg: pkgOf(e), pinned: pinnedOf(e), secret: secretOf(e.secrets, voter), path: e.paths[voter], vote }));
        if (p.refused) {
          b.proving = b.proving.filter((x) => x !== voter);
          b.rows[voter] = { voter, vote, worker: wi, proveMs: p.ms, verifyMs: 0, kib: 0, result: "not submitted", rootCheck: p.refused };
          log(S, "ballots", `voter ${voter}: the voter device REFUSED to prove: ${refusalText(p.refused)}`, "error");
          continue;
        }
        const v = await step(`verify voter ${voter}`, () => call(coord, { cmd: "submit", nullifier: p.nullifier, vote, proof: p.proof }));
        b.proving = b.proving.filter((x) => x !== voter);
        const kib = p.proof.length / 1024;
        b.rows[voter] = { voter, vote, worker: wi, proveMs: p.ms, verifyMs: v.ms, kib, result: v.result, rootCheck: "Ok(())" };
        if (ok(v.result)) S.data[voter] = { nullifier: p.nullifier, proof: p.proof, vote };
        b.wallMs = performance.now() - t0;
        log(S, "ballots", `voter ${voter}: registrar's signed root checked ✓, vote ${vote}, proved in ${fmtMs(p.ms)} (worker ${wi}), ${kib.toFixed(1)} KiB, verified in ${fmtMs(v.ms)} → ${v.result}`, ok(v.result) ? "info" : "error");
      }
    }),
  );
  b.wallMs = performance.now() - t0;
  b.tally = (await step("read tally", () => call(coord, { cmd: "tally" }))).tally;
  log(S, "ballots", `done: ${todo.length} ballot(s) in ${fmtMs(b.wallMs)} (${((todo.length / b.wallMs) * 1000).toFixed(2)} proofs/s); tally ${b.tally.map((x, c) => `c${c}=${x}`).join(" ")}`);
}

/** 1 worker vs N workers, each in a throwaway election of the given depth. */
export async function benchmark(S: Session, workers: number, depth: number) {
  const rows: BenchRow[] = [];
  for (const n of workers > 1 ? [1, workers] : [1]) {
    checkCancel(S);
    const coord = worker(S);
    await step("load wasm", () => call(coord, { cmd: "ping" }));
    const r = (await step("create throwaway election", () => call(coord, { cmd: "setup", depth }))) as unknown as SetupReply & { ms: number };
    const voters = 2 ** r.depth;
    const pool = Array.from({ length: Math.min(n, voters) }, () => worker(S));
    await Promise.all(pool.map((w) => call(w, { cmd: "ping" })));
    log(S, "ballots", `benchmark: ${voters} ballots on ${pool.length} worker(s)…`);
    const prove: number[] = [];
    const verify: number[] = [];
    let next = 0;
    const t0 = performance.now();
    await Promise.all(
      pool.map(async (w) => {
        while (next < voters) {
          checkCancel(S);
          const voter = next++;
          const p = await step(`benchmark prove voter ${voter}`, () => call(w, { cmd: "prove", pkg: pkgOf(r), pinned: pinnedOf(r), secret: secretOf(r.secrets, voter), path: r.paths[voter], vote: voter % NUM_CANDIDATES }));
          if (p.refused) throw new Error(`voter device refused: ${refusalText(p.refused)}`);
          const v = await step(`benchmark verify voter ${voter}`, () => call(coord, { cmd: "submit", nullifier: p.nullifier, vote: voter % NUM_CANDIDATES, proof: p.proof }));
          prove.push(p.ms);
          verify.push(v.ms);
        }
      }),
    );
    const wallMs = performance.now() - t0;
    const avg = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length;
    const row = { label: n === 1 ? "sequential" : "parallel", workers: pool.length, ballots: voters, wallMs, proofsPerSec: (voters / wallMs) * 1000, proveAvgMs: avg(prove), verifyAvgMs: avg(verify) };
    rows.push(row);
    log(S, "ballots", `benchmark ${row.label}: ${voters} ballots on ${row.workers} worker(s) in ${fmtMs(wallMs)} (${row.proofsPerSec.toFixed(2)} proofs/s)`);
    pool.forEach((w) => release(S, w));
    release(S, coord);
  }
  S.state.benchmark = rows;
  S.notify();
}

// ---------------------------------------------------------------------------------------------
// Attacks: shared bookkeeping

function startAttack(S: Session, stage: AttackStage, attack: string, expected: string): AttackRow {
  const row: AttackRow = { id: ++S.attackSeq, at: Date.now(), stage, attack, expected, rejected: null, result: "running…" };
  S.state.attacks.push(row);
  log(S, "attacks", `[${stage}] attack: ${attack} (expected: ${expected})`);
  return row;
}

function finishAttack(S: Session, row: AttackRow, rejected: boolean, result: string) {
  row.rejected = rejected;
  row.result = short(result, 400);
  log(S, "attacks", `[${row.stage}] ${row.attack} → ${rejected ? "rejected ✓" : "ACCEPTED ✗ (vulnerability!)"}: ${short(result)}`, rejected ? "info" : "error");
}

/** A fresh valid ballot for `voter` of the current election (not submitted). */
async function proveFresh(S: Session, voter: number, vote: number, secrets?: number[]): Promise<BallotData> {
  const e = S.state.election!;
  const w = worker(S);
  try {
    await call(w, { cmd: "ping" });
    // With replaced secrets this models an outsider's modified software (no package checks).
    const p = await step(`prove attack ballot for voter ${voter}`, () =>
      secrets
        ? call(w, { cmd: "proveUnchecked", secrets, electionId: e.electionId, depth: e.depth, index: voter, vote })
        : call(w, { cmd: "prove", pkg: pkgOf(e), pinned: pinnedOf(e), secret: secretOf(e.secrets, voter), path: e.paths[voter], vote }),
    );
    if (p.refused) throw new Error(`voter device refused: ${refusalText(p.refused)}`);
    return { nullifier: p.nullifier, proof: p.proof, vote };
  } finally {
    release(S, w);
  }
}

/** A valid ballot (and the root) of a different, throwaway election at `depth`. Cached. */
async function foreignElection(S: Session, depth: number): Promise<Foreign> {
  if (S.foreign[depth]) return S.foreign[depth];
  const w = worker(S);
  try {
    await call(w, { cmd: "ping" });
    const r = (await step(`create other depth-${depth} election`, () => call(w, { cmd: "setup", depth }))) as unknown as SetupReply;
    const p = await step("prove ballot in other election", () => call(w, { cmd: "prove", pkg: pkgOf(r), pinned: pinnedOf(r), secret: secretOf(r.secrets, 0), path: r.paths[0], vote: 0 }));
    if (p.refused) throw new Error(`voter device refused: ${refusalText(p.refused)}`);
    log(S, "attacks", `created a second, independent depth-${depth} election (other registrar key and root) and proved one ballot in it`);
    return (S.foreign[depth] = {
      depth, electionId: r.electionId, root: r.root, rootSignature: r.rootSignature, registrarKey: r.registrarKey, paths: r.paths,
      ballot: { nullifier: p.nullifier, proof: p.proof, vote: 0 },
    });
  } finally {
    release(S, w);
  }
}

async function submit(S: Session, b: { nullifier: ArrayLike<number>; vote: number; proof: Uint8Array }, cmd = "submit"): Promise<string> {
  try {
    const r = await call(S.coord!, { cmd, nullifier: Array.from(b.nullifier), vote: b.vote, proof: b.proof });
    return r.result as string;
  } catch (e) {
    // wasm input validation throws (e.g. non-canonical field element): that is a rejection too.
    return `Error: ${errText(e)}`;
  }
}

/**
 * Submit an attack ballot to the real ballot box. If the box answers DoubleVote (the target voter
 * already voted), that masks the check the attack is about, so the proof is also checked on its
 * own (same checks minus the nullifier set). Rejected only if both reject.
 */
async function submitAttack(S: Session, b: { nullifier: ArrayLike<number>; vote: number; proof: Uint8Array }): Promise<string> {
  const box = await submit(S, b);
  if (box !== "Err(DoubleVote)") return box;
  const alone = await submit(S, b, "checkProof");
  return `ballot box: ${box} (voter already voted); proof check alone: ${alone}`;
}

// ---------------------------------------------------------------------------------------------
// Ballot attacks (client side, against the wasm ballot box)

export async function ballotAttack(S: Session, kind: BallotAttack, voter: number): Promise<AttackRow> {
  const e = S.state.election;
  if (!e || !S.coord) throw new Error("create an election first");
  const t = info("ballot", kind);
  const row = startAttack(S, "ballots", `${t.label} (voter ${voter})`, t.expected);
  try {
    let result: string;
    switch (kind) {
      case "tamperedProof": {
        const b = await proveFresh(S, voter, 0);
        const proof = b.proof.slice();
        proof[proof.length >> 1] ^= 1;
        result = await submitAttack(S, { ...b, proof });
        break;
      }
      case "truncatedProof": {
        const b = await proveFresh(S, voter, 0);
        result = await submitAttack(S, { ...b, proof: b.proof.slice(0, b.proof.length >> 1) });
        break;
      }
      case "wrongVote": {
        const b = await proveFresh(S, voter, 0);
        result = await submitAttack(S, { ...b, vote: 1 });
        break;
      }
      case "outOfRangeVote": {
        const b = await proveFresh(S, voter, 0);
        result = await submitAttack(S, { ...b, vote: NUM_CANDIDATES });
        break;
      }
      case "forgedNullifier": {
        const b = await proveFresh(S, voter, 0);
        result = await submitAttack(S, { ...b, nullifier: randomDigest() });
        break;
      }
      case "nonCanonicalNullifier": {
        const b = await proveFresh(S, voter, 0);
        const nf = Array.from(b.nullifier);
        nf[0] = 0xffffffff;
        result = await submitAttack(S, { ...b, nullifier: nf });
        break;
      }
      case "notInTree": {
        const secrets = e.secrets.slice();
        randomDigest().forEach((x, j) => (secrets[voter * 8 + j] = x));
        const b = await proveFresh(S, voter, 0, secrets);
        result = await submitAttack(S, b);
        break;
      }
      case "otherElection": {
        const f = await foreignElection(S, e.depth);
        result = await submitAttack(S, f.ballot);
        break;
      }
      case "otherDepth": {
        const d = e.depth < 5 ? e.depth + 1 : e.depth - 1;
        const f = await foreignElection(S, d);
        result = `(depth-${d} ballot) ` + (await submitAttack(S, f.ballot));
        break;
      }
      case "replay": {
        const b = S.data[voter];
        if (!b) throw new Error(`voter ${voter} has no accepted ballot to replay`);
        result = await submit(S, b);
        break;
      }
      case "doubleVote": {
        if (!S.data[voter]) throw new Error(`voter ${voter} has not voted yet`);
        const b = await proveFresh(S, voter, (S.data[voter].vote + 1) % NUM_CANDIDATES);
        result = await submit(S, b);
        break;
      }
    }
    finishAttack(S, row, !result.includes("Ok(())"), result);
    if (result.startsWith("Ok(())")) S.state.ballots.tally = (await call(S.coord, { cmd: "tally" })).tally;
    return row;
  } catch (err) {
    row.rejected = null;
    row.result = `could not run: ${errText(err)}`;
    throw err;
  }
}

// ---------------------------------------------------------------------------------------------
// Election-package attacks: a voter device is handed a hostile package and must refuse to prove.

export async function packageAttack(S: Session, kind: PackageAttack, voter: number): Promise<AttackRow> {
  const e = S.state.election;
  if (!e) throw new Error("create an election first");
  const t = info("package", kind);
  const row = startAttack(S, "package", `${t.label} (voter ${voter})`, t.expected);
  const w = worker(S);
  try {
    await call(w, { cmd: "ping" });
    if (kind === "serverSignature") {
      const ballots = batchFromData(S);
      const sig = e.rootSignature.slice();
      sig[sig.length >> 1] ^= 1;
      const started = await submitJob(S, "attacks", { root: e.root, rootSignature: sig, registrarKey: e.registrarKey, electionId: e.electionId, depth: e.depth, ballots });
      if (!started.ok) finishAttack(S, row, true, `rejected by the API (HTTP ${started.status}): ${started.error}`);
      else {
        const job = newJob(started.jobId, "attack");
        S.state.attackJob = job;
        const body = await step(`poll attack job ${job.jobId}`, () => pollJob(S, job, "attacks"));
        if (body.status === "error") finishAttack(S, row, true, `job failed: ${body.error}`);
        else finishAttack(S, row, false, `job SUCCEEDED with a forged signature (${body.result?.verify})`);
      }
      return row;
    }
    let pkg: ElectionPackage = pkgOf(e);
    let secret = secretOf(e.secrets, voter);
    let path = e.paths[voter];
    switch (kind) {
      case "alteredRoot":
        pkg = { ...pkg, root: pkg.root.map((x, i) => (i === 0 ? (x + 1) % FIELD_P : x)) };
        break;
      case "rogueRegistrar": {
        // The attacker copies this voter's public leaf into their own voter list (all other
        // entries are theirs), signs it with their own key and ships that key.
        const leaves = e.leaves.slice();
        for (let i = 0; i < e.voters; i++) if (i !== voter) randomDigest().forEach((x, j) => (leaves[i * 8 + j] = x));
        const r = await step("build rogue registrar package", () => call(w, { cmd: "roguePackage", leaves, electionId: e.electionId, depth: e.depth }));
        pkg = { ...pkg, root: r.root, rootSignature: r.rootSignature, registrarKey: r.registrarKey };
        path = r.paths[voter];
        break;
      }
      case "otherRegistrar": {
        const f = await foreignElection(S, e.depth);
        pkg = { ...pkg, root: f.root, rootSignature: f.rootSignature };
        break;
      }
      case "otherElection":
        pkg = { ...pkg, electionId: pkg.electionId + 1 };
        break;
      case "otherDepth":
        pkg = { ...pkg, depth: e.depth < 5 ? e.depth + 1 : e.depth - 1 };
        break;
      case "flippedSignature": {
        const sig = pkg.rootSignature.slice();
        sig[sig.length >> 1] ^= 1;
        pkg = { ...pkg, rootSignature: sig };
        break;
      }
      case "truncatedSignature":
        pkg = { ...pkg, rootSignature: pkg.rootSignature.slice(0, pkg.rootSignature.length >> 1) };
        break;
      case "wrongPath":
        path = (await foreignElection(S, e.depth)).paths[voter];
        break;
      case "swappedSecret":
        secret = secretOf(e.secrets, (voter + 1) % e.voters);
        break;
    }
    const chk = await call(w, { cmd: "checkPackage", pkg, pinned: pinnedOf(e), secret, path });
    const p = await step("voter device: prove with the hostile package", () => call(w, { cmd: "prove", pkg, pinned: pinnedOf(e), secret, path, vote: 0 }));
    const raw = `signature and membership check alone: ${chk.raw}${chk.raw === "Ok(())" ? " (only the published fingerprint catches this one)" : ""}`;
    if (p.refused) finishAttack(S, row, true, `voter device refused to prove: ${refusalText(p.refused)}; ${raw}`);
    else finishAttack(S, row, false, `voter device PROVED a ballot with this package; ${raw}`);
    return row;
  } catch (err) {
    row.result = `could not run: ${errText(err)}`;
    throw err;
  } finally {
    release(S, w);
  }
}

// ---------------------------------------------------------------------------------------------
// 3. Aggregation (native, background server job)

function batchFromData(S: Session) {
  const e = S.state.election!;
  return Array.from({ length: e.voters }, (_, v) => {
    const b = S.data[v];
    if (!b) throw new Error(`voter ${v} has no accepted ballot; prove all ballots first`);
    return { nullifier: Array.from(b.nullifier), vote: b.vote, proof: Array.from(b.proof) };
  });
}

type Batch = ReturnType<typeof batchFromData>;

async function submitJob(S: Session, stage: Stage, body: Record<string, unknown>): Promise<{ ok: true; jobId: string } | { ok: false; status: number; error: string }> {
  const text = JSON.stringify({ ...body, keepAlive: jobOptions.keepAlive });
  log(S, stage, `uploading ${(body.ballots as unknown[]).length} ballots (${(text.length / 1024 / 1024).toFixed(1)} MiB) to /api/aggregate`);
  const { status, body: out } = await step("start aggregation job", () => fetchJson("/api/aggregate", { method: "POST", headers: { "content-type": "application/json" }, body: text }));
  if (!out.ok) return { ok: false, status, error: out.error };
  log(S, stage, `server job ${out.jobId} queued; the native aggregator runs in the background`);
  return { ok: true, jobId: out.jobId };
}

/**
 * Poll a job until it finishes. Transient failures are retried up to MAX_POLL_RETRIES times in a
 * row; a 404 is not (the job is gone). Returns the final job body (status done or error).
 */
async function pollJob(S: Session, job: JobState, stage: Stage): Promise<any> {
  activeJobs.set(job.jobId, job);
  jobsChanged();
  try {
    return await pollLoop(S, job, stage);
  } finally {
    activeJobs.delete(job.jobId);
    jobsChanged();
  }
}

async function pollLoop(S: Session, job: JobState, stage: Stage): Promise<any> {
  let seen = 0;
  let lastAt = 0;
  for (;;) {
    checkCancel(S);
    let body: any;
    try {
      const r = await fetchJson(`/api/aggregate/${job.jobId}`);
      if (r.status === 404) throw new HttpError(`job ${job.jobId} not found on the server (was the dev server restarted?)`, 404);
      if (!r.body.ok) throw new Error(`HTTP ${r.status}: ${r.body.error}`);
      body = r.body;
    } catch (e) {
      if (e instanceof HttpError && e.status === 404) throw e;
      job.retries++;
      if (job.retries > MAX_POLL_RETRIES) throw new Error(`gave up after ${MAX_POLL_RETRIES} failed status checks: ${errText(e)}`);
      log(S, stage, `status check failed (${job.retries}/${MAX_POLL_RETRIES}), retrying: ${errText(e)}`, "warn");
      await sleep(POLL_MS);
      continue;
    }
    if (job.retries) log(S, stage, "status check recovered");
    job.retries = 0;
    Object.assign(job, {
      status: body.status, stage: body.stage, stages: body.stages ?? [], createdAt: body.createdAt, startedAt: body.startedAt, finishedAt: body.finishedAt,
      elapsedMs: body.elapsedMs, error: body.error, pid: body.pid, limitMs: body.limitMs, deadlineAt: body.deadlineAt, keepAlive: body.keepAlive,
    });
    jobsChanged();
    // Stream the aggregator's stderr lines into the console (entries are append-only, capped).
    const lines = (body.log ?? []) as { at: number; line: string }[];
    let skip = seen;
    for (const l of lines) {
      if (l.at < lastAt) continue;
      if (l.at === lastAt && skip-- > 0) continue;
      log(S, "server", l.line, /error|panick/i.test(l.line) ? "warn" : "info", l.at);
    }
    if (lines.length) {
      lastAt = lines[lines.length - 1].at;
      seen = lines.filter((l) => l.at === lastAt).length;
    }
    S.notify();
    if (body.status === "cancelled") {
      // Stopped on the user's request: a cancel, not a failure. Watchdog and time-limit stops are errors.
      if (body.cancelReason === "stopped by the user") {
        log(S, stage, `server job ${job.jobId.slice(0, 8)} stopped by you; the aggregator process (pid ${job.pid ?? "–"}) was killed`, "warn");
        throw new CancelledError();
      }
      throw new Error(`server job ${job.jobId.slice(0, 8)} was stopped: ${body.cancelReason ?? body.error}`);
    }
    if (body.status === "done" || body.status === "error") return body;
    await sleep(POLL_MS);
  }
}

function newJob(jobId: string, purpose: JobState["purpose"]): JobState {
  return { jobId, purpose, status: "queued", stage: "queued", stages: [], elapsedMs: 0, retries: 0 };
}

/** Honest aggregate of all accepted ballots, then every voter's receipt check. */
export async function aggregate(S: Session, opts: { aggregateAttacks: boolean; receipts?: boolean }): Promise<AggResult> {
  const e = S.state.election;
  if (!e) throw new Error("create an election first");
  const ballots = batchFromData(S);
  const started = await submitJob(S, "aggregation", { root: e.root, rootSignature: e.rootSignature, registrarKey: e.registrarKey, electionId: e.electionId, depth: e.depth, ballots, aggregateAttacks: opts.aggregateAttacks });
  if (!started.ok) throw new Error(`start aggregation job: HTTP ${started.status}: ${started.error}`);
  S.state.agg = { ...newJob(started.jobId, "aggregate"), ballotBoxTally: S.state.ballots.tally };
  S.state.receipts = undefined;
  return followAggregate(S, opts.aggregateAttacks, opts.receipts ?? true);
}

/** Poll the honest aggregate job (also used by "Resume job"), then check receipts. */
export async function followAggregate(S: Session, withAttacks = false, receipts = true): Promise<AggResult> {
  const agg = S.state.agg;
  if (!agg) throw new Error("no aggregation job to follow");
  const body = await step(`poll job ${agg.jobId}`, () => pollJob(S, agg, "aggregation"));
  if (body.status === "error") throw new Error(`aggregation job failed on the server: ${body.error}`);
  const r = body.result as AggResult;
  agg.result = r;
  log(S, "aggregation", `aggregate proof: ${(r.proofBytes / 1024).toFixed(0)} KiB in ${fmtMs(r.aggregateMs)}; independent verifier (key derived in ${fmtMs(r.deriveMs)}): ${r.verify}${r.peakRssKb ? `; peak RAM ${(r.peakRssKb / 1024 / 1024).toFixed(2)} GiB` : ""}`, r.verify === "Ok(())" ? "info" : "error");
  for (const a of r.attacks ?? []) {
    const row = startAttack(S, "aggregate", a.name, "verifier rejects");
    finishAttack(S, row, a.rejected, a.detail);
  }
  if (withAttacks && !r.attacks?.length) log(S, "attacks", "server ran no forged-aggregate checks (aggregator binary too old? run npm run aggregator)", "warn");
  if (receipts && S.state.election && !agg.loaded) await checkReceipts(S);
  return r;
}

// ---------------------------------------------------------------------------------------------
// Depth sweep: for each depth, a fresh election, all ballots, one aggregate (no receipts).

export async function depthSweep(S: Session, depths: number[], workers: number, onRow: (row: SweepRow) => void) {
  for (const depth of depths) {
    checkCancel(S);
    log(S, "aggregation", `depth sweep: depth ${depth} (${2 ** depth} voters)`);
    await createElection(S, depth);
    await proveAll(S, workers, "roundrobin");
    if (!Object.values(S.state.ballots.rows).every((x) => ok(x.result))) throw new Error(`depth ${depth}: not every ballot was accepted`);
    const r = await aggregate(S, { aggregateAttacks: false, receipts: false });
    const agg = S.state.agg!;
    onRow({
      depth, voters: 2 ** depth, proveWallMs: S.state.ballots.wallMs ?? 0, aggregateMs: r.aggregateMs, deriveMs: r.deriveMs, verifyMs: r.verifyMs,
      jobMs: agg.startedAt && agg.finishedAt ? agg.finishedAt - agg.startedAt : r.aggregateMs + r.deriveMs + r.verifyMs,
      proofBytes: r.proofBytes, peakRssKb: r.peakRssKb, verify: r.verify,
    });
  }
}

/** Load any server job by id (e.g. after a page reload). Receipts only if this tab still has the ballots. */
export async function loadJob(S: Session, jobId: string) {
  S.state.agg = { ...newJob(jobId, "aggregate"), ballotBoxTally: S.state.ballots.tally, loaded: true };
  S.state.receipts = undefined;
  const body = await step(`load job ${jobId}`, () => pollJob(S, S.state.agg!, "aggregation"));
  if (body.status === "error") throw new Error(`job ${jobId} failed on the server: ${body.error}`);
  S.state.agg.result = body.result;
  log(S, "aggregation", `loaded job ${jobId}: ${body.ballots} ballots (depth ${body.depth}), verify ${body.result.verify}`);
  const mine = S.state.election && S.state.election.depth === body.depth && body.result.statement.slice(0, 8).every((x: number, i: number) => x === S.state.election!.root[i]);
  if (mine && Object.keys(S.data).length === body.ballots) {
    S.state.agg.loaded = false;
    await checkReceipts(S);
  } else log(S, "receipts", "receipt checks skipped: this page does not hold the ballots of that job", "warn");
}

// ---------------------------------------------------------------------------------------------
// Batch attacks (server side): a bad batch must make the job fail.

export async function batchAttack(S: Session, kind: BatchAttack, k: number, skipPrechecks: boolean): Promise<AttackRow> {
  const e = S.state.election;
  if (!e) throw new Error("create an election first");
  const t = info("batch", kind);
  const row = startAttack(S, "batch", `${t.label} (ballot ${k}${skipPrechecks ? ", circuit alone" : ""})`, skipPrechecks ? "the recursive circuit rejects" : t.expected);
  try {
    let ballots: Batch = batchFromData(S);
    let root = e.root;
    switch (kind) {
      case "tamperedProof":
        ballots[k].proof[ballots[k].proof.length >> 1] ^= 1;
        break;
      case "wrongVote":
        ballots[k].vote = (ballots[k].vote + 1) % NUM_CANDIDATES;
        break;
      case "duplicate":
        ballots[k] = { ...ballots[(k + e.voters - 1) % e.voters] };
        break;
      case "otherElection": {
        const f = await foreignElection(S, e.depth);
        ballots[k] = { nullifier: Array.from(f.ballot.nullifier), vote: f.ballot.vote, proof: Array.from(f.ballot.proof) };
        break;
      }
      case "wrongRoot":
        root = (await foreignElection(S, e.depth)).root;
        break;
      case "missingBallot":
        ballots = ballots.filter((_, i) => i !== k);
        break;
    }
    // "Circuit alone" skips every native check, the registrar signature check included, so the
    // bad batch really reaches the recursive circuit.
    const started = await submitJob(S, "attacks", { root, rootSignature: e.rootSignature, registrarKey: skipPrechecks ? undefined : e.registrarKey, electionId: e.electionId, depth: e.depth, ballots, skipPrechecks });
    if (!started.ok) {
      finishAttack(S, row, true, `rejected by the API (HTTP ${started.status}): ${started.error}`);
      return row;
    }
    const job = newJob(started.jobId, "attack");
    S.state.attackJob = job;
    const body = await step(`poll attack job ${job.jobId}`, () => pollJob(S, job, "attacks"));
    if (body.status === "error") finishAttack(S, row, true, `job failed: ${body.error}`);
    else finishAttack(S, row, false, `job SUCCEEDED and produced an aggregate (${body.result?.verify})`);
    return row;
  } catch (err) {
    row.result = `could not run: ${errText(err)}`;
    throw err;
  }
}

// ---------------------------------------------------------------------------------------------
// 4. Receipts (wasm, a fresh "voter device" worker)

export async function checkReceipts(S: Session) {
  const r = S.state.agg?.result;
  const e = S.state.election;
  if (!r || !e) throw new Error("no finished aggregate");
  const root = r.statement.slice(AGG_PV.RECEIPT_ROOT, AGG_PV.RECEIPT_ROOT + 8);
  const rows = Array.from({ length: e.voters }, (_, voter) => ({ voter, vote: S.data[voter]?.vote ?? -1, ok: null as boolean | null, ms: 0 }));
  S.state.receipts = rows;
  const w = worker(S);
  try {
    await call(w, { cmd: "ping" });
    for (const row of rows) {
      checkCancel(S);
      const b = S.data[row.voter];
      const res = await step(`receipt check voter ${row.voter}`, () => call(w, { cmd: "checkReceipt", nullifier: b.nullifier, vote: b.vote, path: r.receipts[row.voter], receiptRoot: root }));
      row.ok = res.found;
      row.ms = res.ms;
      S.notify();
    }
    const good = rows.filter((x) => x.ok).length;
    log(S, "receipts", `${good}/${rows.length} voters found their own (nullifier, vote) under the receipt root`, good === rows.length ? "info" : "error");
  } finally {
    release(S, w);
  }
}

export async function receiptAttack(S: Session, kind: ReceiptAttack, voter: number): Promise<AttackRow> {
  const r = S.state.agg?.result;
  const e = S.state.election;
  if (!r || !e) throw new Error("no finished aggregate");
  const t = info("receipt", kind);
  const row = startAttack(S, "receipts", `${t.label} (voter ${voter})`, t.expected);
  const b = S.data[voter];
  const root = r.statement.slice(AGG_PV.RECEIPT_ROOT, AGG_PV.RECEIPT_ROOT + 8);
  let vote = b.vote;
  let path = r.receipts[voter].slice();
  if (kind === "wrongVote") vote = (vote + 1) % NUM_CANDIDATES;
  if (kind === "corruptPath") path[0] = (path[0] + 1) % FIELD_P;
  if (kind === "otherPath") path = r.receipts[(voter + 1) % e.voters].slice();
  const w = worker(S);
  try {
    await call(w, { cmd: "ping" });
    const res = await call(w, { cmd: "checkReceipt", nullifier: b.nullifier, vote, path, receiptRoot: root });
    finishAttack(S, row, !res.found, res.found ? "verify_receipt returned true" : "verify_receipt returned false (not in aggregate)");
    return row;
  } catch (err) {
    row.result = `could not run: ${errText(err)}`;
    throw err;
  } finally {
    release(S, w);
  }
}
