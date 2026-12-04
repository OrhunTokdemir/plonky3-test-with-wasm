// Background native aggregation jobs.
//
// Recursive aggregation is far too heavy for wasm, and takes minutes natively, so the API route
// does not wait for it: `startJob` queues the request and returns a job id at once, and the Rust
// `aggregator` binary (src/bin/aggregator.rs) runs in the background. The page polls `getJob`.
//
// Jobs run one at a time (each needs several GB of RAM). State lives in memory on `globalThis`
// so it survives dev-server hot reloads; finished jobs are also written to
// `proofs/work/jobs/<id>.json` (the newest KEEP_JOBS are kept) so they can be fetched after a
// server restart, and a successful one is copied into its result folder as `job.json`.
// Finished groups of a running job are checkpointed in `proofs/work/checkpoints/<id>/`; the
// aggregator deletes that folder after a successful run. Layout: `src/publish.rs`.
//
// No heavy aggregation may outlive its purpose. A job is killed
// - on request: `cancelJob` (DELETE /api/aggregate/<id>, or the page's beacon when it closes);
// - when nobody watches it: no status poll for WATCH_TIMEOUT_MS, unless the job is `keepAlive`;
// - at its deadline: max(10 min, 4 x the expected time for its ballots), extendable or removable;
// - when this server stops: SIGINT/SIGTERM/exit hooks below kill every child;
// - when this server dies hard (kill -9, crash): the aggregator's own parent watchdog exits; if the
//   aggregator was paused (its watchdog frozen too), the next server start stops it, from
//   `proofs/work/active-aggregator.json`.
//
// CPU (platform.ts holds the OS-specific parts): the aggregator runs at low priority by default.
// The thermal guard is experimental and opt-in (see "thermal guard" below); stopped time does not
// count against the time limit, and heat never cancels a job. A failed temperature reading never
// stops a job: the guard just does nothing until readings come back. Every stop must be undone
// before a kill (a SIGTERM to a stopped Unix process waits for SIGCONT).

import { execFile, spawn, type ChildProcess } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { aggSeconds, GENERIC_SLOWDOWN } from "../../lib/estimates";
import { simdLabel, type AggregatorBuild } from "../../lib/types";
import { DEFAULT_CPU, type CpuSettings } from "../../lib/types";
import { ownerAlive, readTemps, reasonText, resume, resumeSync, setLowPriority, startTicks, stopStale, suspend, type ActiveRecord } from "./platform";

/**
 * Root folder: `proofs/` is written here and the aggregator runs here. The repository (`web/..`)
 * in development; a release package's `start` script sets `VOTER_STARK_HOME` to the package root.
 */
export const REPO = process.env.VOTER_STARK_HOME ? path.resolve(process.env.VOTER_STARK_HOME) : path.resolve(process.cwd(), "..");
const EXE = process.platform === "win32" ? "aggregator.exe" : "aggregator";
/** The aggregator binary: `AGGREGATOR_BIN` (release package: `bin/aggregator`), else `target/release/aggregator`. */
export const BIN = process.env.AGGREGATOR_BIN ? path.resolve(process.env.AGGREGATOR_BIN) : path.join(REPO, "target", "release", EXE);
const JOB_DIR = path.join(REPO, "proofs", "work", "jobs");
const CHECKPOINT_DIR = path.join(REPO, "proofs", "work", "checkpoints");
/** The running aggregator `{ pid, startTicks, bin }`, so a later server can stop it if this one dies hard. */
const ACTIVE_FILE = path.join(REPO, "proofs", "work", "active-aggregator.json");
const KEEP_JOBS = 50;
const LOG_LINES = 200;
const ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export type JobStatus = "queued" | "running" | "done" | "error" | "cancelled";

/** A job nobody has polled for this long is killed (unless `keepAlive`). */
export const WATCH_TIMEOUT_MS = 60_000;
/** Expected run time of a job for this build (null = unknown build: AVX2 figures), ms. */
export function expectedMs(ballots: number, budgetGb?: number, parallel?: number | null, simd?: string | null): number {
  return aggSeconds(ballots, budgetGb, parallel ?? null, simd ?? "avx2") * 1000;
}

/**
 * Default time limit: max(10 min, 4 x expected), or `AGGREGATOR_TIME_LIMIT_S` seconds if set. The expected time
 * is for the job's aggregator build; while the build is unknown (queued, or `--build-info` failed) the limit
 * allows for the slowest build (generic, ~5.5x the AVX2 time). A job that stops polling is still killed after
 * 60 s, whatever the limit.
 */
export function defaultLimitMs(ballots: number, budgetGb?: number, parallel?: number | null, simd?: string | null): number {
  const env = Number(process.env.AGGREGATOR_TIME_LIMIT_S);
  if (Number.isFinite(env) && env > 0) return env * 1000;
  const expected = simd ? expectedMs(ballots, budgetGb, parallel, simd) : GENERIC_SLOWDOWN * expectedMs(ballots, budgetGb, parallel, "avx2");
  return Math.max(10 * 60_000, 4 * expected);
}

/** `aggregator --build-info` of the current binary, cached per modification time. */
let buildCache: { mtimeMs: number; value: AggregatorBuild } | null = null;
export async function aggregatorBuild(): Promise<AggregatorBuild> {
  const st = await stat(BIN).catch(() => null);
  if (!st) return { error: "aggregator binary not built" };
  if (buildCache && buildCache.mtimeMs === st.mtimeMs) return buildCache.value;
  const { LD_PRELOAD: _ld, DYLD_INSERT_LIBRARIES: _dyld, ...env } = process.env;
  const value = await new Promise<AggregatorBuild>((resolve) => {
    execFile(BIN, ["--build-info"], { timeout: 5000, env, cwd: REPO }, (err, stdout) => {
      if (err) return resolve({ error: `--build-info failed (${err.message.split("\n")[0]}): an aggregator older than this page?` });
      try {
        const j = JSON.parse(stdout) as { simd?: unknown; cpu?: { avx2?: unknown; avx512?: unknown } };
        if (typeof j.simd !== "string") throw new Error("no simd");
        resolve({ simd: j.simd, cpu: { avx2: j.cpu?.avx2 === true, avx512: j.cpu?.avx512 === true } });
      } catch {
        resolve({ error: "unreadable --build-info output" });
      }
    });
  });
  buildCache = { mtimeMs: st.mtimeMs, value };
  return value;
}
export type Job = {
  id: string;
  depth: number;
  ballots: number;
  status: JobStatus;
  /** Last `stage: …` line the aggregator printed (or a queue/position note). */
  stage: string;
  /** Every stage with its start time (ms since epoch), for per-stage durations. */
  stages: { name: string; at: number }[];
  /** Last `LOG_LINES` stderr lines of the aggregator, `{ at, line }`. */
  log: { at: number; line: string }[];
  createdAt: number;
  startedAt?: number;
  finishedAt?: number;
  result?: unknown;
  error?: string;
  /** OS process id of the running aggregator (for a manual `kill`). */
  pid?: number;
  /** Time limit in ms from the start of the run; null = no limit. */
  limitMs: number | null;
  /** The limit is still the default (recomputed for the build at the start); false once the user changed it. */
  limitAuto: boolean;
  /** Groups proven at once, as requested (null = as many as the budget allows). */
  parallel: number | null;
  budgetGb?: number;
  /** Vector code of the aggregator that runs it (`--build-info`), once started. */
  build?: { simd: string } | null;
  /** Expected run time for its ballots and build (lib/estimates.ts), ms; the guard's stopped time comes on top. */
  expectedMs: number;
  /** Absolute deadline (ms since epoch) once running; null = no limit. */
  deadlineAt?: number | null;
  /** Keep running when no page watches it (detached). */
  keepAlive: boolean;
  lastPolledAt: number;
  /** Why it was stopped, once cancelled. */
  cancelReason?: string;
  /** Job whose checkpoint folder (finished group proofs) this job reuses; its own id if none. */
  checkpointOf: string;
  /** CPU settings (thermal guard, its limits and low priority can change while it runs: PATCH). */
  cpu: CpuSettings;
  /** Last reading while it ran (null: none), its sensor, per-core values, the 15 s average, the chip's critical temperature. */
  cpuTempC?: number | null;
  cpuSensor?: string | null;
  cores?: { label: string; c: number }[];
  cpuTempAvgC?: number | null;
  critC?: number | null;
  /** Why there is no reading, while there is none. */
  thermalNote?: string | null;
  /** Thermal guard: share of each second the aggregator runs now; set while it is stopped at the upper limit. */
  duty: number;
  paused?: { since: number; tempC: number; stage: string } | null;
  /** Total time stopped by the guard, how often the upper limit was hit, and the share of the run time it ran (once finished). */
  stoppedMs: number;
  hardStops: number;
  runShare?: number;
  /** The page found no temperature reading before the start and the user chose to start anyway: why. */
  guardUnavailable?: string;
  /** Package and hottest-core temperature every 10 s, for the reports. */
  tempSeries: { at: number; pkg: number; max: number }[];
};

/** Per running job: the thermal controller's state. */
type Guard = {
  pid: number; timer: ReturnType<typeof setInterval>; busy: boolean;
  ema: number | null; lastAt: number; lastAdjust: number; duty: number; hot: number; hard: boolean;
  stoppedSince: number | null; stopTimer: ReturnType<typeof setTimeout> | null;
  noReading: boolean; everRead: boolean; lastSeries: number;
};

type Store = {
  jobs: Map<string, Job>; bodies: Map<string, string>; queue: string[]; running: boolean;
  children: Map<string, ChildProcess>; watchdog?: ReturnType<typeof setInterval>; hooks?: boolean;
  guards: Map<string, Guard>;
  /** Startup check for an aggregator a hard-killed earlier server left behind (once per process). */
  leftovers?: Promise<void>;
  leftoverNote?: string;
};
const g = globalThis as typeof globalThis & { __aggregateJobs?: Store };
const store: Store = (g.__aggregateJobs ??= { jobs: new Map(), bodies: new Map(), queue: [], running: false, children: new Map(), guards: new Map() });
store.children ??= new Map();
store.guards ??= new Map();

/**
 * Queue an aggregation request (already validated, without `checkpointDir`) and return its job.
 * Finished group proofs are saved under `proofs/work/checkpoints/<id>/`; with `resumeOf` the folder of
 * that earlier job is used, so its finished groups are reused (the aggregator re-verifies them
 * and ignores any that do not match these ballots).
 */
export function startJob(body: string, depth: number, ballots: number, keepAlive = false, resumeOf?: string, budgetGb?: number, cpu: CpuSettings = DEFAULT_CPU, guardUnavailable?: string, parallel: number | null = null): Job {
  ensureSafety();
  const now = Date.now();
  const id = randomUUID();
  const checkpointOf = resumeOf && ID_RE.test(resumeOf) ? resumeOf : id;
  const job: Job = {
    id, depth, ballots, status: "queued", stage: "queued", stages: [], log: [], createdAt: now,
    limitMs: defaultLimitMs(ballots, budgetGb, parallel), limitAuto: true, parallel, budgetGb,
    expectedMs: expectedMs(ballots, budgetGb, parallel), keepAlive, lastPolledAt: now, checkpointOf,
    cpu: { ...cpu }, duty: 1, stoppedMs: 0, hardStops: 0, tempSeries: [], guardUnavailable,
  };
  const withCheckpoint = body.replace(/\}\s*$/, `,"checkpointDir":${JSON.stringify(`proofs/work/checkpoints/${checkpointOf}`)}}`);
  store.jobs.set(job.id, job);
  store.bodies.set(job.id, withCheckpoint);
  store.queue.push(job.id);
  updateQueuePositions();
  void pump();
  return job;
}

/** Record that a page is still watching the job (status poll). */
export function touchJob(id: string) {
  const job = store.jobs.get(id);
  if (job) job.lastPolledAt = Date.now();
}

/**
 * Stop a job: a queued one is dropped, a running one gets SIGTERM and, if it is still alive
 * 5 s later, SIGKILL. Finished jobs are returned unchanged.
 */
export function cancelJob(id: string, reason: string): Job | null {
  const job = store.jobs.get(id);
  if (!job) return null;
  if (job.status === "queued") {
    store.queue = store.queue.filter((q) => q !== id);
    store.bodies.delete(id);
    job.status = "cancelled";
    job.cancelReason = reason;
    job.error = `stopped before it started: ${reason}`;
    job.finishedAt = Date.now();
    setStage(job, `cancelled: ${reason}`);
    updateQueuePositions();
    void persist(job);
  } else if (job.status === "running") {
    const child = store.children.get(id);
    job.cancelReason ??= reason;
    job.log.push({ at: Date.now(), line: `server: stopping the aggregator (pid ${job.pid}): ${reason}` });
    if (child && child.exitCode === null && child.signalCode === null) {
      // A stopped Unix process would hold SIGTERM until SIGCONT.
      releaseGuard(job, child.pid);
      child.kill("SIGTERM");
      setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
      }, 5000).unref();
    }
  }
  return job;
}

export type JobChange = {
  extendMinutes?: number; noLimit?: boolean; keepAlive?: boolean;
  thermalGuard?: boolean; lowerC?: number; upperC?: number; lowPriority?: boolean;
};

/**
 * Change a running job: time limit, detach flag, thermal guard and its limits (already validated
 * by the route), priority. Returns the job and a note when a change could not be applied.
 */
export async function updateJob(id: string, change: JobChange): Promise<{ job: Job; note?: string } | null> {
  const job = store.jobs.get(id);
  if (!job) return null;
  let note: string | undefined;
  const say = (line: string) => job.log.push({ at: Date.now(), line: `server: ${line}` });
  if (change.keepAlive !== undefined) job.keepAlive = change.keepAlive;
  if (job.cpu && (change.lowerC !== undefined || change.upperC !== undefined)) {
    job.cpu.lowerC = change.lowerC ?? job.cpu.lowerC;
    job.cpu.upperC = change.upperC ?? job.cpu.upperC;
    say(`thermal guard limits changed: lower ${job.cpu.lowerC} °C, upper ${job.cpu.upperC} °C`);
  }
  if (change.thermalGuard !== undefined && job.cpu && change.thermalGuard !== job.cpu.thermalGuard) {
    job.cpu.thermalGuard = change.thermalGuard;
    say(`thermal guard ${change.thermalGuard ? "on" : "off: the job runs at full speed"}`);
    const guard = store.guards.get(job.id);
    if (!change.thermalGuard && guard) {
      guard.duty = 1;
      guard.hard = false;
      await runNow(job, guard);
    }
  }
  if (change.lowPriority !== undefined && job.cpu && change.lowPriority !== job.cpu.lowPriority && job.pid && job.status === "running") {
    const err = setLowPriority(job.pid, change.lowPriority);
    if (err) {
      note = `priority not changed: ${err}`;
      say(note);
    } else {
      job.cpu.lowPriority = change.lowPriority;
      say(change.lowPriority ? "running at low priority now" : "running at normal priority now");
    }
  }
  if (change.noLimit || change.extendMinutes) job.limitAuto = false;
  if (change.noLimit) {
    job.limitMs = null;
    job.deadlineAt = null;
  } else if (change.extendMinutes) {
    const add = change.extendMinutes * 60_000;
    if (job.limitMs !== null) job.limitMs += add;
    if (job.deadlineAt) job.deadlineAt = Math.max(job.deadlineAt, Date.now()) + add;
  }
  job.lastPolledAt = Date.now();
  return { job, note };
}

const fmtLimit = (ms: number) => (ms < 120_000 ? `${Math.round(ms / 1000)} s` : `${Math.round(ms / 60_000)} min`);

/** Watchdog (time limits, unwatched jobs) and shutdown hooks, installed once per process. */
function ensureSafety() {
  if (!store.watchdog) {
    store.watchdog = setInterval(() => {
      const now = Date.now();
      for (const job of store.jobs.values()) {
        if (job.status !== "queued" && job.status !== "running") continue;
        // While stopped at the upper limit the time limit stands still (runNow moves the deadline).
        if (job.status === "running" && job.deadlineAt && !job.paused && now > job.deadlineAt) {
          cancelJob(job.id, `time limit of ${fmtLimit(job.limitMs ?? 0)} reached (extend it next time, or choose No limit)`);
        } else if (!job.keepAlive && now - job.lastPolledAt > WATCH_TIMEOUT_MS) {
          cancelJob(job.id, `no page has watched this job for ${WATCH_TIMEOUT_MS / 1000} s (page closed?)`);
        }
      }
    }, 5000);
    store.watchdog.unref();
  }
  if (!store.hooks) {
    store.hooks = true;
    const killAll = () => {
      for (const child of store.children.values()) {
        if (child.exitCode !== null || child.signalCode !== null) continue;
        if (child.pid) resumeSync(child.pid);
        child.kill("SIGKILL");
      }
    };
    // `exit` handlers must be synchronous; `kill` is.
    process.on("exit", killAll);
    for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"] as const) {
      process.on(sig, () => {
        killAll();
        // If nobody else (e.g. Next itself) handles the signal, keep its default meaning: exit.
        if (process.listenerCount(sig) === 1) process.exit(128 + (sig === "SIGINT" ? 2 : sig === "SIGTERM" ? 15 : 1));
      });
    }
  }
  store.leftovers ??= stopLeftover();
}

/**
 * Once per server process: stop an aggregator that an earlier, hard-killed server left running
 * (or paused: then its own parent watchdog is frozen and it would hold its RAM forever).
 * Never touches a child of this process (a dev-server hot reload keeps the store).
 */
async function stopLeftover() {
  let rec: ActiveRecord;
  try {
    rec = JSON.parse(await readFile(ACTIVE_FILE, "utf8"));
  } catch {
    return;
  }
  const ours = [...store.children.values()].some((c) => c.pid === rec.pid);
  if (ours) return;
  // Started by another server that is still running (sharing this proofs/ folder): not a leftover.
  if (await ownerAlive(rec).catch(() => false)) return;
  const did = await stopStale(rec).catch((e) => `could not check a leftover aggregator (pid ${rec.pid}): ${e}`);
  await rm(ACTIVE_FILE, { force: true });
  if (did) {
    store.leftoverNote = did;
    console.warn(`[aggregate] ${did}`);
  }
}

/** Run the leftover check now (also from /api/info, so opening the page cleans up). */
export function checkLeftovers(): Promise<void> {
  ensureSafety();
  return store.leftovers ?? Promise.resolve();
}

// ---------------------------------------------------------------- CPU temperature and thermal guard
//
// Every running job reads the CPU temperature once a second (job.cpuTempC, job.cores, a 10 s
// series for the reports). With the experimental thermal guard on, a controller holds the smoothed
// temperature at `lowerC`: in each 1 s period the aggregator runs `duty` of the time and is
// stopped for the rest; every 5 s `duty` goes down when the average is above `lowerC` and up when
// it is below. Two raw readings at or above `upperC` stop it completely until the average is back
// at `lowerC`. A failed reading switches the guard off for that moment: the job runs at full speed.

const TICK_MS = 1000;
const ADJUST_EVERY_MS = 5000;
const EMA_TAU_S = 15;
const SERIES_EVERY_MS = 10_000;
const MIN_DUTY = 0.1;

function startGuard(job: Job, pid: number) {
  const guard: Guard = {
    pid, timer: setInterval(() => void tick(job, guard), TICK_MS), busy: false, ema: null, lastAt: 0, lastAdjust: Date.now(),
    duty: 1, hot: 0, hard: false, stoppedSince: null, stopTimer: null, noReading: false, everRead: false, lastSeries: 0,
  };
  guard.timer.unref();
  store.guards.set(job.id, guard);
  void tick(job, guard);
}

async function tick(job: Job, guard: Guard) {
  if (guard.busy || job.status !== "running") return;
  guard.busy = true;
  try {
    await step(job, guard);
  } catch (e) {
    // The guard must never break a job: log it once, run at full speed.
    job.log.push({ at: Date.now(), line: `server: thermal guard error (the job continues at full speed): ${e}` });
    guard.duty = 1;
    guard.hard = false;
    await runNow(job, guard);
  } finally {
    guard.busy = false;
  }
}

async function step(job: Job, guard: Guard) {
  const r = await readTemps();
  const now = Date.now();
  if (!r.ok) {
    job.cpuTempC = null;
    job.cores = [];
    job.thermalNote = reasonText(r);
    if (!guard.noReading) {
      guard.noReading = true;
      const what = guard.everRead ? "temperature readings stopped" : "no temperature reading";
      job.log.push({
        at: now,
        line: `server: ${what}: ${reasonText(r)}${job.cpu.thermalGuard ? ". The thermal guard is inactive and the job continues at full speed: watch the temperature yourself" : ""}`,
      });
    }
    // Rule: no reading, no throttling.
    guard.duty = 1;
    guard.hard = false;
    guard.ema = null;
    await runNow(job, guard);
    return;
  }
  const t = r.temps;
  if (guard.noReading) {
    guard.noReading = false;
    if (guard.everRead) job.log.push({ at: now, line: `server: temperature readings are back (${t.sensor}, ${Math.round(t.pkg)} °C)${job.cpu.thermalGuard ? ": the thermal guard works again" : ""}` });
  }
  guard.everRead = true;
  job.thermalNote = null;
  job.cpuTempC = t.pkg;
  job.cpuSensor = t.sensor;
  job.cores = t.cores;
  job.critC = t.critC;
  // Exponential average over ~EMA_TAU_S seconds: spikes of a second or two do not count.
  const dt = guard.lastAt ? (now - guard.lastAt) / 1000 : 1;
  guard.lastAt = now;
  guard.ema = guard.ema === null ? t.pkg : guard.ema + (1 - Math.exp(-dt / EMA_TAU_S)) * (t.pkg - guard.ema);
  job.cpuTempAvgC = Math.round(guard.ema * 10) / 10;
  if (now - guard.lastSeries >= SERIES_EVERY_MS) {
    guard.lastSeries = now;
    job.tempSeries.push({ at: now, pkg: t.pkg, max: Math.max(t.pkg, ...t.cores.map((c) => c.c)) });
  }

  if (!job.cpu.thermalGuard) {
    guard.duty = 1;
    guard.hard = false;
    guard.hot = 0;
    await runNow(job, guard);
    return;
  }
  const { lowerC, upperC } = job.cpu;
  // Hard limit: two raw readings in a row at or above upperC stop the aggregator completely.
  guard.hot = t.pkg >= upperC ? guard.hot + 1 : 0;
  if (!guard.hard && guard.hot >= 2) {
    guard.hard = true;
    job.hardStops++;
    job.log.push({ at: now, line: `server: CPU at ${Math.round(t.pkg)} °C, at the ${upperC} °C upper limit: aggregator stopped until the average is back at ${lowerC} °C` });
  } else if (guard.hard && guard.ema <= lowerC) {
    guard.hard = false;
    guard.duty = 0.5;
    guard.lastAdjust = now;
    job.log.push({ at: now, line: `server: average back at ${Math.round(guard.ema)} °C: aggregator runs again (at 50%)` });
  }
  if (guard.hard) {
    await stopNow(job, guard, t.pkg);
    return;
  }
  // Every ADJUST_EVERY_MS: slow down in proportion when above lowerC, speed up gently when well below.
  if (now - guard.lastAdjust >= ADJUST_EVERY_MS) {
    guard.lastAdjust = now;
    const err = guard.ema - lowerC;
    if (err > 1) guard.duty = Math.max(MIN_DUTY, guard.duty - Math.min(0.25, 0.05 * err));
    else if (err < -2) guard.duty = Math.min(1, guard.duty + 0.05);
  }
  job.duty = Math.round(guard.duty * 100) / 100;
  await runNow(job, guard);
  if (guard.duty < 1) {
    // Run now, stop for the rest of this period; the next tick resumes it.
    if (guard.stopTimer) clearTimeout(guard.stopTimer);
    guard.stopTimer = setTimeout(() => {
      guard.stopTimer = null;
      if (job.status === "running" && job.cpu.thermalGuard && !guard.noReading) void stopNow(job, guard, null);
    }, guard.duty * TICK_MS);
  }
}

/** Make sure the aggregator runs; the stopped time moves the deadline (it does not count against the limit). */
async function runNow(job: Job, guard: Guard) {
  if (guard.stopTimer) {
    clearTimeout(guard.stopTimer);
    guard.stopTimer = null;
  }
  if (guard.stoppedSince === null) return;
  if (!(await resume(guard.pid))) {
    job.log.push({ at: Date.now(), line: "server: could not resume the aggregator (it is probably gone)" });
  }
  const ms = Date.now() - guard.stoppedSince;
  guard.stoppedSince = null;
  job.stoppedMs += ms;
  if (job.deadlineAt) job.deadlineAt += ms;
  if (job.paused) {
    setStage(job, job.paused.stage);
    job.paused = null;
  }
}

async function stopNow(job: Job, guard: Guard, tempC: number | null) {
  if (guard.stoppedSince === null) {
    if (!(await suspend(guard.pid))) return;
    guard.stoppedSince = Date.now();
  }
  if (guard.hard && !job.paused && tempC !== null) {
    job.paused = { since: Date.now(), tempC, stage: job.stage };
    setStage(job, `stopped: CPU at the ${job.cpu.upperC} °C upper limit`);
  }
}

/** Synchronous best effort for cancel and exit paths: a stopped Unix process would hold SIGTERM. */
function releaseGuard(job: Job, pid: number | undefined) {
  const guard = store.guards.get(job.id);
  if (guard?.stopTimer) clearTimeout(guard.stopTimer);
  if (guard) guard.stopTimer = null;
  if (pid) resumeSync(pid);
}

function stopGuard(job: Job) {
  const guard = store.guards.get(job.id);
  if (!guard) return;
  clearInterval(guard.timer);
  if (guard.stopTimer) clearTimeout(guard.stopTimer);
  store.guards.delete(job.id);
  if (guard.stoppedSince !== null) {
    job.stoppedMs += Date.now() - guard.stoppedSince;
    guard.stoppedSince = null;
  }
  job.paused = null;
  job.duty = 1;
  const ran = (job.finishedAt ?? Date.now()) - (job.startedAt ?? Date.now());
  job.runShare = ran > 0 ? Math.round((1 - job.stoppedMs / ran) * 100) / 100 : 1;
}

/** In-memory job, or a finished one from `proofs/work/jobs/`. */
export async function getJob(id: string): Promise<Job | null> {
  if (!ID_RE.test(id)) return null;
  const job = store.jobs.get(id);
  if (job) return job;
  try {
    return JSON.parse(await readFile(path.join(JOB_DIR, `${id}.json`), "utf8")) as Job;
  } catch {
    return null;
  }
}

function updateQueuePositions() {
  store.queue.forEach((id, i) => {
    const job = store.jobs.get(id);
    if (job) job.stage = `queued (${i + (store.running ? 1 : 0)} job(s) ahead)`;
  });
}

async function pump() {
  if (store.running) return;
  const id = store.queue.shift();
  if (!id) return;
  store.running = true;
  updateQueuePositions();
  const job = store.jobs.get(id)!;
  const body = store.bodies.get(id)!;
  store.bodies.delete(id);
  try {
    await store.leftovers;
    if (store.leftoverNote) {
      job.log.push({ at: Date.now(), line: `server: ${store.leftoverNote}` });
      store.leftoverNote = undefined;
    }
    await run(job, body);
  } catch (e) {
    job.status = "error";
    job.error = String(e);
  } finally {
    job.finishedAt = Date.now();
    await persist(job);
    store.running = false;
    updateQueuePositions();
    void pump();
  }
}

/** Learn the build first: it sets the expected time and (unless changed by the user) the time limit. */
async function run(job: Job, body: string): Promise<void> {
  if (existsSync(BIN)) {
    const b = await aggregatorBuild();
    if ("simd" in b) {
      job.build = { simd: b.simd };
      job.expectedMs = expectedMs(job.ballots, job.budgetGb, job.parallel, b.simd);
      if (job.limitAuto && job.limitMs !== null) job.limitMs = defaultLimitMs(job.ballots, job.budgetGb, job.parallel, b.simd);
      job.log.push({ at: Date.now(), line: `server: aggregator build: ${simdLabel(b.simd)}` });
    } else {
      job.build = null;
      job.log.push({ at: Date.now(), line: `server: aggregator build unknown: ${b.error}` });
    }
  }
  return runChild(job, body);
}

function runChild(job: Job, body: string): Promise<void> {
  if (!existsSync(BIN)) {
    job.status = "error";
    job.error = `native aggregator not built: run \`npm run aggregator\` (expected ${BIN})`;
    return Promise.resolve();
  }
  job.status = "running";
  job.startedAt = Date.now();
  job.deadlineAt = job.limitMs === null ? null : job.startedAt + job.limitMs;
  setStage(job, "starting aggregator");
  return new Promise((resolve, reject) => {
    // Dev tooling (e.g. editor extensions) can LD_PRELOAD Node addons into the dev server;
    // they must not leak into the native binary, which would fail to load them.
    const { LD_PRELOAD: _ld, DYLD_INSERT_LIBRARIES: _dyld, ...env } = process.env;
    const child = spawn(BIN, [], { cwd: REPO, env });
    job.pid = child.pid;
    store.children.set(job.id, child);
    job.log.push({ at: Date.now(), line: `server: aggregator started as process ${child.pid}` });
    const pid = child.pid;
    if (pid) {
      if (job.cpu.lowPriority) {
        const err = setLowPriority(pid, true);
        job.log.push({ at: Date.now(), line: err ? `server: could not lower the aggregator's priority: ${err}` : "server: running at low priority (below normal, nice 10)" });
      } else {
        job.log.push({ at: Date.now(), line: "server: running at normal priority" });
      }
      job.log.push({
        at: Date.now(),
        line: job.cpu.thermalGuard
          ? `server: thermal guard on (experimental): holds the CPU at ${job.cpu.lowerC} °C, stops it at ${job.cpu.upperC} °C`
          : "server: thermal guard off",
      });
      if (job.guardUnavailable) {
        job.log.push({ at: Date.now(), line: `server: thermal guard unavailable when the job started (${job.guardUnavailable}); started anyway: watch the temperature yourself` });
      }
      void writeActive(pid);
      startGuard(job, pid);
    }
    let stdout = "";
    let stderr = "";
    let partial = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => {
      stderr += d;
      partial += d;
      const lines = partial.split("\n");
      partial = lines.pop() ?? "";
      for (const raw of lines) {
        const line = raw.trimEnd();
        if (!line) continue;
        job.log.push({ at: Date.now(), line });
        if (job.log.length > LOG_LINES) job.log.splice(0, job.log.length - LOG_LINES);
        const m = /^stage: (.*)$/.exec(line.trim());
        if (m) setStage(job, m[1]);
      }
    });
    child.on("error", (e) => {
      store.children.delete(job.id);
      stopGuard(job);
      void clearActive(pid);
      reject(e);
    });
    child.on("close", (code, signal) => {
      store.children.delete(job.id);
      stopGuard(job);
      void clearActive(pid);
      if (job.cancelReason) {
        job.status = "cancelled";
        job.error = `stopped: ${job.cancelReason}`;
        setStage(job, `cancelled (${signal ?? `exit ${code}`})`);
        resolve();
        return;
      }
      try {
        const out = JSON.parse(stdout);
        if (out.ok) {
          job.status = "done";
          setStage(job, "done");
          job.result = out;
        } else {
          job.status = "error";
          job.error = `native aggregator: ${out.error}`;
        }
      } catch {
        job.status = "error";
        job.error = `aggregator exited with ${signal ?? code}: ${stderr.slice(-2000)}`;
      }
      resolve();
    });
    // If the aggregator exits before reading all of stdin (bad request, killed), the write fails
    // with EPIPE; unhandled, that error event would crash this server. The close handler reports.
    child.stdin.on("error", (e) => job.log.push({ at: Date.now(), line: `server: could not send the whole request to the aggregator: ${e.message}` }));
    child.stdin.end(body);
  });
}

/** Remove the record only if it is still ours (another server may have written its own since). */
async function clearActive(pid: number | undefined) {
  try {
    const rec = JSON.parse(await readFile(ACTIVE_FILE, "utf8")) as ActiveRecord;
    if (rec.pid === pid) await rm(ACTIVE_FILE, { force: true });
  } catch {
    // No record: nothing to do.
  }
}

async function writeActive(pid: number) {
  const rec: ActiveRecord = { pid, startTicks: await startTicks(pid), bin: BIN, server: { pid: process.pid, startTicks: await startTicks(process.pid) } };
  await mkdir(path.dirname(ACTIVE_FILE), { recursive: true }).catch(() => {});
  await writeFile(ACTIVE_FILE, JSON.stringify(rec)).catch(() => {});
}

function setStage(job: Job, name: string) {
  job.stage = name;
  job.stages.push({ name, at: Date.now() });
}

async function persist(job: Job) {
  try {
    await mkdir(JOB_DIR, { recursive: true });
    await writeFile(path.join(JOB_DIR, `${job.id}.json`), JSON.stringify(job));
  } catch {
    // Best effort: the in-memory job is still served.
  }
  // A successful job's record also goes into its result folder, next to the proofs.
  const dir = (job.result as { proofDir?: unknown } | undefined)?.proofDir;
  if (job.status === "done" && typeof dir === "string" && /^proofs\/results\/[\w.-]+$/.test(dir)) {
    await writeFile(path.join(REPO, dir, "job.json"), JSON.stringify(job, null, 1)).catch(() => {});
  }
  await prune().catch(() => {});
}

/**
 * Keep the newest KEEP_JOBS job records; drop older records and the checkpoint folders of jobs
 * that are neither among them nor queued/running.
 */
async function prune() {
  const files = (await readdir(JOB_DIR)).filter((f) => f.endsWith(".json"));
  const dated = await Promise.all(files.map(async (f) => ({ f, t: (await stat(path.join(JOB_DIR, f))).mtimeMs })));
  dated.sort((a, b) => b.t - a.t);
  for (const { f } of dated.slice(KEEP_JOBS)) await rm(path.join(JOB_DIR, f), { force: true });
  const keep = new Set(dated.slice(0, KEEP_JOBS).map(({ f }) => f.slice(0, -5)));
  for (const j of store.jobs.values()) if (j.status === "queued" || j.status === "running") keep.add(j.checkpointOf);
  const folders = await readdir(CHECKPOINT_DIR).catch(() => [] as string[]);
  for (const d of folders) if (ID_RE.test(d) && !keep.has(d)) await rm(path.join(CHECKPOINT_DIR, d), { recursive: true, force: true });
}
