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
// CPU protection (platform.ts holds the OS-specific parts): the aggregator runs at low priority,
// and a thermal guard pauses it while the CPU is at or above `pauseAtC` and resumes it at
// `resumeAtC`; paused time does not count against the time limit. Heat never cancels a job. Every
// pause must be undone before a kill (a SIGTERM to a stopped Unix process waits for SIGCONT).

import { spawn, type ChildProcess } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { aggSeconds } from "../../lib/estimates";
import { DEFAULT_CPU, type CpuSettings } from "../../lib/types";
import { lowerPriority, openMonitor, resumeSync, startTicks, stopStale, type ActiveRecord, type CpuMonitor } from "./platform";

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
/** Thermal guard: read the CPU temperature this often; pause after HOT_READINGS readings in a row at or above pauseAtC. */
const GUARD_EVERY_MS = 2000;
const HOT_READINGS = 2;
const KEEP_JOBS = 50;
const LOG_LINES = 200;
const ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export type JobStatus = "queued" | "running" | "done" | "error" | "cancelled";

/** A job nobody has polled for this long is killed (unless `keepAlive`). */
export const WATCH_TIMEOUT_MS = 60_000;
/** Default time limit: max(10 min, 4 x expected), or `AGGREGATOR_TIME_LIMIT_S` seconds if set (e.g. on a slow machine). */
export function defaultLimitMs(ballots: number, budgetGb?: number): number {
  const env = Number(process.env.AGGREGATOR_TIME_LIMIT_S);
  if (Number.isFinite(env) && env > 0) return env * 1000;
  return Math.max(10 * 60_000, 4 * aggSeconds(ballots, budgetGb) * 1000);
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
  /** Absolute deadline (ms since epoch) once running; null = no limit. */
  deadlineAt?: number | null;
  /** Keep running when no page watches it (detached). */
  keepAlive: boolean;
  lastPolledAt: number;
  /** Why it was stopped, once cancelled. */
  cancelReason?: string;
  /** Job whose checkpoint folder (finished group proofs) this job reuses; its own id if none. */
  checkpointOf: string;
  /** CPU protection settings (thermalGuard can change while it runs: PATCH). */
  cpu: CpuSettings;
  /** Last CPU temperature reading while it ran, and its sensor (null: no sensor). */
  cpuTempC?: number | null;
  cpuSensor?: string | null;
  /** Set while the thermal guard holds the aggregator paused. */
  paused?: { since: number; tempC: number; stage: string } | null;
  /** Total time paused for cooling, and how often. */
  pausedMs: number;
  pauses: number;
};

/** Per running job: the CPU monitor and its timer. */
type Guard = { monitor: CpuMonitor; timer: ReturnType<typeof setInterval>; pid: number; hot: number; busy: boolean; warned: boolean };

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
export function startJob(body: string, depth: number, ballots: number, keepAlive = false, resumeOf?: string, budgetGb?: number, cpu: CpuSettings = DEFAULT_CPU): Job {
  ensureSafety();
  const now = Date.now();
  const id = randomUUID();
  const checkpointOf = resumeOf && ID_RE.test(resumeOf) ? resumeOf : id;
  const job: Job = {
    id, depth, ballots, status: "queued", stage: "queued", stages: [], log: [], createdAt: now,
    limitMs: defaultLimitMs(ballots, budgetGb), keepAlive, lastPolledAt: now, checkpointOf,
    cpu: { ...cpu }, pausedMs: 0, pauses: 0,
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
      // A paused Unix process would hold SIGTERM until SIGCONT.
      if (job.paused && child.pid) resumeSync(child.pid);
      child.kill("SIGTERM");
      setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
      }, 5000).unref();
    }
  }
  return job;
}

/** Change a job's time limit, detach flag or thermal guard (off = resume now if paused). */
export async function updateJob(id: string, change: { extendMinutes?: number; noLimit?: boolean; keepAlive?: boolean; thermalGuard?: boolean }): Promise<Job | null> {
  const job = store.jobs.get(id);
  if (!job) return null;
  if (change.keepAlive !== undefined) job.keepAlive = change.keepAlive;
  if (change.thermalGuard !== undefined && job.cpu) {
    job.cpu.thermalGuard = change.thermalGuard;
    job.log.push({ at: Date.now(), line: `server: thermal guard ${change.thermalGuard ? "on" : "off (by the user)"}` });
    if (!change.thermalGuard && job.paused) await resumeJob(job, "resumed by the user");
  }
  if (change.noLimit) {
    job.limitMs = null;
    job.deadlineAt = null;
  } else if (change.extendMinutes) {
    const add = change.extendMinutes * 60_000;
    if (job.limitMs !== null) job.limitMs += add;
    if (job.deadlineAt) job.deadlineAt = Math.max(job.deadlineAt, Date.now()) + add;
  }
  job.lastPolledAt = Date.now();
  return job;
}

const fmtLimit = (ms: number) => (ms < 120_000 ? `${Math.round(ms / 1000)} s` : `${Math.round(ms / 60_000)} min`);

/** Watchdog (time limits, unwatched jobs) and shutdown hooks, installed once per process. */
function ensureSafety() {
  if (!store.watchdog) {
    store.watchdog = setInterval(() => {
      const now = Date.now();
      for (const job of store.jobs.values()) {
        if (job.status !== "queued" && job.status !== "running") continue;
        // While paused for cooling the time limit stands still (resumeJob moves the deadline).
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

// ---------------------------------------------------------------- thermal guard

function startGuard(job: Job, pid: number) {
  const monitor = openMonitor();
  const guard: Guard = { monitor, pid, hot: 0, busy: false, warned: false, timer: setInterval(() => void tick(job, guard), GUARD_EVERY_MS) };
  guard.timer.unref();
  store.guards.set(job.id, guard);
  void tick(job, guard);
}

async function tick(job: Job, guard: Guard) {
  if (guard.busy || job.status !== "running") return;
  guard.busy = true;
  try {
    const t = await guard.monitor.read();
    job.cpuTempC = t ? Math.round(t.tempC * 10) / 10 : null;
    job.cpuSensor = t?.sensor ?? null;
    if (!t) {
      if (job.cpu.thermalGuard && !guard.warned) {
        guard.warned = true;
        job.log.push({ at: Date.now(), line: "server: no CPU temperature sensor: the thermal guard is not available for this job" });
      }
      return;
    }
    if (job.paused) {
      if (t.tempC <= job.cpu.resumeAtC) await resumeJob(job, `resumed at ${fmtC(t.tempC)}`);
      return;
    }
    if (!job.cpu.thermalGuard) {
      guard.hot = 0;
      return;
    }
    guard.hot = t.tempC >= job.cpu.pauseAtC ? guard.hot + 1 : 0;
    if (guard.hot < HOT_READINGS) return;
    guard.hot = 0;
    if (await guard.monitor.suspend(guard.pid)) {
      job.paused = { since: Date.now(), tempC: t.tempC, stage: job.stage };
      job.log.push({ at: Date.now(), line: `server: CPU at ${fmtC(t.tempC)} (${t.sensor}): aggregator paused until ${job.cpu.resumeAtC} °C` });
      setStage(job, `paused for cooling at ${fmtC(t.tempC)}`);
    } else {
      job.log.push({ at: Date.now(), line: `server: CPU at ${fmtC(t.tempC)} but the aggregator could not be paused` });
    }
  } finally {
    guard.busy = false;
  }
}

const fmtC = (c: number) => `${Math.round(c)} °C`;

/** Resume a paused job; the paused time is added to the deadline (it does not count against the limit). */
async function resumeJob(job: Job, why: string) {
  const guard = store.guards.get(job.id);
  const p = job.paused;
  if (!p) return;
  const ok = guard ? await guard.monitor.resume(guard.pid) : false;
  if (!ok && guard) {
    job.log.push({ at: Date.now(), line: "server: could not resume the aggregator" });
    return;
  }
  endPause(job, p);
  job.log.push({ at: Date.now(), line: `server: ${why} after ${fmtLimit(Date.now() - p.since)}` });
  setStage(job, p.stage);
}

function endPause(job: Job, p: NonNullable<Job["paused"]>) {
  const ms = Date.now() - p.since;
  job.pausedMs += ms;
  job.pauses += 1;
  if (job.deadlineAt) job.deadlineAt += ms;
  job.paused = null;
}

function stopGuard(job: Job) {
  const guard = store.guards.get(job.id);
  if (!guard) return;
  clearInterval(guard.timer);
  guard.monitor.close();
  store.guards.delete(job.id);
  if (job.paused) endPause(job, job.paused);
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

function run(job: Job, body: string): Promise<void> {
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
        const err = lowerPriority(pid);
        job.log.push({ at: Date.now(), line: err ? `server: could not lower the aggregator's priority: ${err}` : "server: running at low priority (below normal, nice 10)" });
      } else {
        job.log.push({ at: Date.now(), line: "server: running at normal priority (High performance)" });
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
      void rm(ACTIVE_FILE, { force: true });
      reject(e);
    });
    child.on("close", (code, signal) => {
      store.children.delete(job.id);
      stopGuard(job);
      void rm(ACTIVE_FILE, { force: true });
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

async function writeActive(pid: number) {
  const rec: ActiveRecord = { pid, startTicks: await startTicks(pid), bin: BIN };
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
