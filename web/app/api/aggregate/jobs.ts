// Background native aggregation jobs.
//
// Recursive aggregation is far too heavy for wasm, and takes minutes natively, so the API route
// does not wait for it: `startJob` queues the request and returns a job id at once, and the Rust
// `aggregator` binary (src/bin/aggregator.rs) runs in the background. The page polls `getJob`.
//
// Jobs run one at a time (each needs several GB of RAM). State lives in memory on `globalThis`
// so it survives dev-server hot reloads; finished results are also written to
// `proofs/jobs/<id>.json` so they can be fetched after a server restart.

import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

export const REPO = path.resolve(process.cwd(), "..");
export const BIN = path.join(REPO, "target", "release", process.platform === "win32" ? "aggregator.exe" : "aggregator");
const JOB_DIR = path.join(REPO, "proofs", "jobs");
const LOG_LINES = 200;
const ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export type JobStatus = "queued" | "running" | "done" | "error";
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
};

type Store = { jobs: Map<string, Job>; bodies: Map<string, string>; queue: string[]; running: boolean };
const g = globalThis as typeof globalThis & { __aggregateJobs?: Store };
const store: Store = (g.__aggregateJobs ??= { jobs: new Map(), bodies: new Map(), queue: [], running: false });

/** Queue an aggregation request (already validated) and return its job. */
export function startJob(body: string, depth: number, ballots: number): Job {
  const job: Job = {
    id: randomUUID(), depth, ballots, status: "queued", stage: "queued", stages: [], log: [], createdAt: Date.now(),
  };
  store.jobs.set(job.id, job);
  store.bodies.set(job.id, body);
  store.queue.push(job.id);
  updateQueuePositions();
  void pump();
  return job;
}

/** In-memory job, or a finished one from `proofs/jobs/`. */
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
  setStage(job, "starting aggregator");
  return new Promise((resolve, reject) => {
    // Dev tooling (e.g. editor extensions) can LD_PRELOAD Node addons into the dev server;
    // they must not leak into the native binary, which would fail to load them.
    const { LD_PRELOAD: _ld, DYLD_INSERT_LIBRARIES: _dyld, ...env } = process.env;
    const child = spawn(BIN, [], { cwd: REPO, env });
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
    child.on("error", reject);
    child.on("close", (code) => {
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
        job.error = `aggregator exited with ${code}: ${stderr.slice(-2000)}`;
      }
      resolve();
    });
    child.stdin.end(body);
  });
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
}
