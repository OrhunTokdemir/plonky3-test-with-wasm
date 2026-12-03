// Recursive aggregation is too heavy for wasm, so it runs natively in the background:
// POST queues a job that pipes the browser's ballots into the Rust `aggregator` binary
// (src/bin/aggregator.rs) and returns `202 { jobId }` immediately. Poll
// `GET /api/aggregate/<jobId>` (./[id]/route.ts) for the stage and, once done, the aggregator's
// JSON (aggregate statement, timings, and every ballot's receipt path).
// Build the binary first with `npm run aggregator`.

import { existsSync } from "node:fs";
import { CPU_LIMITS, DEFAULT_CPU, type CpuSettings } from "../../lib/types";
import { BIN, startJob } from "./jobs";

export const runtime = "nodejs";

// Must match `MIN_DEPTH..=MAX_DEPTH` and `MAX_TURNOUT_DEPTH` in src/tree.rs (the aggregator re-checks).
const MIN_DEPTH = 1;
const MAX_DEPTH = 16;
const MAX_BALLOTS = 1 << 10;
const ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Optional `cpu` (CPU protection, kept by the server, not sent to the aggregator): settings or an error. */
function parseCpu(v: unknown): CpuSettings | string {
  if (v === undefined) return { ...DEFAULT_CPU };
  if (typeof v !== "object" || v === null || Array.isArray(v)) return "cpu must be an object";
  const c = v as Record<string, unknown>;
  for (const k of Object.keys(c)) if (!["lowPriority", "thermalGuard", "pauseAtC", "resumeAtC"].includes(k)) return `unknown cpu field ${k}`;
  for (const k of ["lowPriority", "thermalGuard"]) if (c[k] !== undefined && typeof c[k] !== "boolean") return `cpu.${k} must be a boolean`;
  const out: CpuSettings = {
    lowPriority: (c.lowPriority as boolean | undefined) ?? DEFAULT_CPU.lowPriority,
    thermalGuard: (c.thermalGuard as boolean | undefined) ?? DEFAULT_CPU.thermalGuard,
    pauseAtC: (c.pauseAtC as number | undefined) ?? DEFAULT_CPU.pauseAtC,
    resumeAtC: (c.resumeAtC as number | undefined) ?? DEFAULT_CPU.resumeAtC,
  };
  const { pauseMin, pauseMax, resumeMin, gap } = CPU_LIMITS;
  if (!Number.isInteger(out.pauseAtC) || out.pauseAtC < pauseMin || out.pauseAtC > pauseMax) return `cpu.pauseAtC must be an integer in ${pauseMin}..=${pauseMax}`;
  if (!Number.isInteger(out.resumeAtC) || out.resumeAtC < resumeMin || out.resumeAtC > out.pauseAtC - gap) {
    return `cpu.resumeAtC must be an integer in ${resumeMin}..=${out.pauseAtC - gap} (at least ${gap} °C below pauseAtC)`;
  }
  return out;
}

export async function POST(request: Request) {
  if (!existsSync(BIN)) {
    return Response.json({ ok: false, error: `native aggregator not built: run \`npm run aggregator\` (expected ${BIN})` }, { status: 500 });
  }
  const body = await request.text();
  let req: { depth?: unknown; ballots?: unknown; registrarKey?: unknown; keepAlive?: unknown; budgetGb?: unknown; resumeOf?: unknown; checkpointDir?: unknown; cpu?: unknown };
  try {
    req = JSON.parse(body);
  } catch {
    return Response.json({ ok: false, error: "body is not JSON" }, { status: 400 });
  }
  const depth = req.depth;
  if (typeof depth !== "number" || !Number.isInteger(depth) || depth < MIN_DEPTH || depth > MAX_DEPTH) {
    return Response.json({ ok: false, error: `depth must be an integer in ${MIN_DEPTH}..=${MAX_DEPTH}` }, { status: 400 });
  }
  const most = Math.min(2 ** depth, MAX_BALLOTS);
  if (!Array.isArray(req.ballots) || req.ballots.length < 1 || req.ballots.length > most) {
    return Response.json({ ok: false, error: `depth ${depth} takes 1..=${most} ballots` }, { status: 400 });
  }
  if (req.budgetGb !== undefined && (typeof req.budgetGb !== "number" || !(req.budgetGb >= 1 && req.budgetGb <= 1024))) {
    return Response.json({ ok: false, error: "budgetGb must be a number in 1..=1024" }, { status: 400 });
  }
  // The server picks the checkpoint folder; `resumeOf` reuses an earlier job's finished groups.
  if (req.checkpointDir !== undefined) return Response.json({ ok: false, error: "checkpointDir is set by the server" }, { status: 400 });
  if (req.resumeOf !== undefined && (typeof req.resumeOf !== "string" || !ID_RE.test(req.resumeOf))) {
    return Response.json({ ok: false, error: "resumeOf must be a job id" }, { status: 400 });
  }
  if (req.registrarKey !== undefined && (!Array.isArray(req.registrarKey) || !req.registrarKey.every((b) => Number.isInteger(b) && b >= 0 && b <= 255))) {
    return Response.json({ ok: false, error: "registrarKey must be an array of bytes" }, { status: 400 });
  }
  const cpu = parseCpu(req.cpu);
  if (typeof cpu === "string") return Response.json({ ok: false, error: cpu }, { status: 400 });
  const job = startJob(body, depth, req.ballots.length, req.keepAlive === true, req.resumeOf as string | undefined, req.budgetGb as number | undefined, cpu);
  return Response.json({ ok: true, jobId: job.id, status: job.status, stage: job.stage }, { status: 202 });
}
