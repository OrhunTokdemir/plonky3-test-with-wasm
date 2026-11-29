// Recursive aggregation is too heavy for wasm, so it runs natively in the background:
// POST queues a job that pipes the browser's ballots into the Rust `aggregator` binary
// (src/bin/aggregator.rs) and returns `202 { jobId }` immediately. Poll
// `GET /api/aggregate/<jobId>` (./[id]/route.ts) for the stage and, once done, the aggregator's
// JSON (aggregate statement, timings, and every ballot's receipt path).
// Build the binary first with `npm run aggregator`.

import { existsSync } from "node:fs";
import { BIN, startJob } from "./jobs";

export const runtime = "nodejs";

// Must match `MIN_DEPTH..=MAX_DEPTH` in src/tree.rs (the aggregator re-checks).
const MIN_DEPTH = 1;
const MAX_DEPTH = 5;

export async function POST(request: Request) {
  if (!existsSync(BIN)) {
    return Response.json({ ok: false, error: `native aggregator not built: run \`npm run aggregator\` (expected ${BIN})` }, { status: 500 });
  }
  const body = await request.text();
  let req: { depth?: unknown; ballots?: unknown; registrarKey?: unknown; keepAlive?: unknown };
  try {
    req = JSON.parse(body);
  } catch {
    return Response.json({ ok: false, error: "body is not JSON" }, { status: 400 });
  }
  const depth = req.depth;
  if (typeof depth !== "number" || !Number.isInteger(depth) || depth < MIN_DEPTH || depth > MAX_DEPTH) {
    return Response.json({ ok: false, error: `depth must be an integer in ${MIN_DEPTH}..=${MAX_DEPTH}` }, { status: 400 });
  }
  if (!Array.isArray(req.ballots) || req.ballots.length !== 2 ** depth) {
    return Response.json({ ok: false, error: `depth ${depth} needs exactly ${2 ** depth} ballots` }, { status: 400 });
  }
  if (req.registrarKey !== undefined && (!Array.isArray(req.registrarKey) || !req.registrarKey.every((b) => Number.isInteger(b) && b >= 0 && b <= 255))) {
    return Response.json({ ok: false, error: "registrarKey must be an array of bytes" }, { status: 400 });
  }
  const job = startJob(body, depth, req.ballots.length, req.keepAlive === true);
  return Response.json({ ok: true, jobId: job.id, status: job.status, stage: job.stage }, { status: 202 });
}
