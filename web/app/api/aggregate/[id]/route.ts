// One background aggregation job started by `POST /api/aggregate`.
// GET    → `{ ok, id, depth, ballots, status, stage, stages, log, pid?, limitMs, deadlineAt?, keepAlive,
//            lastPolledAt, elapsedMs, result?, error? }`; every GET also counts as "a page is watching".
// DELETE → stop the job (kills the aggregator process).
// PATCH  → `{ extendMinutes?: 1..120, noLimit?: true, keepAlive?: boolean }` changes its time limit or
//          whether it keeps running when no page watches it.

import { cancelJob, getJob, touchJob, updateJob } from "../jobs";

export const runtime = "nodejs";

const NO_STORE = { "cache-control": "no-store" };
const notFound = () => Response.json({ ok: false, error: "unknown job" }, { status: 404, headers: NO_STORE });

export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  touchJob(id);
  const job = await getJob(id);
  if (!job) return notFound();
  const end = job.finishedAt ?? Date.now();
  return Response.json({ ok: true, ...job, elapsedMs: job.startedAt ? end - job.startedAt : 0 }, { headers: NO_STORE });
}

export async function DELETE(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const job = cancelJob(id, "stopped by the user");
  if (!job) return notFound();
  return Response.json({ ok: true, id, status: job.status, pid: job.pid }, { headers: NO_STORE });
}

export async function PATCH(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  let body: { extendMinutes?: unknown; noLimit?: unknown; keepAlive?: unknown };
  try {
    body = await request.json();
  } catch {
    return Response.json({ ok: false, error: "body is not JSON" }, { status: 400 });
  }
  const ext = body.extendMinutes;
  if (ext !== undefined && (typeof ext !== "number" || !Number.isInteger(ext) || ext < 1 || ext > 120)) {
    return Response.json({ ok: false, error: "extendMinutes must be an integer in 1..=120" }, { status: 400 });
  }
  if (body.keepAlive !== undefined && typeof body.keepAlive !== "boolean") {
    return Response.json({ ok: false, error: "keepAlive must be a boolean" }, { status: 400 });
  }
  const job = updateJob(id, { extendMinutes: ext as number | undefined, noLimit: body.noLimit === true, keepAlive: body.keepAlive as boolean | undefined });
  if (!job) return notFound();
  return Response.json({ ok: true, id, limitMs: job.limitMs, deadlineAt: job.deadlineAt, keepAlive: job.keepAlive }, { headers: NO_STORE });
}
