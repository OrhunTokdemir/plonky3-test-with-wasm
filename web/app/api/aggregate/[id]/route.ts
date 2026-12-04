// One background aggregation job started by `POST /api/aggregate`.
// GET    → `{ ok, id, depth, ballots, status, stage, stages, log, pid?, limitMs, deadlineAt?, keepAlive,
//            lastPolledAt, elapsedMs, cpu, cpuTempC?, cpuTempAvgC?, cpuSensor?, cores?, critC?, thermalNote?,
//            duty, paused?, stoppedMs, hardStops, runShare?, tempSeries, guardUnavailable?, result?, error? }`;
//          every GET also counts as "a page is watching".
// DELETE → stop the job (kills the aggregator process).
// PATCH  → `{ extendMinutes?: 1..120, noLimit?: true, keepAlive?: boolean, thermalGuard?: boolean,
//            lowerC?, upperC?, lowPriority?: boolean }` changes its time limit, whether it keeps running
//          when no page watches it, the thermal guard and its limits (checked like POST's `cpu`), or its
//          priority. Answers `{ ok, …, note? }`; `note` says why a change could not be applied.
// Stopping or changing a job that already finished is not an error: 200 with its status.

import { cpuError } from "../../../lib/types";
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
  if (!job) {
    // Already finished and saved: stopping it again is fine.
    const saved = await getJob(id);
    if (!saved) return notFound();
    return Response.json({ ok: true, id, status: saved.status }, { headers: NO_STORE });
  }
  return Response.json({ ok: true, id, status: job.status, pid: job.pid }, { headers: NO_STORE });
}

export async function PATCH(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const bad = (error: string) => Response.json({ ok: false, error }, { status: 400, headers: NO_STORE });
  let body: Record<string, unknown>;
  try {
    body = await request.json();
    if (typeof body !== "object" || body === null || Array.isArray(body)) return bad("body must be a JSON object");
  } catch {
    return bad("body is not JSON");
  }
  const ext = body.extendMinutes;
  if (ext !== undefined && (typeof ext !== "number" || !Number.isInteger(ext) || ext < 1 || ext > 120)) return bad("extendMinutes must be an integer in 1..=120");
  for (const k of ["keepAlive", "thermalGuard", "lowPriority"]) if (body[k] !== undefined && typeof body[k] !== "boolean") return bad(`${k} must be a boolean`);
  const current = await getJob(id);
  if (!current) return notFound();
  if ((body.lowerC !== undefined || body.upperC !== undefined) && current.cpu) {
    const err = cpuError({ ...current.cpu, lowerC: (body.lowerC ?? current.cpu.lowerC) as number, upperC: (body.upperC ?? current.cpu.upperC) as number });
    if (err) return bad(err);
  }
  const done = await updateJob(id, {
    extendMinutes: ext as number | undefined, noLimit: body.noLimit === true, keepAlive: body.keepAlive as boolean | undefined,
    thermalGuard: body.thermalGuard as boolean | undefined, lowerC: body.lowerC as number | undefined, upperC: body.upperC as number | undefined,
    lowPriority: body.lowPriority as boolean | undefined,
  });
  // Not in memory any more (finished and saved): nothing to change.
  if (!done) return Response.json({ ok: true, id, status: current.status, note: "the job has finished: nothing to change" }, { headers: NO_STORE });
  const { job, note } = done;
  return Response.json(
    { ok: true, id, status: job.status, limitMs: job.limitMs, deadlineAt: job.deadlineAt, keepAlive: job.keepAlive, cpu: job.cpu, paused: job.paused ?? null, note },
    { headers: NO_STORE },
  );
}
