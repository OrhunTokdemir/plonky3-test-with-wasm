// Status of a background aggregation job started by `POST /api/aggregate`.
// Returns `{ ok, id, depth, ballots, status, stage, elapsedMs, result?, error? }`, where `result`
// (once `status === "done"`) is the native aggregator's response.

import { getJob } from "../jobs";

export const runtime = "nodejs";

export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const job = await getJob(id);
  if (!job) return Response.json({ ok: false, error: "unknown job" }, { status: 404, headers: { "cache-control": "no-store" } });
  const end = job.finishedAt ?? Date.now();
  return Response.json(
    { ok: true, ...job, elapsedMs: job.startedAt ? end - job.startedAt : 0 },
    { headers: { "cache-control": "no-store" } },
  );
}
