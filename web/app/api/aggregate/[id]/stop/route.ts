// `navigator.sendBeacon` target: the page calls this when it is closed or reloaded while a job runs
// (a beacon can only POST). Same effect as DELETE /api/aggregate/<id>, unless the job is keepAlive.

import { cancelJob, getJob } from "../../jobs";

export const runtime = "nodejs";

export async function POST(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const job = await getJob(id);
  if (!job) return Response.json({ ok: false, error: "unknown job" }, { status: 404 });
  if (job.keepAlive) return Response.json({ ok: true, id, status: job.status, kept: true });
  const stopped = cancelJob(id, "the page that started it was closed");
  return Response.json({ ok: true, id, status: stopped?.status });
}
