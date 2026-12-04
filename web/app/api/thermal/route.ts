// CPU temperatures now, for the live chart (Console · Temperature) and the check before a job
// starts with the thermal guard on. Never fails: a missing sensor is `{ ok: false, reason, text }`.
// GET → `{ ok: true, at, pkg, sensor, cores: [{ label, c }], critC }`
//     | `{ ok: false, at, reason, detail, text }` (reason: no-sensor | permission | timeout | helper-failed | error)

import { readTemps, reasonText } from "../aggregate/platform";

export const runtime = "nodejs";

export async function GET() {
  const r = await readTemps();
  const at = Date.now();
  const body = r.ok ? { ok: true, at, ...r.temps } : { ok: false, at, reason: r.reason, detail: r.detail, text: reasonText(r) };
  return Response.json(body, { headers: { "cache-control": "no-store" } });
}
