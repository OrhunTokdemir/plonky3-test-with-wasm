// Server environment for the UI and test reports: the machine that runs the native aggregator.
// Read-only, no permissions involved (Node `os`), best effort for the git commit.

import { execFile } from "node:child_process";
import { stat } from "node:fs/promises";
import os from "node:os";
import { BIN, REPO, aggregatorBuild, checkLeftovers } from "../aggregate/jobs";
import { readTemps } from "../aggregate/platform";

export const runtime = "nodejs";

function gitCommit(): Promise<string | null> {
  return new Promise((resolve) => {
    // Same as the aggregator spawn: editor tooling may LD_PRELOAD Node addons that break child processes.
    const { LD_PRELOAD: _ld, DYLD_INSERT_LIBRARIES: _dyld, ...env } = process.env;
    execFile("git", ["rev-parse", "--short", "HEAD"], { cwd: REPO, env, timeout: 3000 }, (err, stdout) =>
      resolve(err ? null : stdout.trim() || null),
    );
  });
}

export async function GET() {
  const cpus = os.cpus();
  // Opening the page also stops an aggregator a hard-killed earlier server left behind (jobs.ts).
  void checkLeftovers();
  const [commit, bin, temp, build] = await Promise.all([gitCommit(), stat(BIN).catch(() => null), readTemps(), aggregatorBuild()]);
  return Response.json(
    {
      ok: true,
      cpuModel: cpus[0]?.model?.trim() ?? "unknown",
      logicalCores: cpus.length,
      totalMemBytes: os.totalmem(),
      freeMemBytes: os.freemem(),
      os: `${os.type()} ${os.release()}`,
      arch: os.arch(),
      node: process.version,
      aggregatorBuiltAt: bin ? bin.mtime.toISOString() : null,
      aggregatorBuild: build,
      gitCommit: commit,
      // Set by a release package's start script; null when run from the repository.
      version: process.env.VOTER_STARK_VERSION ?? null,
      // CPU temperature now (null: no reading; GET /api/thermal says why).
      cpuTempC: temp.ok ? temp.temps.pkg : null,
      thermalSensor: temp.ok ? temp.temps.sensor : null,
    },
    { headers: { "cache-control": "no-store" } },
  );
}
