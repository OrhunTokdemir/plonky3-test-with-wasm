"use client";

import { fmtBytes } from "../lib/format";
import type { ServerInfo } from "../lib/types";

export function ServerLine({ info, error }: { info: ServerInfo | null; error?: string }) {
  if (error) return <div className="server-line muted">aggregation server: unavailable ({error})</div>;
  if (!info) return <div className="server-line muted">aggregation server: loading…</div>;
  return (
    <div className="server-line">
      <span className="muted">aggregation server</span> <b>{info.cpuModel}</b> · {info.logicalCores} cores · {fmtBytes(info.totalMemBytes)} RAM ({fmtBytes(info.freeMemBytes)} free) · {info.os} {info.arch}
      {info.version && <> · release <span className="mono">v{info.version}</span></>}
      {info.gitCommit && <> · commit <span className="mono">{info.gitCommit}</span></>}
      {!info.aggregatorBuiltAt && <span className="bad-text"> · aggregator binary not built (run npm run aggregator)</span>}
    </div>
  );
}
