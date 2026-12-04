"use client";

import { fmtBytes } from "../lib/format";
import { simdLabel, type AggregatorBuild, type ServerInfo } from "../lib/types";

export function ServerLine({ info, error }: { info: ServerInfo | null; error?: string }) {
  if (error) return <div className="server-line muted">aggregation server: unavailable ({error})</div>;
  if (!info) return <div className="server-line muted">aggregation server: loading…</div>;
  return (
    <div className="server-line">
      <span className="muted">aggregation server</span> <b>{info.cpuModel}</b> · {info.logicalCores} cores · {fmtBytes(info.totalMemBytes)} RAM ({fmtBytes(info.freeMemBytes)} free) · {info.os} {info.arch}
      {info.version && <> · release <span className="mono">v{info.version}</span></>}
      {info.gitCommit && <> · commit <span className="mono">{info.gitCommit}</span></>}
      {!info.aggregatorBuiltAt && <span className="bad-text"> · aggregator binary not built (run npm run aggregator)</span>}
      {info.aggregatorBuiltAt && info.aggregatorBuild && <BuildText b={info.aggregatorBuild} />}
    </div>
  );
}

/** " · aggregator AVX-512 build", with a hint when the CPU could run a faster build, in red when it cannot run this one. */
function BuildText({ b }: { b: AggregatorBuild }) {
  if ("error" in b) return <span className="warn-text"> · aggregator build unknown ({b.error})</span>;
  const cannotRun = (b.simd === "avx512" && !b.cpu.avx512) || (b.simd === "avx2" && !b.cpu.avx2);
  return (
    <>
      {" · "}
      <span className={cannotRun ? "bad-text" : undefined}>
        aggregator <b>{simdLabel(b.simd)} build</b>
        {b.simd === "none" && " (≈5.5× slower than AVX2)"}
        {cannotRun && ": this CPU cannot run it"}
      </span>
      {!cannotRun && b.simd !== "avx512" && b.cpu.avx512 && (
        <span className="muted">
          {" "}(this CPU supports AVX-512: <code>cargo xtask dev --cpu avx512</code> is ≈1.4× faster)
        </span>
      )}
      {!cannotRun && b.simd === "none" && !b.cpu.avx512 && b.cpu.avx2 && (
        <span className="muted"> (this CPU supports AVX2: the standard build is ≈5.5× faster)</span>
      )}
    </>
  );
}
