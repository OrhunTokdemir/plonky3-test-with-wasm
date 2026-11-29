"use client";

import { useState } from "react";
import { BALLOT_ATTACKS, type BallotAttack } from "../lib/attacks";
import { fmtMs, stats } from "../lib/format";
import type { AppState } from "../lib/types";
import { AttacksTable } from "./AttacksTable";
import { Section, Spinner } from "./ui";

export function BallotsTab({ st, workers, setWorkers, maxWorkers, pattern, setPattern, onProve, onBenchmark, onAttack, busy }: {
  st: AppState;
  workers: number;
  setWorkers: (n: number) => void;
  maxWorkers: number;
  pattern: string;
  setPattern: (p: string) => void;
  onProve: () => void;
  onBenchmark: () => void;
  onAttack: (kind: BallotAttack, voter: number) => void;
  busy: boolean;
}) {
  const e = st.election;
  const b = st.ballots;
  const [voter, setVoter] = useState(0);
  if (!e) return <p className="muted">Create an election in tab 1 first.</p>;
  const rows = Object.values(b.rows).sort((x, y) => x.voter - y.voter);
  const accepted = rows.filter((r) => r.result === "Ok(())").length;
  const prove = stats(rows.map((r) => r.proveMs));
  const verify = stats(rows.map((r) => r.verifyMs));
  const kib = stats(rows.map((r) => r.kib));
  const v = Math.min(voter, e.voters - 1);
  const hasAccepted = b.rows[v]?.result === "Ok(())";

  return (
    <>
      <Section title="Prove and verify ballots (browser, wasm Web Workers)">
        <p className="muted">
          Each voter proves in zero knowledge that their leaf is in the signed tree, binding a nullifier and a vote. The ballot box (coordinator
          worker) verifies every proof and rejects double votes.
        </p>
        <div className="controls">
          <label>
            Workers{" "}
            <input type="number" min={1} max={maxWorkers} value={workers} onChange={(x) => setWorkers(Math.max(1, Math.min(maxWorkers, Number(x.target.value) || 1)))} disabled={busy} />
            <span className="muted"> (max {maxWorkers})</span>
          </label>
          <label>
            Votes{" "}
            <select value={pattern} onChange={(x) => setPattern(x.target.value)} disabled={busy}>
              <option value="roundrobin">round-robin (voter mod 3)</option>
              <option value="zero">everyone votes candidate 0</option>
              <option value="random">random</option>
            </select>
          </label>
          <button className="btn primary" disabled={busy || accepted === e.voters} onClick={onProve}>
            {accepted === 0 ? `Prove all ${e.voters} ballots` : accepted === e.voters ? "All ballots accepted" : `Prove remaining ${e.voters - accepted}`}
          </button>
          <button className="btn" disabled={busy} onClick={onBenchmark} title="Runs in separate throwaway elections; does not touch this election's ballots">
            Benchmark 1 vs {workers} workers
          </button>
        </div>
        <p>
          <b>{accepted}/{e.voters}</b> accepted
          {b.wallMs != null && rows.length > 0 && <> · wall {fmtMs(b.wallMs)} · {((rows.length / b.wallMs) * 1000).toFixed(2)} proofs/s on {b.workers} worker(s)</>}
          {prove && <> · prove avg {fmtMs(prove.avg)} / min {fmtMs(prove.min)} / max {fmtMs(prove.max)}</>}
          {verify && <> · verify avg {fmtMs(verify.avg)}</>}
          {kib && <> · proof {kib.avg.toFixed(1)} KiB</>}
          {b.tally.length > 0 && <> · tally {b.tally.map((n, c) => `c${c}=${n}`).join(" ")}</>}
        </p>
        <div className="table-scroll">
          <table className="grid">
            <thead>
              <tr>
                <th className="num">voter</th>
                <th className="num">vote</th>
                <th className="num">worker</th>
                <th className="num">prove ms</th>
                <th className="num">verify ms</th>
                <th className="num">proof KiB</th>
                <th>result</th>
              </tr>
            </thead>
            <tbody>
              {Array.from({ length: e.voters }, (_, i) => {
                const r = b.rows[i];
                if (!r)
                  return (
                    <tr key={i} className="muted">
                      <td className="num">{i}</td>
                      <td colSpan={6}>{b.proving.includes(i) ? <><Spinner /> proving…</> : "–"}</td>
                    </tr>
                  );
                return (
                  <tr key={i}>
                    <td className="num">{r.voter}</td>
                    <td className="num">{r.vote}</td>
                    <td className="num">{r.worker}</td>
                    <td className="num">{r.proveMs.toFixed(0)}</td>
                    <td className="num">{r.verifyMs.toFixed(1)}</td>
                    <td className="num">{r.kib.toFixed(1)}</td>
                    <td>{r.result === "Ok(())" ? <span className="ok-text">Ok ✓</span> : <span className="bad-text">{r.result}</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Section>

      {st.benchmark.length > 0 && (
        <Section title="Benchmark: 1 vs N workers (throwaway elections, same depth)">
          <div className="table-scroll">
            <table className="grid">
              <thead>
                <tr>
                  <th>run</th>
                  <th className="num">workers</th>
                  <th className="num">ballots</th>
                  <th className="num">wall</th>
                  <th className="num">proofs/s</th>
                  <th className="num">avg prove</th>
                  <th className="num">avg verify</th>
                  <th className="num">speed-up</th>
                </tr>
              </thead>
              <tbody>
                {st.benchmark.map((r) => (
                  <tr key={r.label}>
                    <td>{r.label}</td>
                    <td className="num">{r.workers}</td>
                    <td className="num">{r.ballots}</td>
                    <td className="num">{fmtMs(r.wallMs)}</td>
                    <td className="num">{r.proofsPerSec.toFixed(2)}</td>
                    <td className="num">{fmtMs(r.proveAvgMs)}</td>
                    <td className="num">{fmtMs(r.verifyAvgMs)}</td>
                    <td className="num">{(st.benchmark[0].wallMs / r.wallMs).toFixed(2)}×</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      <Section title="Ballot attacks (opt-in)">
        <p className="muted">
          Each button builds one malicious ballot and submits it to this election&apos;s ballot box. A correct system rejects every one; a rejected
          ballot does not use up the voter&apos;s nullifier. Replay and double vote need the target voter to have an accepted ballot.
        </p>
        <div className="controls">
          <label>
            Target voter{" "}
            <select value={v} onChange={(x) => setVoter(Number(x.target.value))} disabled={busy}>
              {Array.from({ length: e.voters }, (_, i) => (
                <option key={i} value={i}>
                  {i}{b.rows[i]?.result === "Ok(())" ? " (voted)" : ""}
                </option>
              ))}
            </select>
          </label>
        </div>
        <div className="attack-list">
          {BALLOT_ATTACKS.map((a) => {
            const disabled = busy || (a.needsAccepted && !hasAccepted);
            return (
              <div className="attack" key={a.kind}>
                <button className="btn" disabled={disabled} onClick={() => onAttack(a.kind, v)} title={a.needsAccepted && !hasAccepted ? `voter ${v} has no accepted ballot yet` : undefined}>
                  {a.label}
                </button>
                <span className="muted">{a.description}</span>
              </div>
            );
          })}
        </div>
        <h3>Results</h3>
        <AttacksTable rows={st.attacks} stages={["ballots"]} />
      </Section>
    </>
  );
}
