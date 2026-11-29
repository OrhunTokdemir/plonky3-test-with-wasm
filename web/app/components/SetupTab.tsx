"use client";

import { fmtMs, hexDigest } from "../lib/format";
import type { AppState } from "../lib/types";
import { CopyButton, KV, Section } from "./ui";

/** Rough peak RAM of the native aggregator per ballot (measured: 2.3 GB for 8, 4.7 GB for 16). */
export const AGG_GB_PER_BALLOT = 0.3;

export function SetupTab({ st, depth, setDepth, range, onCreate, busy }: {
  st: AppState;
  depth: number;
  setDepth: (d: number) => void;
  range: { min: number; max: number };
  onCreate: () => void;
  busy: boolean;
}) {
  const e = st.election;
  const depths = Array.from({ length: range.max - range.min + 1 }, (_, i) => range.min + i);
  return (
    <>
      <Section title="Election setup: registrar and Merkle tree">
        <p className="muted">
          The registrar puts one leaf H(secret) per voter into a Poseidon2 Merkle tree of the chosen depth and signs (election id, depth, root) with
          ML-DSA-65. Each depth has its own ballot AIR and its own aggregation circuit; the proof system itself does not change.
        </p>
        <div className="controls">
          <label>
            Tree depth{" "}
            <select value={depth} onChange={(x) => setDepth(Number(x.target.value))} disabled={busy}>
              {depths.map((d) => (
                <option key={d} value={d}>
                  {d}: {2 ** d} voters (aggregation ≈ {(2 ** d * AGG_GB_PER_BALLOT).toFixed(1)} GB server RAM)
                </option>
              ))}
            </select>
          </label>
          <button
            className="btn primary"
            disabled={busy}
            onClick={() => (!e || confirm("Create a new election? Ballots, aggregate, receipts and attack results of the current one are discarded.")) && onCreate()}
          >
            {e ? "Create new election" : "Create election"}
          </button>
        </div>
      </Section>

      {e && (
        <>
          <Section title="Result">
            <KV
              rows={[
                ["Election id", e.electionId],
                ["Tree depth", e.depth],
                ["Voters (leaves)", e.voters],
                ["Merkle root", <span key="r" className="mono wrap">{hexDigest(e.root)} <CopyButton text={hexDigest(e.root)} /></span>],
                ["Root signature", `ML-DSA-65, ${e.rootSignature.length} bytes, over (election id, depth, root)`],
                ["Setup time (browser, wasm)", fmtMs(e.setupMs)],
              ]}
            />
          </Section>
          <Section title={`Voters (${e.voters})`}>
            <div className="table-scroll">
              <table className="grid">
                <thead>
                  <tr>
                    <th className="num">voter</th>
                    <th>leaf H(secret)</th>
                    <th>ballot</th>
                  </tr>
                </thead>
                <tbody>
                  {Array.from({ length: e.voters }, (_, v) => {
                    const row = st.ballots.rows[v];
                    const proving = st.ballots.proving.includes(v);
                    return (
                      <tr key={v}>
                        <td className="num">{v}</td>
                        <td className="mono small">{hexDigest(e.leaves.slice(v * 8, v * 8 + 8))}</td>
                        <td>{proving ? "proving…" : !row ? <span className="muted">not voted</span> : row.result === "Ok(())" ? <span className="ok-text">accepted ✓</span> : <span className="bad-text">{row.result}</span>}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Section>
        </>
      )}
    </>
  );
}
