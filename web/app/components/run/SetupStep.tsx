"use client";

import { AGG_RAM_GB, RUN_PRESETS, fmtEstimate, runSeconds } from "../../lib/estimates";
import { fmtMs, hexDigest } from "../../lib/format";
import type { AppState } from "../../lib/types";
import { Explainer } from "../Explainer";
import { Term } from "../Term";
import { CopyButton, KV } from "../ui";

export function SetupStep({ st, depth, setDepth, range, workers, onCreate, onRunAll, busy }: {
  st: AppState;
  depth: number;
  setDepth: (d: number) => void;
  range: { min: number; max: number };
  workers: number;
  onCreate: () => void;
  onRunAll: () => void;
  busy: boolean;
}) {
  const e = st.election;
  const depths = Array.from({ length: range.max - range.min + 1 }, (_, i) => range.min + i);
  return (
    <>
      <Explainer
        proves={<>Nobody can later swap or extend the voter list: every ballot is checked against this <Term k="signedRoot">signed root</Term>.</>}
        where="Your browser (WebAssembly)"
        time="Under a second"
      >
        The registrar registers {2 ** depth} voters. Each voter gets a secret, and the hash of that secret becomes one{" "}
        <Term k="leaf">leaf</Term> of the <Term k="voterList">voter list</Term>. The whole list is summarized by one{" "}
        <Term k="root">Merkle root</Term>, which the registrar signs together with the election id and the{" "}
        <Term k="depth">tree depth</Term>.
      </Explainer>

      <h3>Choose a size</h3>
      <div className="preset-grid" role="radiogroup" aria-label="Election size">
        {RUN_PRESETS.filter((p) => p.depth >= range.min && p.depth <= range.max).map((p) => (
          <button key={p.id} role="radio" aria-checked={depth === p.depth} className={`preset ${depth === p.depth ? "on" : ""}`} disabled={busy} onClick={() => setDepth(p.depth)}>
            <span className="preset-title">{p.label}</span>
            <span>{2 ** p.depth} voters · depth {p.depth}</span>
            <span className="muted small">
              {fmtEstimate(runSeconds(p.depth, workers))} total · {AGG_RAM_GB[p.depth]} GB server RAM
            </span>
            <span className="muted small">{p.note}</span>
          </button>
        ))}
      </div>
      <details className="advanced">
        <summary>Advanced: exact tree depth</summary>
        <label>
          Tree depth{" "}
          <select value={depth} onChange={(x) => setDepth(Number(x.target.value))} disabled={busy}>
            {depths.map((d) => (
              <option key={d} value={d}>
                {d} ({2 ** d} voters, {fmtEstimate(runSeconds(d, workers))}, {AGG_RAM_GB[d]} GB)
              </option>
            ))}
          </select>
        </label>
      </details>

      <div className="actions">
        <button
          className="btn primary big"
          disabled={busy}
          onClick={() => (!e || confirm("Create a new election? The current ballots, aggregate and receipts are discarded.")) && onCreate()}
        >
          {e ? `Create a new election (${2 ** depth} voters)` : `Create election (${2 ** depth} voters)`}
        </button>
        <button className="btn" disabled={busy} onClick={onRunAll} title="Create the election, prove all ballots, build the aggregate and check receipts without stopping">
          Run all 4 steps automatically ({fmtEstimate(runSeconds(depth, workers))})
        </button>
      </div>

      {e && (
        <>
          <h3>Result</h3>
          <p className="summary-line">
            Election {e.electionId} created with {e.voters} voters in {fmtMs(e.setupMs)}.
          </p>
          <KV
            rows={[
              ["Election id", e.electionId],
              ["Tree depth / voters", `${e.depth} / ${e.voters}`],
              ["Merkle root", <span key="r" className="mono wrap">{hexDigest(e.root)} <CopyButton text={hexDigest(e.root)} /></span>],
              ["Signature", `ML-DSA-65 (post-quantum), ${e.rootSignature.length} bytes, over (election id, depth, root)`],
            ]}
          />
          <div className="published">
            <h4>Published by the registrar</h4>
            <KV
              rows={[
                ["Registrar key fingerprint", <span key="f" className="mono wrap">{e.fingerprint.match(/.{1,4}/g)?.join(" ")} <CopyButton text={e.fingerprint} /></span>],
                ["Election id", e.electionId],
              ]}
            />
            <p className="muted small">
              Voters compare these with the official ones (for example on the election website). Each voter&apos;s device receives an{" "}
              <Term k="electionPackage">election package</Term> (root, signature, <Term k="registrarKey">registrar key</Term>, own path) and, before
              proving, checks that the key matches this <Term k="fingerprint">fingerprint</Term>, the signature matches the root, and its own
              registration is in that signed voter list. That is how a voter knows the root really comes from the registrar.
            </p>
          </div>
          <details className="advanced" open={e.voters <= 8}>
            <summary>Voter list ({e.voters} leaves)</summary>
            <div className="table-scroll">
              <table className="grid">
                <thead>
                  <tr>
                    <th className="num">voter</th>
                    <th>leaf = H(secret)</th>
                  </tr>
                </thead>
                <tbody>
                  {Array.from({ length: e.voters }, (_, v) => (
                    <tr key={v}>
                      <td className="num">{v}</td>
                      <td className="mono small">{hexDigest(e.leaves.slice(v * 8, v * 8 + 8))}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        </>
      )}
    </>
  );
}
