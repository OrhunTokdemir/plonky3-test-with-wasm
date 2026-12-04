"use client";

import { useState } from "react";
import { fmtEstimate } from "../lib/estimates";
import { fmtMs } from "../lib/format";
import { GROUP_TEST_MIN_BALLOTS, SUITE_TURNOUT, isGroupTest, resultKeys, suiteSeconds, summarize, type SuiteState } from "../lib/suite";
import { GROUPS, SUITE_PRESETS, TESTS, presetSelection, type SuitePreset, type TestDef } from "../lib/tests";
import type { TestResult } from "../lib/types";
import { Explainer, Status } from "./Explainer";
import { Term } from "./Term";

function ResultCell({ r, running }: { r?: TestResult; running: boolean }) {
  if (running) return <Status kind="running" />;
  if (!r) return <Status kind="idle" />;
  return (
    <span className="result-cell">
      <Status kind={r.status === "pass" ? "pass" : r.status === "fail" ? "fail" : r.status === "skipped" ? "na" : "error"}>
        {r.status === "pass" ? "PASS ✓ rejected" : r.status === "fail" ? "FAIL ✗ accepted" : r.status === "skipped" ? "N/A – not applicable" : "ERROR: not run"}
      </Status>
      <details className="details">
        <summary>details</summary>
        <div className="mono small wrap">{r.detail}</div>
        {r.ms > 0 && <div className="muted small">{fmtMs(r.ms)}</div>}
      </details>
    </span>
  );
}

export function SecurityTests({ suite, busy, runElection, workers, onRun }: {
  suite: SuiteState;
  busy: boolean;
  /** Depth of the Run-test election, if one exists. */
  runElection?: { depth: number; voters: number; turnout: number };
  workers: number;
  onRun: (opts: { ids: string[]; circuit: boolean; fresh: boolean }) => void;
}) {
  const [preset, setPreset] = useState<SuitePreset | "custom">("standard");
  const [selected, setSelected] = useState<string[]>(() => presetSelection("standard").ids);
  const [circuit, setCircuit] = useState(false);
  const [fresh, setFresh] = useState(true);
  const usesFresh = fresh || !runElection;
  const turnout = usesFresh ? SUITE_TURNOUT : runElection!.turnout;
  const nChecks = resultKeys(selected, circuit).length;
  const est = suiteSeconds(selected, circuit, turnout, workers, usesFresh);
  const sum = summarize(suite);
  const running = suite.running;
  // Group tests need two groups: at least 3 ballots (the fresh test election has 3).
  const groupTestsNa = turnout < GROUP_TEST_MIN_BALLOTS;

  function applyPreset(p: SuitePreset) {
    const s = presetSelection(p);
    setPreset(p);
    setSelected(s.ids);
    setCircuit(s.circuit);
  }
  const toggle = (ids: string[], on: boolean) => {
    setPreset("custom");
    setSelected((cur) => (on ? [...new Set([...cur, ...ids])] : cur.filter((x) => !ids.includes(x))));
  };

  return (
    <div className="suite">
      <Explainer
        proves="That the system refuses every one of these manipulations. A test PASSES when the attack is rejected; a FAIL means the attack got through, which would be a security bug."
        where="Ballot box and receipt tests in your browser; aggregator and aggregate-proof tests on the server"
        time={`${fmtEstimate(est)} for the current selection`}
      >
        Each test tries to sneak something false into the election: a manipulated ballot, a bad batch for the aggregator, a forged aggregate proof, or a
        fake receipt. The suite prepares everything it needs by itself (a small test election, honest ballots and an honest aggregate) and then runs
        the attacks one by one.
      </Explainer>

      <div className="suite-bar">
        <div className="segmented" role="radiogroup" aria-label="Preset">
          {SUITE_PRESETS.map((p) => (
            <button key={p.id} role="radio" aria-checked={preset === p.id} className={preset === p.id ? "on" : ""} onClick={() => applyPreset(p.id)} disabled={busy} title={p.note}>
              {p.label}
            </button>
          ))}
          <button role="radio" aria-checked={preset === "custom"} className={preset === "custom" ? "on" : ""} disabled tabIndex={-1}>
            Custom
          </button>
        </div>
        <span className="muted small">{preset !== "custom" ? SUITE_PRESETS.find((p) => p.id === preset)?.note : "your own selection"}</span>
        <span className="spacer" />
        <button className="btn primary big" disabled={busy || selected.length === 0} onClick={() => onRun({ ids: selected, circuit, fresh: usesFresh })}>
          Run {nChecks} selected check{nChecks === 1 ? "" : "s"} ({fmtEstimate(est)})
        </button>
      </div>
      <div className="controls">
        <label className="check">
          <input type="radio" name="src" checked={usesFresh} onChange={() => setFresh(true)} disabled={busy} /> use a fresh test election (4 registered voters, 3 vote; recommended)
        </label>
        <label className="check" title={runElection ? undefined : "create an election in Run test first"}>
          <input type="radio" name="src" checked={!usesFresh} onChange={() => setFresh(false)} disabled={busy || !runElection} /> use the election from Run test
          {runElection ? ` (${runElection.voters.toLocaleString("en")} voters, ${runElection.turnout.toLocaleString("en")} vote; its aggregate will be rebuilt, the group and merge checks need at least 3 ballots)` : " (none yet)"}
        </label>
      </div>

      {sum.total > 0 && (
        <p className={`suite-summary ${sum.fail ? "bad" : ""}`}>
          Last run:{" "}
          {sum.total === sum.skipped ? <b>nothing applicable to this election</b> : <b>{sum.pass} passed</b>}
          {sum.fail > 0 && <b className="bad-text"> · {sum.fail} FAILED (attack accepted: security bug)</b>}
          {sum.error > 0 && <span> · {sum.error} could not run</span>}
          {sum.total > sum.skipped && <> of {sum.total - sum.skipped}</>}
          {sum.skipped > 0 && <span className="muted"> · {sum.skipped} not applicable to this election</span>}
          {suite.finishedAt && suite.startedAt && <span className="muted"> · took {fmtMs(suite.finishedAt - suite.startedAt)}</span>}
          {running && <span className="muted"> · running…</span>}
        </p>
      )}

      {GROUPS.map((g) => {
        const tests = TESTS.filter((t) => t.group === g.id);
        const ids = tests.map((t) => t.id);
        const allOn = ids.every((id) => selected.includes(id));
        return (
          <section key={g.id} className="test-group">
            <div className="section-head">
              <h2>
                {g.title} <span className="muted small">· runs in {g.where}</span>
              </h2>
              <button className="btn-link" disabled={busy} onClick={() => toggle(ids, !allOn)}>
                {allOn ? "select none" : "select all"}
              </button>
            </div>
            <p className="muted">{g.intro}</p>
            {g.id === "batch" && (
              <label className="check circuit-toggle">
                <input type="checkbox" checked={circuit} onChange={(e) => (setPreset("custom"), setCircuit(e.target.checked))} disabled={busy} /> Also test the{" "}
                <Term k="precheck">circuit alone</Term> (skip the server&apos;s fast pre-check, so the recursive circuit itself must reject the batch)
              </label>
            )}
            <div className="table-scroll">
              <table className="tests">
                <thead>
                  <tr>
                    <th aria-label="selected" />
                    <th>test</th>
                    <th>expected</th>
                    <th>{g.id === "batch" ? "with pre-check" : "result"}</th>
                    {g.id === "batch" && circuit && <th>circuit alone</th>}
                  </tr>
                </thead>
                <tbody>
                  {tests.map((t: TestDef) => (
                    <tr key={t.id}>
                      <td>
                        <input type="checkbox" checked={selected.includes(t.id)} onChange={(e) => toggle([t.id], e.target.checked)} disabled={busy} aria-label={`select ${t.title}`} />
                      </td>
                      <td>
                        <div className="test-title">
                          {t.title}
                          {isGroupTest(t) && groupTestsNa && <span className="muted small"> · N/A with this election (needs {GROUP_TEST_MIN_BALLOTS}+ ballots)</span>}
                        </div>
                        <div className="small">
                          <span className="muted">We try:</span> {t.what}
                        </div>
                        <div className="small">
                          <span className="muted">Why it matters:</span> {t.why}
                        </div>
                      </td>
                      <td className="small">{t.expected}</td>
                      <td>
                        <ResultCell r={suite.results[t.id]} running={running === t.id || (running === "aggregate" && t.group === "aggregate")} />
                      </td>
                      {g.id === "batch" && circuit && (
                        <td>{t.group === "batch" && t.circuit ? <ResultCell r={suite.results[`${t.id}:circuit`]} running={running === `${t.id}:circuit`} /> : <span className="muted small">n/a (refused before any proving)</span>}</td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        );
      })}
    </div>
  );
}
