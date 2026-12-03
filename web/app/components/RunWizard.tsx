"use client";

import type { AppState } from "../lib/types";
import type { VerdictLine } from "../lib/verdict";
import { AggregateStep } from "./run/AggregateStep";
import { BallotsStep } from "./run/BallotsStep";
import { ReceiptsStep } from "./run/ReceiptsStep";
import { SetupStep, type AggSettings, type DepthRange, type ThermalInfo } from "./run/SetupStep";

export type RunStep = 0 | 1 | 2 | 3;
const TITLES = ["Set up the election", "Cast ballots", "Build the aggregate proof", "Check receipts and verdict"];

export type RunWizardProps = {
  st: AppState;
  step: RunStep;
  setStep: (s: RunStep) => void;
  busy: boolean;
  depth: number;
  setDepth: (d: number) => void;
  turnout: number;
  setTurnout: (n: number) => void;
  agg: AggSettings;
  setAgg: (a: AggSettings) => void;
  cores: number;
  serverFreeGb?: number;
  thermal?: ThermalInfo;
  range: DepthRange;
  workers: number;
  setWorkers: (n: number) => void;
  maxWorkers: number;
  pattern: string;
  setPattern: (p: string) => void;
  verdict: VerdictLine[];
  onCreate: () => void;
  onRunAll: () => void;
  onProve: () => void;
  onAggregate: () => void;
  onResume: () => void;
  onRestart: () => void;
  onReceipts: () => void;
  onReports: () => void;
};

export function RunWizard(p: RunWizardProps) {
  const { st, step, setStep, busy } = p;
  const e = st.election;
  const accepted = Object.values(st.ballots.rows).filter((r) => r.result === "Ok(())").length;
  const done = [!!e, !!e && accepted === e.participants.length, !!st.agg?.result && st.agg.result.verify === "Ok(())", !!st.receipts?.length && st.receipts.every((r) => r.ok)];
  // Why each step cannot be opened yet (undefined = it can).
  const blocked: (string | undefined)[] = [
    undefined,
    e ? undefined : "Create an election first (step 1).",
    !e && !st.agg ? "Create an election first (step 1)." : e && accepted < e.participants.length && !st.agg ? `All ${e.participants.length} ballots must be accepted first (step 2).` : undefined,
    st.agg?.result ? undefined : "Build the aggregate proof first (step 3).",
  ];
  const next = (step + 1) as RunStep;
  const nextBlocked = step < 3 ? (done[step] ? blocked[next] : step === 0 ? "Create the election to continue." : step === 1 ? "Prove all ballots to continue." : "Build and verify the aggregate to continue.") : undefined;

  return (
    <div className="wizard">
      <ol className="stepper">
        {TITLES.map((t, i) => (
          <li key={i} className={`${i === step ? "current" : ""} ${done[i] ? "done" : ""}`}>
            <button disabled={!!blocked[i]} title={blocked[i]} onClick={() => setStep(i as RunStep)} aria-current={i === step ? "step" : undefined}>
              <span className="step-num">{done[i] ? "✓" : i + 1}</span>
              <span className="step-title">{t}</span>
            </button>
          </li>
        ))}
      </ol>

      <section className="step-body">
        <h2 className="step-heading">
          Step {step + 1} of 4: {TITLES[step]}
        </h2>
        {step === 0 && (
          <SetupStep
            st={st} depth={p.depth} setDepth={p.setDepth} turnout={p.turnout} setTurnout={p.setTurnout} agg={p.agg} setAgg={p.setAgg} range={p.range}
            workers={p.workers} cores={p.cores} serverFreeGb={p.serverFreeGb} thermal={p.thermal} onCreate={p.onCreate} onRunAll={p.onRunAll} busy={busy}
          />
        )}
        {step === 1 && e && (
          <BallotsStep st={st} workers={p.workers} setWorkers={p.setWorkers} maxWorkers={p.maxWorkers} pattern={p.pattern} setPattern={p.setPattern} onProve={p.onProve} busy={busy} />
        )}
        {step === 2 && <AggregateStep st={st} agg={p.agg} cores={p.cores} onAggregate={p.onAggregate} onResume={p.onResume} onRestart={p.onRestart} busy={busy} />}
        {step === 3 && <ReceiptsStep st={st} verdict={p.verdict} onReceipts={p.onReceipts} onReports={p.onReports} busy={busy} />}
      </section>

      <nav className="step-nav">
        <button className="btn" disabled={step === 0} onClick={() => setStep((step - 1) as RunStep)}>
          ← Back
        </button>
        <span className="spacer" />
        {step < 3 && (
          <>
            {nextBlocked && <span className="muted small">{nextBlocked}</span>}
            <button className="btn primary" disabled={!!nextBlocked} onClick={() => setStep(next)}>
              Next: {TITLES[next]} →
            </button>
          </>
        )}
      </nav>
    </div>
  );
}
