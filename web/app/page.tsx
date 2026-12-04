"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Benchmarks } from "./components/Benchmarks";
import { useConfirm } from "./components/ConfirmDialog";
import { ConsolePanel } from "./components/ConsolePanel";
import { GlossaryPanel } from "./components/GlossaryPanel";
import { HistoryCard } from "./components/HistoryCard";
import { ReportsTab } from "./components/ReportsTab";
import { RunWizard, type RunStep } from "./components/RunWizard";
import type { AggSettings } from "./components/run/SetupStep";
import { SecurityTests } from "./components/SecurityTests";
import { ServerJobBar } from "./components/ServerJobPanel";
import { ServerLine } from "./components/ServerCard";
import { ThemeSwitch } from "./components/ThemeSwitch";
import { Spinner } from "./components/ui";
import { DEFAULT_BUDGET_GB, MAX_TURNOUT, aggPlan, fmtEstimate, planText, runSeconds, setAggregatorBuild } from "./lib/estimates";
import { buildReport, HISTORY_MAX, loadHistory, saveHistory, type Report } from "./lib/report";
import {
  action, aggOptions, aggregate, beaconStopJobs, benchmark, cancel, checkReceipts, createElection, depthSweep, followAggregate, jobOptions, loadJob, log,
  BENCH_BALLOTS, benchmarkDepths, newSession, onJobsChanged, proveAll, runningJobs, stopJob, updateServerJob, type Session,
} from "./lib/stages";
import { emptySuite, runSuite, type SuiteState } from "./lib/suite";
import { cpuError, DEFAULT_CPU, emptyState, type CpuSettings, type ServerInfo, type Stage } from "./lib/types";
import { verdict } from "./lib/verdict";
import { call, errText, fetchJson, spawn, terminate } from "./lib/workers";

// Ballots are proven and verified in browser Web Workers (public/worker.js, wasm). Recursive
// aggregation runs natively on the server as a background job; this page only queues and polls it.
//
// Three independent sessions: the guided run, the security test suite (its own small election by
// default) and the benchmarks (throwaway elections). Only one action runs at a time across all.

const PREFS_KEY = "voter-stark-prefs-v3";
type Mode = "run" | "security" | "bench" | "reports";
const MODES: { id: Mode; label: string; hint: string }[] = [
  { id: "run", label: "Run test", hint: "Walk through one election step by step" },
  { id: "security", label: "Security tests", hint: "Try to cheat the system and check that every attempt is refused" },
  { id: "bench", label: "Benchmarks", hint: "Measure browser proving and server aggregation" },
  { id: "reports", label: "Reports", hint: "Download results, compare runs" },
];
type Prefs = {
  depth: number; turnout: number; budgetGb: number; merge: boolean; workers: number; pattern: string; deviceNotes: string; includePrivate: boolean; mode: Mode;
  keepAlive: boolean; cpu: CpuSettings; parallel: number | null;
};

/** Saved CPU settings, if well-formed (the server re-checks the limits). */
function cpuPref(v: unknown): CpuSettings | null {
  const c = v as Partial<CpuSettings> | undefined;
  if (!c || typeof c !== "object") return null;
  // Settings saved by an older version (pauseAtC/resumeAtC) fall back to the defaults: the guard is opt-in now.
  const out = { lowPriority: c.lowPriority, thermalGuard: c.thermalGuard, lowerC: c.lowerC, upperC: c.upperC } as CpuSettings;
  return cpuError(out) ? null : out;
}

function readPrefs(): Partial<Prefs> {
  try {
    return JSON.parse(localStorage.getItem(PREFS_KEY) || "{}");
  } catch {
    return {};
  }
}

function newId() {
  return typeof crypto !== "undefined" && "randomUUID" in crypto ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

export default function Home() {
  const [range, setRange] = useState({ min: 1, max: 16, recommended: 10 });
  const [depth, setDepth] = useState(1);
  const [turnout, setTurnoutRaw] = useState(2);
  const [agg, setAgg] = useState<AggSettings>({ budgetGb: DEFAULT_BUDGET_GB, merge: true, cpu: { ...DEFAULT_CPU }, parallel: null });
  const [confirmEl, ask] = useConfirm();
  const [workers, setWorkers] = useState(4);
  const [cores, setCores] = useState(8);
  const [pattern, setPattern] = useState("roundrobin");
  const [deviceNotes, setDeviceNotes] = useState("");
  const [includePrivate, setIncludePrivate] = useState(true);
  const [mode, setMode] = useState<Mode>("run");
  const [keepAlive, setKeepAlive] = useState(false);
  const [step, setStep] = useState<RunStep>(0);
  const [glossary, setGlossary] = useState(false);
  const [prefsLoaded, setPrefsLoaded] = useState(false);
  const [server, setServer] = useState<ServerInfo | null>(null);
  const [serverErr, setServerErr] = useState("");

  // Live state lives in refs; `notify` re-renders at most once per animation frame.
  const [, setTick] = useState(0);
  const raf = useRef(0);
  const notify = useCallback(() => {
    if (raf.current) return;
    raf.current = requestAnimationFrame(() => {
      raf.current = 0;
      setTick((t) => t + 1);
    });
  }, []);
  const sessions = useRef<{ run: Session; suite: Session; bench: Session; suiteOut: SuiteState } | null>(null);
  if (!sessions.current) {
    sessions.current = { run: newSession(emptyState(), notify), suite: newSession(emptyState(), notify), bench: newSession(emptyState(), notify), suiteOut: emptySuite() };
  }
  const { run: R, suite: T, bench: B, suiteOut } = sessions.current;
  const st = R.state;
  const reportId = useRef(newId());

  const [history, setHistory] = useState<Report[]>([]);
  const [imported, setImported] = useState<Report[]>([]);
  const [selected, setSelected] = useState<string[]>([]);

  useEffect(() => {
    const p = readPrefs();
    const hc = navigator.hardwareConcurrency || 4;
    setCores(hc);
    if (typeof p.depth === "number") setDepth(p.depth);
    if (typeof p.turnout === "number") setTurnoutRaw(p.turnout);
    const cpu = cpuPref(p.cpu) ?? { ...DEFAULT_CPU };
    const parallel = Number.isInteger(p.parallel) && (p.parallel as number) >= 1 && (p.parallel as number) <= 32 ? (p.parallel as number) : null;
    setAgg(typeof p.budgetGb === "number" && typeof p.merge === "boolean" ? { budgetGb: p.budgetGb, merge: p.merge, cpu, parallel } : { budgetGb: DEFAULT_BUDGET_GB, merge: true, cpu, parallel });
    setWorkers(typeof p.workers === "number" ? p.workers : Math.min(hc, 8));
    if (typeof p.pattern === "string") setPattern(p.pattern);
    if (typeof p.deviceNotes === "string") setDeviceNotes(p.deviceNotes);
    if (typeof p.includePrivate === "boolean") setIncludePrivate(p.includePrivate);
    if (p.mode && MODES.some((m) => m.id === p.mode)) setMode(p.mode);
    if (typeof p.keepAlive === "boolean") setKeepAlive(p.keepAlive);
    setHistory(loadHistory());
    setPrefsLoaded(true);
    fetchJson("/api/info")
      .then(({ body }) => {
        if (!body.ok) return setServerErr(body.error ?? "unknown error");
        // Every estimate on the page is for this server's aggregator build.
        const b = (body as ServerInfo).aggregatorBuild;
        setAggregatorBuild(b && "simd" in b ? b.simd : null);
        setServer(body);
      })
      .catch((e) => setServerErr(errText(e)));
    // Depth bounds come from Rust (via wasm), so the GUI cannot drift from what the circuits support.
    const w = spawn();
    call(w, { cmd: "ping" })
      .then((r) => setRange({ min: r.minDepth, max: r.maxDepth, recommended: r.recommendedMaxDepth ?? r.maxDepth }))
      .catch((e) => log(R, "setup", `could not load wasm: ${errText(e)} (run npm run wasm?)`, "error"))
      .finally(() => terminate(w));
  }, [R]);

  useEffect(() => {
    if (!prefsLoaded) return;
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify({ depth, turnout, budgetGb: agg.budgetGb, merge: agg.merge, cpu: agg.cpu, parallel: agg.parallel, workers, pattern, deviceNotes, includePrivate, mode, keepAlive } satisfies Prefs));
    } catch {
      // Private mode or blocked storage: settings just aren't remembered.
    }
  }, [prefsLoaded, depth, turnout, agg, workers, pattern, deviceNotes, includePrivate, mode, keepAlive]);

  // Turnout never exceeds the registered voters (or the 1024-ballot aggregation limit). Only the
  // global cap applies here: a preset sets depth and turnout together, and the effect below then
  // clamps to the new depth (clamping here would use the old depth's voter count).
  const maxTurnout = Math.min(2 ** depth, MAX_TURNOUT);
  const setTurnout = (n: number) => setTurnoutRaw(Math.max(1, Math.min(n, MAX_TURNOUT)));
  useEffect(() => {
    if (turnout > maxTurnout) setTurnoutRaw(maxTurnout);
  }, [turnout, maxTurnout]);
  useEffect(() => {
    aggOptions.budgetGb = agg.budgetGb;
    aggOptions.merge = agg.merge;
    jobOptions.cpu = { ...agg.cpu };
    jobOptions.parallel = agg.parallel;
  }, [agg]);

  // Server jobs: re-render on changes; stop them when the page closes (unless kept alive).
  useEffect(() => {
    jobOptions.keepAlive = keepAlive;
  }, [keepAlive]);
  // Thermal guard on but no temperature reading: ask before a job starts (stages.ts checkSensorBeforeStart).
  useEffect(() => {
    jobOptions.confirmNoSensor = (why) =>
      ask({
        title: "CPU temperature sensors cannot be read",
        body: (
          <>
            <p>
              The server could not read the CPU temperature ({why}), so the thermal guard cannot protect this run. Are you sure you want to start?
            </p>
            <p>
              Watch the temperature yourself while it runs (e.g. <code>watch sensors</code> on Linux, LibreHardwareMonitor on Windows) and stop the job if it
              gets too hot.
            </p>
          </>
        ),
        confirm: "Start anyway, I'll watch it",
        cancel: "Cancel",
      });
    return () => {
      jobOptions.confirmNoSensor = undefined;
    };
  }, [ask]);
  useEffect(() => onJobsChanged(notify), [notify]);
  useEffect(() => {
    window.addEventListener("pagehide", beaconStopJobs);
    return () => window.removeEventListener("pagehide", beaconStopJobs);
  }, []);
  const jobs = runningJobs();
  // Setup's CPU settings also go to running jobs, so they can be changed mid-run from there too.
  const setAggLive = (a: AggSettings) => {
    const before = agg.cpu;
    setAgg(a);
    const change: { thermalGuard?: boolean; lowerC?: number; upperC?: number; lowPriority?: boolean } = {};
    if (a.cpu.thermalGuard !== before.thermalGuard) change.thermalGuard = a.cpu.thermalGuard;
    if (a.cpu.lowerC !== before.lowerC) change.lowerC = a.cpu.lowerC;
    if (a.cpu.upperC !== before.upperC) change.upperC = a.cpu.upperC;
    if (a.cpu.lowPriority !== before.lowPriority) change.lowPriority = a.cpu.lowPriority;
    if (!Object.keys(change).length) return;
    for (const j of runningJobs()) {
      if (j.status !== "running") continue;
      updateServerJob(j.jobId, change)
        .then((note) => note && log(R, "server", `job ${j.jobId.slice(0, 8)}: ${note}`, "warn"))
        .catch((x) => log(R, "server", errText(x), "error"));
    }
  };

  const busyLabel = R.state.busy ?? T.state.busy ?? B.state.busy;
  const busy = busyLabel !== null;
  useEffect(() => {
    if (!busy) return;
    const h = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", h);
    return () => window.removeEventListener("beforeunload", h);
  }, [busy]);

  const e = st.election;
  const maxWorkers = Math.max(1, Math.min(cores, e?.participants.length ?? turnout));
  const nWorkers = Math.min(workers, maxWorkers);
  const lines = useMemo(
    () => [...R.state.log, ...T.state.log, ...B.state.log].sort((a, b) => a.at - b.at),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [R.state.log.length, T.state.log.length, B.state.log.length, R.state.log, T.state.log, B.state.log],
  );
  const verdictLines = verdict(st, suiteOut);

  function reportNow(): Report | null {
    const any = e || st.agg || Object.keys(suiteOut.results).length || B.state.benchmark.length || B.state.sweep.length;
    if (!any) return null;
    const r = buildReport(st, { id: reportId.current, server, deviceNotes, includePrivate: true, suite: suiteOut, benchmark: B.state.benchmark, sweep: B.state.sweep });
    // Logs of all three sessions, in time order.
    r.log = lines.map((l) => `${new Date(l.at).toISOString()} [${l.stage}] ${l.level === "info" ? "" : l.level.toUpperCase() + " "}${l.text}`);
    return r;
  }
  const report = mode === "reports" ? reportNow() : null;

  function remember() {
    const r = reportNow();
    if (!r) return;
    setHistory((h) => {
      const next = [r, ...h.filter((x) => x.id !== r.id)].slice(0, HISTORY_MAX);
      saveHistory(next);
      return next;
    });
  }

  /**
   * Depths above the recommended maximum are experimental: ask before creating such an election.
   * Nothing is remembered; every experimental election is confirmed again.
   */
  async function confirmDepth(d: number, n: number, what: string): Promise<boolean> {
    if (d <= range.recommended) return true;
    const plan = aggPlan(n, agg.budgetGb, cores, agg.merge, agg.parallel);
    return ask({
      title: `Experimental depth ${d}`,
      confirm: "Yes, continue",
      body: (
        <>
          <p>
            <b>Experimental depth: needs high CPU power and a lot of memory. Are you sure?</b>
          </p>
          <p>
            Depth {d} registers {(2 ** d).toLocaleString("en")} voters (the recommended maximum is depth {range.recommended},{" "}
            {(2 ** range.recommended).toLocaleString("en")} voters). Building the voter list and the paths takes longer, and the page holds more data.
          </p>
          <p className="muted">
            {what}: {n.toLocaleString("en")} ballot(s) · {planText(plan)} · {fmtEstimate(runSeconds(n, Math.min(workers, cores), agg.budgetGb, agg.parallel))} · peak ≈{plan.ramGb.toFixed(1)} GB server memory.
          </p>
        </>
      ),
    });
  }

  /** Start an action on a session unless anything is running already. */
  const act = (S: Session, label: string, stage: Stage, fn: () => Promise<unknown>) => (busy ? undefined : action(S, label, stage, fn));

  const run = {
    create: async () => {
      if (busy || !(await confirmDepth(depth, turnout, "This run"))) return;
      return act(R, "creating the election", "setup", async () => {
        reportId.current = newId();
        await createElection(R, depth, turnout);
      });
    },
    prove: () => act(R, "proving ballots", "ballots", () => proveAll(R, nWorkers, pattern)),
    aggregate: () =>
      act(R, "building the aggregate proof", "aggregation", async () => {
        await aggregate(R, { aggregateAttacks: false });
        setStep(3);
        remember();
      }),
    restart: () =>
      act(R, "restarting the aggregation job", "aggregation", async () => {
        const old = R.state.agg?.jobId;
        await aggregate(R, { aggregateAttacks: false, resumeOf: old });
        setStep(3);
        remember();
      }),
    resume: () =>
      act(R, "watching the aggregation job", "aggregation", async () => {
        if (R.state.agg) R.state.agg.retries = 0;
        await followAggregate(R);
        setStep(3);
        remember();
      }),
    receipts: () => act(R, "checking receipts", "receipts", () => checkReceipts(R)),
    all: async () => {
      if (busy || !(await confirmDepth(depth, turnout, "This run"))) return;
      return act(R, "running all steps", "setup", async () => {
        reportId.current = newId();
        setStep(0);
        await createElection(R, depth, turnout);
        setStep(1);
        await proveAll(R, Math.min(workers, cores, turnout), pattern);
        if (!Object.values(R.state.ballots.rows).every((r) => r.result === "Ok(())")) throw new Error("not every ballot was accepted; stopping before aggregation");
        setStep(2);
        await aggregate(R, { aggregateAttacks: false });
        setStep(3);
        log(R, "setup", "all steps complete ✓");
        remember();
      });
    },
  };

  const historyCard = (
    <HistoryCard
      history={history}
      imported={imported}
      selected={selected}
      setSelected={setSelected}
      onImport={(r) => setImported((xs) => [r, ...xs.filter((x) => x.id !== r.id)])}
      onRemove={(id) => {
        setImported((xs) => xs.filter((x) => x.id !== id));
        setHistory((h) => {
          const next = h.filter((x) => x.id !== id);
          saveHistory(next);
          return next;
        });
        setSelected((s) => s.filter((x) => x !== id));
      }}
      onClear={() => {
        setHistory([]);
        saveHistory([]);
      }}
      onLoadJob={(id) => {
        setMode("run");
        setStep(2);
        act(R, "loading a server job", "aggregation", () => loadJob(R, id));
      }}
      busy={busy}
    />
  );
  const compare = selected.map((id) => [...imported, ...history].find((r) => r.id === id)).filter((r): r is Report => !!r);

  return (
    <div className="app">
      <header className="top">
        <div className="top-row">
          <div>
            <h1>voter_stark test bench</h1>
            <div className="muted small">Private, post-quantum voter-eligibility proofs: ballots proven in your browser, combined into one proof on the server.</div>
          </div>
          <span className="spacer" />
          <button className="btn" onClick={() => setGlossary(true)}>Glossary</button>
          <ThemeSwitch />
        </div>
        <nav className="modes" aria-label="Sections">
          {MODES.map((m) => (
            <button key={m.id} className={`mode ${mode === m.id ? "active" : ""}`} aria-current={mode === m.id ? "page" : undefined} title={m.hint} onClick={() => setMode(m.id)}>
              {m.label}
            </button>
          ))}
          <span className="spacer" />
          {busy && jobs.length === 0 && (
            <span className="busy" role="status">
              <Spinner /> Running: {busyLabel}
              <button className="btn small" onClick={() => [R, T, B].forEach((S) => S.state.busy && cancel(S))}>Cancel</button>
            </span>
          )}
        </nav>
        {jobs.map((j) => (
          <ServerJobBar
            key={j.jobId}
            job={j}
            label={busyLabel}
            keepAlive={j.keepAlive ?? keepAlive}
            onStop={async () => {
              // The waiting page action ends by itself once its poll sees the job cancelled.
              const m = await stopJob(j.jobId);
              log(R, "server", `job ${j.jobId.slice(0, 8)} (pid ${j.pid ?? "–"}): ${m}`, "warn");
              return m;
            }}
            onExtend={(min) => updateServerJob(j.jobId, { extendMinutes: min }).then(() => log(R, "server", `job ${j.jobId.slice(0, 8)}: time limit extended by ${min} min`)).catch((x) => log(R, "server", errText(x), "error"))}
            onNoLimit={() => updateServerJob(j.jobId, { noLimit: true }).then(() => log(R, "server", `job ${j.jobId.slice(0, 8)}: time limit removed`, "warn")).catch((x) => log(R, "server", errText(x), "error"))}
            onKeepAlive={(on) => {
              setKeepAlive(on);
              updateServerJob(j.jobId, { keepAlive: on }).catch((x) => log(R, "server", errText(x), "error"));
            }}
            onCpuChange={async (change) => {
              try {
                const note = await updateServerJob(j.jobId, change);
                const what = Object.entries(change).map(([k, v]) => `${k} ${v}`).join(", ");
                log(R, "server", `job ${j.jobId.slice(0, 8)}: ${what}${note ? ` (${note})` : ""}`, note ? "warn" : "info");
                return note;
              } catch (x) {
                log(R, "server", errText(x), "error");
                throw x;
              }
            }}
          />
        ))}
        <ServerLine info={server} error={serverErr} />
      </header>

      <main className="content">
        {mode === "run" && (
          <RunWizard
            st={st}
            step={step}
            setStep={setStep}
            busy={busy}
            depth={depth}
            setDepth={setDepth}
            turnout={turnout}
            setTurnout={setTurnout}
            agg={agg}
            setAgg={setAggLive}
            cores={cores}
            serverFreeGb={server ? server.freeMemBytes / 1024 ** 3 : undefined}
            thermal={server ? { sensor: server.thermalSensor ?? null, tempC: server.cpuTempC ?? null, windows: server.os.startsWith("Windows") } : undefined}
            range={range}
            workers={nWorkers}
            setWorkers={setWorkers}
            maxWorkers={maxWorkers}
            pattern={pattern}
            setPattern={setPattern}
            verdict={verdictLines}
            onCreate={run.create}
            onRunAll={run.all}
            onProve={run.prove}
            onAggregate={run.aggregate}
            onResume={run.resume}
            onRestart={run.restart}
            onReceipts={run.receipts}
            onReports={() => setMode("reports")}
          />
        )}
        {mode === "security" && (
          <SecurityTests
            suite={suiteOut}
            busy={busy}
            runElection={e ? { depth: e.depth, voters: e.voters, turnout: e.participants.length } : undefined}
            workers={Math.min(cores, 8)}
            onRun={(o) => {
              const S = o.fresh ? T : R;
              act(S, "security tests", "attacks", async () => {
                await runSuite(S, suiteOut, notify, { ...o, workers: Math.min(cores, 8) });
                remember();
              });
            }}
          />
        )}
        {mode === "bench" && (
          <Benchmarks
            bench={B.state.benchmark}
            sweep={B.state.sweep}
            busy={busy}
            cores={cores}
            range={range}
            onWorkers={async (w, d) => {
              if (busy || !(await confirmDepth(d, Math.min(2 ** d, BENCH_BALLOTS), "Proving benchmark (no aggregation)"))) return;
              act(B, "worker benchmark", "ballots", () => benchmark(B, w, d));
            }}
            onDepths={async (w, ds) => {
              const top = Math.max(...ds);
              if (busy || !(await confirmDepth(top, Math.min(2 ** top, BENCH_BALLOTS), "Proving benchmark at several depths (no aggregation)"))) return;
              act(B, "depth comparison", "ballots", () => benchmarkDepths(B, w, ds));
            }}
            onSweep={(depths, w) =>
              act(B, "group-size sweep", "aggregation", async () => {
                B.state.sweep = [];
                await depthSweep(B, depths, w, (row) => {
                  B.state.sweep.push(row);
                  notify();
                });
                remember();
              })
            }
          />
        )}
        {mode === "reports" && (
          <ReportsTab
            verdict={verdictLines}
            report={report}
            compare={compare}
            deviceNotes={deviceNotes}
            setDeviceNotes={setDeviceNotes}
            includePrivate={includePrivate}
            setIncludePrivate={setIncludePrivate}
            onSave={remember}
            history={historyCard}
          />
        )}
      </main>

      <ConsolePanel
        lines={lines}
        job={jobs.find((j) => j.status === "running") ?? jobs[0]}
        onClear={() => {
          for (const S of [R, T, B]) S.state.log = [];
          notify();
        }}
      />
      {glossary && <GlossaryPanel onClose={() => setGlossary(false)} />}
      {confirmEl}
    </div>
  );
}
