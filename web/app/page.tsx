"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { AggregationTab } from "./components/AggregationTab";
import { BallotsTab } from "./components/BallotsTab";
import { ConsolePanel } from "./components/ConsolePanel";
import { HistoryCard } from "./components/HistoryCard";
import { ReportsTab } from "./components/ReportsTab";
import { ServerLine } from "./components/ServerCard";
import { SetupTab } from "./components/SetupTab";
import { Spinner } from "./components/ui";
import type { BallotAttack, BatchAttack, ReceiptAttack } from "./lib/attacks";
import { shortHex } from "./lib/format";
import { buildReport, HISTORY_MAX, loadHistory, saveHistory, type Report } from "./lib/report";
import {
  action, aggregate, ballotAttack, batchAttack, benchmark, cancel, checkReceipts, createElection, followAggregate, loadJob, log, newSession,
  proveAll, receiptAttack, type Session,
} from "./lib/stages";
import { emptyState, type ServerInfo, type Stage } from "./lib/types";
import { call, errText, fetchJson, spawn, terminate } from "./lib/workers";

// Ballots are proven and verified in browser Web Workers (public/worker.js, wasm). Recursive
// aggregation runs natively on the server as a background job; this page only queues and polls it.

const PREFS_KEY = "voter-stark-prefs-v2";
type TabId = "setup" | "ballots" | "aggregation" | "reports";
type Prefs = { depth: number; workers: number; pattern: string; deviceNotes: string; includePrivate: boolean; tab: TabId };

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
  // Settings (persisted per browser).
  const [range, setRange] = useState({ min: 1, max: 5 });
  const [depth, setDepth] = useState(3);
  const [workers, setWorkers] = useState(4);
  const [cores, setCores] = useState(8);
  const [pattern, setPattern] = useState("roundrobin");
  const [deviceNotes, setDeviceNotes] = useState("");
  const [includePrivate, setIncludePrivate] = useState(true);
  const [tab, setTab] = useState<TabId>("setup");
  const [prefsLoaded, setPrefsLoaded] = useState(false);

  const [server, setServer] = useState<ServerInfo | null>(null);
  const [serverErr, setServerErr] = useState("");

  // Live session state lives in a ref; `notify` re-renders at most once per animation frame.
  const [, setTick] = useState(0);
  const raf = useRef(0);
  const notify = useCallback(() => {
    if (raf.current) return;
    raf.current = requestAnimationFrame(() => {
      raf.current = 0;
      setTick((t) => t + 1);
    });
  }, []);
  const sRef = useRef<Session | null>(null);
  if (!sRef.current) sRef.current = newSession(emptyState(), notify);
  const S = sRef.current;
  const st = S.state;
  const reportId = useRef(newId());

  // History & comparison.
  const [history, setHistory] = useState<Report[]>([]);
  const [imported, setImported] = useState<Report[]>([]);
  const [selected, setSelected] = useState<string[]>([]);

  useEffect(() => {
    const p = readPrefs();
    const hc = navigator.hardwareConcurrency || 4;
    setCores(hc);
    if (typeof p.depth === "number") setDepth(p.depth);
    setWorkers(typeof p.workers === "number" ? p.workers : Math.min(hc, 8));
    if (typeof p.pattern === "string") setPattern(p.pattern);
    if (typeof p.deviceNotes === "string") setDeviceNotes(p.deviceNotes);
    if (typeof p.includePrivate === "boolean") setIncludePrivate(p.includePrivate);
    if (p.tab === "reports") setTab("reports");
    setHistory(loadHistory());
    setPrefsLoaded(true);

    fetchJson("/api/info")
      .then(({ body }) => (body.ok ? setServer(body) : setServerErr(body.error ?? "unknown error")))
      .catch((e) => setServerErr(errText(e)));
    // Depth bounds come from Rust (via wasm), so the GUI cannot drift from what the circuits support.
    const w = spawn();
    call(w, { cmd: "ping" })
      .then((r) => {
        setRange({ min: r.minDepth, max: r.maxDepth });
        if (typeof p.depth !== "number") setDepth(r.defaultDepth);
      })
      .catch((e) => log(S, "setup", `could not load wasm: ${errText(e)} (run npm run wasm?)`, "error"))
      .finally(() => terminate(w));
  }, [S]);

  useEffect(() => {
    if (!prefsLoaded) return;
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify({ depth, workers, pattern, deviceNotes, includePrivate, tab } satisfies Prefs));
    } catch {
      // Private mode or blocked storage: settings just aren't remembered.
    }
  }, [prefsLoaded, depth, workers, pattern, deviceNotes, includePrivate, tab]);

  // Warn before leaving while something runs (a server job keeps running and can be loaded by id).
  useEffect(() => {
    if (!st.busy) return;
    const h = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", h);
    return () => window.removeEventListener("beforeunload", h);
  }, [st.busy]);

  const e = st.election;
  const voters = e?.voters ?? 2 ** depth;
  const maxWorkers = Math.max(1, Math.min(cores, voters));
  const nWorkers = Math.min(workers, maxWorkers);
  const accepted = Object.values(st.ballots.rows).filter((r) => r.result === "Ok(())").length;
  const allAccepted = !!e && accepted === e.voters;
  const busy = st.busy !== null;
  const aggOk = st.agg?.result?.verify === "Ok(())";
  const receiptsOk = st.receipts?.length ? st.receipts.every((r) => r.ok) : null;

  // Built on every render of the Reports tab (cheap; renders are throttled to one per frame).
  const report = tab === "reports" && (e || st.agg) ? buildReport(st, { id: reportId.current, server, deviceNotes, includePrivate: true }) : null;

  function remember() {
    const r = buildReport(S.state, { id: reportId.current, server, deviceNotes, includePrivate: true });
    setHistory((h) => {
      const next = [r, ...h.filter((x) => x.id !== r.id)].slice(0, HISTORY_MAX);
      saveHistory(next);
      return next;
    });
  }

  const act = (label: string, stage: Stage, fn: () => Promise<unknown>) => action(S, label, stage, fn);

  const doCreate = () =>
    act("create election", "setup", async () => {
      reportId.current = newId();
      await createElection(S, depth);
    });
  const doProve = () => act("prove ballots", "ballots", () => proveAll(S, nWorkers, pattern));
  const doAggregate = (forged: boolean) =>
    act("aggregation", "aggregation", async () => {
      await aggregate(S, { aggregateAttacks: forged });
      remember();
    });

  const runAll = () =>
    act("run all", "setup", async () => {
      reportId.current = newId();
      setTab("setup");
      await createElection(S, depth);
      setTab("ballots");
      await proveAll(S, nWorkers, pattern);
      if (!Object.values(S.state.ballots.rows).every((r) => r.result === "Ok(())")) throw new Error("not every ballot was accepted; stopping before aggregation");
      setTab("aggregation");
      await aggregate(S, { aggregateAttacks: false });
      log(S, "setup", "run all complete ✓");
      remember();
    });

  const tabs: { id: TabId; label: string; status: string; disabled?: string }[] = [
    { id: "setup", label: "1 Setup", status: e ? `✓ depth ${e.depth}` : "" },
    { id: "ballots", label: "2 Ballots", status: e ? `${accepted}/${e.voters}` : "", disabled: e ? undefined : "create an election first" },
    {
      id: "aggregation",
      label: "3 Aggregation",
      status: st.agg ? (st.agg.result ? (aggOk ? `✓${receiptsOk ? " · receipts ✓" : ""}` : "✗") : st.agg.status === "error" ? "✗" : "…") : "",
      disabled: e || st.agg ? undefined : "create an election first",
    },
    { id: "reports", label: "4 Reports", status: st.attacks.length ? `${st.attacks.filter((a) => a.rejected).length}/${st.attacks.length} attacks rejected` : "" },
  ];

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
        setTab("aggregation");
        act("load job", "aggregation", () => loadJob(S, id));
      }}
      busy={busy}
    />
  );
  const compare = selected.map((id) => [...imported, ...history].find((r) => r.id === id)).filter((r): r is Report => !!r);

  return (
    <div className="app">
      <header className="top">
        <div className="top-row">
          <h1>voter_stark</h1>
          <span className="muted">Plonky3 ballots in the browser (wasm) · recursive aggregation on the server</span>
        </div>
        <ServerLine info={server} error={serverErr} />
        <div className="status-line">
          {e ? (
            <>
              election {e.electionId} · depth {e.depth} · {e.voters} voters · root <span className="mono">{shortHex(e.root)}</span> · ballots {accepted}/{e.voters} accepted
              {st.agg && <> · aggregate {st.agg.result ? (aggOk ? <span className="ok-text">verified ✓</span> : <span className="bad-text">{st.agg.result.verify}</span>) : st.agg.status}</>}
              {receiptsOk != null && <> · receipts {receiptsOk ? <span className="ok-text">✓</span> : <span className="bad-text">✗</span>}</>}
            </>
          ) : (
            <span className="muted">no election yet</span>
          )}
        </div>
      </header>

      <nav className="tabbar" role="tablist">
        {tabs.map((t) => (
          <button
            key={t.id}
            role="tab"
            aria-selected={tab === t.id}
            className={`tab ${tab === t.id ? "active" : ""}`}
            disabled={!!t.disabled}
            title={t.disabled}
            onClick={() => setTab(t.id)}
          >
            {t.label}
            {t.status && <span className="tab-status">{t.status}</span>}
          </button>
        ))}
        <span className="spacer" />
        {busy ? (
          <span className="busy">
            <Spinner /> {st.busy}
            <button className="btn small" onClick={() => cancel(S)}>Cancel</button>
          </span>
        ) : (
          <button className="btn primary" onClick={runAll} title={`Create a depth-${depth} election, prove all ballots on ${nWorkers} workers, aggregate, check receipts`}>
            Run all (depth {depth})
          </button>
        )}
      </nav>

      <main className="tab-body">
        <div hidden={tab !== "setup"}>
          <SetupTab st={st} depth={depth} setDepth={setDepth} range={range} onCreate={doCreate} busy={busy} />
        </div>
        <div hidden={tab !== "ballots"}>
          <BallotsTab
            st={st}
            workers={nWorkers}
            setWorkers={setWorkers}
            maxWorkers={maxWorkers}
            pattern={pattern}
            setPattern={setPattern}
            onProve={doProve}
            onBenchmark={() => act("benchmark", "ballots", () => benchmark(S, nWorkers))}
            onAttack={(kind: BallotAttack, v: number) => act("ballot attack", "attacks", () => ballotAttack(S, kind, v))}
            busy={busy}
          />
        </div>
        <div hidden={tab !== "aggregation"}>
          <AggregationTab
            st={st}
            allAccepted={allAccepted}
            onAggregate={doAggregate}
            onResume={() =>
              act("resume job", "aggregation", async () => {
                if (S.state.agg) S.state.agg.retries = 0;
                await followAggregate(S);
                remember();
              })
            }
            onBatchAttack={(kind: BatchAttack, k: number, skip: boolean) => act("batch attack", "attacks", () => batchAttack(S, kind, k, skip))}
            onReceipts={() => act("check receipts", "receipts", () => checkReceipts(S))}
            onReceiptAttack={(kind: ReceiptAttack, v: number) => act("receipt attack", "attacks", () => receiptAttack(S, kind, v))}
            busy={busy}
          />
        </div>
        <div hidden={tab !== "reports"}>
          <ReportsTab
            st={st}
            report={report}
            compare={compare}
            deviceNotes={deviceNotes}
            setDeviceNotes={setDeviceNotes}
            includePrivate={includePrivate}
            setIncludePrivate={setIncludePrivate}
            onSave={remember}
            history={historyCard}
          />
        </div>
      </main>

      <ConsolePanel
        lines={st.log}
        onClear={() => {
          S.state.log = [];
          notify();
        }}
      />
    </div>
  );
}
