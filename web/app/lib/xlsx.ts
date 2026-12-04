// Minimal, dependency-free .xlsx writer: SpreadsheetML parts in an uncompressed ("stored") zip.
// Supports several sheets of strings and numbers, a bold header row, column widths and frozen
// header panes; that is all a test report needs.

import type { Bin } from "./distribution";
import { aggMetricsOf, aggSummary, buildText, compareRows, cpuProtectionText, phaseMetrics, provingSummary, type Report } from "./report";

export type Cell = string | number | boolean | null | undefined;
export type Sheet = { name: string; rows: Cell[][]; widths?: number[]; header?: boolean };

// ---------------------------------------------------------------------------------------------
// Zip (stored, no compression).

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function zip(files: { name: string; data: Uint8Array }[]): Uint8Array {
  const enc = new TextEncoder();
  const chunks: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;
  // Fixed DOS timestamp (1980-01-01 00:00) keeps output deterministic.
  const dosTime = 0;
  const dosDate = (0 << 9) | (1 << 5) | 1;
  for (const f of files) {
    const name = enc.encode(f.name);
    const crc = crc32(f.data);
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true);
    local.setUint16(4, 20, true); // version needed
    local.setUint16(6, 0x0800, true); // UTF-8 names
    local.setUint16(8, 0, true); // stored
    local.setUint16(10, dosTime, true);
    local.setUint16(12, dosDate, true);
    local.setUint32(14, crc, true);
    local.setUint32(18, f.data.length, true);
    local.setUint32(22, f.data.length, true);
    local.setUint16(26, name.length, true);
    local.setUint16(28, 0, true);
    chunks.push(new Uint8Array(local.buffer), name, f.data);

    const cd = new DataView(new ArrayBuffer(46));
    cd.setUint32(0, 0x02014b50, true);
    cd.setUint16(4, 20, true); // version made by
    cd.setUint16(6, 20, true);
    cd.setUint16(8, 0x0800, true);
    cd.setUint16(10, 0, true);
    cd.setUint16(12, dosTime, true);
    cd.setUint16(14, dosDate, true);
    cd.setUint32(16, crc, true);
    cd.setUint32(20, f.data.length, true);
    cd.setUint32(24, f.data.length, true);
    cd.setUint16(28, name.length, true);
    cd.setUint16(30, 0, true); // extra
    cd.setUint16(32, 0, true); // comment
    cd.setUint16(34, 0, true); // disk
    cd.setUint16(36, 0, true); // internal attrs
    cd.setUint32(38, 0, true); // external attrs
    cd.setUint32(42, offset, true);
    central.push(new Uint8Array(cd.buffer), name);
    offset += 30 + name.length + f.data.length;
  }
  const cdSize = central.reduce((n, c) => n + c.length, 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true);
  end.setUint16(8, files.length, true);
  end.setUint16(10, files.length, true);
  end.setUint32(12, cdSize, true);
  end.setUint32(16, offset, true);
  const all = [...chunks, ...central, new Uint8Array(end.buffer)];
  const out = new Uint8Array(all.reduce((n, c) => n + c.length, 0));
  let p = 0;
  for (const c of all) {
    out.set(c, p);
    p += c.length;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// SpreadsheetML.

// XML 1.0 forbids most control characters; drop them, then escape markup.
const xml = (s: string) =>
  s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f￾￿]/g, "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);

function colName(i: number): string {
  let s = "";
  for (i++; i > 0; i = Math.floor((i - 1) / 26)) s = String.fromCharCode(65 + ((i - 1) % 26)) + s;
  return s;
}

function sheetXml(sheet: Sheet): string {
  const rows = sheet.rows
    .map((row, r) => {
      const cells = row
        .map((v, c) => {
          if (v === null || v === undefined || v === "") return "";
          const ref = `${colName(c)}${r + 1}`;
          const style = sheet.header !== false && r === 0 ? ' s="1"' : "";
          if (typeof v === "number" && Number.isFinite(v)) return `<c r="${ref}"${style}><v>${Math.round(v * 1000) / 1000}</v></c>`;
          if (typeof v === "boolean") return `<c r="${ref}"${style} t="b"><v>${v ? 1 : 0}</v></c>`;
          // Excel caps a cell at 32767 characters.
          return `<c r="${ref}"${style} t="inlineStr"><is><t xml:space="preserve">${xml(String(v).slice(0, 32000))}</t></is></c>`;
        })
        .join("");
      return `<row r="${r + 1}">${cells}</row>`;
    })
    .join("");
  const cols = sheet.widths?.length
    ? `<cols>${sheet.widths.map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`).join("")}</cols>`
    : "";
  const freeze =
    sheet.header !== false && sheet.rows.length > 1
      ? `<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>`
      : "";
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">${freeze}${cols}<sheetData>${rows}</sheetData></worksheet>`;
}

export function buildXlsx(sheets: Sheet[]): Uint8Array {
  const enc = new TextEncoder();
  const used = new Set<string>();
  const names = sheets.map((s) => {
    // Sheet names: max 31 chars, none of []:*?/\ and unique.
    let base = s.name.replace(/[[\]:*?/\\]/g, " ").slice(0, 31) || "Sheet";
    let n = base;
    for (let i = 2; used.has(n.toLowerCase()); i++) n = `${base.slice(0, 28)} ${i}`;
    used.add(n.toLowerCase());
    return n;
  });
  const files = [
    {
      name: "[Content_Types].xml",
      text: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>${sheets
        .map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`)
        .join("")}</Types>`,
    },
    {
      name: "_rels/.rels",
      text: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
    },
    {
      name: "xl/workbook.xml",
      text: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>${names
        .map((n, i) => `<sheet name="${xml(n)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`)
        .join("")}</sheets></workbook>`,
    },
    {
      name: "xl/_rels/workbook.xml.rels",
      text: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${sheets
        .map((_, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`)
        .join("")}<Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`,
    },
    {
      name: "xl/styles.xml",
      text: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFE5E7EB"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`,
    },
    ...sheets.map((s, i) => ({ name: `xl/worksheets/sheet${i + 1}.xml`, text: sheetXml(s) })),
  ];
  return zip(files.map((f) => ({ name: f.name, data: enc.encode(f.text) })));
}

// ---------------------------------------------------------------------------------------------
// Report → workbook.

export function reportXlsx(r: Report, compare: Report[] = []): Uint8Array {
  const a = r.aggregation;
  const ballotsPhase = r.phases.find((p) => p.name === "Ballots" || p.name === "Parallel") ?? r.phases[r.phases.length - 1];
  const summary: Cell[][] = [
    ["Field", "Value"],
    ["Outcome", r.outcome],
    ["Aggregator build", r.aggregatorBuild ? buildText(r.aggregatorBuild) : undefined],
    ["Created", r.createdAt],
    ["Run kind", r.kind],
    ["Tree depth", r.settings.depth],
    ["Voters", r.settings.voters],
    ["Ballots cast", r.settings.turnout ?? r.settings.voters],
    ["Browser workers", r.settings.workers],
    ["Ballot proving", ballotsPhase ? provingSummary(phaseMetrics(ballotsPhase), ballotsPhase) : undefined],
    ["Aggregation", a ? aggSummary(a, aggMetricsOf(a)) : undefined],
    ["Attacks rejected", r.attacks?.length ? `${r.attacks.filter((x) => x.rejected).length}/${r.attacks.length}` : undefined],
    ["Aggregate verify", a?.verify],
    ["Aggregate (ms)", a?.aggregateMs],
    ["Derive verifier key (ms)", a?.deriveMs],
    ["Verify aggregate (ms)", a?.verifyMs],
    ["Server job total (ms)", a?.totalMs],
    ["CPU protection", cpuProtectionText(a) ?? ""],
    ["Stopped by thermal guard (ms)", a?.stoppedMs],
    ["Aggregate proof (bytes)", a?.proofBytes],
    ["Aggregator peak RAM (KiB)", a?.peakRssKb],
    ["Election id", a?.electionId],
    ["Eligibility root", a?.eligibilityRoot],
    ["Receipt commitment", a?.receiptRoot],
    ["Ballot count in proof", a?.ballotCount],
    ["Groups", a?.groups],
    ["Group size", a?.groupSize],
    ["Merge levels", a?.mergeLevels],
    ["Merge (ms)", a?.mergeMs],
    ["Merge tree verify", a?.mergeVerify],
    ["Tally in proof", a?.tally?.join(" / ")],
    ["Ballot-box tally", a?.ballotBoxTally?.join(" / ")],
    ["Proof file", a?.proofFile],
    ["Receipts ok", r.receipts ? `${r.receipts.passed}/${r.receipts.rows.length}` : undefined],
    ["Tamper rejected", r.receipts?.tamperRejected == null ? undefined : r.receipts.tamperRejected ? "yes" : "NO"],
    ["Device notes", r.deviceNotes],
    ["Server CPU", r.server ? `${r.server.cpuModel} (${r.server.logicalCores} cores)` : undefined],
    ["Server RAM (bytes)", r.server?.totalMemBytes],
    ["Server OS", r.server ? `${r.server.os} ${r.server.arch}` : undefined],
    ["Server Node", r.server?.node],
    ["Release", r.server?.version ?? null],
    ["Git commit", r.server?.gitCommit],
    ...r.errors.map((e, i): Cell[] => [`Error ${i + 1}`, e]),
  ];
  const phases: Cell[][] = [
    ["Phase", "Workers", "Ballots", "Wall ms", "Proofs/s", "Prove avg ms", "Prove min ms", "Prove max ms", "Verify avg ms", "Avg proof KiB", "Setup ms", "Tally",
      "Prove median ms", "Prove p90 ms", "Prove p99 ms", "Prove sd ms", "Sum of prove times ms", "Proofs in flight (avg)", "Workers busy", "Warm-up first ms", "Warm-up rest ms", "First 10 % avg ms", "Last 10 % avg ms", "Verify median ms", "Verify p99 ms"],
    ...r.phases.map((p): Cell[] => {
      const m = phaseMetrics(p);
      return [
        p.name, p.workers, p.ballots.length, p.wallMs, p.proofsPerSec, p.prove?.avg, p.prove?.min, p.prove?.max, p.verify?.avg, p.avgProofKiB, p.setupMs, p.tally.join(" / "),
        m.prove?.median, m.prove?.p90, m.prove?.p99, m.prove?.sd, m.workMs, m.inFlight, m.busy, m.warmup?.firstAvgMs, m.warmup?.restAvgMs, m.trend?.first, m.trend?.last, m.verify?.median, m.verify?.p99,
      ];
    }),
  ];
  const ballots: Cell[][] = [
    ["Phase", "Voter", "Worker", "Vote", "Prove ms", "Verify ms", "Proof KiB", "Result", "Finished at ms"],
    ...r.phases.flatMap((p) => p.ballots.map((b): Cell[] => [p.name, b.voter, b.worker, b.vote, b.proveMs, b.verifyMs, b.kib, b.result, b.doneMs])),
  ];
  const sheets: Sheet[] = [
    { name: "Summary", rows: summary, widths: [28, 80] },
    { name: "Proving", rows: phases, widths: [34, 9, 9, 10, 10, 13, 13, 13, 13, 13, 10, 14] },
    { name: "Ballots", rows: ballots, widths: [12, 8, 8, 6, 11, 11, 11, 40, 14] },
    { name: "Pipeline", rows: [["Step", "Status", "Duration ms", "Error"], ...r.steps.map((s): Cell[] => [s.step, s.status, s.durationMs, s.error])], widths: [24, 10, 13, 80] },
  ];
  if (r.setup) {
    sheets.unshift({ name: "Setup", rows: [
      ["Field", "Value"], ["Election id", r.setup.electionId], ["Tree depth", r.settings.depth], ["Voters", r.settings.voters], ["Merkle root", r.setup.root],
      ["Signature bytes", r.setup.signatureBytes], ["Registrar key fingerprint", r.setup.registrarFingerprint ?? ""], ["Setup ms", r.setup.setupMs], [], ["Voter", "Leaf H(secret)"], ...r.setup.leaves.map((l, i): Cell[] => [i, l]),
    ], widths: [16, 72] });
    sheets.unshift(sheets.splice(1, 1)[0]); // keep Summary first
  }
  if (r.benchmark?.length) {
    sheets.push({ name: "Benchmark", rows: [["Run", "Workers", "Ballots", "Wall ms", "Proofs/s", "Avg prove ms", "Avg verify ms"], ...r.benchmark.map((b): Cell[] => [b.label, b.workers, b.ballots, b.wallMs, b.proofsPerSec, b.proveAvgMs, b.verifyAvgMs])], widths: [12, 9, 9, 11, 10, 13, 13] });
  }
  if (r.verdict?.length) {
    sheets.splice(1, 0, { name: "Verdict", rows: [["", "Statement", "What it means"], ...r.verdict.map((v): Cell[] => [v.ok === null ? "not run" : v.ok ? "yes" : "NO", v.label, v.meaning])], widths: [9, 60, 100] });
  }
  if (r.suite?.tests.length) {
    sheets.push({ name: "Security tests", rows: [["Test", "Variant", "We try", "Why it matters", "Expected", "Result", "ms", "Technical detail"], ...r.suite.tests.map((t): Cell[] => [t.title, t.variant, t.what, t.why, t.expected, t.status === "pass" ? "PASS (rejected)" : t.status === "fail" ? "FAIL (accepted)" : t.status === "skipped" ? "N/A (not applicable)" : "ERROR", t.ms, t.detail])], widths: [32, 14, 50, 50, 30, 16, 9, 90] });
  }
  const temps = r.aggregation?.tempSeries;
  if (temps?.length) {
    const t0 = temps[0].at;
    sheets.push({
      name: "Temperatures",
      rows: [["Time", "Minutes since start", "Package °C", "Hottest core °C"], ...temps.map((x): Cell[] => [new Date(x.at).toISOString(), Math.round((x.at - t0) / 6000) / 10, x.pkg, x.max])],
      widths: [26, 18, 12, 16],
    });
  }
  if (r.sweep?.length) {
    sheets.push({ name: "Group-size sweep", rows: [["Depth", "Group size", "Build", "Proving ms", "Aggregate ms", "Derive ms", "Verify ms", "Job ms", "Proof bytes", "Peak RAM KiB", "Verify"], ...r.sweep.map((x): Cell[] => [x.depth, x.voters, x.simd ?? "", x.proveWallMs, x.aggregateMs, x.deriveMs, x.verifyMs, x.jobMs, x.proofBytes, x.peakRssKb, x.verify])], widths: [7, 8, 9, 12, 13, 11, 10, 11, 12, 13, 12] });
  }
  const oldAttacks = r.phases.flatMap((p) => (p.attacks ?? []).map((x): Cell[] => [p.name, x.attack, "", "", x.result]));
  if (r.attacks?.length || oldAttacks.length) {
    sheets.push({ name: "Attacks", rows: [["Stage", "Attack", "Expected", "Verdict", "Actual result"], ...(r.attacks ?? []).map((x): Cell[] => [x.stage, x.attack, x.expected, x.rejected == null ? "not finished" : x.rejected ? "rejected" : "ACCEPTED (vulnerability)", x.result]), ...oldAttacks], widths: [11, 46, 34, 22, 90] });
  }
  // Histogram bins and per-worker / per-level rows, one block per measurement.
  const dists: Cell[][] = [];
  const block = (title: string, b: Bin[]) => {
    if (!b.length) return;
    dists.push([title], ["From ms", "To ms", "Count"], ...b.map((x): Cell[] => [x.from, x.to, x.count]), []);
  };
  for (const p of r.phases) {
    const m = phaseMetrics(p);
    block(`${p.name}: prove time`, m.bins);
    if (m.perWorker.length > 1) dists.push([`${p.name}: per worker`], ["Worker", "Ballots", "Avg prove ms"], ...m.perWorker.map((w): Cell[] => [w.worker, w.ballots, w.avgMs]), []);
    if (m.trend) dists.push([`${p.name}: prove time over the run`], ["Finished at ms", "Avg prove ms"], ...m.trend.points.map((x): Cell[] => [x.at, x.avg]), []);
  }
  const am = a ? aggMetricsOf(a) : null;
  if (am) {
    block("Group prove time", am.groupBins);
    block("Merge prove time", am.mergeBins);
    if (am.levels.length) dists.push(["Merge levels"], ["Level", "Merges", "Carried up", "Prove sum ms", "Avg ms", "Max ms", "Circuit build ms", "Avg proof bytes"], ...am.levels.map((l): Cell[] => [l.level, l.merges, l.carried, l.sumMs, l.avgMs, l.maxMs, l.buildMs, Math.round(l.proofBytes)]), []);
    if (am.parts.length) dists.push(["Where the job's time went"], ["Part", "ms"], ...am.parts.map((x): Cell[] => [x.part, x.ms]), []);
  }
  if (dists.length) sheets.push({ name: "Distributions", rows: dists, widths: [28, 12, 12, 14, 12, 12, 16, 16] });
  if (a?.groupRows?.length || a?.mergeRows?.length) {
    sheets.push({
      name: "Groups and merges",
      rows: [
        ["Kind", "Level", "Index", "Ballots", "Prove ms", "Verify ms", "Circuit build ms", "Proof bytes", "Note"],
        ...(a.groupRows ?? []).map((g): Cell[] => ["group", 0, g.index, g.ballots, g.resumed ? undefined : g.proveMs, undefined, undefined, g.proofBytes, g.resumed ? "taken from checkpoint" : ""]),
        ...(a.mergeRows ?? []).map((m): Cell[] => ["merge", m.level, m.index, undefined, m.proveMs, m.verifyMs, m.buildMs, m.proofBytes, m.carried ? "carried up unmerged" : ""]),
      ],
      widths: [8, 7, 7, 9, 11, 11, 16, 12, 24],
    });
  }
  if (a?.stages.length) {
    sheets.push({ name: "Aggregation stages", rows: [["Stage", "Start s", "Duration s"], ...a.stages.map((s): Cell[] => [s.stage, s.startS, s.durationS])], widths: [44, 10, 12] });
  }
  if (r.receipts) {
    sheets.push({ name: "Receipts", rows: [["Voter", "Vote", "Check ms", "In aggregate"], ...r.receipts.rows.map((x): Cell[] => [x.voter, x.vote, x.ms, x.ok == null ? "not checked" : x.ok ? "yes" : "NO"])], widths: [8, 6, 10, 14] });
  }
  if (compare.length > 1) {
    sheets.push({ name: "Comparison", rows: [["Metric", ...compare.map((_, i) => `#${i + 1}`)], ...compareRows(compare).map((x): Cell[] => [x.metric, ...x.values])], widths: [28, ...compare.map(() => 24)] });
  }
  if (r.log?.length) sheets.push({ name: "Log", rows: [["Line"], ...r.log.map((l): Cell[] => [l])], widths: [160] });
  return buildXlsx(sheets);
}
