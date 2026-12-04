// Everything OS-specific about the CPU during a server aggregation (jobs.ts, /api/thermal):
// reading the CPU temperatures, pausing and resuming the aggregator, its priority, and finding an
// aggregator a hard-killed server left behind. The rest of the server is OS-agnostic.
//
// | what              | Linux                                   | Windows                                       |
// |-------------------|-----------------------------------------|-----------------------------------------------|
// | CPU temperatures  | hwmon coretemp (package + cores),       | LibreHardwareMonitor / OpenHardwareMonitor    |
// |                   | k10temp, thermal zone x86_pkg_temp      | WMI (package + cores), else ACPI thermal zone |
// | pause / resume    | SIGSTOP / SIGCONT                       | NtSuspendProcess / NtResumeProcess            |
// | priority          | os.setPriority (nice 10 / 0)            | the same call (BELOW_NORMAL / NORMAL)         |
// | stale aggregator  | /proc/<pid>/stat start time + exe link  | tasklist image name                           |
//
// A temperature reading never throws: it returns `{ ok: false, reason, detail }` (no sensor, no
// permission, timeout after 3 s, helper failed). A failed reading must never stop an aggregation.
//
// On Windows one PowerShell helper (shared by the whole server) answers `temps` / `suspend <pid>` /
// `resume <pid>` lines on stdin, one reply line each (starting a PowerShell per reading would cost
// ~0.3 s of CPU each time). Request/reply on purpose: Windows PowerShell 5.1's
// [Console]::In.ReadLineAsync() blocks, so the helper cannot print readings on its own timer.
// Test hook on every OS: AGGREGATOR_FAKE_CPU_TEMP_FILE=<file> reads °C from that file (sensor
// "fake"; the cores are derived from it). A missing file reads as "no sensor".

import { spawn, execFile, type ChildProcessWithoutNullStreams } from "node:child_process";
import { readdir, readFile, readlink } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

/** One reading: package temperature, per-core temperatures if the sensor has them, the chip's critical temperature. */
export type Temps = { pkg: number; sensor: string; cores: { label: string; c: number }[]; critC: number | null };
export type TempReason = "no-sensor" | "permission" | "timeout" | "helper-failed" | "error";
export type TempReading = { ok: true; temps: Temps } | { ok: false; reason: TempReason; detail: string };

const WIN = process.platform === "win32";
const FAKE = process.env.AGGREGATOR_FAKE_CPU_TEMP_FILE;
const READ_TIMEOUT_MS = 3000;

const fail = (reason: TempReason, detail: string): TempReading => ({ ok: false, reason, detail });
const round1 = (c: number) => Math.round(c * 10) / 10;

/** Map a file-system error to a reason. */
function fsReason(e: unknown, what: string): TempReading {
  const code = (e as NodeJS.ErrnoException)?.code;
  if (code === "ENOENT") return fail("no-sensor", `${what} does not exist`);
  if (code === "EACCES" || code === "EPERM") return fail("permission", `permission denied reading ${what}`);
  return fail("error", `${what}: ${String(e)}`);
}

async function readFake(file: string): Promise<TempReading> {
  let text: string;
  try {
    text = await readFile(file, "utf8");
  } catch (e) {
    return fsReason(e, file);
  }
  const v = Number(text.trim());
  if (!Number.isFinite(v)) return fail("error", `${file} does not hold a number`);
  // Cores a little below the package, as real sensors read.
  return { ok: true, temps: { pkg: v, sensor: "fake", cores: [0, 1, 2, 3].map((i) => ({ label: `Core ${i}`, c: round1(v - [1, 2, 3, 1.5][i]) })), critC: 100 } };
}

async function readNum(f: string): Promise<number | null> {
  const v = Number((await readFile(f, "utf8")).trim());
  return Number.isFinite(v) ? v : null;
}

/** Linux: hwmon coretemp / k10temp (package + cores), else a CPU thermal zone (package only). */
async function readLinux(): Promise<TempReading> {
  let firstError: TempReading | null = null;
  const note = (e: unknown, what: string) => (firstError ??= fsReason(e, what));
  const mons = await readdir("/sys/class/hwmon").catch((e) => (note(e, "/sys/class/hwmon"), [] as string[]));
  for (const h of mons) {
    const dir = `/sys/class/hwmon/${h}`;
    const name = (await readFile(`${dir}/name`, "utf8").catch(() => "")).trim();
    if (name !== "coretemp" && name !== "k10temp") continue;
    try {
      const files = await readdir(dir);
      let pkg: number | null = null;
      let critC: number | null = null;
      const cores: { label: string; c: number }[] = [];
      for (const l of files.filter((f) => /^temp\d+_label$/.test(f)).sort((a, b) => parseInt(a.slice(4)) - parseInt(b.slice(4)))) {
        const label = (await readFile(`${dir}/${l}`, "utf8")).trim();
        const v = await readNum(`${dir}/${l.replace("_label", "_input")}`);
        if (v === null || v <= 0) continue;
        if (label.startsWith("Package id") || label === "Tctl" || label === "Tdie") {
          if (pkg === null) {
            pkg = v / 1000;
            const crit = await readNum(`${dir}/${l.replace("_label", "_crit")}`).catch(() => null);
            critC = crit ? crit / 1000 : null;
          }
        } else if (label.startsWith("Core") || label.startsWith("Tccd")) {
          cores.push({ label, c: round1(v / 1000) });
        }
      }
      if (pkg !== null) return { ok: true, temps: { pkg: round1(pkg), sensor: name, cores, critC } };
    } catch (e) {
      note(e, dir);
    }
  }
  // No hwmon CPU sensor: a thermal zone (package temperature only).
  const zones = await readdir("/sys/class/thermal").catch((e) => (note(e, "/sys/class/thermal"), [] as string[]));
  const types = await Promise.all(
    zones.filter((z) => z.startsWith("thermal_zone")).map(async (z) => ({ z, type: (await readFile(`/sys/class/thermal/${z}/type`, "utf8").catch(() => "")).trim() })),
  );
  for (const pick of [(t: string) => t === "x86_pkg_temp", (t: string) => /cpu/i.test(t)]) {
    for (const { z, type } of types) {
      if (!pick(type)) continue;
      try {
        const v = await readNum(`/sys/class/thermal/${z}/temp`);
        if (v !== null && v > 0) return { ok: true, temps: { pkg: round1(v / 1000), sensor: type, cores: [], critC: null } };
      } catch (e) {
        note(e, `/sys/class/thermal/${z}/temp`);
      }
    }
  }
  return firstError ?? fail("no-sensor", "no CPU temperature sensor found (hwmon coretemp/k10temp, thermal zone x86_pkg_temp)");
}

/** Never let a reading take longer than READ_TIMEOUT_MS (a stuck sysfs/FIFO/WMI read). */
function withTimeout(p: Promise<TempReading>): Promise<TempReading> {
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve(fail("timeout", `no answer from the sensor within ${READ_TIMEOUT_MS / 1000} s`)), READ_TIMEOUT_MS);
    p.then(
      (r) => (clearTimeout(t), resolve(r)),
      (e) => (clearTimeout(t), resolve(fail("error", String(e)))),
    );
  });
}

// ------------------------------------------------------------------------------------ Windows

/** PowerShell helper, one reply line per stdin line: `temps` → `temps <json>` | `temps none <detail>`; `suspend|resume <pid>` → `done <ntstatus>`. */
const WIN_HELPER = String.raw`
$ErrorActionPreference = 'SilentlyContinue'
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class VoterStarkNt {
  [DllImport("ntdll.dll")] static extern int NtSuspendProcess(IntPtr h);
  [DllImport("ntdll.dll")] static extern int NtResumeProcess(IntPtr h);
  [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(int access, bool inherit, int pid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  public static int Run(int pid, bool suspend) {
    IntPtr h = OpenProcess(0x0800, false, pid);  // PROCESS_SUSPEND_RESUME
    if (h == IntPtr.Zero) return -1;
    int r = suspend ? NtSuspendProcess(h) : NtResumeProcess(h);
    CloseHandle(h);
    return r;
  }
}
"@
function Read-Temps {
  foreach ($ns in 'root/LibreHardwareMonitor', 'root/OpenHardwareMonitor') {
    $all = @(Get-CimInstance -Namespace $ns -ClassName Sensor | Where-Object { $_.SensorType -eq 'Temperature' })
    if ($all.Count -eq 0) { continue }
    $pkg = $all | Where-Object { $_.Name -like 'CPU Package*' -or $_.Name -like '*Tctl*' -or $_.Name -like '*Tdie*' } | Select-Object -First 1
    if (-not $pkg) { continue }
    $cores = @($all | Where-Object { $_.Name -match '^CPU Core #\d+$' } | Sort-Object { [int]($_.Name -replace '\D', '') } |
      ForEach-Object { @{ label = $_.Name; c = [math]::Round([double]$_.Value, 1) } })
    $o = @{ pkg = [math]::Round([double]$pkg.Value, 1); sensor = $ns.Split('/')[1]; cores = $cores; critC = $null }
    return "temps " + (ConvertTo-Json $o -Compress -Depth 4)
  }
  $z = Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature | Select-Object -First 1
  if ($z) {
    $o = @{ pkg = [math]::Round($z.CurrentTemperature / 10 - 273.15, 1); sensor = 'acpi-thermal-zone'; cores = @(); critC = $null }
    return "temps " + (ConvertTo-Json $o -Compress -Depth 4)
  }
  return 'temps none LibreHardwareMonitor (or OpenHardwareMonitor) is not running and no ACPI thermal zone is readable'
}
function Say($line) { [Console]::Out.WriteLine($line); [Console]::Out.Flush() }
if ($args.Count -gt 0 -and $args[0] -eq 'once') { Say (Read-Temps); exit }
while ($null -ne ($line = [Console]::In.ReadLine())) {
  $p = $line.Trim().Split(' ')
  if ($p[0] -eq 'temps') { Say (Read-Temps) }
  elseif ($p.Count -eq 2 -and ($p[0] -eq 'suspend' -or $p[0] -eq 'resume')) {
    Say "done $([VoterStarkNt]::Run([int]$p[1], $p[0] -eq 'suspend'))"
  }
  else { Say 'error' }
}
`;

function powershell(once: boolean): ChildProcessWithoutNullStreams {
  const script = once ? `& { ${WIN_HELPER} } once` : WIN_HELPER;
  const encoded = Buffer.from(script, "utf16le").toString("base64");
  return spawn("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded], { windowsHide: true });
}

function parseTemps(line: string | null): TempReading {
  if (line === null) return fail("helper-failed", "the PowerShell helper did not answer");
  const none = /^temps none (.*)$/.exec(line);
  if (none) return fail("no-sensor", none[1]);
  const m = /^temps (\{.*\})$/.exec(line);
  if (!m) return fail("helper-failed", `unexpected answer from the helper: ${line.slice(0, 120)}`);
  try {
    const o = JSON.parse(m[1]) as { pkg: number; sensor: string; cores?: { label: string; c: number }[] | { label: string; c: number }; critC?: number | null };
    // ConvertTo-Json writes a one-element array as an object.
    const cores = Array.isArray(o.cores) ? o.cores : o.cores ? [o.cores] : [];
    if (!Number.isFinite(o.pkg)) return fail("error", "the sensor reported no package temperature");
    return { ok: true, temps: { pkg: o.pkg, sensor: o.sensor, cores, critC: o.critC ?? null } };
  } catch (e) {
    return fail("helper-failed", `could not parse the helper's answer: ${e}`);
  }
}

/** The shared PowerShell helper (Windows). Restarted on demand, at most MAX_RESTARTS times in a row without a good answer. */
class WindowsHelper {
  private ps: ChildProcessWithoutNullStreams | null = null;
  private waiting: ((line: string | null) => void)[] = [];
  private partial = "";
  private restarts = 0;
  private static MAX_RESTARTS = 3;

  private helper(): ChildProcessWithoutNullStreams | null {
    if (this.ps && this.ps.exitCode === null) return this.ps;
    if (this.restarts >= WindowsHelper.MAX_RESTARTS) return null;
    this.restarts++;
    try {
      const ps = powershell(false);
      ps.stdout.on("data", (d) => {
        this.partial += d;
        const lines = this.partial.split(/\r?\n/);
        this.partial = lines.pop() ?? "";
        for (const line of lines) if (line.trim()) this.waiting.shift()?.(line.trim());
      });
      ps.on("error", () => {});
      ps.stdin.on("error", () => {});
      ps.on("close", () => {
        for (const w of this.waiting.splice(0)) w(null);
        if (this.ps === ps) this.ps = null;
      });
      this.ps = ps;
      return ps;
    } catch {
      return null;
    }
  }
  /** One command, one reply line (null: no helper, it died, or no reply within READ_TIMEOUT_MS + 2 s). */
  ask(cmd: string): Promise<string | null> {
    const ps = this.helper();
    if (!ps) return Promise.resolve(null);
    return new Promise((resolve) => {
      const reply = (line: string | null) => {
        clearTimeout(timer);
        if (line !== null) this.restarts = 0;
        resolve(line);
      };
      // A reply that never comes would shift every later one: restart the helper instead.
      const timer = setTimeout(() => {
        const i = this.waiting.indexOf(reply);
        if (i >= 0) this.waiting.splice(i, 1);
        this.kill();
        resolve(null);
      }, READ_TIMEOUT_MS + 2000);
      this.waiting.push(reply);
      ps.stdin.write(`${cmd}\n`);
    });
  }
  kill() {
    const ps = this.ps;
    this.ps = null;
    for (const w of this.waiting.splice(0)) w(null);
    ps?.stdin.end();
    ps?.kill();
  }
}

const g = globalThis as typeof globalThis & { __cpuHelper?: WindowsHelper; __tempCache?: { at: number; reading: Promise<TempReading> }; __tempInFlight?: boolean };
const winHelper = () => (g.__cpuHelper ??= new WindowsHelper());

/**
 * The current CPU temperatures. Never throws and never takes longer than ~3 s. Readings are
 * shared for a moment (the job's guard and the live chart poll at the same time).
 */
export function readTemps(): Promise<TempReading> {
  const now = Date.now();
  const fresh = WIN ? 1800 : 800;
  if (g.__tempCache && now - g.__tempCache.at < fresh) return g.__tempCache.reading;
  // A read that never returns (a stuck driver) must not pile up: no new read until it settles.
  if (g.__tempInFlight) return Promise.resolve(fail("timeout", "the previous sensor reading has not returned yet"));
  g.__tempInFlight = true;
  const raw = FAKE ? readFake(FAKE) : process.platform === "linux" ? readLinux() : WIN ? winHelper().ask("temps").then(parseTemps) : Promise.resolve(fail("no-sensor", `no temperature support on ${process.platform}`));
  raw.catch(() => {}).finally(() => (g.__tempInFlight = false));
  const reading = withTimeout(raw);
  g.__tempCache = { at: now, reading };
  return reading;
}

/** Plain-language reason, for the page. */
export function reasonText(r: Extract<TempReading, { ok: false }>): string {
  const what = { "no-sensor": "no CPU temperature sensor", permission: "no permission to read the sensor", timeout: "the sensor did not answer", "helper-failed": "the Windows sensor helper failed", error: "the sensor could not be read" }[r.reason];
  return `${what} (${r.detail})`;
}

// ------------------------------------------------------------------------------------ pause / resume

function signal(pid: number, sig: NodeJS.Signals): boolean {
  try {
    process.kill(pid, sig);
    return true;
  } catch {
    return false;
  }
}

/** Pause the aggregator (Unix SIGSTOP, Windows NtSuspendProcess). */
export async function suspend(pid: number): Promise<boolean> {
  if (!WIN) return signal(pid, "SIGSTOP");
  return /^done 0$/.test((await winHelper().ask(`suspend ${pid}`)) ?? "");
}

/** Resume the aggregator (Unix SIGCONT, Windows NtResumeProcess). */
export async function resume(pid: number): Promise<boolean> {
  if (!WIN) return signal(pid, "SIGCONT");
  return /^done 0$/.test((await winHelper().ask(`resume ${pid}`)) ?? "");
}

/**
 * Resume a process synchronously, for exit hooks (which must not await). Unix only: on Windows
 * TerminateProcess ends a suspended process anyway, so a kill needs no resume first.
 */
export function resumeSync(pid: number) {
  if (!WIN) signal(pid, "SIGCONT");
}

/** Set a process's priority: low = "below normal" (nice 10), else normal. Returns an error message, or null. */
export function setLowPriority(pid: number, low: boolean): string | null {
  try {
    os.setPriority(pid, low ? os.constants.priority.PRIORITY_BELOW_NORMAL : os.constants.priority.PRIORITY_NORMAL);
    return null;
  } catch (e) {
    // Node wraps it as ERR_SYSTEM_ERROR with the errno in `info.code` / the message.
    const denied = /EACCES|EPERM|permission denied/i.test(`${(e as { info?: { code?: string } })?.info?.code ?? ""} ${String(e)}`);
    if (!low && denied) return "the operating system does not let a normal user raise a process's priority again (needs admin rights)";
    return String(e);
  }
}

// ------------------------------------------------------------------------------------ stale aggregator

/** What jobs.ts writes to `proofs/work/active-aggregator.json` while an aggregator runs. */
export type ActiveRecord = {
  pid: number; startTicks: string | null; bin: string;
  /** The server that started it (older records lack it). */
  server?: { pid: number; startTicks: string | null };
};

/** Linux: field 22 of /proc/<pid>/stat (start time in clock ticks); tells a reused pid apart. */
export async function startTicks(pid: number): Promise<string | null> {
  if (process.platform !== "linux") return null;
  try {
    const stat = await readFile(`/proc/${pid}/stat`, "utf8");
    // The command name (field 2) is in parentheses and may contain spaces.
    return stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19] ?? null;
  } catch {
    return null;
  }
}

/** Is the recorded process still our aggregator (same pid, same start, same binary)? */
async function isOurs(rec: ActiveRecord): Promise<boolean> {
  if (!Number.isInteger(rec.pid) || rec.pid <= 1) return false;
  if (process.platform === "linux") {
    if (rec.startTicks === null || (await startTicks(rec.pid)) !== rec.startTicks) return false;
    const exe = await readlink(`/proc/${rec.pid}/exe`).catch(() => "");
    return path.resolve(exe.replace(/ \(deleted\)$/, "")) === path.resolve(rec.bin);
  }
  if (WIN) {
    const out = await new Promise<string>((resolve) =>
      execFile("tasklist", ["/FI", `PID eq ${rec.pid}`, "/FO", "CSV", "/NH"], { windowsHide: true }, (_e, stdout) => resolve(stdout ?? "")),
    );
    const image = /^"([^"]+)"/.exec(out.trim())?.[1] ?? "";
    return image.toLowerCase() === path.basename(rec.bin).toLowerCase();
  }
  return false; // other OSes: never kill a process we cannot identify
}

const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

/**
 * Is the server that started the recorded aggregator still running (another server sharing this
 * `proofs/` folder, e.g. a second dev server)? Then it is not a leftover and must be left alone.
 */
export async function ownerAlive(rec: ActiveRecord): Promise<boolean> {
  const s = rec.server;
  if (!s || !Number.isInteger(s.pid) || s.pid === process.pid || !alive(s.pid)) return false;
  // Linux: also the same start time (the pid may have been reused by another program).
  if (process.platform === "linux" && s.startTicks !== null) return (await startTicks(s.pid)) === s.startTicks;
  return true;
}

/**
 * Stop an aggregator a hard-killed server left behind (it may be paused, so its own parent
 * watchdog is frozen too). Unix: SIGCONT lets the watchdog see the parent is gone and exit within
 * ~0.5 s; SIGKILL after 3 s otherwise. Windows: terminate. Returns what it did, or null.
 */
export async function stopStale(rec: ActiveRecord): Promise<string | null> {
  if (!alive(rec.pid) || !(await isOurs(rec))) return null;
  if (WIN) {
    signal(rec.pid, "SIGKILL");
    return `terminated a leftover aggregator (pid ${rec.pid}) from an earlier server`;
  }
  signal(rec.pid, "SIGCONT");
  for (let i = 0; i < 30 && alive(rec.pid); i++) await new Promise((r) => setTimeout(r, 100));
  if (!alive(rec.pid)) return `a leftover aggregator (pid ${rec.pid}) from an earlier server exited after SIGCONT`;
  signal(rec.pid, "SIGKILL");
  return `killed a leftover aggregator (pid ${rec.pid}) from an earlier server`;
}
