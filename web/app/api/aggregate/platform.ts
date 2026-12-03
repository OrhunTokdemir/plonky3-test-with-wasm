// Everything OS-specific about protecting the CPU during a server aggregation (jobs.ts):
// reading the CPU temperature, pausing and resuming the aggregator, lowering its priority, and
// finding an aggregator a hard-killed server left behind. The rest of the server is OS-agnostic.
//
// | what              | Linux                                   | Windows                                       |
// |-------------------|-----------------------------------------|-----------------------------------------------|
// | CPU temperature   | thermal zone x86_pkg_temp, hwmon        | LibreHardwareMonitor / OpenHardwareMonitor    |
// |                   | coretemp / k10temp                      | WMI, else MSAcpi_ThermalZoneTemperature       |
// | pause / resume    | SIGSTOP / SIGCONT                       | NtSuspendProcess / NtResumeProcess            |
// | low priority      | os.setPriority(pid, 10) = nice 10       | the same call = BELOW_NORMAL_PRIORITY_CLASS   |
// | stale aggregator  | /proc/<pid>/stat start time + exe link  | tasklist image name                           |
//
// On Windows one PowerShell helper per job answers `temp` / `suspend <pid>` / `resume <pid>` lines
// on stdin, one reply line each (starting a PowerShell per reading would cost ~0.3 s of CPU each
// time). Request/reply on purpose: Windows PowerShell 5.1's [Console]::In.ReadLineAsync() blocks,
// so the helper cannot print readings on its own timer while waiting for commands.
// Test hook on every OS: AGGREGATOR_FAKE_CPU_TEMP_FILE=<file> reads °C from that file
// (sensor "fake"); a missing or unreadable file means "no sensor".

import { spawn, execFile, type ChildProcessWithoutNullStreams } from "node:child_process";
import { readdir, readFile, readlink } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export type CpuTemp = { tempC: number; sensor: string };

const WIN = process.platform === "win32";
const FAKE = process.env.AGGREGATOR_FAKE_CPU_TEMP_FILE;

async function readFake(file: string): Promise<CpuTemp | null> {
  try {
    const v = Number((await readFile(file, "utf8")).trim());
    return Number.isFinite(v) ? { tempC: v, sensor: "fake" } : null;
  } catch {
    return null;
  }
}

const readNum = async (f: string) => {
  try {
    const v = Number((await readFile(f, "utf8")).trim());
    return Number.isFinite(v) ? v : null;
  } catch {
    return null;
  }
};

/** Linux: the CPU package temperature, best sensor first. */
async function readLinux(): Promise<CpuTemp | null> {
  const zones = await readdir("/sys/class/thermal").catch(() => [] as string[]);
  const zoneTypes = await Promise.all(
    zones.filter((z) => z.startsWith("thermal_zone")).map(async (z) => ({ z, type: (await readFile(`/sys/class/thermal/${z}/type`, "utf8").catch(() => "")).trim() })),
  );
  const fromZone = async (pick: (t: string) => boolean) => {
    for (const { z, type } of zoneTypes) {
      if (!pick(type)) continue;
      const v = await readNum(`/sys/class/thermal/${z}/temp`);
      if (v !== null && v > 0) return { tempC: v / 1000, sensor: type };
    }
    return null;
  };
  const pkg = await fromZone((t) => t === "x86_pkg_temp");
  if (pkg) return pkg;
  // hwmon: Intel coretemp "Package id 0", AMD k10temp "Tctl".
  const mons = await readdir("/sys/class/hwmon").catch(() => [] as string[]);
  for (const h of mons) {
    const dir = `/sys/class/hwmon/${h}`;
    const name = (await readFile(`${dir}/name`, "utf8").catch(() => "")).trim();
    if (name !== "coretemp" && name !== "k10temp") continue;
    const files = await readdir(dir).catch(() => [] as string[]);
    const labels = files.filter((f) => /^temp\d+_label$/.test(f));
    for (const l of labels) {
      const label = (await readFile(`${dir}/${l}`, "utf8").catch(() => "")).trim();
      if (label.startsWith("Package id") || label === "Tctl" || label === "Tdie") {
        const v = await readNum(`${dir}/${l.replace("_label", "_input")}`);
        if (v !== null && v > 0) return { tempC: v / 1000, sensor: `${name} ${label}` };
      }
    }
  }
  return fromZone((t) => /cpu/i.test(t));
}

// ------------------------------------------------------------------------------------ Windows

/** PowerShell helper, one reply line per stdin line: `temp` → `temp <°C> <sensor>` | `temp none`; `suspend|resume <pid>` → `done <ntstatus>`. */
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
function Read-Temp {
  foreach ($ns in 'root/LibreHardwareMonitor', 'root/OpenHardwareMonitor') {
    $s = Get-CimInstance -Namespace $ns -ClassName Sensor | Where-Object {
      $_.SensorType -eq 'Temperature' -and ($_.Name -like 'CPU Package*' -or $_.Name -like '*Tctl*' -or $_.Name -like '*Tdie*')
    } | Select-Object -First 1
    if ($s) { return "temp $([math]::Round([double]$s.Value, 1)) $($ns.Split('/')[1])" }
  }
  $z = Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature | Select-Object -First 1
  if ($z) { return "temp $([math]::Round($z.CurrentTemperature / 10 - 273.15, 1)) acpi-thermal-zone" }
  return 'temp none'
}
function Say($line) { [Console]::Out.WriteLine($line); [Console]::Out.Flush() }
if ($args.Count -gt 0 -and $args[0] -eq 'once') { Say (Read-Temp); exit }
while ($null -ne ($line = [Console]::In.ReadLine())) {
  $p = $line.Trim().Split(' ')
  if ($p[0] -eq 'temp') { Say (Read-Temp) }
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

function parseTemp(line: string): CpuTemp | null | undefined {
  const m = /^temp (none|(-?[\d.]+) (\S+))$/.exec(line.trim());
  if (!m) return undefined;
  return m[1] === "none" ? null : { tempC: Number(m[2]), sensor: m[3] };
}

// ------------------------------------------------------------------------------------ Monitor

/** Watches one running aggregator: temperature readings and pause/resume. Close it when the job ends. */
export interface CpuMonitor {
  read(): Promise<CpuTemp | null>;
  suspend(pid: number): Promise<boolean>;
  resume(pid: number): Promise<boolean>;
  close(): void;
}

class UnixMonitor implements CpuMonitor {
  read() {
    return FAKE ? readFake(FAKE) : process.platform === "linux" ? readLinux() : Promise.resolve(null);
  }
  async suspend(pid: number) {
    return signal(pid, "SIGSTOP");
  }
  async resume(pid: number) {
    return signal(pid, "SIGCONT");
  }
  close() {}
}

class WindowsMonitor implements CpuMonitor {
  private ps: ChildProcessWithoutNullStreams | null = null;
  /** Replies come back in request order, one line each. */
  private waiting: ((line: string | null) => void)[] = [];
  private partial = "";

  private helper(): ChildProcessWithoutNullStreams | null {
    if (this.ps && this.ps.exitCode === null) return this.ps;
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
  /** Send one command and wait for its reply line (null: no helper, it died, or no reply in 15 s). */
  private ask(cmd: string): Promise<string | null> {
    const ps = this.helper();
    if (!ps) return Promise.resolve(null);
    return new Promise((resolve) => {
      const reply = (line: string | null) => {
        clearTimeout(timer);
        resolve(line);
      };
      // A reply that never comes would shift every later one: restart the helper instead.
      const timer = setTimeout(() => {
        const i = this.waiting.indexOf(reply);
        if (i >= 0) this.waiting.splice(i, 1);
        this.close();
        resolve(null);
      }, 15_000);
      this.waiting.push(reply);
      ps.stdin.write(`${cmd}\n`);
    });
  }
  async read() {
    if (FAKE) return readFake(FAKE);
    const line = await this.ask("temp");
    return line ? (parseTemp(line) ?? null) : null;
  }
  async suspend(pid: number) {
    return /^done 0$/.test((await this.ask(`suspend ${pid}`)) ?? "");
  }
  async resume(pid: number) {
    return /^done 0$/.test((await this.ask(`resume ${pid}`)) ?? "");
  }
  close() {
    const ps = this.ps;
    this.ps = null;
    for (const w of this.waiting.splice(0)) w(null);
    ps?.stdin.end();
    ps?.kill();
  }
}

export function openMonitor(): CpuMonitor {
  return WIN ? new WindowsMonitor() : new UnixMonitor();
}

function signal(pid: number, sig: NodeJS.Signals): boolean {
  try {
    process.kill(pid, sig);
    return true;
  } catch {
    return false;
  }
}

/**
 * Resume a process synchronously, for exit hooks (which must not await). Unix only: on Windows
 * TerminateProcess ends a suspended process anyway, so a kill needs no resume first.
 */
export function resumeSync(pid: number) {
  if (!WIN) signal(pid, "SIGCONT");
}

let cached: { at: number; value: CpuTemp | null } | null = null;
/** One reading for /api/info and the setup screen (cached 10 s; a Windows reading starts PowerShell). */
export async function readCpuTempOnce(): Promise<CpuTemp | null> {
  if (cached && Date.now() - cached.at < 10_000) return cached.value;
  let value: CpuTemp | null = null;
  if (FAKE) value = await readFake(FAKE);
  else if (process.platform === "linux") value = await readLinux();
  else if (WIN) {
    value = await new Promise<CpuTemp | null>((resolve) => {
      let out = "";
      const ps = powershell(true);
      const timer = setTimeout(() => (ps.kill(), resolve(null)), 15_000);
      ps.stdout.on("data", (d) => (out += d));
      ps.on("error", () => (clearTimeout(timer), resolve(null)));
      ps.on("close", () => {
        clearTimeout(timer);
        resolve(parseTemp(out.split(/\r?\n/)[0] ?? "") ?? null);
      });
    });
  }
  cached = { at: Date.now(), value };
  return value;
}

/** Lower a process to "below normal" (nice 10). Returns an error message, or null. */
export function lowerPriority(pid: number): string | null {
  try {
    os.setPriority(pid, os.constants.priority.PRIORITY_BELOW_NORMAL);
    return null;
  } catch (e) {
    return String(e);
  }
}

// ------------------------------------------------------------------------------------ stale aggregator

/** What jobs.ts writes to `proofs/work/active-aggregator.json` while an aggregator runs. */
export type ActiveRecord = { pid: number; startTicks: string | null; bin: string };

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
