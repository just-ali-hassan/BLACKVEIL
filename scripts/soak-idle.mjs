import { execFile, spawn } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { probeLiveDaemon } from "../packages/daemon/dist/index.js";

const execFileAsync = promisify(execFile);

function parseCliArgs(argv) {
  let durationSec = 600;
  let intervalMs = 5_000;
  let maxRamMb = 180;
  let maxCpuPct = 1.0;
  let json = false;

  for (const arg of argv) {
    if (arg.startsWith("--duration-sec=")) {
      durationSec = Number.parseFloat(arg.slice("--duration-sec=".length));
    } else if (arg.startsWith("--interval-ms=")) {
      intervalMs = Number.parseInt(arg.slice("--interval-ms=".length), 10);
    } else if (arg.startsWith("--max-ram-mb=")) {
      maxRamMb = Number.parseFloat(arg.slice("--max-ram-mb=".length));
    } else if (arg.startsWith("--max-cpu-pct=")) {
      maxCpuPct = Number.parseFloat(arg.slice("--max-cpu-pct=".length));
    } else if (arg === "--json") {
      json = true;
    }
  }

  return {
    durationSec: Number.isFinite(durationSec) && durationSec > 0 ? durationSec : 600,
    intervalMs: Number.isFinite(intervalMs) && intervalMs >= 500 ? intervalMs : 5_000,
    maxRamMb: Number.isFinite(maxRamMb) && maxRamMb > 0 ? maxRamMb : 180,
    maxCpuPct: Number.isFinite(maxCpuPct) && maxCpuPct > 0 ? maxCpuPct : 1.0,
    json,
  };
}

async function allocateFreeLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("Failed to allocate port")));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
  });
}

function isPidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function findChildDriverPid(daemonPid) {
  if (process.platform !== "win32") return null;
  const { stdout } = await execFileAsync(
    "powershell.exe",
    [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      `@(Get-CimInstance Win32_Process -Filter "ParentProcessId = ${daemonPid} AND Name = 'blackveil-driver.exe'" | Select-Object -ExpandProperty ProcessId) -join ','`,
    ],
    { windowsHide: true, encoding: "utf8" },
  );
  const first = stdout
    .trim()
    .split(",")
    .map((s) => Number.parseInt(s.trim(), 10))
    .find((n) => Number.isInteger(n) && n > 0);
  return first ?? null;
}

async function sampleProcessMetricsWindows(pids) {
  const validPids = pids.filter((p) => Number.isInteger(p) && p > 0);
  if (validPids.length === 0) {
    return { totalWorkingSetBytes: 0, totalCpuMs: 0 };
  }
  const idList = validPids.join(",");
  const psCmd =
    `$procs = Get-Process -Id ${idList} -ErrorAction SilentlyContinue; ` +
    `$ws = ($procs | Measure-Object -Property WorkingSet64 -Sum).Sum; ` +
    `$cpu = ($procs | ForEach-Object { $_.TotalProcessorTime.TotalMilliseconds } | Measure-Object -Sum).Sum; ` +
    `@{ ws = [double]($ws -as [double]); cpu = [double]($cpu -as [double]) } | ConvertTo-Json -Compress`;

  const { stdout } = await execFileAsync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", psCmd],
    { windowsHide: true, encoding: "utf8" },
  );
  const parsed = JSON.parse(stdout.trim() || '{"ws":0,"cpu":0}');
  return {
    totalWorkingSetBytes: Number(parsed.ws ?? 0),
    totalCpuMs: Number(parsed.cpu ?? 0),
  };
}

/**
 * Boots an isolated built `blackveild` + `blackveil-driver.exe` and samples steady-state
 * idle RAM/CPU and health endpoints across `durationSec` before shutting down cleanly.
 */
export async function runIdleSoak(options = {}) {
  const durationSec = options.durationSec ?? 600;
  const intervalMs = options.intervalMs ?? 5_000;
  const maxRamMb = options.maxRamMb ?? 180;
  const maxCpuPct = options.maxCpuPct ?? 1.0;

  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const daemonDist = path.join(repoRoot, "packages", "daemon", "dist", "index.js");
  if (!fsSync.existsSync(daemonDist)) {
    throw new Error(`Built daemon entrypoint not found at ${daemonDist}. Run 'pnpm build' first.`);
  }

  const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), "bv-soak-idle-"));
  const homeDir = path.join(tmpRoot, "blackveil-home");
  const port = await allocateFreeLoopbackPort();
  const childEnv = {
    ...process.env,
    BLACKVEIL_HOME: homeDir,
    BLACKVEIL_PORT: String(port),
  };
  delete childEnv.BLACKVEIL_SAFE_MODE;

  const daemonProc = spawn(process.execPath, [daemonDist], {
    env: childEnv,
    stdio: "ignore",
    windowsHide: true,
  });
  const daemonPid = daemonProc.pid ?? 0;
  if (daemonPid <= 0) {
    await fs.rm(tmpRoot, { recursive: true, force: true }).catch(() => {});
    throw new Error("Failed to spawn blackveild for idle soak");
  }

  let driverPid = null;
  let healthChecksOk = true;
  const ramSamplesMb = [];
  let startCpuMs = 0;
  let endCpuMs = 0;
  let startWallMs = 0;
  let endWallMs = 0;

  try {
    const daemonJsonPath = path.join(homeDir, "daemon.json");
    const authTokenPath = path.join(homeDir, "auth.token");

    const bootDeadline = Date.now() + 15_000;
    let booted = false;
    while (Date.now() < bootDeadline) {
      const probe = await probeLiveDaemon(daemonJsonPath, 500).catch(() => ({ live: false }));
      if (probe.live) {
        booted = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    if (!booted) {
      throw new Error("Timed out waiting for blackveild boot during idle soak");
    }

    const authToken = (await fs.readFile(authTokenPath, "utf8")).trim();
    const initHealthRes = await fetch(`http://127.0.0.1:${port}/api/v1/health`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    const initHealth = await initHealthRes.json();
    if (initHealth.data?.driver_status !== "ready") {
      throw new Error(`Expected driver_status=ready, got ${initHealth.data?.driver_status}`);
    }

    driverPid = await findChildDriverPid(daemonPid);
    const trackedPids = driverPid ? [daemonPid, driverPid] : [daemonPid];

    // Allow initial 1.5s JIT/driver warmup before measuring steady-state idle baseline
    await new Promise((r) => setTimeout(r, 1_500));

    const firstSample = await sampleProcessMetricsWindows(trackedPids);
    startWallMs = Date.now();
    startCpuMs = firstSample.totalCpuMs;
    ramSamplesMb.push(firstSample.totalWorkingSetBytes / (1024 * 1024));

    const soakEnd = startWallMs + durationSec * 1_000;
    while (Date.now() < soakEnd) {
      const remaining = soakEnd - Date.now();
      await new Promise((r) => setTimeout(r, Math.min(intervalMs, Math.max(100, remaining))));

      const [hz, apiHealth] = await Promise.all([
        fetch(`http://127.0.0.1:${port}/healthz`),
        fetch(`http://127.0.0.1:${port}/api/v1/health`, {
          headers: { Authorization: `Bearer ${authToken}` },
        }),
      ]);
      if (hz.status !== 200 || apiHealth.status !== 200) {
        healthChecksOk = false;
      } else {
        const hzJson = await hz.json();
        const hJson = await apiHealth.json();
        if (!hzJson.ok || hzJson.status !== "up" || hJson.data?.driver_status !== "ready") {
          healthChecksOk = false;
        }
      }

      const metrics = await sampleProcessMetricsWindows(trackedPids);
      endWallMs = Date.now();
      endCpuMs = metrics.totalCpuMs;
      ramSamplesMb.push(metrics.totalWorkingSetBytes / (1024 * 1024));
    }

    // Graceful shutdown via /api/v1/shutdown
    await fetch(`http://127.0.0.1:${port}/api/v1/shutdown`, {
      method: "POST",
      headers: { Authorization: `Bearer ${authToken}`, "Content-Type": "application/json" },
      body: "{}",
    }).catch(() => {});

    const exitDeadline = Date.now() + 5_000;
    while (Date.now() < exitDeadline) {
      if (!isPidAlive(daemonPid) && (!driverPid || !isPidAlive(driverPid))) {
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }

    const zeroOrphans = !isPidAlive(daemonPid) && (!driverPid || !isPidAlive(driverPid));
    const wallDeltaMs = Math.max(1, endWallMs - startWallMs);
    const cpuDeltaMs = Math.max(0, endCpuMs - startCpuMs);
    const cpuCores = Math.max(1, os.cpus().length);
    const avgIdleCpuPct = Number(((cpuDeltaMs / (wallDeltaMs * cpuCores)) * 100).toFixed(3));

    const meanRam = Number(
      (ramSamplesMb.reduce((acc, n) => acc + n, 0) / Math.max(1, ramSamplesMb.length)).toFixed(2),
    );
    const maxRam = Number(Math.max(...ramSamplesMb).toFixed(2));
    const latestRam = Number((ramSamplesMb[ramSamplesMb.length - 1] ?? 0).toFixed(2));

    const ok = healthChecksOk && zeroOrphans && maxRam <= maxRamMb && avgIdleCpuPct <= maxCpuPct;

    return {
      ok,
      durationSec,
      samplesCount: ramSamplesMb.length,
      maxRamMbLimit: maxRamMb,
      maxCpuPctLimit: maxCpuPct,
      steadyStateRamMb: {
        mean: meanRam,
        max: maxRam,
        latest: latestRam,
      },
      avgIdleCpuPct,
      healthChecksOk,
      zeroOrphans,
    };
  } finally {
    if (isPidAlive(daemonPid)) {
      try {
        process.kill(daemonPid, "SIGKILL");
      } catch {
        // ignore
      }
    }
    if (driverPid && isPidAlive(driverPid)) {
      try {
        process.kill(driverPid, "SIGKILL");
      } catch {
        // ignore
      }
    }
    for (let i = 0; i < 6; i++) {
      try {
        await fs.rm(tmpRoot, { recursive: true, force: true });
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
  }
}

function isExecutedDirectly() {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    return (
      fsSync.realpathSync.native(fileURLToPath(import.meta.url)) ===
      fsSync.realpathSync.native(path.resolve(argv1))
    );
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  const opts = parseCliArgs(process.argv.slice(2));
  runIdleSoak(opts)
    .then((result) => {
      if (opts.json) {
        process.stdout.write(`${JSON.stringify(result)}\n`);
      } else {
        process.stdout.write(
          `BLACKVEIL Idle Soak (${result.durationSec}s, ${result.samplesCount} samples)\n` +
            `  Combined RAM (blackveild + driver): mean=${result.steadyStateRamMb.mean} MB, max=${result.steadyStateRamMb.max} MB (limit <= ${result.maxRamMbLimit} MB)\n` +
            `  Avg Idle CPU: ${result.avgIdleCpuPct}% (limit <= ${result.maxCpuPctLimit}%)\n` +
            `  Health checks: ${result.healthChecksOk ? "PASS" : "FAIL"}, Zero orphans: ${result.zeroOrphans ? "PASS" : "FAIL"}\n`,
        );
      }
      if (!result.ok) {
        process.exit(1);
      }
    })
    .catch((err) => {
      process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    });
}
