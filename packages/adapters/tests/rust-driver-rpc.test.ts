import { spawn } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { SecretRedactionFilter } from "@blackveil/core";
import { afterEach, describe, expect, it } from "vitest";
import {
  DRIVER_PROTOCOL_VERSION,
  DriverProtocolMismatchError,
  type DriverRpcLogEntry,
  type DriverStderrRecord,
  RustDriverRpcClient,
  resolveDriverBinary,
} from "../src/index.js";

const tempDirs: string[] = [];
const activeClients: RustDriverRpcClient[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function waitForCondition(
  predicate: () => boolean,
  timeoutMs: number,
  label: string,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  if (!predicate()) {
    throw new Error(`Timed out after ${timeoutMs}ms waiting for condition: ${label}`);
  }
}

afterEach(async () => {
  while (activeClients.length > 0) {
    const client = activeClients.pop();
    if (client) {
      await client.shutdown(1_500).catch(() => {});
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  }
});

describe("resolveDriverBinary", () => {
  it("prioritizes BLACKVEIL_DRIVER_PATH and fails closed when missing or non-PE", async () => {
    const dir = await makeTempDir("bv-drv-res-");
    const missing = path.join(dir, "missing.exe");

    expect(() =>
      resolveDriverBinary({
        env: { BLACKVEIL_DRIVER_PATH: missing },
        platform: "win32",
      }),
    ).toThrow(/not found/i);

    const fakeTextExe = path.join(dir, "fake.exe");
    await fs.writeFile(fakeTextExe, "not a pe binary", "utf8");
    expect(() =>
      resolveDriverBinary({
        env: { BLACKVEIL_DRIVER_PATH: fakeTextExe },
        platform: "win32",
      }),
    ).toThrow(/valid Windows PE/i);

    const real = resolveDriverBinary();
    const viaOverride = resolveDriverBinary({
      env: { BLACKVEIL_DRIVER_PATH: real.path },
    });
    expect(viaOverride.source).toBe("env_override");
    expect(viaOverride.profile).toBe("override");
    expect(viaOverride.path).toBe(real.path);
  });

  it("picks newest mtime across debug and release in monorepo dev lookup and honors BLACKVEIL_DRIVER_PROFILE", async () => {
    const root = await makeTempDir("bv-mono-");
    await fs.mkdir(path.join(root, "drivers", "target", "debug"), { recursive: true });
    await fs.mkdir(path.join(root, "drivers", "target", "release"), { recursive: true });
    await fs.writeFile(path.join(root, "drivers", "Cargo.toml"), "[workspace]\n", "utf8");

    const debugBin = path.join(root, "drivers", "target", "debug", "blackveil-driver.exe");
    const releaseBin = path.join(root, "drivers", "target", "release", "blackveil-driver.exe");
    await fs.writeFile(debugBin, Buffer.from("MZdebug"));
    await fs.writeFile(releaseBin, Buffer.from("MZrelease"));

    const older = new Date(Date.now() - 60_000);
    const newer = new Date(Date.now());
    await fs.utimes(debugBin, older, older);
    await fs.utimes(releaseBin, newer, newer);

    const autoResolved = resolveDriverBinary({ cwd: root, env: {}, platform: "win32" });
    expect(autoResolved.source).toBe("monorepo_dev");
    expect(autoResolved.profile).toBe("release");
    expect(autoResolved.path).toBe(releaseBin);

    const forcedDebug = resolveDriverBinary({
      cwd: root,
      env: { BLACKVEIL_DRIVER_PROFILE: "debug" },
      platform: "win32",
    });
    expect(forcedDebug.profile).toBe("debug");
    expect(forcedDebug.path).toBe(debugBin);
  });

  it("falls back to packaged @blackveil/driver-<platform>-<arch> outside monorepo", async () => {
    const outsideDir = await makeTempDir("bv-pkg-");
    const fakePackaged = path.join(outsideDir, "blackveil-driver.exe");
    await fs.writeFile(fakePackaged, Buffer.from("MZpkg"));

    const resolved = resolveDriverBinary({
      cwd: outsideDir,
      env: {},
      platform: "win32",
      arch: "x64",
      resolveModuleFn: (specifier) => {
        expect(specifier).toBe("@blackveil/driver-win32-x64/bin/blackveil-driver.exe");
        return fakePackaged;
      },
    });
    expect(resolved.source).toBe("packaged");
    expect(resolved.profile).toBe("packaged");
    expect(resolved.path).toBe(fakePackaged);
  });
});

describe("RustDriverRpcClient (live compiled blackveil-driver.exe)", () => {
  it("completes driver.capabilities (protocol_version=1) and driver.ping with low latency", async () => {
    const client = new RustDriverRpcClient({ pingIntervalMs: 0 });
    activeClients.push(client);

    const caps = await client.start();
    expect(caps.protocol_version).toBe(DRIVER_PROTOCOL_VERSION);
    expect(caps.driver_version.length).toBeGreaterThan(0);
    expect(caps.pid).toBeGreaterThan(0);

    const t0 = performance.now();
    const pong = await client.ping(Date.now());
    const rttMs = performance.now() - t0;

    expect(pong.active_jobs).toBe(0);
    expect(pong.active_handoff).toBe(false);
    expect(rttMs).toBeLessThan(100);
  });

  it("fails closed with PROTOCOL_MISMATCH on driver_version drift and terminates child", async () => {
    const client = new RustDriverRpcClient({
      expectedDriverVersion: "99.99.99-mismatch",
      pingIntervalMs: 0,
      autoRestart: false,
    });
    activeClients.push(client);

    await expect(client.start()).rejects.toBeInstanceOf(DriverProtocolMismatchError);
    expect(client.currentStatus).toBe("safe_mode");
    expect(client.pid).toBeNull();
  });

  it("spawns contained process tree, streams output, kills job tree with 0 orphans, and suppresses secret logs", async () => {
    const redactor = new SecretRedactionFilter();
    const vaultSecret = "bv_unit_test_secret_token_998877";
    redactor.registerSecret(vaultSecret, "test.secret");

    const rpcLogs: DriverRpcLogEntry[] = [];
    const client = new RustDriverRpcClient({
      redactor,
      pingIntervalMs: 0,
      onRpcLog: (entry) => rpcLogs.push(entry),
    });
    activeClients.push(client);

    await client.start();

    const outputs: string[] = [];
    client.on("proc_output", (evt) => {
      if (evt.encoding === "utf8") outputs.push(evt.chunk);
    });

    const spawned = await client.proc.spawn({
      span_id: "spn_01JZXTEST000000000000000001",
      cmd: process.execPath,
      args: [
        "-e",
        "console.log('ready:' + (process.env.TEST_SECRET_ENV ?? '')); setInterval(() => {}, 1000);",
      ],
      cwd: process.cwd(),
      env_allowlist: ["SYSTEMROOT", "WINDIR"],
      env_overrides: { TEST_SECRET_ENV: vaultSecret },
      pty: false,
    });

    expect(spawned.pid).toBeGreaterThan(0);
    expect(isPidAlive(spawned.pid)).toBe(true);

    // Wait event-driven/bounded for stdout chunk (avoids flaky fixed sleep under CPU load)
    await waitForCondition(() => outputs.join("").includes("ready:"), 5_000, "proc_output ready:");
    expect(outputs.join("")).toContain("ready:");

    // Verify proc.spawn env_overrides was suppressed in RPC logs
    const spawnReqLog = rpcLogs.find((l) => l.method === "proc.spawn" && l.phase === "request");
    expect(spawnReqLog).toBeDefined();
    expect(JSON.stringify(spawnReqLog)).not.toContain(vaultSecret);

    const killRes = await client.proc.killAll({ reason: "unit_test_cleanup" });
    expect(killRes.terminated_jobs).toBe(1);
    await waitForCondition(() => !isPidAlive(spawned.pid), 2_000, "spawned pid terminated");
    expect(isPidAlive(spawned.pid)).toBe(false);

    // Also test secret RPC log suppression with a unique temporary key
    const uniqueKey = `__bv_rpc_test_${process.pid}_${Date.now()}`;
    try {
      await client.secret.set({ key: uniqueKey, value: vaultSecret });
      const got = await client.secret.get({ key: uniqueKey });
      expect(got.found).toBe(true);
      expect(got.value).toBe(vaultSecret);
    } finally {
      await client.secret.delete({ key: uniqueKey });
    }

    const secretLogs = rpcLogs.filter(
      (l) => l.method === "secret.set" || l.method === "secret.get",
    );
    expect(secretLogs.length).toBeGreaterThanOrEqual(4);
    for (const log of secretLogs) {
      expect(JSON.stringify(log)).not.toContain(vaultSecret);
    }
  });

  it("redacts and clamps 16 KB stderr JSONL lines synchronously", async () => {
    const redactor = new SecretRedactionFilter();
    const secretVal = "bv_stderr_secret_value_1234567890";
    redactor.registerSecret(secretVal, "stderr.secret");

    const logs: DriverStderrRecord[] = [];
    const client = new RustDriverRpcClient({
      redactor,
      pingIntervalMs: 0,
      onDriverLog: (rec) => logs.push(rec),
    });

    const huge = "x".repeat(20_000) + secretVal;
    const internal = client as unknown as { processStderrLine(line: string): void };
    internal.processStderrLine(
      JSON.stringify({
        level: "INFO",
        fields: { message: `hello ${secretVal}`, tail: huge },
      }),
    );

    expect(logs.length).toBe(1);
    expect(logs[0]?.truncated).toBe(true);
    expect(Buffer.byteLength(logs[0]?.raw ?? "", "utf8")).toBeLessThanOrEqual(16 * 1024);
    expect(logs[0]?.raw).not.toContain(secretVal);
  });

  it("enters safe_mode after 3 restarts in 60s and recovers via manual restart()", async () => {
    // Use a lightweight mock driver script spawned via node to simulate 4 rapid crashes cleanly.
    const dir = await makeTempDir("bv-crash-sim-");
    const shimPath = path.join(dir, "mock-driver.mjs");
    const cmdShimPath = path.join(dir, "mock-driver.cmd");
    const crashFlag = path.join(dir, "should-crash.txt");
    await fs.writeFile(crashFlag, "1", "utf8");

    await fs.writeFile(
      shimPath,
      [
        'import fs from "node:fs";',
        'import readline from "node:readline";',
        `const flag = ${JSON.stringify(crashFlag)};`,
        "const rl = readline.createInterface({ input: process.stdin });",
        'rl.on("line", (line) => {',
        "  const req = JSON.parse(line);",
        '  if (req.method === "driver.capabilities") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { protocol_version: 1, driver_version: "0.0.1", pid: process.pid, os: "windows", arch: "x86_64", traits: [], hotkey: { registered: false, chord: "Ctrl+Alt+Esc" }, ocr_languages: [] } }) + "\\n");',
        "    if (fs.existsSync(flag)) { setTimeout(() => process.exit(1), 20); }",
        '  } else if (req.method === "driver.ping") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { ts_ms: req.params.ts_ms, uptime_ms: 1, active_jobs: 0, active_handoff: false } }) + "\\n");',
        '  } else if (req.method === "driver.shutdown") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { terminated_jobs: 0 } }) + "\\n");',
        "    process.exit(0);",
        "  }",
        "});",
      ].join("\n"),
      "utf8",
    );

    await fs.writeFile(cmdShimPath, `@echo off\r\n"${process.execPath}" "${shimPath}"\r\n`, "utf8");
    expect(fsSync.existsSync(cmdShimPath)).toBe(true);

    const client = new RustDriverRpcClient({
      driverPath: cmdShimPath,
      spawnFn: ((cmd: string, args: string[], opts: Record<string, unknown>) =>
        spawn(cmd, args, { ...opts, shell: true })) as unknown as typeof spawn,
      pingIntervalMs: 0,
      restartWindowMs: 60_000,
      maxRestartsInWindow: 3,
      baseBackoffMs: 30,
      autoRestart: true,
    });
    activeClients.push(client);

    const safeModeReached = new Promise<void>((resolve) => {
      client.on("safe_mode", () => resolve());
    });

    await client.start();
    await safeModeReached;
    expect(client.currentStatus).toBe("safe_mode");

    // Disable crash flag and verify manual restart recovers
    await fs.unlink(crashFlag);
    const caps = await client.restart();
    expect(caps.protocol_version).toBe(1);
    expect(client.currentStatus).toBe("ready");
  });
});
