import { execFileSync } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { BlackveilDaemon } from "@blackveil/daemon";
import { afterEach, describe, expect, it } from "vitest";
import {
  buildAutostartTaskXml,
  type DoctorReport,
  DoctorSecurityFailureError,
  runCli,
} from "../src/index.js";

const tempHomes: string[] = [];

async function makeTempHome(): Promise<string> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "bv-cli-test-"));
  tempHomes.push(root);
  return path.join(root, "blackveil-home");
}

async function allocateFreeLoopbackPort(): Promise<number> {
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

function makeIo(env: NodeJS.ProcessEnv, stdinText?: string) {
  const stdin = new PassThrough() as PassThrough & { isTTY?: boolean };
  stdin.isTTY = false;
  if (stdinText !== undefined) {
    stdin.end(stdinText, "utf8");
  } else {
    stdin.end();
  }

  let out = "";
  let err = "";
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  stdout.on("data", (d) => {
    out += String(d);
  });
  stderr.on("data", (d) => {
    err += String(d);
  });

  return {
    io: { stdin, stdout, stderr, env },
    getStdout: () => out,
    getStderr: () => err,
  };
}

afterEach(async () => {
  while (tempHomes.length > 0) {
    const dir = tempHomes.pop();
    if (dir) {
      for (let i = 0; i < 5; i++) {
        try {
          await fs.rm(dir, { recursive: true, force: true });
          break;
        } catch {
          await new Promise((r) => setTimeout(r, 100));
        }
      }
    }
  }
});

describe("@blackveil/cli commands", () => {
  it("runs init, status (offline), up -> status (online) -> kill -> down cleanly in isolated temp BLACKVEIL_HOME", async () => {
    const home = await makeTempHome();
    const port = await allocateFreeLoopbackPort();
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      BLACKVEIL_HOME: home,
      BLACKVEIL_SAFE_MODE: "1",
    };

    // 1. init
    const initIo = makeIo(env);
    await runCli(["node", "blackveil", "init"], initIo.io);
    expect(initIo.getStdout()).toContain("BLACKVEIL initialized");
    expect(fsSync.existsSync(path.join(home, "config.yaml"))).toBe(true);
    expect(fsSync.existsSync(path.join(home, "policy.yaml"))).toBe(true);
    expect(fsSync.existsSync(path.join(home, "agents.yaml"))).toBe(true);
    expect(fsSync.existsSync(path.join(home, "brain.db"))).toBe(true);

    // 2. status offline
    const offStatusIo = makeIo(env);
    await runCli(["node", "blackveil", "status", "--json"], offStatusIo.io);
    expect(JSON.parse(offStatusIo.getStdout().trim())).toEqual({
      running: false,
      daemon_mode: "offline",
    });

    try {
      // 3. up (detached)
      const upIo = makeIo(env);
      await runCli(["node", "blackveil", "up", "--port", String(port)], upIo.io);
      expect(upIo.getStdout()).toContain(`127.0.0.1:${port}`);

      // 4. status online
      const onStatusIo = makeIo(env);
      await runCli(["node", "blackveil", "status", "--json"], onStatusIo.io);
      const parsedStatus = JSON.parse(onStatusIo.getStdout().trim()) as {
        running: boolean;
        port: number;
        status: { daemon_mode: string };
      };
      expect(parsedStatus.running).toBe(true);
      expect(parsedStatus.port).toBe(port);
      expect(parsedStatus.status.daemon_mode).toBe("safe_mode");

      // 5. kill
      const killIo = makeIo(env);
      await runCli(["node", "blackveil", "kill"], killIo.io);
      expect(killIo.getStdout()).toContain("PANIC KILL EXECUTED");

      // 6. down
      const downIo = makeIo(env);
      await runCli(["node", "blackveil", "down"], downIo.io);
      expect(downIo.getStdout()).toContain("blackveild stopped");
    } finally {
      const cleanupIo = makeIo(env);
      await runCli(["node", "blackveil", "down"], cleanupIo.io).catch(() => {});
    }
  }, 30_000);

  it("manages secrets via piped stdin (set / list / delete) without exposing values in args or HTTP", async () => {
    const key = `__bv_cli_test_${process.pid}_${Date.now()}`;
    const secretValue = "bv-cli-piped-secret-991122";
    const env: NodeJS.ProcessEnv = { ...process.env };

    try {
      const setIo = makeIo(env, `${secretValue}\n`);
      await runCli(["node", "blackveil", "secret", "set", key], setIo.io);
      expect(setIo.getStdout()).toContain(`cred://blackveil/${key}`);
      expect(setIo.getStdout()).not.toContain(secretValue);

      const listIo = makeIo(env);
      await runCli(["node", "blackveil", "secret", "list"], listIo.io);
      expect(listIo.getStdout().split(/\r?\n/)).toContain(key);
      expect(listIo.getStdout()).not.toContain(secretValue);

      const delIo = makeIo(env);
      await runCli(["node", "blackveil", "secret", "delete", key], delIo.io);
      expect(delIo.getStdout()).toContain("deleted");
    } finally {
      const cleanupIo = makeIo(env);
      await runCli(["node", "blackveil", "secret", "delete", key], cleanupIo.io).catch(() => {});
    }

    // Reject empty stdin secret
    const emptyIo = makeIo(env, "\n");
    await expect(
      runCli(["node", "blackveil", "secret", "set", `${key}_empty`], emptyIo.io),
    ).rejects.toThrow(/empty/i);
  });

  it("generates Task Scheduler XML matching all docs/SETUP.md §6 security and reliability flags", () => {
    const xml = buildAutostartTaskXml({
      taskPath: "\\BlackveilOS\\BlackveilDaemon",
      userSid: "S-1-5-21-100-200-300-1001",
      nodeExecutable: "C:\\Program Files\\nodejs\\node.exe",
      daemonEntrypoint: "C:\\blackveil\\packages\\daemon\\dist\\index.js",
    });

    expect(xml).toContain("<UserId>S-1-5-21-100-200-300-1001</UserId>");
    expect(xml).toContain("<LogonType>InteractiveToken</LogonType>");
    expect(xml).toContain("<RunLevel>LeastPrivilege</RunLevel>");
    expect(xml).toContain("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>");
    expect(xml).toContain("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>");
    expect(xml).toContain("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>");
    expect(xml).toContain("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>");
    expect(xml).toContain("<Command>C:\\Program Files\\nodejs\\node.exe</Command>");
    expect(xml).toContain("C:\\blackveil\\packages\\daemon\\dist\\index.js");
  });

  it("blackveil doctor --security --json passes on live daemon, warns cleanly offline, and fails closed on ACL/policy/secret/log tampering", async () => {
    const home = await makeTempHome();
    const env: NodeJS.ProcessEnv = { ...process.env, BLACKVEIL_HOME: home };

    // 1. Initialize & check offline (warn-only -> exits 0)
    const initIo = makeIo(env);
    await runCli(["node", "blackveil", "init"], initIo.io);

    const offlineDocIo = makeIo(env);
    await runCli(["node", "blackveil", "doctor", "--security", "--json"], offlineDocIo.io);
    const offlineReport = JSON.parse(offlineDocIo.getStdout().trim()) as DoctorReport;
    expect(offlineReport.ok).toBe(true);
    expect(offlineReport.exit_code).toBe(0);
    expect(
      offlineReport.checks.some((c) => c.id === "live.daemon_posture" && c.status === "warn"),
    ).toBe(true);
    expect(
      offlineReport.checks.some((c) => c.id === "database.brain_db" && c.status === "pass"),
    ).toBe(true);
    expect(offlineReport.checks.some((c) => c.id === "bundle.driver" && c.status === "pass")).toBe(
      true,
    );
    expect(
      offlineReport.checks.some((c) => c.id === "bundle.web_dist" && c.status === "pass"),
    ).toBe(true);

    // 2. Start live daemon (with real driver) and verify doctor --security --json passes 100%
    const port = await allocateFreeLoopbackPort();
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port,
      localOnly: true,
    });
    try {
      const liveDocIo = makeIo(env);
      await runCli(["node", "blackveil", "doctor", "--security", "--json"], liveDocIo.io);
      const liveReport = JSON.parse(liveDocIo.getStdout().trim()) as DoctorReport;
      expect(liveReport.ok).toBe(true);
      expect(liveReport.exit_code).toBe(0);
      expect(liveReport.summary.fail).toBe(0);

      const healthzCheck = liveReport.checks.find((c) => c.id === "live.healthz_perimeter");
      const authGateCheck = liveReport.checks.find((c) => c.id === "live.auth_gate");
      const cspCheck = liveReport.checks.find((c) => c.id === "live.ui_csp_headers");
      const driverCheck = liveReport.checks.find((c) => c.id === "live.driver_status");
      const localOnlyCheck = liveReport.checks.find((c) => c.id === "live.local_only_state");
      const logCheck = liveReport.checks.find((c) => c.id === "logs.redaction_hygiene");

      expect(healthzCheck?.status).toBe("pass");
      expect(authGateCheck?.status).toBe("pass");
      expect(cspCheck?.status).toBe("pass");
      expect(driverCheck?.status).toBe("pass");
      expect(localOnlyCheck?.details?.local_only).toBe(true);
      expect(logCheck?.status).toBe("pass");
    } finally {
      await daemon.stop();
    }

    // 3. Tamper logs/daemon.jsonl with a leaked OpenAI key & verify doctor fails without printing the raw key
    const leakedKey = "sk-proj-doctor-leaked-secret-value-1234567890abcd";
    await fs.mkdir(path.join(home, "logs"), { recursive: true });
    await fs.writeFile(
      path.join(home, "logs", "daemon.jsonl"),
      `${JSON.stringify({ level: "info", msg: `oops ${leakedKey}` })}\n`,
      "utf8",
    );

    const leakIo = makeIo(env);
    let leakErr: unknown;
    try {
      await runCli(["node", "blackveil", "doctor", "--security", "--json"], leakIo.io);
    } catch (err) {
      leakErr = err;
    }
    expect(leakErr).toBeInstanceOf(DoctorSecurityFailureError);
    expect((leakErr as DoctorSecurityFailureError).exitCode).toBe(2);
    expect(leakIo.getStdout()).not.toContain(leakedKey);
    const leakReport = JSON.parse(leakIo.getStdout().trim()) as DoctorReport;
    expect(leakReport.ok).toBe(false);
    expect(leakReport.checks.find((c) => c.id === "logs.redaction_hygiene")?.status).toBe("fail");

    // Clean log leak, then test policy negation + plaintext secret in agents.yaml + permissive ACL
    await fs.writeFile(path.join(home, "logs", "daemon.jsonl"), "", "utf8");
    await fs.writeFile(
      path.join(home, "policy.yaml"),
      "version: 1\ndefault_trust_preset: balanced\napproval_ttl_ms: 300000\nblacklists:\n  paths:\n    - '!.env'\n  windows: []\n  domains: []\n",
      "utf8",
    );
    await fs.writeFile(
      path.join(home, "agents.yaml"),
      "version: 1\ndefaults:\n  max_depth: 3\nagents:\n  - id: bad-agent\n    name: Bad Agent\n    adapter: openai_http\n    secret_ref: sk-ant-api03-plaintextsecretvalue1234567890\n",
      "utf8",
    );
    if (process.platform === "win32") {
      execFileSync("icacls", [home, "/grant", "*S-1-5-32-545:(OI)(CI)R"], { windowsHide: true });
    }

    const tamperIo = makeIo(env);
    let tamperErr: unknown;
    try {
      await runCli(["node", "blackveil", "doctor", "--security", "--json"], tamperIo.io);
    } catch (err) {
      tamperErr = err;
    }
    expect(tamperErr).toBeInstanceOf(DoctorSecurityFailureError);
    const tamperReport = JSON.parse(tamperIo.getStdout().trim()) as DoctorReport;
    expect(tamperReport.checks.find((c) => c.id === "acl.blackveil_home")?.status).toBe("fail");
    expect(tamperReport.checks.find((c) => c.id === "config.policy_yaml")?.status).toBe("fail");
    expect(tamperReport.checks.find((c) => c.id === "config.agents_yaml")?.status).toBe("fail");
    expect(tamperIo.getStdout()).not.toContain("sk-ant-api03-plaintextsecretvalue1234567890");
  }, 40_000);
});
