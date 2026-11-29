import fsSync from "node:fs";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import { buildAutostartTaskXml, runCli } from "../src/index.js";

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
});
