import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { createSqliteBlobTestVectorLoader } from "@blackveil/core";
import { BlackveilDaemon } from "@blackveil/daemon";
import { afterEach, describe, expect, it } from "vitest";
import { runCli } from "../src/index.js";

const tempRoots: string[] = [];
const activeDaemons: BlackveilDaemon[] = [];

async function makeTempRoot(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "bv-cli-4c-"));
  tempRoots.push(dir);
  return dir;
}

function makeIo(env: NodeJS.ProcessEnv) {
  const stdin = new PassThrough() as PassThrough & { isTTY?: boolean };
  stdin.isTTY = false;
  stdin.end();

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
  while (activeDaemons.length > 0) {
    const d = activeDaemons.pop();
    if (d) await d.stop().catch(() => {});
  }
  while (tempRoots.length > 0) {
    const dir = tempRoots.pop();
    if (dir) {
      for (let i = 0; i < 5; i++) {
        try {
          await fs.rm(dir, { recursive: true, force: true });
          break;
        } catch {
          await new Promise((r) => setTimeout(r, 80));
        }
      }
    }
  }
});

describe("Phase 4C CLI — handoff abort & policy commands", () => {
  it("runs policy show, policy local-only toggle (including lock guard), and handoff abort against live daemon", async () => {
    const root = await makeTempRoot();
    const home = path.join(root, "blackveil-home");
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
      localOnly: false,
      sqliteVecLoader: createSqliteBlobTestVectorLoader(),
    });
    activeDaemons.push(daemon);

    const env = { ...process.env, BLACKVEIL_HOME: home };

    const showCapture = makeIo(env);
    await runCli(["node", "blackveil", "policy", "show", "--json"], showCapture.io);
    const shown = JSON.parse(showCapture.getStdout()) as {
      local_only: boolean;
      local_only_locked: boolean;
      default_trust_preset: string;
      features: Record<string, boolean>;
    };
    expect(shown.local_only).toBe(false);
    expect(shown.local_only_locked).toBe(false);
    expect(shown.features.desktop_control).toBe(true);
    expect(shown.features.browser_control).toBe(true);

    const toggleOnCapture = makeIo(env);
    await runCli(["node", "blackveil", "policy", "local-only", "on", "--json"], toggleOnCapture.io);
    const toggledOn = JSON.parse(toggleOnCapture.getStdout()) as { local_only: boolean };
    expect(toggledOn.local_only).toBe(true);

    const toggleOffCapture = makeIo(env);
    await runCli(
      ["node", "blackveil", "policy", "local-only", "off", "--json"],
      toggleOffCapture.io,
    );
    const toggledOff = JSON.parse(toggleOffCapture.getStdout()) as { local_only: boolean };
    expect(toggledOff.local_only).toBe(false);

    const abortCapture = makeIo(env);
    await runCli(["node", "blackveil", "handoff", "abort", "--json"], abortCapture.io);
    const aborted = JSON.parse(abortCapture.getStdout()) as {
      aborted: boolean;
      handoff_id: string | null;
      released_keys: string[];
    };
    expect(aborted.aborted).toBe(false);
    expect(aborted.released_keys).toEqual([]);
  });

  it("rejects disabling local_only when BLACKVEIL_LOCAL_ONLY=1 is locked on daemon", async () => {
    const root = await makeTempRoot();
    const home = path.join(root, "blackveil-home");
    const prevEnv = process.env.BLACKVEIL_LOCAL_ONLY;
    process.env.BLACKVEIL_LOCAL_ONLY = "1";
    try {
      const daemon = await BlackveilDaemon.start({
        blackveilHome: home,
        port: 0,
        safeMode: true,
        sqliteVecLoader: createSqliteBlobTestVectorLoader(),
      });
      activeDaemons.push(daemon);

      const env = { ...process.env, BLACKVEIL_HOME: home };
      const offAttempt = makeIo(env);
      await expect(
        runCli(["node", "blackveil", "policy", "local-only", "off"], offAttempt.io),
      ).rejects.toThrow(/BLACKVEIL_LOCAL_ONLY/i);
    } finally {
      if (prevEnv === undefined) {
        delete process.env.BLACKVEIL_LOCAL_ONLY;
      } else {
        process.env.BLACKVEIL_LOCAL_ONLY = prevEnv;
      }
    }
  });
});
