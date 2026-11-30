import { spawn } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { BlackveilDaemon } from "@blackveil/daemon";
import { afterEach, describe, expect, it } from "vitest";
import {
  buildBlackveilServerEntry,
  connectClient,
  disconnectClient,
  resolveClientConfigPath,
  runCli,
} from "../src/index.js";

const tempRoots: string[] = [];
const activeDaemons: BlackveilDaemon[] = [];

async function makeTempRoot(prefix = "bv-cli-2c-"): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempRoots.push(dir);
  return dir;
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
  while (activeDaemons.length > 0) {
    const daemon = activeDaemons.pop();
    if (daemon) {
      await daemon.stop().catch(() => {});
    }
  }
  while (tempRoots.length > 0) {
    const dir = tempRoots.pop();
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

describe("Phase 2C blackveil connect / disconnect", () => {
  it("resolves canonical client config paths and injects BLACKVEIL_HOME only when non-default", () => {
    const fakeHome = path.join("C:", "Users", "alice");
    const fakeAppData = path.join(fakeHome, "AppData", "Roaming");
    const env: NodeJS.ProcessEnv = {
      USERPROFILE: fakeHome,
      APPDATA: fakeAppData,
    };

    expect(resolveClientConfigPath("claude-desktop", { env })).toBe(
      path.join(fakeAppData, "Claude", "claude_desktop_config.json"),
    );
    expect(resolveClientConfigPath("cursor", { env })).toBe(
      path.join(fakeHome, ".cursor", "mcp.json"),
    );
    expect(resolveClientConfigPath("cline", { env })).toBe(
      path.join(
        fakeAppData,
        "Code",
        "User",
        "globalStorage",
        "saoudrizwan.claude-dev",
        "settings",
        "cline_mcp_settings.json",
      ),
    );
    expect(resolveClientConfigPath("vscode", { env })).toBe(
      path.join(fakeAppData, "Code", "User", "mcp.json"),
    );

    const defaultEntry = buildBlackveilServerEntry({
      client: "cursor",
      blackveilHome: path.join(fakeHome, ".blackveil"),
      env,
    });
    expect(path.isAbsolute(defaultEntry.command)).toBe(true);
    expect(path.isAbsolute(defaultEntry.args[0] ?? "")).toBe(true);
    expect(defaultEntry.args[1]).toBe("mcp-stdio");
    expect(defaultEntry.env).toBeUndefined();

    const customHome = path.join("D:", "custom-bv-home");
    const customEntry = buildBlackveilServerEntry({
      client: "vscode",
      blackveilHome: customHome,
      profile: "coding",
      env,
    });
    expect(customEntry.type).toBe("stdio");
    expect(customEntry.args).toContain("--profile");
    expect(customEntry.args).toContain("coding");
    expect(customEntry.env).toEqual({ BLACKVEIL_HOME: customHome });
  });

  it("atomically creates timestamped .bak backups, preserves user servers on connect, and cleanly removes only blackveil on disconnect", async () => {
    const root = await makeTempRoot();
    const userHome = path.join(root, "user-home");
    const appData = path.join(userHome, "AppData", "Roaming");
    const customBvHome = path.join(root, "bv-home");
    const claudeConfigPath = path.join(appData, "Claude", "claude_desktop_config.json");
    await fs.mkdir(path.dirname(claudeConfigPath), { recursive: true });

    const initialConfig = {
      mcpServers: {
        filesystem: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem", "C:\\work"],
        },
      },
      customTopLevelFlag: true,
    };
    await fs.writeFile(claudeConfigPath, JSON.stringify(initialConfig, null, 2), "utf8");

    const env: NodeJS.ProcessEnv = {
      ...process.env,
      USERPROFILE: userHome,
      APPDATA: appData,
      BLACKVEIL_HOME: customBvHome,
    };

    // 1. connect claude-desktop
    const connectIo = makeIo(env);
    await runCli(
      ["node", "blackveil", "connect", "claude-desktop", "--profile", "coding"],
      connectIo.io,
    );
    expect(connectIo.getStdout()).toContain("Connected blackveil MCP");

    // Verify .bak backup preserves original exact content
    const claudeDirEntries = await fs.readdir(path.dirname(claudeConfigPath));
    const backupFiles = claudeDirEntries.filter((f) => f.endsWith(".bak"));
    expect(backupFiles).toHaveLength(1);
    const backupText = await fs.readFile(
      path.join(path.dirname(claudeConfigPath), backupFiles[0] as string),
      "utf8",
    );
    expect(JSON.parse(backupText)).toEqual(initialConfig);

    // Verify merged config preserves existing servers and sets absolute node.exe + cli entrypoint + BLACKVEIL_HOME
    const merged = JSON.parse(await fs.readFile(claudeConfigPath, "utf8")) as {
      customTopLevelFlag: boolean;
      mcpServers: Record<string, { command: string; args: string[]; env?: Record<string, string> }>;
    };
    expect(merged.customTopLevelFlag).toBe(true);
    expect(merged.mcpServers.filesystem?.command).toBe("npx");
    expect(merged.mcpServers.blackveil?.command).toBe(path.resolve(process.execPath));
    expect(merged.mcpServers.blackveil?.args).toContain("mcp-stdio");
    expect(merged.mcpServers.blackveil?.args).toContain("--profile");
    expect(merged.mcpServers.blackveil?.args).toContain("coding");
    expect(merged.mcpServers.blackveil?.env).toEqual({ BLACKVEIL_HOME: customBvHome });

    // 2. re-connect reports 'updated'
    const secondConnect = await connectClient("claude-desktop", {
      blackveilHome: customBvHome,
      profile: "full",
      env,
    });
    expect(secondConnect.action).toBe("updated");

    // 3. disconnect claude-desktop creates backup and removes only blackveil
    const disconnectIo = makeIo(env);
    await runCli(["node", "blackveil", "disconnect", "claude-desktop"], disconnectIo.io);
    expect(disconnectIo.getStdout()).toContain("Disconnected blackveil MCP");

    const afterDisconnect = JSON.parse(await fs.readFile(claudeConfigPath, "utf8")) as {
      customTopLevelFlag: boolean;
      mcpServers: Record<string, unknown>;
    };
    expect(afterDisconnect.customTopLevelFlag).toBe(true);
    expect("blackveil" in afterDisconnect.mcpServers).toBe(false);
    expect("filesystem" in afterDisconnect.mcpServers).toBe(true);

    // 4. second disconnect is idempotent ('not_connected')
    const secondDisconnect = await disconnectClient("claude-desktop", { env });
    expect(secondDisconnect.action).toBe("not_connected");

    // 5. refuse modifying corrupt non-JSON config
    const badPath = path.join(root, "corrupt.json");
    await fs.writeFile(badPath, "{ not valid json", "utf8");
    await expect(connectClient("cursor", { configPath: badPath, env })).rejects.toThrow(
      /non-JSON/i,
    );
  }, 15_000);
});

describe("Phase 2C blackveil mcp-stdio bridge", () => {
  it("fails closed when daemon is offline", async () => {
    const root = await makeTempRoot();
    const home = path.join(root, "offline-bv-home");
    const env: NodeJS.ProcessEnv = { ...process.env, BLACKVEIL_HOME: home };

    const io = makeIo(env, "");
    await expect(runCli(["node", "blackveil", "mcp-stdio"], io.io)).rejects.toThrow(
      /not running|uninitialized/i,
    );
  });

  it("spawns `blackveil mcp-stdio` child process, relays initialize / tools/list / tools/call over stdin-stdout, and exits cleanly on stdin EOF", async () => {
    const root = await makeTempRoot();
    const home = path.join(root, "blackveil-home");
    const wsDir = path.join(root, "workspace");
    await fs.mkdir(wsDir, { recursive: true });

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
    });
    activeDaemons.push(daemon);
    daemon.workspaceRepo.register({ rootPath: wsDir, name: "stdio-ws" });

    const testsDir = path.dirname(fileURLToPath(import.meta.url));
    const cliEntry = path.resolve(testsDir, "..", "dist", "index.js");
    expect(fsSync.existsSync(cliEntry)).toBe(true);

    const child = spawn(
      process.execPath,
      [
        cliEntry,
        "mcp-stdio",
        "--profile",
        "coding",
        "--client",
        "claude-desktop",
        "--workspace",
        wsDir,
      ],
      {
        env: { ...process.env, BLACKVEIL_HOME: home },
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      },
    );

    const stdoutLines: string[] = [];
    let stderrText = "";
    const pendingResolvers = new Map<number, (msg: Record<string, unknown>) => void>();

    const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      stdoutLines.push(trimmed);
      const parsed = JSON.parse(trimmed) as { id?: number };
      if (typeof parsed.id === "number") {
        const resolver = pendingResolvers.get(parsed.id);
        if (resolver) {
          pendingResolvers.delete(parsed.id);
          resolver(parsed as Record<string, unknown>);
        }
      }
    });
    child.stderr.on("data", (d) => {
      stderrText += String(d);
    });

    const waitForId = (id: number): Promise<Record<string, unknown>> =>
      new Promise((resolve, reject) => {
        const timer = setTimeout(
          () =>
            reject(
              new Error(`Timed out waiting for JSON-RPC response id=${id}; stderr=${stderrText}`),
            ),
          8_000,
        );
        pendingResolvers.set(id, (msg) => {
          clearTimeout(timer);
          resolve(msg);
        });
      });

    // 1. initialize
    const initWait = waitForId(1);
    child.stdin.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "stdio-harness", version: "1.0.0" },
        },
      })}\n`,
    );
    const initResp = (await initWait) as {
      result: { serverInfo: { name: string }; protocolVersion: string };
    };
    expect(initResp.result.protocolVersion).toBe("2024-11-05");
    expect(initResp.result.serverInfo.name).toBe("blackveil-kernel");

    // 2. notifications/initialized
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`,
    );

    // 3. tools/call memory_store
    const storeWait = waitForId(2);
    child.stdin.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "memory_store",
          arguments: {
            scope: "workspace",
            type: "summary",
            title: "Stdio Bridge Check",
            content: "Relayed cleanly through blackveil mcp-stdio",
          },
        },
      })}\n`,
    );
    const storeResp = (await storeWait) as {
      result: {
        isError?: boolean;
        structuredContent: { ok: boolean; data: { memory: { id: string } } };
      };
    };
    expect(storeResp.result.isError).toBeUndefined();
    expect(storeResp.result.structuredContent.ok).toBe(true);
    expect(storeResp.result.structuredContent.data.memory.id).toMatch(/^mem_/);

    // 4. tools/call write_file -> creates workspace file + snapshot
    const writeWait = waitForId(3);
    child.stdin.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "write_file",
          arguments: { path: "hello.txt", content: "from-stdio-bridge\n" },
        },
      })}\n`,
    );
    const writeResp = (await writeWait) as {
      result: { structuredContent: { ok: boolean; data: { bytes_written: number } } };
    };
    expect(writeResp.result.structuredContent.ok).toBe(true);
    expect(await fs.readFile(path.join(wsDir, "hello.txt"), "utf8")).toBe("from-stdio-bridge\n");

    // 5. Close stdin -> bridge exits cleanly with 0 and zero leaked MCP sessions
    const exitPromise = new Promise<number | null>((resolve) => {
      child.once("exit", (code) => resolve(code));
    });
    child.stdin.end();
    const exitCode = await exitPromise;
    rl.close();

    expect(exitCode).toBe(0);
    // All stdout lines must be valid JSON-RPC frames (no log contamination on stdout)
    for (const line of stdoutLines) {
      expect(() => JSON.parse(line)).not.toThrow();
    }
    expect(stderrText).toContain("blackveil mcp-stdio: bridging");
    expect(daemon.fileLockManager.listActiveLocks()).toHaveLength(0);
  }, 25_000);

  it("fails closed if daemon.json token_path escapes BLACKVEIL_HOME", async () => {
    const root = await makeTempRoot();
    const home = path.join(root, "bv-home");
    const outsideToken = path.join(root, "outside-token.txt");
    await fs.writeFile(outsideToken, "secret-outside-token", "utf8");

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
    });
    activeDaemons.push(daemon);
    await fs.writeFile(outsideToken, daemon.authToken, "utf8");

    // Point daemon.json token_path outside BLACKVEIL_HOME (simulating local config tampering)
    const daemonJsonPath = path.join(home, "daemon.json");
    const info = JSON.parse(await fs.readFile(daemonJsonPath, "utf8")) as Record<string, unknown>;
    info.token_path = outsideToken;
    await fs.writeFile(daemonJsonPath, JSON.stringify(info, null, 2), "utf8");

    const env: NodeJS.ProcessEnv = { ...process.env, BLACKVEIL_HOME: home };
    const io = makeIo(env, "");
    await expect(runCli(["node", "blackveil", "mcp-stdio"], io.io)).rejects.toThrow(
      /containment|outside BLACKVEIL_HOME|DACL/i,
    );
  });
});
