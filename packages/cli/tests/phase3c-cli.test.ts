import { execFileSync } from "node:child_process";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { createSqliteBlobTestVectorLoader } from "@blackveil/core";
import {
  AclTamperedError,
  BlackveilDaemon,
  bootstrapBlackveilHome,
  probeLiveDaemon,
} from "@blackveil/daemon";
import { generateId } from "@blackveil/shared";
import { afterEach, describe, expect, it } from "vitest";
import YAML from "yaml";
import { runCli } from "../src/index.js";

const tempRoots: string[] = [];
const activeDaemons: BlackveilDaemon[] = [];
const activeServers: http.Server[] = [];

async function makeTempRoot(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "bv-cli-3c-"));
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
  while (activeServers.length > 0) {
    const s = activeServers.pop();
    if (s) await new Promise<void>((resolve) => s.close(() => resolve()));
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

describe("Phase 3C CLI Commands (agents, traces, memory, db rebuild-index)", () => {
  it("runs agents, traces, memory, and db rebuild-index commands using ACL-verified auth.token with redacted output", async () => {
    const root = await makeTempRoot();
    const home = path.join(root, "blackveil-home");
    const wsDir = path.join(root, "ws");
    await fs.mkdir(wsDir, { recursive: true });

    const mockOllama = http.createServer((req, res) => {
      if (req.method === "GET" && req.url === "/api/tags") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ models: [{ name: "nomic-embed-text" }] }));
        return;
      }
      if (req.method === "GET" && req.url === "/v1/models") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: [{ id: "qwen2.5-coder:14b" }] }));
        return;
      }
      if (req.method === "POST" && req.url === "/api/embed") {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
            input: string[];
          };
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              embeddings: parsed.input.map((text) =>
                text.toLowerCase().includes("login") ? [1, 0, 0, 0] : [0, 1, 0, 0],
              ),
            }),
          );
        });
        return;
      }
      res.writeHead(404).end();
    });
    activeServers.push(mockOllama);
    await new Promise<void>((resolve) => mockOllama.listen(0, "127.0.0.1", resolve));
    const addr = mockOllama.address();
    if (!addr || typeof addr === "string") throw new Error("Failed to bind mock Ollama");
    const ollamaBase = `http://127.0.0.1:${addr.port}`;

    const bootstrap = await bootstrapBlackveilHome({ blackveilHome: home, createDefaults: true });
    await fs.writeFile(
      bootstrap.paths.configPath,
      YAML.stringify({
        ...bootstrap.config,
        embeddings: {
          ...bootstrap.config.embeddings,
          provider: "ollama",
          model: "nomic-embed-text",
          base_url: ollamaBase,
          debounce_ms: 10,
          query_timeout_ms: 1000,
        },
        features: { ...bootstrap.config.features, hybrid_vector_search: true },
      }),
      "utf8",
    );
    await fs.writeFile(
      bootstrap.paths.agentsPath,
      YAML.stringify({
        version: 1,
        agents: {
          ollama: { enabled: true, base_url: `${ollamaBase}/v1` },
        },
      }),
      "utf8",
    );

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
      sqliteVecLoader: createSqliteBlobTestVectorLoader(),
    });
    activeDaemons.push(daemon);

    const ws = daemon.workspaceRepo.register({ rootPath: wsDir, name: "cli-ws" });
    daemon.memoryRepo.create({
      scope: "workspace",
      workspaceId: ws.id,
      type: "ADR",
      title: "Login Flow Decision",
      content:
        "Keep bearer tokens strictly redacted: sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456",
      sourceAgent: "claude",
    });
    await daemon.embeddingQueue.flush();

    const trace = daemon.traceRepo.createTrace({
      traceId: generateId("trc"),
      workspaceId: ws.id,
      rootAgent: "claude-code",
      tokenCap: 10_000,
      usdCap: 1.0,
    });

    const env: NodeJS.ProcessEnv = { ...process.env, BLACKVEIL_HOME: home };

    // 1. blackveil agents list --json
    const agentsListIo = makeIo(env);
    await runCli(["node", "blackveil", "agents", "list", "--json"], agentsListIo.io);
    const agentsParsed = JSON.parse(agentsListIo.getStdout().trim()) as {
      agents: Array<{ agent_id: string }>;
    };
    expect(agentsParsed.agents.map((a) => a.agent_id)).toContain("ollama");

    // 2. blackveil agents test ollama --json
    const agentsTestIo = makeIo(env);
    await runCli(["node", "blackveil", "agents", "test", "ollama", "--json"], agentsTestIo.io);
    const testParsed = JSON.parse(agentsTestIo.getStdout().trim()) as {
      agent_id: string;
      status: string;
    };
    expect(testParsed.agent_id).toBe("ollama");
    expect(testParsed.status).toBe("HEALTHY");

    // 3. blackveil agents disable / enable
    const disableIo = makeIo(env);
    await runCli(["node", "blackveil", "agents", "disable", "ollama"], disableIo.io);
    expect(disableIo.getStdout()).toContain("disabled");

    const enableIo = makeIo(env);
    await runCli(["node", "blackveil", "agents", "enable", "ollama"], enableIo.io);
    expect(enableIo.getStdout()).toContain("enabled");

    // 4. blackveil traces list --json & traces show <id>
    const tracesListIo = makeIo(env);
    await runCli(["node", "blackveil", "traces", "list", "--json"], tracesListIo.io);
    const tracesParsed = JSON.parse(tracesListIo.getStdout().trim()) as {
      traces: Array<{ trace_id: string }>;
    };
    expect(tracesParsed.traces.map((t) => t.trace_id)).toContain(trace.traceId);

    const traceShowIo = makeIo(env);
    await runCli(["node", "blackveil", "traces", "show", trace.traceId], traceShowIo.io);
    expect(traceShowIo.getStdout()).toContain(trace.traceId);

    // 5. blackveil memory status --json & memory search <query> --json
    const memStatusIo = makeIo(env);
    await runCli(["node", "blackveil", "memory", "status", "--json"], memStatusIo.io);
    const memStatus = JSON.parse(memStatusIo.getStdout().trim()) as {
      search_mode: string;
      indexed_vectors: number;
    };
    expect(memStatus.search_mode).toBe("hybrid");
    expect(memStatus.indexed_vectors).toBe(1);

    const memSearchIo = makeIo(env);
    await runCli(
      ["node", "blackveil", "memory", "search", "login", "--workspace", ws.id, "--json"],
      memSearchIo.io,
    );
    const searchOut = memSearchIo.getStdout().trim();
    expect(searchOut).not.toContain("sk-ant-");
    const memSearch = JSON.parse(searchOut) as {
      search_mode: string;
      items: Array<{ title: string }>;
    };
    expect(memSearch.search_mode).toBe("hybrid");
    expect(memSearch.items[0]?.title).toBe("Login Flow Decision");

    // 6. blackveil db rebuild-index --json
    const rebuildIo = makeIo(env);
    await runCli(["node", "blackveil", "db", "rebuild-index", "--json"], rebuildIo.io);
    const rebuildParsed = JSON.parse(rebuildIo.getStdout().trim()) as {
      fts_rebuilt: boolean;
      total_memories: number;
    };
    expect(rebuildParsed.fts_rebuilt).toBe(true);
    expect(rebuildParsed.total_memories).toBe(1);
  }, 20_000);

  it("fails closed before reading or transmitting auth.token when daemon.json has permissive ACL or outside token_path", async () => {
    const root = await makeTempRoot();
    const home = path.join(root, "blackveil-home");
    const outsideToken = path.join(root, "outside-secret.token");
    await fs.writeFile(outsideToken, "outside_token_must_never_be_sent", "utf8");

    const bootstrap = await bootstrapBlackveilHome({ blackveilHome: home, createDefaults: true });
    let healthRequestsReceived = 0;
    const mockHealthServer = http.createServer((_req, res) => {
      healthRequestsReceived += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, data: { pid: process.pid, instance_id: "inst_test" } }));
    });
    activeServers.push(mockHealthServer);
    await new Promise<void>((resolve) => mockHealthServer.listen(0, "127.0.0.1", resolve));
    const addr = mockHealthServer.address();
    if (!addr || typeof addr === "string") throw new Error("Failed to bind mock health server");

    // Case 1: daemon.json points token_path outside BLACKVEIL_HOME
    await fs.writeFile(
      bootstrap.paths.daemonJsonPath,
      JSON.stringify({
        pid: process.pid,
        instance_id: "inst_test",
        port: addr.port,
        version: "0.0.1",
        started_at: new Date().toISOString(),
        token_path: outsideToken,
      }),
      "utf8",
    );

    const env: NodeJS.ProcessEnv = { ...process.env, BLACKVEIL_HOME: home };
    await expect(probeLiveDaemon(bootstrap.paths.daemonJsonPath)).rejects.toBeInstanceOf(
      AclTamperedError,
    );
    await expect(
      runCli(["node", "blackveil", "memory", "status", "--json"], makeIo(env).io),
    ).rejects.toBeInstanceOf(AclTamperedError);
    expect(healthRequestsReceived).toBe(0);

    // Case 2: daemon.json has permissive ACL (Users read access) even with valid token_path
    await fs.writeFile(
      bootstrap.paths.daemonJsonPath,
      JSON.stringify({
        pid: process.pid,
        instance_id: "inst_test",
        port: addr.port,
        version: "0.0.1",
        started_at: new Date().toISOString(),
        token_path: bootstrap.paths.authTokenPath,
      }),
      "utf8",
    );
    await fs.writeFile(bootstrap.paths.authTokenPath, "valid_local_token_123456", "utf8");
    if (process.platform === "win32") {
      execFileSync("icacls", [bootstrap.paths.daemonJsonPath, "/grant", "*S-1-5-32-545:R"], {
        windowsHide: true,
      });
    } else {
      await fs.chmod(bootstrap.paths.daemonJsonPath, 0o644);
    }

    await expect(probeLiveDaemon(bootstrap.paths.daemonJsonPath)).rejects.toBeInstanceOf(
      AclTamperedError,
    );
    await expect(
      runCli(["node", "blackveil", "agents", "list", "--json"], makeIo(env).io),
    ).rejects.toBeInstanceOf(AclTamperedError);
    expect(healthRequestsReceived).toBe(0);
  });
});
