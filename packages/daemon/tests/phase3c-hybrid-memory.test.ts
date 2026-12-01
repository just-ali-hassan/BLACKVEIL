import { execFile } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { createSqliteBlobTestVectorLoader } from "@blackveil/core";
import { afterEach, describe, expect, it } from "vitest";
import YAML from "yaml";
import { BlackveilDaemon, bootstrapBlackveilHome } from "../src/index.js";

const execFileAsync = promisify(execFile);

const tempRoots: string[] = [];
const activeDaemons: BlackveilDaemon[] = [];
const activeServers: http.Server[] = [];

async function makeTempRoot(): Promise<string> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "bv-daemon-3c-"));
  tempRoots.push(root);
  return root;
}

async function initGitRepo(repoDir: string): Promise<void> {
  await fs.mkdir(repoDir, { recursive: true });
  await execFileAsync("git", ["init"], { cwd: repoDir, shell: false });
  await execFileAsync("git", ["config", "user.email", "test@blackveil.local"], {
    cwd: repoDir,
    shell: false,
  });
  await execFileAsync("git", ["config", "user.name", "Blackveil Test"], {
    cwd: repoDir,
    shell: false,
  });
  await fs.writeFile(path.join(repoDir, "README.md"), "# Checkpoint 3 Repo\n", "utf8");
  await execFileAsync("git", ["add", "README.md"], { cwd: repoDir, shell: false });
  await execFileAsync("git", ["commit", "-m", "initial commit"], { cwd: repoDir, shell: false });
}

function deterministicVec(text: string): number[] {
  const lower = text.toLowerCase();
  let a = 0.05;
  let b = 0.05;
  let c = 0.05;
  let d = 0.05;
  if (/(auth|jwt|login|session|token|oauth)/.test(lower)) a += 1.0;
  if (/(sqlite|wal|fts5|database|vector)/.test(lower)) b += 1.0;
  if (/(worktree|branch|git|delegation|subagent)/.test(lower)) c += 1.0;
  if (/(billing|invoice|payment)/.test(lower)) d += 1.0;
  const n = Math.hypot(a, b, c, d);
  return [a / n, b / n, c / n, d / n];
}

async function mcpRpc<TResult = Record<string, unknown>>(params: {
  port: number;
  authToken: string;
  sessionId?: string;
  profile?: string;
  workspaceCwd?: string;
  id: string | number;
  method: string;
  rpcParams?: unknown;
}): Promise<{
  status: number;
  sessionId: string | null;
  json: {
    jsonrpc: "2.0";
    id: string | number;
    result?: TResult;
    error?: { code: number; message: string };
  };
}> {
  const query = params.profile ? `?profile=${encodeURIComponent(params.profile)}` : "";
  const headers: Record<string, string> = {
    Authorization: `Bearer ${params.authToken}`,
    "Content-Type": "application/json",
    Accept: "application/json",
    "MCP-Protocol-Version": "2024-11-05",
    ...(params.sessionId ? { "Mcp-Session-Id": params.sessionId } : {}),
    ...(params.workspaceCwd ? { "X-Blackveil-Cwd": params.workspaceCwd } : {}),
  };
  const res = await fetch(`http://127.0.0.1:${params.port}/mcp${query}`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: params.id,
      method: params.method,
      ...(params.rpcParams !== undefined ? { params: params.rpcParams } : {}),
    }),
  });
  const text = await res.text();
  return {
    status: res.status,
    sessionId: res.headers.get("mcp-session-id"),
    json: text.trim().length > 0 ? JSON.parse(text) : {},
  };
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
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
      for (let i = 0; i < 6; i++) {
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

describe("Daemon Phase 3C Hybrid Memory & Checkpoint 3 E2E", () => {
  it("degrades cleanly to fts_only when sqlite-vec is missing while keeping /healthz minimal", async () => {
    const root = await makeTempRoot();
    const home = path.join(root, "blackveil-home");
    const bootstrap = await bootstrapBlackveilHome({ blackveilHome: home, createDefaults: true });
    const updatedConfig = {
      ...bootstrap.config,
      features: { ...bootstrap.config.features, hybrid_vector_search: true },
    };
    await fs.writeFile(bootstrap.paths.configPath, YAML.stringify(updatedConfig), "utf8");

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
    });
    activeDaemons.push(daemon);

    // Unauthenticated /healthz stays strictly minimal
    const healthzRes = await fetch(`http://127.0.0.1:${daemon.port}/healthz`);
    expect(healthzRes.status).toBe(200);
    expect(await healthzRes.json()).toEqual({ ok: true, status: "up" });

    // Authenticated /api/v1/memories/status reports fts_only fallback cleanly
    const headers = { Authorization: `Bearer ${daemon.authToken}` };
    const statusRes = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/memories/status`, {
      headers,
    });
    expect(statusRes.status).toBe(200);
    const statusBody = (await statusRes.json()) as {
      ok: boolean;
      data: {
        search_mode: string;
        sqlite_vec_loaded: boolean;
        hybrid_enabled: boolean;
      };
    };
    expect(statusBody.data.search_mode).toBe("fts_only");
    expect(statusBody.data.sqlite_vec_loaded).toBe(false);
    expect(statusBody.data.hybrid_enabled).toBe(true);

    // Stop daemon to flush pino-roll logs, then assert single structured warning for sqlite-vec unavailability
    await daemon.stop();
    const logsDir = path.join(home, "logs");
    const logEntries = await fs.readdir(logsDir);
    const daemonLogFiles = logEntries.filter(
      (name) => name.startsWith("daemon") && name.includes(".jsonl"),
    );
    expect(daemonLogFiles.length).toBeGreaterThanOrEqual(1);
    const logParts = await Promise.all(
      daemonLogFiles.map((f) => fs.readFile(path.join(logsDir, f), "utf8")),
    );
    const warningLines = logParts
      .join("\n")
      .split(/\r?\n/)
      .filter((l) => l.includes("sqlite-vec unavailable"));
    expect(warningLines).toHaveLength(1);
  }, 20_000);

  it("executes Checkpoint 3 E2E: live blackveil-driver.exe, agents.yaml custom+preset, worktree delegation, redacted Ollama embeddings, hybrid REST + MCP search, and clean teardown", async () => {
    const root = await makeTempRoot();
    const home = path.join(root, "blackveil-home");
    const repoDir = path.join(root, "workspace-repo");
    await initGitRepo(repoDir);

    const seenEmbedInputs: string[] = [];
    const mockServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const bodyStr = Buffer.concat(chunks).toString("utf8");
        const parsed = bodyStr ? (JSON.parse(bodyStr) as Record<string, unknown>) : {};

        if (req.method === "GET" && req.url === "/api/tags") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ models: [{ name: "nomic-embed-text" }] }));
          return;
        }
        if (req.method === "POST" && req.url === "/api/embed") {
          const input = Array.isArray(parsed.input) ? parsed.input.map((x) => String(x)) : [];
          seenEmbedInputs.push(...input);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              model: parsed.model,
              embeddings: input.map((t) => deterministicVec(t)),
            }),
          );
          return;
        }
        if (req.method === "GET" && req.url === "/v1/models") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ data: [{ id: "worker-model-v1" }] }));
          return;
        }
        if (req.method === "POST" && req.url === "/v1/chat/completions") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              id: "chatcmpl-cp3",
              object: "chat.completion",
              choices: [
                {
                  index: 0,
                  message: { role: "assistant", content: "Worktree subtask verified cleanly." },
                  finish_reason: "stop",
                },
              ],
              usage: { prompt_tokens: 18, completion_tokens: 9, total_tokens: 27 },
            }),
          );
          return;
        }
        res.writeHead(404).end();
      });
    });
    activeServers.push(mockServer);
    await new Promise<void>((resolve) => mockServer.listen(0, "127.0.0.1", resolve));
    const addr = mockServer.address();
    if (!addr || typeof addr === "string") throw new Error("Failed to bind mock server");
    const mockBaseUrl = `http://127.0.0.1:${addr.port}`;

    const bootstrap = await bootstrapBlackveilHome({ blackveilHome: home, createDefaults: true });
    await fs.writeFile(
      bootstrap.paths.configPath,
      YAML.stringify({
        ...bootstrap.config,
        embeddings: {
          ...bootstrap.config.embeddings,
          provider: "ollama",
          model: "nomic-embed-text",
          base_url: mockBaseUrl,
          debounce_ms: 10,
          query_timeout_ms: 1000,
        },
        features: {
          ...bootstrap.config.features,
          hybrid_vector_search: true,
        },
      }),
      "utf8",
    );

    await fs.writeFile(
      bootstrap.paths.agentsPath,
      YAML.stringify({
        version: 1,
        agents: {
          ollama: {
            enabled: true,
            base_url: `${mockBaseUrl}/v1`,
            model: "qwen2.5-coder:14b",
          },
          "custom/local-worker": {
            name: "Custom Local Worker",
            tier: "custom",
            role: "worker",
            enabled: true,
            network_scope: "local",
            local_only_compatible: true,
            transport: "openai_http",
            base_url: `${mockBaseUrl}/v1`,
            api_style: "chat_completions",
            model: "worker-model-v1",
            capabilities: ["checkpoint3-review"],
            priority: 5,
            cost_tier: "free_local",
            trust_level: "balanced",
            health_check: { mode: "http_models", timeout_ms: 2000 },
          },
        },
      }),
      "utf8",
    );

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      registerHotkey: false,
      sqliteVecLoader: createSqliteBlobTestVectorLoader(),
    });
    activeDaemons.push(daemon);

    const driverClient = daemon.getDriverClient();
    const driverPid = driverClient?.pid ?? null;
    expect(driverClient?.currentStatus).toBe("ready");
    expect(driverPid).not.toBeNull();

    // Register a dynamic vault secret to verify pre-embedding redaction
    const vaultSecret = "bv_checkpoint3_secret_value_778899";
    daemon.redactor.registerSecret(vaultSecret);

    const ws = daemon.workspaceRepo.register({
      rootPath: repoDir,
      name: "cp3-repo",
      trustPreset: "balanced",
    });

    const authHeaders = { Authorization: `Bearer ${daemon.authToken}` };

    // Initialize MCP session
    const initRes = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      workspaceCwd: repoDir,
      id: 1,
      method: "initialize",
      rpcParams: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "claude-code", version: "1.0.0" },
      },
    });
    expect(initRes.status).toBe(200);
    const sessionId = initRes.sessionId ?? "";
    expect(sessionId.length).toBeGreaterThan(0);

    await fetch(`http://127.0.0.1:${daemon.port}/mcp`, {
      method: "POST",
      headers: {
        ...authHeaders,
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2024-11-05",
        "Mcp-Session-Id": sessionId,
      },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });

    // 1. blackveil_agents_list sees both preset (ollama) and custom/local-worker
    const agentsListRes = await mcpRpc<{
      structuredContent: {
        data: { agents: Array<{ agent_id: string }> };
      };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      workspaceCwd: repoDir,
      id: 2,
      method: "tools/call",
      rpcParams: { name: "blackveil_agents_list", arguments: {} },
    });
    const agentIds = agentsListRes.json.result?.structuredContent.data.agents.map(
      (a) => a.agent_id,
    );
    expect(agentIds).toContain("ollama");
    expect(agentIds).toContain("custom/local-worker");

    // 2. blackveil_delegate_task with isolation: "worktree"
    const delegateRes = await mcpRpc<{
      structuredContent: {
        ok: boolean;
        data: { trace_id: string; span_id: string; status: string; output_text: string };
      };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      workspaceCwd: repoDir,
      id: 3,
      method: "tools/call",
      rpcParams: {
        name: "blackveil_delegate_task",
        arguments: {
          capability: "checkpoint3-review",
          prompt: "Inspect README.md in isolated worktree",
          scope: ["README.md"],
          isolation: "worktree",
        },
      },
    });
    expect(delegateRes.json.result?.structuredContent.ok).toBe(true);
    const delegatedTraceId = delegateRes.json.result?.structuredContent.data.trace_id ?? "";
    expect(delegatedTraceId.startsWith("trc_")).toBe(true);

    // 3. Store secret-bearing memory via REST POST /api/v1/memories and semantic-only memory via MCP
    const restCreateRes = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/memories`, {
      method: "POST",
      headers: { ...authHeaders, "Content-Type": "application/json" },
      body: JSON.stringify({
        scope: "workspace",
        workspace_id: ws.id,
        type: "ADR",
        title: "JWT Login Architecture",
        content: `OAuth bearer token signin; never leak ${vaultSecret}`,
        tags: ["auth"],
        pinned: true,
      }),
    });
    expect(restCreateRes.status).toBe(200);
    const createdJson = (await restCreateRes.json()) as {
      data: { memory: { id: string; content: string } };
    };
    const memId = createdJson.data.memory.id;
    expect(createdJson.data.memory.content).not.toContain(vaultSecret);
    expect(createdJson.data.memory.content).toContain("[REDACTED:VAULT_SECRET]");

    await daemon.embeddingQueue.flush();

    // Ensure vault secret NEVER reached mock Ollama server
    expect(seenEmbedInputs.join("\n")).not.toContain(vaultSecret);
    expect(seenEmbedInputs.join("\n")).toContain("[REDACTED:VAULT_SECRET]");

    // 4. Semantic-only query via MCP memory_search (zero lexical overlap with "JWT Login Architecture")
    const mcpSearchRes = await mcpRpc<{
      structuredContent: {
        data: {
          search_mode: string;
          mode: string;
          items: Array<{ id: string }>;
        };
      };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      workspaceCwd: repoDir,
      id: 4,
      method: "tools/call",
      rpcParams: {
        name: "memory_search",
        arguments: { query: "credential authentication", limit: 10 },
      },
    });
    expect(mcpSearchRes.json.result?.structuredContent.data.search_mode).toBe("hybrid");
    expect(mcpSearchRes.json.result?.structuredContent.data.mode).toBe("hybrid_rrf");
    expect(mcpSearchRes.json.result?.structuredContent.data.items.map((i) => i.id)).toContain(
      memId,
    );

    // 5. REST /api/v1/memories/status and /api/v1/memories/search and /api/v1/db/rebuild-index
    const memStatusRes = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/memories/status`, {
      headers: authHeaders,
    });
    const memStatusJson = (await memStatusRes.json()) as {
      data: { search_mode: string; indexed_vectors: number; pending_vectors: number };
    };
    expect(memStatusJson.data.search_mode).toBe("hybrid");
    expect(memStatusJson.data.indexed_vectors).toBe(1);
    expect(memStatusJson.data.pending_vectors).toBe(0);

    const rebuildRes = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/db/rebuild-index`, {
      method: "POST",
      headers: { ...authHeaders, "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(rebuildRes.status).toBe(200);
    await daemon.embeddingQueue.flush();

    // 6. Hard delete removes memory from BOTH FTS5 and vector search
    const delRes = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/memories/${memId}`, {
      method: "DELETE",
      headers: authHeaders,
    });
    expect(delRes.status).toBe(200);

    const afterDelSearch = await fetch(
      `http://127.0.0.1:${daemon.port}/api/v1/memories/search?q=${encodeURIComponent("credential authentication")}&workspace_id=${ws.id}`,
      { headers: authHeaders },
    );
    const afterDelJson = (await afterDelSearch.json()) as {
      data: { items: Array<{ id: string }> };
    };
    expect(afterDelJson.data.items).toHaveLength(0);

    // 7. Read-time dynamic vault redaction: secret registered AFTER memory write is redacted on REST & MCP reads
    const rotatedSecret = "rotated_vault_secret_after_write_554433";
    const postWriteRes = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/memories`, {
      method: "POST",
      headers: { ...authHeaders, "Content-Type": "application/json" },
      body: JSON.stringify({
        scope: "global",
        type: "ADR",
        title: `Global Secret Note ${rotatedSecret}`,
        content: `Rotated token value is ${rotatedSecret}`,
        tags: ["global-security", rotatedSecret],
      }),
    });
    expect(postWriteRes.status).toBe(200);
    const postWriteJson = (await postWriteRes.json()) as {
      data: { memory: { id: string } };
    };
    const globalMemId = postWriteJson.data.memory.id;

    // Also store a workspace-scoped memory to verify unbound MCP session isolation
    const wsOnlyRes = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/memories`, {
      method: "POST",
      headers: { ...authHeaders, "Content-Type": "application/json" },
      body: JSON.stringify({
        scope: "workspace",
        workspace_id: ws.id,
        type: "summary",
        title: "Workspace Confidential Summary",
        content: "Workspace-only rotated token secret note",
        tags: ["ws-only"],
      }),
    });
    expect(wsOnlyRes.status).toBe(200);
    const wsOnlyId = ((await wsOnlyRes.json()) as { data: { memory: { id: string } } }).data.memory
      .id;

    await daemon.embeddingQueue.flush();
    daemon.redactor.registerSecret(rotatedSecret);

    // REST reads redact dynamically registered vault secret
    const getOneRes = await fetch(
      `http://127.0.0.1:${daemon.port}/api/v1/memories/${globalMemId}`,
      {
        headers: authHeaders,
      },
    );
    const getOneText = await getOneRes.text();
    expect(getOneText).not.toContain(rotatedSecret);
    expect(getOneText).toContain("[REDACTED:VAULT_SECRET]");

    const listMemRes = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/memories?scope=global`, {
      headers: authHeaders,
    });
    const listMemText = await listMemRes.text();
    expect(listMemText).not.toContain(rotatedSecret);
    expect(listMemText).toContain("[REDACTED:VAULT_SECRET]");

    const searchRestRes = await fetch(
      `http://127.0.0.1:${daemon.port}/api/v1/memories/search?q=${encodeURIComponent("Global Secret Note")}&scope=global`,
      { headers: authHeaders },
    );
    const searchRestText = await searchRestRes.text();
    expect(searchRestText).not.toContain(rotatedSecret);
    expect(searchRestText).toContain("[REDACTED:VAULT_SECRET]");

    // 8. Unbound MCP session: memory_search defaults strictly to global and blocks workspace scope
    const unboundInit = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      id: 10,
      method: "initialize",
      rpcParams: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "unbound-client", version: "1.0.0" },
      },
    });
    const unboundSessionId = unboundInit.sessionId ?? "";
    expect(unboundSessionId.length).toBeGreaterThan(0);

    await fetch(`http://127.0.0.1:${daemon.port}/mcp`, {
      method: "POST",
      headers: {
        ...authHeaders,
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2024-11-05",
        "Mcp-Session-Id": unboundSessionId,
      },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });

    const unboundSearchRes = await mcpRpc<{
      structuredContent: {
        data: { items: Array<{ id: string; scope: string; content: string }> };
      };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: unboundSessionId,
      id: 11,
      method: "tools/call",
      rpcParams: {
        name: "memory_search",
        arguments: { query: "Rotated token", limit: 20 },
      },
    });
    const unboundItems = unboundSearchRes.json.result?.structuredContent.data.items ?? [];
    expect(unboundItems.map((i) => i.id)).toContain(globalMemId);
    expect(unboundItems.map((i) => i.id)).not.toContain(wsOnlyId);
    expect(JSON.stringify(unboundItems)).not.toContain(rotatedSecret);
    expect(JSON.stringify(unboundItems)).toContain("[REDACTED:VAULT_SECRET]");

    const unboundWsAttempt = await mcpRpc<{
      isError?: boolean;
      structuredContent: { error?: { code?: string } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: unboundSessionId,
      id: 12,
      method: "tools/call",
      rpcParams: {
        name: "memory_search",
        arguments: { query: "Workspace", scope: "workspace" },
      },
    });
    expect(unboundWsAttempt.json.result?.isError).toBe(true);
    expect(unboundWsAttempt.json.result?.structuredContent.error?.code).toBe("POLICY_DENIED");

    // Clean teardown: daemon.stop() closes WAL, drains embedding queue, kills driver
    await daemon.stop();
    expect(daemon.db.isClosed).toBe(true);
    expect(fsSync.existsSync(path.join(home, "brain.db-wal"))).toBe(false);
    if (driverPid !== null) {
      await new Promise((r) => setTimeout(r, 150));
      expect(isPidAlive(driverPid)).toBe(false);
    }
  }, 30_000);
});
