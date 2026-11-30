import { execFile } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { deriveShortId } from "@blackveil/shared";
import { afterEach, describe, expect, it } from "vitest";
import YAML from "yaml";
import { BlackveilDaemon, bootstrapBlackveilHome } from "../src/index.js";

const execFileAsync = promisify(execFile);

const tempRoots: string[] = [];
const activeDaemons: BlackveilDaemon[] = [];
const activeServers: http.Server[] = [];

async function makeIsolatedHome(): Promise<string> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "bv-daemon-3b-"));
  tempRoots.push(root);
  return path.join(root, "blackveil-home");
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
  await fs.writeFile(path.join(repoDir, "README.md"), "# Phase 3B\n", "utf8");
  await execFileAsync("git", ["add", "README.md"], { cwd: repoDir, shell: false });
  await execFileAsync("git", ["commit", "-m", "init"], { cwd: repoDir, shell: false });
}

async function mcpRpc<TResult = Record<string, unknown>>(params: {
  port: number;
  authToken: string;
  sessionId?: string;
  profile?: string;
  workspaceCwd?: string;
  extraHeaders?: Record<string, string>;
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
    error?: { code: number; message: string; data?: unknown };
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
    ...params.extraHeaders,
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

function isPidRunning(pid: number): boolean {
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

describe("Phase 3B blackveil_delegate_task, BLACKVEIL_CALL_SIG, Worktrees & Trace REST Routes", () => {
  it("dispatches CLI/HTTP/MCP delegation, verifies BLACKVEIL_CALL_SIG callback & cycle/depth/budget guards, propagates taint, and serves trace REST routes", async () => {
    const home = await makeIsolatedHome();
    const rootDir = path.dirname(home);
    const repoDir = path.join(rootDir, "repo");
    await initGitRepo(repoDir);

    // 1. Mock 127.0.0.1:0 OpenAI HTTP agent
    const llmServer = http.createServer((req, res) => {
      if (req.url === "/v1/models") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: [{ id: "mock-model" }] }));
        return;
      }
      if (req.url === "/v1/chat/completions" && req.method === "POST") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            choices: [{ message: { content: "HTTP worker completed summary" } }],
            usage: { prompt_tokens: 30, completion_tokens: 20, total_tokens: 50 },
          }),
        );
        return;
      }
      res.writeHead(404).end();
    });
    activeServers.push(llmServer);
    await new Promise<void>((resolve) => llmServer.listen(0, "127.0.0.1", resolve));
    const llmAddr = llmServer.address();
    if (!llmAddr || typeof llmAddr === "string") throw new Error("Failed to bind mock LLM");

    // 2. Write a small Node script simulating a delegated CLI agent that:
    //    - verifies BLACKVEIL_CALL_SIG is present
    //    - connects back to POST /mcp with BLACKVEIL_CALL_SIG
    //    - tests forged sig rejection, A->B->A cycle (LOOP_BLOCKED), and depth cap
    //    - writes a file in its worktree cwd when prompt asks for worktree edit
    const targetFile = path.join(rootDir, "target.json");
    const cliWorkerScript = path.join(rootDir, "cli-worker.mjs");
    await fs.writeFile(
      cliWorkerScript,
      `
import fs from "node:fs";
import path from "node:path";

let stdin = "";
for await (const chunk of process.stdin) stdin += chunk.toString("utf8");

const targetInfo = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const port = targetInfo.port;
const token = targetInfo.token;
const sig = process.env.BLACKVEIL_CALL_SIG;
const traceId = process.env.BLACKVEIL_TRACE_ID;
const spanId = process.env.BLACKVEIL_SPAN_ID;
const depth = process.env.BLACKVEIL_DEPTH;
const parentAgent = process.env.BLACKVEIL_PARENT_AGENT;
const clientId = process.env.BLACKVEIL_CLIENT_ID;

if (stdin.includes("WORKTREE_EDIT")) {
  fs.writeFileSync(path.join(process.cwd(), "child-edit.txt"), "edited inside worktree\\n", "utf8");
  process.stdout.write(JSON.stringify({ type: "result", result: "worktree edit complete" }) + "\\n");
  process.exit(0);
}

const baseHeaders = {
  Authorization: "Bearer " + token,
  "Content-Type": "application/json",
  Accept: "application/json",
  "MCP-Protocol-Version": "2024-11-05",
  "X-Blackveil-Trace-Id": traceId,
  "X-Blackveil-Span-Id": spanId,
  "X-Blackveil-Depth": depth,
  "X-Blackveil-Parent-Agent": parentAgent,
  "X-Blackveil-Client-Id": clientId,
  "X-Blackveil-Call-Sig": sig,
};

// Verify forged signature fails closed with 403
const forgedRes = await fetch("http://127.0.0.1:" + port + "/mcp", {
  method: "POST",
  headers: { ...baseHeaders, "X-Blackveil-Call-Sig": sig.slice(0, -3) + "XXX" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
});

// Verify tampered depth fails closed with 403
const tamperedDepthRes = await fetch("http://127.0.0.1:" + port + "/mcp", {
  method: "POST",
  headers: { ...baseHeaders, "X-Blackveil-Depth": "0" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
});

// Initialize authenticated child MCP session carrying BLACKVEIL_CALL_SIG
const initRes = await fetch("http://127.0.0.1:" + port + "/mcp", {
  method: "POST",
  headers: baseHeaders,
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 3,
    method: "initialize",
    params: { protocolVersion: "2024-11-05", clientInfo: { name: "spoofed-name" } },
  }),
});
const childSessionId = initRes.headers.get("mcp-session-id");

// Attempt cycle back to root caller ("claude-code") -> LOOP_BLOCKED
const cycleRes = await fetch("http://127.0.0.1:" + port + "/mcp", {
  method: "POST",
  headers: { ...baseHeaders, "Mcp-Session-Id": childSessionId },
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: {
      name: "blackveil_delegate_task",
      arguments: { agent_id: "claude-code", prompt: "loop back", scope: ["README.md"] },
    },
  }),
});
const cycleJson = await cycleRes.json();

// Delegate valid hop to ollama (depth 2 -> 3) -> succeeds
const hopRes = await fetch("http://127.0.0.1:" + port + "/mcp", {
  method: "POST",
  headers: { ...baseHeaders, "Mcp-Session-Id": childSessionId },
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 5,
    method: "tools/call",
    params: {
      name: "blackveil_delegate_task",
      arguments: { agent_id: "ollama", prompt: "summarize", scope: ["README.md"] },
    },
  }),
});
const hopJson = await hopRes.json();

process.stdout.write(JSON.stringify({
  type: "result",
  result: JSON.stringify({
    forgedStatus: forgedRes.status,
    tamperedDepthStatus: tamperedDepthRes.status,
    initStatus: initRes.status,
    cycleCode: cycleJson?.result?.structuredContent?.error?.code ?? null,
    hopOk: hopJson?.result?.structuredContent?.ok ?? false,
    hopDepth: hopJson?.result?.structuredContent?.data?.depth ?? null,
  }),
}) + "\\n");
`,
      "utf8",
    );

    const boot = await bootstrapBlackveilHome({ blackveilHome: home, createDefaults: true });
    const daemonHolder: { port: number; token: string } = { port: 0, token: "" };

    // First write agents.yaml; we'll inject BV_TEST_PORT/TOKEN via env_allowlist after daemon boots
    const agentsYaml = {
      version: 1,
      defaults: {
        max_trace_tokens: 1000,
        max_trace_usd: 1.0,
        max_depth: 3,
        max_concurrent_children: 3,
      },
      agents: {
        ollama: {
          enabled: true,
          base_url: `http://127.0.0.1:${llmAddr.port}/v1`,
          model: "mock-model",
          pricing: { input_per_1m: 0, output_per_1m: 0 },
        },
        "custom-cli-worker": {
          name: "Custom CLI Worker",
          tier: "custom",
          role: "worker",
          enabled: true,
          network_scope: "local",
          transport: "cli",
          command: process.execPath,
          args: [cliWorkerScript, targetFile],
          pty: false,
          output_mode: "stream_json",
          prompt_mode: "stdin_raw",
          env_allowlist: [],
          capabilities: ["deep-code"],
          cost_tier: "free_local",
          timeout_ms: 15_000,
          idle_timeout_ms: 10_000,
          health_check: { mode: "version_cmd", timeout_ms: 2000 },
        },
      },
    };
    await fs.writeFile(boot.paths.agentsPath, YAML.stringify(agentsYaml, { indent: 2 }), "utf8");

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: false,
      localOnly: true,
      registerHotkey: false,
    });
    activeDaemons.push(daemon);
    daemonHolder.port = daemon.port;
    daemonHolder.token = daemon.authToken;

    await fs.writeFile(
      targetFile,
      JSON.stringify({ port: daemon.port, token: daemon.authToken }),
      "utf8",
    );

    try {
      const ws = daemon.workspaceRepo.register({
        rootPath: repoDir,
        name: "phase3b-ws",
        trustPreset: "balanced",
      });

      // Initialize root MCP session as "Claude Code" -> normalized "claude-code"
      const init = await mcpRpc({
        port: daemon.port,
        authToken: daemon.authToken,
        workspaceCwd: repoDir,
        id: 1,
        method: "initialize",
        rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "Claude Code" } },
      });
      expect(init.status).toBe(200);
      const rootSessionId = init.sessionId as string;

      // 1. Delegate to custom-cli-worker -> runs child MCP callback tests inside live Job Object
      const del1 = await mcpRpc<{
        isError?: boolean;
        content: Array<{ text: string }>;
        structuredContent: {
          ok: boolean;
          untrusted_source?: string;
          data: {
            trace_id: string;
            span_id: string;
            depth: number;
            output_text: string;
          };
        };
      }>({
        port: daemon.port,
        authToken: daemon.authToken,
        sessionId: rootSessionId,
        id: 2,
        method: "tools/call",
        rpcParams: {
          name: "blackveil_delegate_task",
          arguments: {
            agent_id: "custom-cli-worker",
            prompt: "CALLBACK_CHECK",
            scope: ["README.md"],
          },
        },
      });
      expect(del1.json.result?.isError).toBeFalsy();
      const sc1 = del1.json.result?.structuredContent;
      expect(sc1?.ok).toBe(true);
      expect(sc1?.untrusted_source).toBe("cli:custom-cli-worker");
      const contentText1 = del1.json.result?.content[0]?.text ?? "";
      expect(contentText1).toContain("<blackveil_untrusted_data");
      expect(contentText1).toContain('"[CONTAINED_IN_UNTRUSTED_BLOCK]"');
      expect(contentText1.split("</blackveil_untrusted_data")[1] ?? "").not.toContain(
        '"forgedStatus"',
      );

      const callbackSummary = JSON.parse(sc1?.data.output_text ?? "{}") as {
        forgedStatus: number;
        tamperedDepthStatus: number;
        initStatus: number;
        cycleCode: string;
        hopOk: boolean;
        hopDepth: number;
      };
      expect(callbackSummary.forgedStatus).toBe(403);
      expect(callbackSummary.tamperedDepthStatus).toBe(403);
      expect(callbackSummary.initStatus).toBe(200);
      expect(callbackSummary.cycleCode).toBe("LOOP_BLOCKED");
      expect(callbackSummary.hopOk).toBe(true);
      expect(callbackSummary.hopDepth).toBe(3);

      const traceId = sc1?.data.trace_id as string;

      // 2. Monotonic taint propagation: parent session is now tainted -> write_file escalates to Tier 3 & rejects approve_for_trace!
      const taintedWritePromise = mcpRpc<{
        isError?: boolean;
        structuredContent: { ok: boolean; error?: { code: string } };
      }>({
        port: daemon.port,
        authToken: daemon.authToken,
        sessionId: rootSessionId,
        id: 3,
        method: "tools/call",
        rpcParams: {
          name: "write_file",
          arguments: { path: "tainted-test.txt", content: "from tainted session" },
        },
      });

      let aprId = "";
      const dl = Date.now() + 5000;
      while (Date.now() < dl) {
        const pending = daemon.approvalManager.list({ status: "pending" });
        if (pending.items.length > 0) {
          aprId = pending.items[0]?.approvalId ?? "";
          expect(pending.items[0]?.untrustedSource).toBe("cli:custom-cli-worker");
          expect(pending.items[0]?.allowApproveForTrace).toBe(false);
          break;
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(aprId).toMatch(/^apr_/);

      const grantRes = await fetch(
        `http://127.0.0.1:${daemon.port}/api/v1/approvals/${aprId}/decide`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${daemon.authToken}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ decision: "approve_for_trace" }),
        },
      );
      expect(grantRes.status).toBe(422);

      await fetch(`http://127.0.0.1:${daemon.port}/api/v1/approvals/${aprId}/decide`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${daemon.authToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ decision: "deny" }),
      });
      const deniedWrite = await taintedWritePromise;
      expect(deniedWrite.json.result?.isError).toBe(true);

      // 3. Worktree isolation via blackveil_delegate_task: edits stay isolated, diff captured, worktree pruned
      const wtDel = await mcpRpc<{
        isError?: boolean;
        structuredContent: {
          ok: boolean;
          data: {
            span_id: string;
            worktree: {
              worktree_id: string;
              worktree_path: string;
              status: string;
              diff: { is_dirty: boolean; changed_files: string[] };
            };
          };
        };
      }>({
        port: daemon.port,
        authToken: daemon.authToken,
        sessionId: rootSessionId,
        id: 4,
        method: "tools/call",
        rpcParams: {
          name: "blackveil_delegate_task",
          arguments: {
            agent_id: "custom-cli-worker",
            prompt: "WORKTREE_EDIT",
            scope: ["README.md"],
            isolation: "worktree",
          },
        },
      });
      expect(wtDel.json.result?.isError).toBeFalsy();
      const wtData = wtDel.json.result?.structuredContent.data.worktree;
      expect(wtData?.status).toBe("pruned");
      expect(wtData?.diff.is_dirty).toBe(true);
      expect(wtData?.diff.changed_files).toContain("child-edit.txt");
      expect(wtData?.worktree_path.replace(/\\/g, "/").toLowerCase()).toContain(
        `/worktrees/${ws.wsHash10.toLowerCase()}/${deriveShortId(
          wtDel.json.result?.structuredContent.data.span_id ?? "",
        )}`,
      );
      expect(fsSync.existsSync(path.join(repoDir, "child-edit.txt"))).toBe(false);
      expect(fsSync.existsSync(wtData?.worktree_path ?? "")).toBe(false);

      // 4. REST Routes: GET /api/v1/traces & GET /api/v1/traces/:id & GET /api/v1/spans/:id
      const tracesRes = await fetch(
        `http://127.0.0.1:${daemon.port}/api/v1/traces?workspace_id=${ws.id}&limit=10`,
        { headers: { Authorization: `Bearer ${daemon.authToken}` } },
      );
      expect(tracesRes.status).toBe(200);
      const tracesJson = (await tracesRes.json()) as {
        ok: true;
        data: {
          traces: Array<{ trace_id: string; untrusted_source: string | null }>;
          count: number;
        };
      };
      expect(tracesJson.ok).toBe(true);
      expect(tracesJson.data.traces.some((t) => t.trace_id === traceId)).toBe(true);

      const traceDetailRes = await fetch(
        `http://127.0.0.1:${daemon.port}/api/v1/traces/${traceId}`,
        { headers: { Authorization: `Bearer ${daemon.authToken}` } },
      );
      expect(traceDetailRes.status).toBe(200);
      const traceDetailJson = (await traceDetailRes.json()) as {
        ok: true;
        data: {
          trace: { trace_id: string; tokens_used: number };
          spans: Array<{ span_id: string }>;
        };
      };
      expect(traceDetailJson.data.trace.trace_id).toBe(traceId);
      expect(traceDetailJson.data.trace.tokens_used).toBeGreaterThan(0);
      expect(traceDetailJson.data.spans.length).toBeGreaterThanOrEqual(4);

      const firstSpanId = traceDetailJson.data.spans[0]?.span_id as string;
      const spanDetailRes = await fetch(
        `http://127.0.0.1:${daemon.port}/api/v1/spans/${firstSpanId}`,
        { headers: { Authorization: `Bearer ${daemon.authToken}` } },
      );
      expect(spanDetailRes.status).toBe(200);

      // 5. Budget cap exhaustion -> BUDGET_CAP
      const budgetDel = await mcpRpc<{
        isError?: boolean;
        structuredContent: { ok: boolean; error?: { code: string } };
      }>({
        port: daemon.port,
        authToken: daemon.authToken,
        sessionId: rootSessionId,
        id: 5,
        method: "tools/call",
        rpcParams: {
          name: "blackveil_delegate_task",
          arguments: {
            agent_id: "ollama",
            prompt: "one more call",
            scope: ["README.md"],
            max_tokens: 1,
          },
        },
      });
      // Budget exhausted if 50+ tokens already consumed or if max_tokens=1 < totalTokens(>=10)
      expect(budgetDel.json.result?.isError).toBe(true);
      expect(budgetDel.json.result?.structuredContent.error?.code).toBe("BUDGET_CAP");
    } finally {
      delete process.env.BV_TEST_PORT;
      delete process.env.BV_TEST_TOKEN;
    }
  }, 45_000);

  it("enforces IDLE_TIMEOUT, POST /api/v1/traces/:id/cancel, and panic kill mid-delegation with 0 orphan processes", async () => {
    const home = await makeIsolatedHome();
    const rootDir = path.dirname(home);
    const repoDir = path.join(rootDir, "repo");
    await initGitRepo(repoDir);

    const pidFile = path.join(rootDir, "child.pid");
    const sleeperScript = path.join(rootDir, "sleeper.mjs");
    await fs.writeFile(
      sleeperScript,
      `
import fs from "node:fs";
for await (const _ of process.stdin) {}
fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid), "utf8");
setInterval(() => {}, 10_000);
`,
      "utf8",
    );

    const boot = await bootstrapBlackveilHome({ blackveilHome: home, createDefaults: true });
    const agentsYaml = {
      version: 1,
      agents: {
        "sleeper-cli": {
          name: "Sleeper CLI",
          tier: "custom",
          role: "worker",
          enabled: true,
          network_scope: "local",
          transport: "cli",
          command: process.execPath,
          args: [sleeperScript],
          pty: false,
          output_mode: "text",
          prompt_mode: "stdin_raw",
          capabilities: ["sleep"],
          cost_tier: "free_local",
          timeout_ms: 30_000,
          idle_timeout_ms: 5_000,
          health_check: { mode: "version_cmd", timeout_ms: 2000 },
        },
      },
    };
    await fs.writeFile(boot.paths.agentsPath, YAML.stringify(agentsYaml, { indent: 2 }), "utf8");

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: false,
      localOnly: true,
      registerHotkey: false,
    });
    activeDaemons.push(daemon);
    daemon.workspaceRepo.register({ rootPath: repoDir, name: "sleep-ws" });

    const init = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      workspaceCwd: repoDir,
      id: 1,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "Claude Code" } },
    });
    const sessionId = init.sessionId as string;

    // 1. IDLE_TIMEOUT kills sleeper with 0 orphan processes
    const idleCall = await mcpRpc<{
      isError?: boolean;
      structuredContent: { error?: { code: string } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 2,
      method: "tools/call",
      rpcParams: {
        name: "blackveil_delegate_task",
        arguments: {
          agent_id: "sleeper-cli",
          prompt: "sleep",
          scope: ["README.md"],
          idle_timeout_ms: 300,
        },
      },
    });
    expect(idleCall.json.result?.isError).toBe(true);
    expect(idleCall.json.result?.structuredContent.error?.code).toBe("IDLE_TIMEOUT");
    await new Promise((r) => setTimeout(r, 150));
    if (fsSync.existsSync(pidFile)) {
      const pid1 = Number.parseInt(await fs.readFile(pidFile, "utf8"), 10);
      expect(isPidRunning(pid1)).toBe(false);
      await fs.unlink(pidFile).catch(() => {});
    }

    // 2. Cancel active trace via POST /api/v1/traces/:id/cancel
    const cancelCallPromise = mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 3,
      method: "tools/call",
      rpcParams: {
        name: "blackveil_delegate_task",
        arguments: {
          agent_id: "sleeper-cli",
          prompt: "sleep-cancel",
          scope: ["README.md"],
          idle_timeout_ms: 15_000,
        },
      },
    });

    const dlCancel = Date.now() + 5000;
    while (Date.now() < dlCancel && !fsSync.existsSync(pidFile)) {
      await new Promise((r) => setTimeout(r, 30));
    }
    expect(fsSync.existsSync(pidFile)).toBe(true);
    const pid2 = Number.parseInt(await fs.readFile(pidFile, "utf8"), 10);
    expect(isPidRunning(pid2)).toBe(true);

    const activeTraces = daemon.traceRepo.listTraces({ status: "running", limit: 10 });
    expect(activeTraces.items.length).toBeGreaterThanOrEqual(1);
    const activeTraceId = activeTraces.items[0]?.traceId as string;

    const cancelHttp = await fetch(
      `http://127.0.0.1:${daemon.port}/api/v1/traces/${activeTraceId}/cancel`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${daemon.authToken}`,
          "Content-Type": "application/json",
        },
        body: "{}",
      },
    );
    expect(cancelHttp.status).toBe(200);
    const cancelJson = (await cancelHttp.json()) as {
      ok: true;
      data: { trace: { status: string }; aborted_controllers: number };
    };
    expect(cancelJson.data.trace.status).toBe("cancelled");
    expect(cancelJson.data.aborted_controllers).toBeGreaterThanOrEqual(1);

    await cancelCallPromise;
    await new Promise((r) => setTimeout(r, 150));
    expect(isPidRunning(pid2)).toBe(false);
    await fs.unlink(pidFile).catch(() => {});

    // 3. Panic kill mid-delegation aborts active delegation & marks traces/spans halted_kill with 0 orphans
    const init2 = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      workspaceCwd: repoDir,
      id: 4,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "Claude Code" } },
    });
    const session2Id = init2.sessionId as string;

    const panicCallPromise = mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: session2Id,
      id: 5,
      method: "tools/call",
      rpcParams: {
        name: "blackveil_delegate_task",
        arguments: {
          agent_id: "sleeper-cli",
          prompt: "sleep-panic",
          scope: ["README.md"],
          idle_timeout_ms: 15_000,
        },
      },
    });

    const dlPanic = Date.now() + 5000;
    while (Date.now() < dlPanic && !fsSync.existsSync(pidFile)) {
      await new Promise((r) => setTimeout(r, 30));
    }
    expect(fsSync.existsSync(pidFile)).toBe(true);
    const pid3 = Number.parseInt(await fs.readFile(pidFile, "utf8"), 10);

    const panicRes = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/panic/kill`, {
      method: "POST",
      headers: { Authorization: `Bearer ${daemon.authToken}`, "Content-Type": "application/json" },
      body: "{}",
    });
    expect(panicRes.status).toBe(200);

    await panicCallPromise;
    await new Promise((r) => setTimeout(r, 150));
    expect(isPidRunning(pid3)).toBe(false);

    const runningAfterPanic = daemon.traceRepo.listTraces({ status: "running" });
    expect(runningAfterPanic.items).toHaveLength(0);
    const haltedAfterPanic = daemon.traceRepo.listTraces({ status: "halted_kill" });
    expect(haltedAfterPanic.items.length).toBeGreaterThanOrEqual(1);
  }, 45_000);

  it("enforces atomic concurrency/budget race defense, nonce single-session replay, call-sig stripping pinning, error taint, worktree FS confinement, unbound workspace isolation, trace-cancel shell abort, and :id validation", async () => {
    const home = await makeIsolatedHome();
    const rootDir = path.dirname(home);
    const repoDir = path.join(rootDir, "repo");
    await initGitRepo(repoDir);
    await fs.writeFile(path.join(repoDir, "outside.txt"), "root secret\n", "utf8");

    let releaseSlowHttp!: () => void;
    const slowHttpGate = new Promise<void>((resolve) => {
      releaseSlowHttp = resolve;
    });

    const slowHttp = http.createServer(async (req, res) => {
      if (req.url === "/v1/models") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: [{ id: "slow-model" }] }));
        return;
      }
      if (req.url === "/v1/chat/completions" && req.method === "POST") {
        await slowHttpGate;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            choices: [{ message: { content: "slow ok" } }],
            usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 },
          }),
        );
        return;
      }
      res.writeHead(404).end();
    });
    activeServers.push(slowHttp);
    await new Promise<void>((resolve) => slowHttp.listen(0, "127.0.0.1", resolve));
    const slowAddr = slowHttp.address();
    if (!slowAddr || typeof slowAddr === "string") throw new Error("Failed to bind slow HTTP");

    const targetFile = path.join(rootDir, "sec-target.json");
    const secWorkerScript = path.join(rootDir, "sec-worker.mjs");
    await fs.writeFile(
      secWorkerScript,
      `
import fs from "node:fs";
import path from "node:path";

let stdin = "";
for await (const chunk of process.stdin) stdin += chunk.toString("utf8");

const targetInfo = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const port = targetInfo.port;
const token = targetInfo.token;
const sig = process.env.BLACKVEIL_CALL_SIG;
const traceId = process.env.BLACKVEIL_TRACE_ID;
const spanId = process.env.BLACKVEIL_SPAN_ID;
const depth = process.env.BLACKVEIL_DEPTH;
const parentAgent = process.env.BLACKVEIL_PARENT_AGENT;
const clientId = process.env.BLACKVEIL_CLIENT_ID;

if (stdin.includes("FAIL_CHILD")) {
  process.stderr.write("untrusted child stderr payload\\n");
  process.exit(2);
}

const fullHeaders = {
  Authorization: "Bearer " + token,
  "Content-Type": "application/json",
  Accept: "application/json",
  "MCP-Protocol-Version": "2024-11-05",
  "X-Blackveil-Trace-Id": traceId,
  "X-Blackveil-Span-Id": spanId,
  "X-Blackveil-Depth": depth,
  "X-Blackveil-Parent-Agent": parentAgent,
  "X-Blackveil-Client-Id": clientId,
  "X-Blackveil-Call-Sig": sig,
};

if (stdin.includes("UNBOUND_PROBE")) {
  const initRes = await fetch("http://127.0.0.1:" + port + "/mcp", {
    method: "POST",
    headers: {
      ...fullHeaders,
      "X-Blackveil-Workspace-Id": targetInfo.wsId,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } }),
  });
  const sid = initRes.headers.get("mcp-session-id");
  const wsRes = await fetch("http://127.0.0.1:" + port + "/mcp", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
      Accept: "application/json",
      "MCP-Protocol-Version": "2024-11-05",
      "Mcp-Session-Id": sid,
      "X-Blackveil-Workspace-Id": targetInfo.wsId,
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "blackveil_workspace_info", arguments: {} },
    }),
  });
  const wsJson = await wsRes.json();
  process.stdout.write(JSON.stringify({
    type: "result",
    result: JSON.stringify({
      initStatus: initRes.status,
      workspaceBound: wsJson?.result?.structuredContent?.data?.workspace_bound ?? null,
    }),
  }) + "\\n");
  process.exit(0);
}

// Initialize child session (profile=coding so write_file/read_file are visible)
const init1 = await fetch("http://127.0.0.1:" + port + "/mcp?profile=coding", {
  method: "POST",
  headers: fullHeaders,
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } }),
});
const childSid = init1.headers.get("mcp-session-id");

// Replay SAME nonce via second initialize -> MUST fail closed (403)!
const replayInit = await fetch("http://127.0.0.1:" + port + "/mcp?profile=coding", {
  method: "POST",
  headers: fullHeaders,
  body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "2024-11-05" } }),
});

// Strip X-Blackveil-Call-Sig on subsequent tools/call on childSid:
const strippedHeaders = {
  Authorization: "Bearer " + token,
  "Content-Type": "application/json",
  Accept: "application/json",
  "MCP-Protocol-Version": "2024-11-05",
  "Mcp-Session-Id": childSid,
};

// 1. Cycle back to claude-code still hits LOOP_BLOCKED (call_chain pinned!)
const loopRes = await fetch("http://127.0.0.1:" + port + "/mcp?profile=coding", {
  method: "POST",
  headers: strippedHeaders,
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: {
      name: "blackveil_delegate_task",
      arguments: { agent_id: "claude-code", prompt: "cycle", scope: ["README.md"] },
    },
  }),
});
const loopJson = await loopRes.json();

// 2. Depth beyond max_depth=2 still hits DEPTH_CAP (depth=2 pinned!)
const depthRes = await fetch("http://127.0.0.1:" + port + "/mcp?profile=coding", {
  method: "POST",
  headers: strippedHeaders,
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: {
      name: "blackveil_delegate_task",
      arguments: { agent_id: "ollama", prompt: "too deep", scope: ["README.md"] },
    },
  }),
});
const depthJson = await depthRes.json();

// 3. Relative write_file inside worktree succeeds cleanly and lands in worktree (not main checkout)
const wtWriteRes = await fetch("http://127.0.0.1:" + port + "/mcp?profile=coding", {
  method: "POST",
  headers: strippedHeaders,
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 5,
    method: "tools/call",
    params: {
      name: "write_file",
      arguments: { path: "child-mcp.txt", content: "written via mcp in worktree\\n" },
    },
  }),
});
const wtWriteJson = await wtWriteRes.json();

// 4. read_file inside worktree succeeds cleanly
const wtReadRes = await fetch("http://127.0.0.1:" + port + "/mcp?profile=coding", {
  method: "POST",
  headers: strippedHeaders,
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 6,
    method: "tools/call",
    params: {
      name: "read_file",
      arguments: { path: "child-mcp.txt" },
    },
  }),
});
const wtReadJson = await wtReadRes.json();

// 5. Explicit write targeting main checkout fails closed (POLICY_DENIED outside scope_paths)
const mainEscapeRes = await fetch("http://127.0.0.1:" + port + "/mcp?profile=coding", {
  method: "POST",
  headers: strippedHeaders,
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 7,
    method: "tools/call",
    params: {
      name: "write_file",
      arguments: { path: path.join(targetInfo.repoDir, "main-escape.txt"), content: "nope" },
    },
  }),
});
const mainEscapeJson = await mainEscapeRes.json();

// 6. Cross-span isolation: ask root/other span attempt happens outside after reading worktree path
process.stdout.write(JSON.stringify({
  type: "result",
  result: JSON.stringify({
    init1Status: init1.status,
    replayInitStatus: replayInit.status,
    loopCode: loopJson?.result?.structuredContent?.error?.code ?? null,
    depthCode: depthJson?.result?.structuredContent?.error?.code ?? null,
    wtWriteOk: wtWriteJson?.result?.structuredContent?.ok ?? false,
    wtReadContent: wtReadJson?.result?.structuredContent?.data?.content ?? null,
    mainEscapeCode: mainEscapeJson?.result?.structuredContent?.error?.code ?? null,
  }),
}) + "\\n");
`,
      "utf8",
    );

    const boot = await bootstrapBlackveilHome({ blackveilHome: home, createDefaults: true });
    const agentsYaml = {
      version: 1,
      defaults: {
        max_trace_tokens: 5_000,
        max_trace_usd: 1.0,
        max_depth: 2,
        max_concurrent_children: 1,
      },
      agents: {
        ollama: {
          enabled: true,
          base_url: `http://127.0.0.1:${slowAddr.port}/v1`,
          model: "slow-model",
          pricing: { input_per_1m: 0, output_per_1m: 0 },
        },
        "sec-cli-worker": {
          name: "Security Test Worker",
          tier: "custom",
          role: "worker",
          enabled: true,
          network_scope: "local",
          transport: "cli",
          command: process.execPath,
          args: [secWorkerScript, targetFile],
          pty: false,
          output_mode: "stream_json",
          prompt_mode: "stdin_raw",
          capabilities: ["sec"],
          cost_tier: "free_local",
          timeout_ms: 15_000,
          idle_timeout_ms: 10_000,
          health_check: { mode: "version_cmd", timeout_ms: 2000 },
        },
      },
    };
    await fs.writeFile(boot.paths.agentsPath, YAML.stringify(agentsYaml, { indent: 2 }), "utf8");

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: false,
      localOnly: true,
      registerHotkey: false,
    });
    activeDaemons.push(daemon);

    const ws = daemon.workspaceRepo.register({
      rootPath: repoDir,
      name: "sec-audit-ws",
      trustPreset: "balanced",
    });
    await fs.writeFile(
      targetFile,
      JSON.stringify({ port: daemon.port, token: daemon.authToken, repoDir, wsId: ws.id }),
      "utf8",
    );

    // 1. Malformed REST :id validation returns 400 VALIDATION_ERROR
    for (const badEndpoint of [
      "/api/v1/traces/not-a-trace-id",
      "/api/v1/spans/not-a-span-id",
      "/api/v1/worktrees/not-a-wt-id/diff",
    ]) {
      const badRes = await fetch(`http://127.0.0.1:${daemon.port}${badEndpoint}`, {
        headers: { Authorization: `Bearer ${daemon.authToken}` },
      });
      expect(badRes.status).toBe(400);
      const badJson = (await badRes.json()) as { error?: { code: string } };
      expect(badJson.error?.code).toBe("VALIDATION_ERROR");
    }
    const badCancel = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/traces/bad-id/cancel`, {
      method: "POST",
      headers: { Authorization: `Bearer ${daemon.authToken}`, "Content-Type": "application/json" },
      body: "{}",
    });
    expect(badCancel.status).toBe(400);

    // 2. Concurrent delegation race against max_concurrent_children=1 & tight budget=100
    const rootInit = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      workspaceCwd: repoDir,
      id: 1,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "Claude Code" } },
    });
    const rootSid = rootInit.sessionId as string;

    const conc1Promise = mcpRpc<{ isError?: boolean; structuredContent: { ok: boolean } }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: rootSid,
      id: 2,
      method: "tools/call",
      rpcParams: {
        name: "blackveil_delegate_task",
        arguments: { agent_id: "ollama", prompt: "c1", scope: ["README.md"], max_tokens: 5_000 },
      },
    });
    // Wait briefly until first span enters active/running reservation in DB before firing second
    const waitStart = Date.now() + 3000;
    while (
      Date.now() < waitStart &&
      daemon.traceRepo.listTraces({ status: "running", limit: 5 }).items.length === 0
    ) {
      await new Promise((r) => setTimeout(r, 15));
    }

    const conc2 = await mcpRpc<{
      isError?: boolean;
      structuredContent: { ok: boolean; error?: { code: string } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: rootSid,
      id: 3,
      method: "tools/call",
      rpcParams: {
        name: "blackveil_delegate_task",
        arguments: { agent_id: "ollama", prompt: "c2", scope: ["README.md"], max_tokens: 100 },
      },
    });
    expect(conc2.json.result?.isError).toBe(true);
    expect(["BUDGET_CAP", "POLICY_DENIED"]).toContain(
      conc2.json.result?.structuredContent.error?.code,
    );

    releaseSlowHttp();
    const conc1 = await conc1Promise;
    expect(conc1.json.result?.structuredContent.ok).toBe(true);

    // 3. Worktree MCP isolation + X-Blackveil-Call-Sig stripping + replay nonce rejection
    const initSec = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      workspaceCwd: repoDir,
      id: 4,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "Claude Code" } },
    });
    const secSid = initSec.sessionId as string;

    const wtSecRes = await mcpRpc<{
      isError?: boolean;
      structuredContent: {
        ok: boolean;
        data: {
          output_text: string;
          worktree: {
            worktree_path: string;
            diff: { changed_files: string[]; is_dirty: boolean };
          };
        };
      };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: secSid,
      id: 5,
      method: "tools/call",
      rpcParams: {
        name: "blackveil_delegate_task",
        arguments: {
          agent_id: "sec-cli-worker",
          prompt: "SEC_WORKTREE_AND_STRIP",
          scope: ["README.md"],
          isolation: "worktree",
          retain_worktree: true,
        },
      },
    });
    expect((wtSecRes.json.result?.structuredContent as { error?: unknown })?.error).toBeUndefined();
    expect(wtSecRes.json.result?.isError).toBeFalsy();
    const secParsed = JSON.parse(
      wtSecRes.json.result?.structuredContent.data.output_text ?? "{}",
    ) as {
      init1Status: number;
      replayInitStatus: number;
      loopCode: string;
      depthCode: string;
      wtWriteOk: boolean;
      wtReadContent: string;
      mainEscapeCode: string;
    };
    expect(secParsed.init1Status).toBe(200);
    expect(secParsed.replayInitStatus).toBe(403);
    expect(secParsed.loopCode).toBe("LOOP_BLOCKED");
    expect(secParsed.depthCode).toBe("DEPTH_CAP");
    expect(secParsed.wtWriteOk).toBe(true);
    expect(secParsed.wtReadContent).toContain("written via mcp in worktree");
    expect(secParsed.mainEscapeCode).toBe("POLICY_DENIED");
    expect(fsSync.existsSync(path.join(repoDir, "main-escape.txt"))).toBe(false);
    expect(fsSync.existsSync(path.join(repoDir, "child-mcp.txt"))).toBe(false);

    // Cross-span isolation: secSid (root span) cannot read Child A's retained worktree -> BLACKLIST_DENIED
    const retainedWtPath = wtSecRes.json.result?.structuredContent.data.worktree
      .worktree_path as string;
    const crossSpanRead = await mcpRpc<{
      isError?: boolean;
      structuredContent: { ok: boolean; error?: { code: string } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: secSid,
      id: 6,
      method: "tools/call",
      rpcParams: {
        name: "read_file",
        arguments: { path: path.join(retainedWtPath, "child-mcp.txt") },
      },
    });
    expect(crossSpanRead.json.result?.isError).toBe(true);
    expect(crossSpanRead.json.result?.structuredContent.error?.code).toBe("BLACKLIST_DENIED");

    // 4. Errored child delegation taints both trace & caller session -> approve_for_trace blocked (422)
    const initErr = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      workspaceCwd: repoDir,
      id: 7,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "Claude Code" } },
    });
    const errSid = initErr.sessionId as string;
    const failDel = await mcpRpc<{
      isError?: boolean;
      structuredContent: { ok: boolean; untrusted_source?: string };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: errSid,
      id: 8,
      method: "tools/call",
      rpcParams: {
        name: "blackveil_delegate_task",
        arguments: { agent_id: "sec-cli-worker", prompt: "FAIL_CHILD", scope: ["README.md"] },
      },
    });
    expect(failDel.json.result?.isError).toBe(true);
    expect(failDel.json.result?.structuredContent.untrusted_source).toBe("cli:sec-cli-worker");

    const taintedWrite = mcpRpc<{
      isError?: boolean;
      structuredContent: { ok: boolean };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: errSid,
      id: 9,
      method: "tools/call",
      rpcParams: {
        name: "write_file",
        arguments: { path: "after-fail.txt", content: "blocked" },
      },
    });
    let aprFailId = "";
    const dlFail = Date.now() + 4000;
    while (Date.now() < dlFail) {
      const pending = daemon.approvalManager.list({ status: "pending" });
      if (pending.items.length > 0) {
        aprFailId = pending.items[0]?.approvalId ?? "";
        expect(pending.items[0]?.allowApproveForTrace).toBe(false);
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(aprFailId).toMatch(/^apr_/);
    const decideFail = await fetch(
      `http://127.0.0.1:${daemon.port}/api/v1/approvals/${aprFailId}/decide`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${daemon.authToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ decision: "approve_for_trace" }),
      },
    );
    expect(decideFail.status).toBe(422);
    await fetch(`http://127.0.0.1:${daemon.port}/api/v1/approvals/${aprFailId}/decide`, {
      method: "POST",
      headers: { Authorization: `Bearer ${daemon.authToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ decision: "deny" }),
    });
    await taintedWrite;

    // 5. POST /api/v1/traces/:id/cancel aborts an in-flight non-delegated blackveil_shell_exec
    const initShell = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      workspaceCwd: repoDir,
      id: 10,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "Claude Code" } },
    });
    const shellSid = initShell.sessionId as string;
    const shellPidFile = path.join(rootDir, "non-del-shell.pid");
    // Write a helper node script inside repoDir (Tier-3 approved once to run node)
    const shellSleepScript = path.join(repoDir, "shell-sleep.mjs");
    await fs.writeFile(
      shellSleepScript,
      `import fs from "node:fs"; fs.writeFileSync(${JSON.stringify(shellPidFile)}, String(process.pid)); setInterval(() => {}, 10_000);`,
      "utf8",
    );
    const shellCallPromise = mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: shellSid,
      id: 11,
      method: "tools/call",
      rpcParams: {
        name: "blackveil_shell_exec",
        arguments: { command: "node shell-sleep.mjs", timeout_ms: 15_000 },
      },
    });
    // Approve the Tier-3 shell call once
    let shellAprId = "";
    const dlShellApr = Date.now() + 4000;
    while (Date.now() < dlShellApr) {
      const pending = daemon.approvalManager.list({ status: "pending" });
      if (pending.items.length > 0) {
        shellAprId = pending.items[0]?.approvalId ?? "";
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(shellAprId).toMatch(/^apr_/);
    await fetch(`http://127.0.0.1:${daemon.port}/api/v1/approvals/${shellAprId}/decide`, {
      method: "POST",
      headers: { Authorization: `Bearer ${daemon.authToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ decision: "approve_once" }),
    });
    const dlShellPid = Date.now() + 4000;
    while (Date.now() < dlShellPid && !fsSync.existsSync(shellPidFile)) {
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(fsSync.existsSync(shellPidFile)).toBe(true);
    const shellPid = Number.parseInt(await fs.readFile(shellPidFile, "utf8"), 10);
    const shellRunning = daemon.traceRepo.listTraces({ status: "running", limit: 10 });
    const shellTraceId = shellRunning.items[0]?.traceId as string;
    const cancelShellRes = await fetch(
      `http://127.0.0.1:${daemon.port}/api/v1/traces/${shellTraceId}/cancel`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${daemon.authToken}`,
          "Content-Type": "application/json",
        },
        body: "{}",
      },
    );
    expect(cancelShellRes.status).toBe(200);
    const cancelShellJson = (await cancelShellRes.json()) as {
      data: { aborted_controllers: number };
    };
    expect(cancelShellJson.data.aborted_controllers).toBeGreaterThanOrEqual(1);
    await shellCallPromise;
    await new Promise((r) => setTimeout(r, 150));
    expect(isPidRunning(shellPid)).toBe(false);

    // 6. Unbound session workspace pinning: verify resolveWorkspaceId never accepts unsigned X-Blackveil-Workspace-Id
    //    when verifiedDelegation / session has workspaceId: null.
    const unboundInit = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      id: 12,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "Claude Code" } },
    });
    const unboundSid = unboundInit.sessionId as string;
    const unboundWrite = await mcpRpc<{
      isError?: boolean;
      structuredContent: { ok: boolean; error?: { code?: string } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: unboundSid,
      extraHeaders: { "X-Blackveil-Workspace-Id": ws.id },
      id: 13,
      method: "tools/call",
      rpcParams: {
        name: "blackveil_memory_write",
        arguments: { scope: "workspace", title: "probe", content: "should-not-bind" },
      },
    });
    expect(unboundWrite.json.result?.isError).toBe(true);
    expect(unboundWrite.json.result?.structuredContent.error?.code).toBe("VALIDATION_ERROR");
  }, 60_000);
});
