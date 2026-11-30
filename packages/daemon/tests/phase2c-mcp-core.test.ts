import fsSync from "node:fs";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { deriveShortId, generateId } from "@blackveil/shared";
import { afterEach, describe, expect, it } from "vitest";
import { BlackveilDaemon, resolveDirectArgvExecutable } from "../src/index.js";

const tempHomes: string[] = [];
const activeDaemons: BlackveilDaemon[] = [];

async function makeIsolatedHome(): Promise<string> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "bv-daemon-2c-"));
  tempHomes.push(root);
  return path.join(root, "blackveil-home");
}

function extractSetCookieValue(setCookieHeader: string | null, name: string): string | null {
  if (!setCookieHeader) return null;
  const firstSegment = setCookieHeader.split(";")[0] ?? "";
  const eqIdx = firstSegment.indexOf("=");
  if (eqIdx === -1) return null;
  if (firstSegment.slice(0, eqIdx).trim() !== name) return null;
  return firstSegment.slice(eqIdx + 1).trim();
}

interface HttpRawResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  bodyText: string;
}

async function rawHttpRequest(options: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
}): Promise<HttpRawResponse> {
  return new Promise((resolve, reject) => {
    let settled = false;
    let responseStarted = false;
    let resRef: http.IncomingMessage | null = null;
    const chunks: Buffer[] = [];

    const finishResolve = (res: http.IncomingMessage): void => {
      if (settled) return;
      settled = true;
      resolve({
        status: res.statusCode ?? 0,
        headers: res.headers,
        bodyText: Buffer.concat(chunks).toString("utf8"),
      });
    };

    const finishReject = (err: unknown): void => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const bodyBuf = options.body !== undefined ? Buffer.from(options.body, "utf8") : undefined;

    const req = http.request(
      {
        host: "127.0.0.1",
        port: options.port,
        method: options.method,
        path: options.path,
        headers: {
          Connection: "close",
          ...options.headers,
          ...(bodyBuf !== undefined ? { "Content-Length": String(bodyBuf.byteLength) } : {}),
        },
        agent: false,
      },
      (res) => {
        responseStarted = true;
        resRef = res;
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.once("end", () => finishResolve(res));
        res.once("close", () => {
          if (!settled && res.statusCode && chunks.length > 0) {
            finishResolve(res);
          }
        });
      },
    );

    req.once("error", (err) => {
      const code = (err as NodeJS.ErrnoException).code;
      if (
        (code === "ECONNRESET" || code === "EPIPE" || code === "ECONNABORTED") &&
        (responseStarted || resRef !== null)
      ) {
        return;
      }
      finishReject(err);
    });

    if (bodyBuf === undefined || bodyBuf.byteLength <= 64 * 1024) {
      if (bodyBuf !== undefined) {
        req.write(bodyBuf);
      }
      req.end();
      return;
    }

    req.flushHeaders();
    const chunkSize = 16 * 1024;
    let offset = 0;
    const pump = (): void => {
      if (settled || req.destroyed) return;
      if (offset >= bodyBuf.byteLength) {
        req.end();
        return;
      }
      const nextEnd = Math.min(offset + chunkSize, bodyBuf.byteLength);
      const ok = req.write(bodyBuf.subarray(offset, nextEnd));
      offset = nextEnd;
      if (ok) {
        setTimeout(pump, 1);
      } else {
        req.once("drain", () => setTimeout(pump, 1));
      }
    };
    setTimeout(pump, 10);
  });
}

async function mcpRpc<TResult = Record<string, unknown>>(params: {
  port: number;
  authToken?: string;
  cookie?: string;
  csrf?: string;
  sessionId?: string;
  profile?: string;
  workspaceCwd?: string;
  accept?: string;
  id?: string | number;
  method: string;
  rpcParams?: unknown;
}): Promise<{
  status: number;
  sessionId: string | null;
  headers: Headers;
  rawText: string;
  json: {
    jsonrpc: "2.0";
    id: string | number;
    result?: TResult;
    error?: { code: number; message: string; data?: unknown };
  };
}> {
  const query = params.profile ? `?profile=${encodeURIComponent(params.profile)}` : "";
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: params.accept ?? "application/json",
    "MCP-Protocol-Version": "2024-11-05",
  };
  if (params.authToken) {
    headers.Authorization = `Bearer ${params.authToken}`;
  }
  if (params.cookie) {
    headers.Cookie = `bv_session=${params.cookie}`;
  }
  if (params.csrf) {
    headers["X-Blackveil-Csrf"] = params.csrf;
  }
  if (params.sessionId) {
    headers["Mcp-Session-Id"] = params.sessionId;
  }
  if (params.workspaceCwd) {
    headers["X-Blackveil-Cwd"] = params.workspaceCwd;
  }

  const res = await fetch(`http://127.0.0.1:${params.port}/mcp${query}`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      jsonrpc: "2.0",
      ...(params.id !== undefined ? { id: params.id } : {}),
      method: params.method,
      ...(params.rpcParams !== undefined ? { params: params.rpcParams } : {}),
    }),
  });

  const rawText = await res.text();
  const parsed = rawText.trim().length > 0 ? JSON.parse(rawText) : {};
  return {
    status: res.status,
    sessionId: res.headers.get("mcp-session-id"),
    headers: res.headers,
    rawText,
    json: parsed,
  };
}

afterEach(async () => {
  while (activeDaemons.length > 0) {
    const daemon = activeDaemons.pop();
    if (daemon) {
      await daemon.stop().catch(() => {});
    }
  }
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

describe("Phase 2C Streamable HTTP /mcp Protocol, Perimeter, Profiles & Sessions", () => {
  it("completes initialize handshake, notifications/initialized, ping, tools/list, resources, prompts, SSE GET, and DELETE teardown", async () => {
    const home = await makeIsolatedHome();
    const wsDir = path.join(path.dirname(home), "ws");
    await fs.mkdir(wsDir, { recursive: true });

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
    });
    activeDaemons.push(daemon);
    const ws = daemon.workspaceRepo.register({ rootPath: wsDir, name: "ws-mcp" });

    // 1. initialize (profile=coding)
    const init = await mcpRpc<{
      protocolVersion: string;
      capabilities: { tools?: { listChanged?: boolean }; resources?: object; prompts?: object };
      serverInfo: { name: string; version: string };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      profile: "coding",
      workspaceCwd: wsDir,
      id: 1,
      method: "initialize",
      rpcParams: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "Claude Desktop", version: "1.0.0" },
      },
    });
    expect(init.status).toBe(200);
    expect(init.sessionId).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(init.headers.get("access-control-allow-origin")).toBeNull();
    expect(init.json.result?.protocolVersion).toBe("2024-11-05");
    expect(init.json.result?.serverInfo.name).toBe("blackveil-kernel");
    expect(init.json.result?.capabilities.tools?.listChanged).toBe(true);
    expect(init.json.result?.capabilities.resources).toEqual({});
    expect(init.json.result?.capabilities.prompts).toEqual({});

    const sessionId = init.sessionId as string;

    // 2. notifications/initialized -> 202 Accepted
    const notif = await fetch(`http://127.0.0.1:${daemon.port}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2024-11-05",
        "Mcp-Session-Id": sessionId,
      },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });
    expect(notif.status).toBe(202);

    // 3. ping -> {}
    const ping = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 2,
      method: "ping",
    });
    expect(ping.status).toBe(200);
    expect(ping.json.result).toEqual({});

    // 4. tools/list returns valid JSON Schemas without $schema key
    const listRes = await mcpRpc<{
      tools: Array<{ name: string; description: string; inputSchema: Record<string, unknown> }>;
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 3,
      method: "tools/list",
    });
    expect(listRes.status).toBe(200);
    const toolNames = (listRes.json.result?.tools ?? []).map((t) => t.name);
    expect(toolNames).toContain("memory_search");
    expect(toolNames).toContain("memory_store");
    expect(toolNames).toContain("read_file");
    expect(toolNames).toContain("write_file");
    expect(toolNames).toContain("execute_command");
    expect(toolNames).toContain("snapshot_create");
    expect(toolNames).not.toContain("snapshot_rollback");
    expect(toolNames).toContain("snapshot_list");

    const rollbackDenied = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 4,
      method: "tools/call",
      rpcParams: {
        name: "snapshot_rollback",
        arguments: { snapshot_id: "snp_01J00000000000000000000000" },
      },
    });
    expect(rollbackDenied.json.error?.code).toBe(-32601);
    for (const tool of listRes.json.result?.tools ?? []) {
      expect(tool.inputSchema.type).toBe("object");
      expect("$schema" in tool.inputSchema).toBe(false);
    }

    // 5. bridge profile excludes filesystem/shell/snapshot mutation tools & rejects calls outside profile
    const bridgeInit = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      profile: "bridge",
      id: 10,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "bridge-client" } },
    });
    const bridgeSessionId = bridgeInit.sessionId as string;
    const bridgeTools = await mcpRpc<{ tools: Array<{ name: string }> }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: bridgeSessionId,
      id: 11,
      method: "tools/list",
    });
    const bridgeNames = (bridgeTools.json.result?.tools ?? []).map((t) => t.name);
    expect(bridgeNames).toEqual([
      "memory_search",
      "memory_store",
      "memory_get",
      "memory_delete",
      "blackveil_delegate_task",
      "blackveil_agents_list",
      "blackveil_trace_status",
      "snapshot_list",
    ]);

    const deniedProfileCall = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: bridgeSessionId,
      id: 12,
      method: "tools/call",
      rpcParams: { name: "write_file", arguments: { path: "a.txt", content: "x" } },
    });
    expect(deniedProfileCall.json.error?.code).toBe(-32601);
    expect(deniedProfileCall.json.error?.message).toContain("TOOL_NOT_IN_PROFILE");

    // 6. resources/list & resources/read + prompts/list & prompts/get
    const resourcesRes = await mcpRpc<{ resources: Array<{ uri: string }> }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 20,
      method: "resources/list",
    });
    expect((resourcesRes.json.result?.resources ?? []).map((r) => r.uri)).toContain(
      "blackveil://workspace/state",
    );

    const policyResource = await mcpRpc<{ contents: Array<{ uri: string; text: string }> }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 21,
      method: "resources/read",
      rpcParams: { uri: "blackveil://policy/summary" },
    });
    expect(policyResource.json.result?.contents[0]?.uri).toBe("blackveil://policy/summary");
    expect(policyResource.json.result?.contents[0]?.text).toContain(ws.trustPreset);

    const promptsRes = await mcpRpc<{ prompts: Array<{ name: string }> }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 22,
      method: "prompts/list",
    });
    expect((promptsRes.json.result?.prompts ?? []).map((p) => p.name)).toContain(
      "blackveil_handoff_summary",
    );

    // 7. GET /mcp SSE stream (requires Accept: text/event-stream and valid Mcp-Session-Id)
    const getNoAccept = await fetch(`http://127.0.0.1:${daemon.port}/mcp`, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Mcp-Session-Id": sessionId,
        Accept: "application/json",
      },
    });
    expect(getNoAccept.status).toBe(406);

    const sseAbort = new AbortController();
    const sseRes = await fetch(`http://127.0.0.1:${daemon.port}/mcp`, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Mcp-Session-Id": sessionId,
        Accept: "text/event-stream",
      },
      signal: sseAbort.signal,
    });
    expect(sseRes.status).toBe(200);
    expect(sseRes.headers.get("content-type")).toContain("text/event-stream");
    expect(sseRes.headers.get("access-control-allow-origin")).toBeNull();
    const sseReader = sseRes.body?.getReader();
    const firstChunk = await sseReader?.read();
    expect(new TextDecoder().decode(firstChunk?.value)).toContain(": connected");
    sseAbort.abort();

    // 8. DELETE /mcp terminates session; subsequent requests fail with 404
    const delRes = await fetch(`http://127.0.0.1:${daemon.port}/mcp`, {
      method: "DELETE",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Mcp-Session-Id": sessionId,
      },
    });
    expect(delRes.status).toBe(200);

    const afterDelete = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 99,
      method: "ping",
    });
    expect(afterDelete.status).toBe(404);
  }, 20_000);

  it("enforces /mcp perimeter (Host, Origin, Bearer / session cookie + CSRF, 1 MB body limit, zero CORS)", async () => {
    const home = await makeIsolatedHome();
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
    });
    activeDaemons.push(daemon);

    // 1. Unauthenticated -> 401
    const unauth = await fetch(`http://127.0.0.1:${daemon.port}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("access-control-allow-origin")).toBeNull();

    // 2. Host spoofing rejected
    const badHost = await rawHttpRequest({
      port: daemon.port,
      method: "POST",
      path: "/mcp",
      headers: {
        Host: "evil.localhost:4242",
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    expect(badHost.status).toBe(403);
    expect(badHost.headers["access-control-allow-origin"]).toBeUndefined();

    // 3. Non-loopback Origin rejected
    const badOrigin = await rawHttpRequest({
      port: daemon.port,
      method: "POST",
      path: "/mcp",
      headers: {
        Host: `127.0.0.1:${daemon.port}`,
        Origin: "https://attacker.example",
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    expect(badOrigin.status).toBe(403);
    expect(badOrigin.headers["access-control-allow-origin"]).toBeUndefined();

    // 4. Loopback session cookie + X-Blackveil-Csrf works (and missing CSRF fails 403)
    const ticketRes = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/auth/ticket`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    const ticket = ((await ticketRes.json()) as { data: { ticket: string } }).data.ticket;
    const cbRes = await fetch(
      `http://127.0.0.1:${daemon.port}/auth/callback?ticket=${encodeURIComponent(ticket)}`,
      { redirect: "manual" },
    );
    const cookie = extractSetCookieValue(cbRes.headers.get("set-cookie"), "bv_session") as string;
    const sessionRes = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/auth/session`, {
      headers: { Cookie: `bv_session=${cookie}` },
    });
    const csrf = ((await sessionRes.json()) as { data: { csrf_token: string } }).data.csrf_token;

    const missingCsrf = await mcpRpc({
      port: daemon.port,
      cookie,
      id: 1,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "browser-test" } },
    });
    expect(missingCsrf.status).toBe(403);

    const missingSessionPing = await mcpRpc({
      port: daemon.port,
      cookie,
      csrf,
      id: 2,
      method: "ping",
    });
    expect(missingSessionPing.status).toBe(400);

    const browserInit = await mcpRpc({
      port: daemon.port,
      cookie,
      csrf,
      id: 3,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "browser-test" } },
    });
    expect(browserInit.status).toBe(200);
    const browserSessionId = browserInit.sessionId as string;

    const withCsrf = await mcpRpc({
      port: daemon.port,
      cookie,
      csrf,
      sessionId: browserSessionId,
      id: 4,
      method: "ping",
    });
    expect(withCsrf.status).toBe(200);
    expect(withCsrf.json.result).toEqual({});

    // Cross-principal isolation: Bearer caller cannot use or delete a bv_session MCP session
    const crossPrincipalPost = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: browserSessionId,
      id: 5,
      method: "ping",
    });
    expect(crossPrincipalPost.status).toBe(403);

    const crossPrincipalDel = await fetch(`http://127.0.0.1:${daemon.port}/mcp`, {
      method: "DELETE",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Mcp-Session-Id": browserSessionId,
      },
    });
    expect(crossPrincipalDel.status).toBe(403);

    // 5. > 1 MB payload rejected with 413
    const oversizedPayload = JSON.stringify({
      jsonrpc: "2.0",
      id: 3,
      method: "ping",
      params: { pad: "x".repeat(1_100_000) },
    });
    const oversizedRes = await rawHttpRequest({
      port: daemon.port,
      method: "POST",
      path: "/mcp",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
      },
      body: oversizedPayload,
    });
    expect(oversizedRes.status).toBe(413);
  }, 20_000);
});

describe("Phase 2C End-to-End 10-Stage PolicyPipeline via MCP", () => {
  it("dispatches memory tools, enforces FileLockManager + pre-mutation snapshot on write_file, snapshot rollback, blacklist denial, and secret redaction", async () => {
    const home = await makeIsolatedHome();
    const wsDir = path.join(path.dirname(home), "workspace");
    await fs.mkdir(wsDir, { recursive: true });
    const targetFile = path.join(wsDir, "app.ts");
    await fs.writeFile(targetFile, "export const v = 1;\n", "utf8");

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
    });
    activeDaemons.push(daemon);

    const secretVal = "sk-live-vault-secret-2c-998877";
    daemon.redactor.registerSecret(secretVal, "vault.test_key");

    const ws = daemon.workspaceRepo.register({
      rootPath: wsDir,
      name: "mcp-ws",
      trustPreset: "balanced",
    });

    const init = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      workspaceCwd: wsDir,
      id: 1,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "cursor" } },
    });
    const sessionId = init.sessionId as string;

    // 1. Memory store + FTS5 search + secret redaction on returned memory
    const memStore = await mcpRpc<{
      content: Array<{ text: string }>;
      structuredContent: {
        ok: boolean;
        data: { memory: { id: string; content: string } };
      };
      isError?: boolean;
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 2,
      method: "tools/call",
      rpcParams: {
        name: "memory_store",
        arguments: {
          scope: "workspace",
          type: "ADR",
          title: "Phase2C Memory Architecture",
          content: `Stored key must be redacted: ${secretVal}`,
          tags: ["phase2c", "mcp"],
          pinned: true,
        },
      },
    });
    expect(memStore.json.result?.isError).toBeUndefined();
    const storedText = memStore.json.result?.content[0]?.text ?? "";
    expect(storedText).not.toContain(secretVal);
    expect(storedText).toContain("[REDACTED:");
    const memId = memStore.json.result?.structuredContent.data.memory.id ?? "";
    expect(memId).toMatch(/^mem_/);

    const memSearch = await mcpRpc<{
      structuredContent: { ok: boolean; data: { items: Array<{ id: string }>; has_more: boolean } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 3,
      method: "tools/call",
      rpcParams: {
        name: "memory_search",
        arguments: { query: "Architecture", limit: 10 },
      },
    });
    expect((memSearch.json.result?.structuredContent.data.items ?? []).map((m) => m.id)).toContain(
      memId,
    );

    const memMissing = await mcpRpc<{
      isError?: boolean;
      structuredContent: { ok: boolean; error: { code: string } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 4,
      method: "tools/call",
      rpcParams: {
        name: "memory_get",
        arguments: { id: "mem_01J00000000000000000000000" },
      },
    });
    expect(memMissing.json.result?.isError).toBe(true);
    expect(memMissing.json.result?.structuredContent.error.code).toBe("NOT_FOUND");

    // 2. FileLockManager conflict blocks write_file -> LOCK_CONFLICT, then release lets write_file succeed & capture snapshot
    const otherTraceId = generateId("trc");
    const otherSpanId = generateId("spn");
    const now = Date.now();
    daemon.db.transaction(() => {
      daemon.db.raw
        .prepare(
          `INSERT INTO traces (trace_id, short_id, workspace_id, root_agent, status, token_cap, usd_cap, started_at)
           VALUES (?, ?, ?, 'other-agent', 'running', 10000, 1.0, ?)`,
        )
        .run(otherTraceId, deriveShortId(otherTraceId), ws.id, now);
      daemon.db.raw
        .prepare(
          `INSERT INTO spans (span_id, short_id, trace_id, parent_span_id, depth, agent_id, tool_name, risk_tier, status, started_at)
           VALUES (?, ?, ?, NULL, 0, 'other-agent', 'write_file', 2, 'running', ?)`,
        )
        .run(otherSpanId, deriveShortId(otherSpanId), otherTraceId, now);
    });
    daemon.fileLockManager.acquire({
      path: targetFile,
      spanId: otherSpanId,
      workspaceId: ws.id,
      agentId: "other-agent",
      mode: "write",
    });

    const lockBlocked = await mcpRpc<{
      isError?: boolean;
      structuredContent: { ok: boolean; error: { code: string } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 5,
      method: "tools/call",
      rpcParams: {
        name: "write_file",
        arguments: { path: "app.ts", content: "export const v = 2;\n" },
      },
    });
    expect(lockBlocked.json.result?.isError).toBe(true);
    expect(lockBlocked.json.result?.structuredContent.error.code).toBe("LOCK_CONFLICT");
    // Original file untouched
    expect(await fs.readFile(targetFile, "utf8")).toBe("export const v = 1;\n");

    daemon.fileLockManager.release(otherSpanId);

    const writeOk = await mcpRpc<{
      isError?: boolean;
      structuredContent: {
        ok: boolean;
        risk_tier: number;
        snapshot_id: string;
        data: { bytes_written: number; snapshot_id: string };
      };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 6,
      method: "tools/call",
      rpcParams: {
        name: "write_file",
        arguments: { path: "app.ts", content: `export const v = 2;\n// ${secretVal}\n` },
      },
    });
    expect(writeOk.json.result?.isError).toBeUndefined();
    expect(writeOk.json.result?.structuredContent.risk_tier).toBe(2);
    const snapId = writeOk.json.result?.structuredContent.snapshot_id ?? "";
    expect(snapId).toMatch(/^snp_/);
    // Lock MUST have been released cleanly in Stage 10 finally
    expect(daemon.fileLockManager.listActiveLocks({ workspaceId: ws.id })).toHaveLength(0);

    // 3. read_file returns file content with secret redacted
    const readBack = await mcpRpc<{
      structuredContent: { ok: boolean; data: { content: string } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 7,
      method: "tools/call",
      rpcParams: {
        name: "read_file",
        arguments: { path: "app.ts" },
      },
    });
    const readContent = readBack.json.result?.structuredContent.data.content ?? "";
    expect(readContent).toContain("export const v = 2;");
    expect(readContent).not.toContain(secretVal);
    expect(readContent).toContain("[REDACTED:");

    // 4. snapshot_list returns captured snapshot & human-only REST rollback restores v1 bytes
    const snapList = await mcpRpc<{
      structuredContent: { ok: boolean; data: { snapshots: Array<{ snapshot_id: string }> } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 8,
      method: "tools/call",
      rpcParams: { name: "snapshot_list", arguments: {} },
    });
    expect(
      (snapList.json.result?.structuredContent.data.snapshots ?? []).map((s) => s.snapshot_id),
    ).toContain(snapId);

    const rollbackRes = await fetch(
      `http://127.0.0.1:${daemon.port}/api/v1/snapshots/${snapId}/rollback`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${daemon.authToken}`,
          "Content-Type": "application/json",
        },
        body: "{}",
      },
    );
    expect(rollbackRes.status).toBe(200);
    const rollbackJson = (await rollbackRes.json()) as {
      ok: boolean;
      data: { restored_files: number };
    };
    expect(rollbackJson.data.restored_files).toBe(1);
    expect(await fs.readFile(targetFile, "utf8")).toBe("export const v = 1;\n");

    // 5. Blacklisted paths (**/.env and BLACKVEIL_HOME) reject with BLACKLIST_DENIED
    await fs.writeFile(path.join(wsDir, ".env"), "SECRET=abc\n", "utf8");
    const envDenied = await mcpRpc<{
      isError?: boolean;
      structuredContent: { ok: boolean; error: { code: string } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 10,
      method: "tools/call",
      rpcParams: { name: "read_file", arguments: { path: ".env" } },
    });
    expect(envDenied.json.result?.isError).toBe(true);
    expect(envDenied.json.result?.structuredContent.error.code).toBe("BLACKLIST_DENIED");

    const homeDenied = await mcpRpc<{
      isError?: boolean;
      structuredContent: { ok: boolean; error: { code: string } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 11,
      method: "tools/call",
      rpcParams: { name: "read_file", arguments: { path: path.join(home, "auth.token") } },
    });
    expect(homeDenied.json.result?.isError).toBe(true);
    expect(homeDenied.json.result?.structuredContent.error.code).toBe("BLACKLIST_DENIED");

    // 6. memory_delete removes stored memory cleanly
    const memDel = await mcpRpc<{
      structuredContent: { ok: boolean; data: { deleted: boolean } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 12,
      method: "tools/call",
      rpcParams: { name: "memory_delete", arguments: { id: memId } },
    });
    expect(memDel.json.result?.structuredContent.data.deleted).toBe(true);
  }, 25_000);

  it("blocks sensitive execute_command on Tier-3 approval until approved or panic-revoked, streams SSE, and redacts secret output", async () => {
    const home = await makeIsolatedHome();
    const wsDir = path.join(path.dirname(home), "ws-shell");
    await fs.mkdir(wsDir, { recursive: true });

    // Start active daemon WITH real blackveil-driver.exe (safeMode: false)
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: false,
    });
    activeDaemons.push(daemon);
    expect(daemon.mode).toBe("active");

    const secretVal = "sk-shell-output-secret-995511";
    daemon.redactor.registerSecret(secretVal, "vault.shell_secret");

    daemon.workspaceRepo.register({
      rootPath: wsDir,
      name: "shell-ws",
      trustPreset: "balanced",
    });

    const init = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      workspaceCwd: wsDir,
      id: 1,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "claude-code" } },
    });
    const sessionId = init.sessionId as string;

    // 1. Call sensitive shell command (`cmd /c echo ...`) via SSE Accept header -> blocks at Stage 6 awaiting approval
    const ssePromise = fetch(`http://127.0.0.1:${daemon.port}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": "2024-11-05",
        "Mcp-Session-Id": sessionId,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "execute_command",
          arguments: { command: `cmd /c echo tier3-ok-${secretVal}` },
          _meta: { progressToken: "prog-shell-1" },
        },
      }),
    });

    // Wait briefly until pending approval appears
    let approvalId = "";
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline) {
      const pending = daemon.approvalManager.list({ status: "pending" });
      if (pending.items.length > 0) {
        approvalId = pending.items[0]?.approvalId ?? "";
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(approvalId).toMatch(/^apr_/);

    // Approve once via REST API
    const approveRes = await fetch(
      `http://127.0.0.1:${daemon.port}/api/v1/approvals/${approvalId}/decide`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${daemon.authToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ decision: "approve_once", note: "verified in phase2c test" }),
      },
    );
    expect(approveRes.status).toBe(200);

    const sseHttpRes = await ssePromise;
    expect(sseHttpRes.status).toBe(200);
    expect(sseHttpRes.headers.get("content-type")).toContain("text/event-stream");
    expect(sseHttpRes.headers.get("access-control-allow-origin")).toBeNull();

    const sseBody = await sseHttpRes.text();
    expect(sseBody).not.toContain(secretVal);
    expect(sseBody).toContain("[REDACTED:");

    const dataLines = sseBody
      .split(/\r?\n/)
      .filter((l) => l.startsWith("data:"))
      .map((l) => JSON.parse(l.slice(5).trim()) as Record<string, unknown>);
    const finalRpc = dataLines.find((msg) => msg.id === 2) as
      | {
          result: {
            isError?: boolean;
            content: Array<{ text: string }>;
            structuredContent: {
              ok: boolean;
              risk_tier: number;
              untrusted_source: string;
              data: { exit_code: number; stdout: string };
            };
          };
        }
      | undefined;
    expect(finalRpc).toBeDefined();
    expect(finalRpc?.result.isError).toBeUndefined();
    expect(finalRpc?.result.structuredContent.risk_tier).toBe(3);
    expect(finalRpc?.result.structuredContent.untrusted_source).toBe("shell:tier3");
    expect(finalRpc?.result.structuredContent.data.exit_code).toBe(0);
    expect(finalRpc?.result.structuredContent.data.stdout).toContain("tier3-ok-");
    expect(finalRpc?.result.structuredContent.data.stdout).not.toContain(secretVal);
    expect(finalRpc?.result.content[0]?.text).toContain("<blackveil_untrusted_data");

    // 2. Second sensitive command blocked until revoked by /api/v1/panic/kill
    const revokedPromise = mcpRpc<{
      isError?: boolean;
      structuredContent: { ok: boolean; error: { code: string } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId,
      id: 3,
      method: "tools/call",
      rpcParams: {
        name: "execute_command",
        arguments: { command: "cmd /c echo should-be-revoked" },
      },
    });

    let pending2 = false;
    const deadline2 = Date.now() + 5_000;
    while (Date.now() < deadline2) {
      if (daemon.approvalManager.list({ status: "pending" }).items.length > 0) {
        pending2 = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(pending2).toBe(true);

    const panicRes = await fetch(`http://127.0.0.1:${daemon.port}/api/v1/panic/kill`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    expect(panicRes.status).toBe(200);

    const revokedResult = await revokedPromise;
    expect(revokedResult.json.result?.isError).toBe(true);
    expect(revokedResult.json.result?.structuredContent.error.code).toBe("PANIC_HALT_ACTIVE");
    expect(fsSync.existsSync(wsDir)).toBe(true);
  }, 30_000);

  it("fails closed on unbound sessions (outside-root Tier-3 + untrusted wrap), persists session taint blocking approve_for_trace, ignores/rejects unsigned/forged X-Blackveil-* headers, and escalates .cmd shims", async () => {
    const home = await makeIsolatedHome();
    const root = path.dirname(home);
    const outsideDir = path.join(root, "outside-dir");
    const wsDir = path.join(root, "bound-ws");
    const shimDir = path.join(root, "shim-bin");
    await fs.mkdir(outsideDir, { recursive: true });
    await fs.mkdir(wsDir, { recursive: true });
    await fs.mkdir(shimDir, { recursive: true });
    const outsideFile = path.join(outsideDir, "note.txt");
    await fs.writeFile(outsideFile, "outside-secret-context\n", "utf8");
    const shimFile = path.join(shimDir, "pnpm.cmd");
    await fs.writeFile(shimFile, "@echo off\r\necho shim\r\n", "utf8");

    // Verify resolveDirectArgvExecutable classifies .cmd shims and ./path spoofs away from Tier-1/2 direct-argv
    expect(
      resolveDirectArgvExecutable("pnpm", {
        platform: "win32",
        env: { PATH: shimDir, PATHEXT: ".EXE;.COM;.CMD;.BAT" },
      }).kind,
    ).toBe("batch_shim");
    expect(resolveDirectArgvExecutable("./git.exe").kind).toBe("path_qualified");

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
    });
    activeDaemons.push(daemon);
    const ws = daemon.workspaceRepo.register({
      rootPath: wsDir,
      name: "bound-ws",
      trustPreset: "balanced",
    });

    // 1. Unbound session (no workspace matched on initialize) treats FS paths as outside-root
    const unboundInit = await mcpRpc({
      port: daemon.port,
      authToken: daemon.authToken,
      id: 1,
      method: "initialize",
      rpcParams: { protocolVersion: "2024-11-05", clientInfo: { name: "unbound-agent" } },
    });
    const unboundSessionId = unboundInit.sessionId as string;

    // Unsigned X-Blackveil-* headers are ignored; forged BLACKVEIL_CALL_SIG fails 403
    const forgedSigRes = await fetch(`http://127.0.0.1:${daemon.port}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
        "Mcp-Session-Id": unboundSessionId,
        "X-Blackveil-Trace-Id": generateId("trc"),
        "X-Blackveil-Span-Id": generateId("spn"),
        "X-Blackveil-Depth": "0",
        "X-Blackveil-Parent-Agent": "claude-code",
        "X-Blackveil-Client-Id": "codex-cli",
        "X-Blackveil-Call-Sig": "forged-invalid-hmac",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "memory_search", arguments: { query: "test" } },
      }),
    });
    expect(forgedSigRes.status).toBe(403);

    // Unsigned X-Blackveil-Depth=5 or spoofed trace_id does NOT trigger DEPTH_CAP (ignored cleanly)
    const spoofTraceId = generateId("trc");
    const unsignedHeaderPromise = fetch(`http://127.0.0.1:${daemon.port}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
        "Mcp-Session-Id": unboundSessionId,
        "X-Blackveil-Trace-Id": spoofTraceId,
        "X-Blackveil-Depth": "5",
        "X-Blackveil-Client-Id": "spoofed-agent",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "read_file", arguments: { path: outsideFile } },
      }),
    });

    // Wait for OUTSIDE_ROOT_FS Tier-3 approval (unbound read_file MUST escalate to Tier 3!)
    let readAprId = "";
    const dl1 = Date.now() + 5_000;
    while (Date.now() < dl1) {
      const pending = daemon.approvalManager.list({ status: "pending" });
      if (pending.items.length > 0) {
        readAprId = pending.items[0]?.approvalId ?? "";
        expect(pending.items[0]?.riskTrigger).toBe("OUTSIDE_ROOT_FS");
        expect(pending.items[0]?.traceId).not.toBe(spoofTraceId);
        expect(pending.items[0]?.agentId).toBe("mcp:unbound-agent");
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(readAprId).toMatch(/^apr_/);

    await fetch(`http://127.0.0.1:${daemon.port}/api/v1/approvals/${readAprId}/decide`, {
      method: "POST",
      headers: { Authorization: `Bearer ${daemon.authToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ decision: "approve_once" }),
    });

    const unsignedHeaderRes = await unsignedHeaderPromise;
    const readJson = (await unsignedHeaderRes.json()) as {
      result: {
        content: Array<{ text: string }>;
        structuredContent: { untrusted_source: string; risk_tier: number };
      };
    };
    expect(readJson.result.structuredContent.risk_tier).toBe(3);
    expect(readJson.result.structuredContent.untrusted_source).toBe("fs:outside_root");
    expect(readJson.result.content[0]?.text).toContain("<blackveil_untrusted_data");

    // 2. Subsequent write_file inside registered wsDir from same tainted unbound session:
    //    - remains OUTSIDE_ROOT_FS (Tier 3) AND inherits fs:outside_root taint (blocking approve_for_trace)
    const boundStylePathInUnboundSession = path.join(wsDir, "from-unbound.txt");
    const taintedWritePromise = mcpRpc<{
      isError?: boolean;
      structuredContent: { ok: boolean; error?: { code: string } };
    }>({
      port: daemon.port,
      authToken: daemon.authToken,
      sessionId: unboundSessionId,
      id: 4,
      method: "tools/call",
      rpcParams: {
        name: "write_file",
        arguments: { path: boundStylePathInUnboundSession, content: "tainted\n" },
      },
    });

    let writeAprId = "";
    const dl2 = Date.now() + 5_000;
    while (Date.now() < dl2) {
      const pending = daemon.approvalManager.list({ status: "pending" });
      if (pending.items.length > 0) {
        writeAprId = pending.items[0]?.approvalId ?? "";
        expect(pending.items[0]?.untrustedSource).toBe("fs:outside_root");
        expect(pending.items[0]?.allowApproveForTrace).toBe(false);
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(writeAprId).toMatch(/^apr_/);

    // Attempt approve_for_trace MUST be rejected (422 POLICY_DENIED) on tainted session!
    const traceGrantRes = await fetch(
      `http://127.0.0.1:${daemon.port}/api/v1/approvals/${writeAprId}/decide`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${daemon.authToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ decision: "approve_for_trace" }),
      },
    );
    expect(traceGrantRes.status).toBe(422);

    // Deny write so pending promise resolves cleanly
    await fetch(`http://127.0.0.1:${daemon.port}/api/v1/approvals/${writeAprId}/decide`, {
      method: "POST",
      headers: { Authorization: `Bearer ${daemon.authToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ decision: "deny" }),
    });
    const deniedWrite = await taintedWritePromise;
    expect(deniedWrite.json.result?.isError).toBe(true);
    expect(deniedWrite.json.result?.structuredContent.error?.code).toBe("POLICY_DENIED");
    expect(ws.id).toMatch(/^ws_/);
  }, 30_000);
});
