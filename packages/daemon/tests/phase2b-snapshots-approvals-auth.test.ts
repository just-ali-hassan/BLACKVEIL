import fsSync from "node:fs";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import type { RustDriverRpcClient, ToastShowApprovalParams } from "@blackveil/adapters";
import { type CallContext, deriveShortId, generateId, z } from "@blackveil/shared";
import { afterEach, describe, expect, it } from "vitest";
import {
  ApprovalToastBridge,
  BlackveilDaemon,
  buildSafeToastApprovalParams,
} from "../src/index.js";

const tempHomes: string[] = [];
const activeDaemons: BlackveilDaemon[] = [];

async function makeIsolatedHome(): Promise<string> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "bv-daemon-2b-"));
  tempHomes.push(root);
  return path.join(root, "blackveil-home");
}

function makeCallContext(workspaceId: string, overrides: Partial<CallContext> = {}): CallContext {
  return {
    trace_id: generateId("trc"),
    span_id: generateId("spn"),
    parent_span_id: null,
    agent_id: "claude-code",
    call_chain: ["claude-code"],
    depth: 0,
    max_depth: 3,
    max_revisits: 0,
    max_concurrent_children: 3,
    active_children_count: 0,
    remaining_tokens: 100_000,
    remaining_usd: 1.0,
    untrusted_source: null,
    workspace_id: workspaceId,
    trust_preset: "balanced",
    trace_grants: [],
    ...overrides,
  };
}

function seedTraceAndSpan(daemon: BlackveilDaemon, ctx: CallContext): void {
  const now = Date.now();
  daemon.db.transaction(() => {
    daemon.db.raw
      .prepare(
        `INSERT OR IGNORE INTO traces (
          trace_id, short_id, workspace_id, root_agent, status, token_cap, usd_cap, started_at
        ) VALUES (?, ?, ?, ?, 'running', 100000, 1.0, ?)`,
      )
      .run(ctx.trace_id, deriveShortId(ctx.trace_id), ctx.workspace_id, ctx.agent_id, now);
    daemon.db.raw
      .prepare(
        `INSERT OR IGNORE INTO spans (
          span_id, short_id, trace_id, parent_span_id, depth, agent_id, tool_name, risk_tier, status, started_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'test_tool', 2, 'running', ?)`,
      )
      .run(
        ctx.span_id,
        deriveShortId(ctx.span_id),
        ctx.trace_id,
        ctx.parent_span_id,
        ctx.depth,
        ctx.agent_id,
        now,
      );
  });
}

async function listAllFiles(dir: string): Promise<string[]> {
  const out: string[] = [];
  if (!fsSync.existsSync(dir)) return out;
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await listAllFiles(full)));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function extractSetCookieValue(setCookieHeader: string | null, name: string): string | null {
  if (!setCookieHeader) return null;
  const firstSegment = setCookieHeader.split(";")[0] ?? "";
  const eqIdx = firstSegment.indexOf("=");
  if (eqIdx === -1) return null;
  if (firstSegment.slice(0, eqIdx).trim() !== name) return null;
  return firstSegment.slice(eqIdx + 1).trim();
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

describe("Phase 2B Loopback Browser Session, Single-Use Ticket, CSRF & Redaction", () => {
  it("enforces single-use ticket redemption, session cookie + X-Blackveil-Csrf, logout revocation, zero CORS, and zero log leaks", async () => {
    const home = await makeIsolatedHome();
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
      ticketTtlMs: 30_000,
    });
    activeDaemons.push(daemon);

    const baseUrl = `http://127.0.0.1:${daemon.port}`;
    const bearerHeaders = {
      Authorization: `Bearer ${daemon.authToken}`,
      "Content-Type": "application/json",
    };

    // 1. Mint single-use ticket via CLI Bearer
    const mintRes = await fetch(`${baseUrl}/api/v1/auth/ticket`, {
      method: "POST",
      headers: bearerHeaders,
      body: JSON.stringify({ next: "/?approval=apr_test" }),
    });
    expect(mintRes.status).toBe(200);
    expect(mintRes.headers.get("access-control-allow-origin")).toBeNull();
    const mintJson = (await mintRes.json()) as {
      ok: boolean;
      data: { ticket: string; ttl_ms: number; callback_url: string };
    };
    expect(mintJson.ok).toBe(true);
    const ticket1 = mintJson.data.ticket;
    expect(ticket1.length).toBeGreaterThanOrEqual(40);

    // 2. Open redirect on /auth/callback rejected -> 400 VALIDATION_ERROR
    const openRedirectRes = await fetch(
      `${baseUrl}/auth/callback?ticket=${encodeURIComponent(ticket1)}&next=${encodeURIComponent("//evil.example")}`,
      { redirect: "manual" },
    );
    expect(openRedirectRes.status).toBe(400);

    // 3. Valid /auth/callback consumes ticket atomically, sets HttpOnly SameSite=Strict cookie + CSRF header, 302 redirect
    const cbRes = await fetch(
      `${baseUrl}/auth/callback?ticket=${encodeURIComponent(ticket1)}&next=${encodeURIComponent("/?approval=apr_test")}`,
      { redirect: "manual" },
    );
    expect(cbRes.status).toBe(302);
    expect(cbRes.headers.get("access-control-allow-origin")).toBeNull();
    expect(cbRes.headers.get("referrer-policy")).toBe("no-referrer");
    expect(cbRes.headers.get("location")).toBe("/?approval=apr_test");

    const setCookie = cbRes.headers.get("set-cookie");
    expect(setCookie).toContain("HttpOnly");
    expect(setCookie).toContain("SameSite=Strict");
    expect(setCookie).toContain("Path=/");
    const sessionCookie = extractSetCookieValue(setCookie, "bv_session");
    expect(sessionCookie).not.toBeNull();

    // 4. Replay of single-use ticket MUST fail with 401 TICKET_INVALID
    const replayRes = await fetch(
      `${baseUrl}/auth/callback?ticket=${encodeURIComponent(ticket1)}`,
      { redirect: "manual" },
    );
    expect(replayRes.status).toBe(401);
    const replayJson = (await replayRes.json()) as { error: { code: string } };
    expect(replayJson.error.code).toBe("TICKET_INVALID");

    // 5. Session check via cookie returns bound CSRF token (never auth.token!)
    const sessionCheckRes = await fetch(`${baseUrl}/api/v1/auth/session`, {
      headers: { Cookie: `bv_session=${sessionCookie}` },
    });
    expect(sessionCheckRes.status).toBe(200);
    const sessionCheckJson = (await sessionCheckRes.json()) as {
      ok: boolean;
      data: { authenticated: boolean; auth_mode: string; csrf_token: string };
    };
    expect(sessionCheckJson.data.authenticated).toBe(true);
    expect(sessionCheckJson.data.auth_mode).toBe("session");
    const csrfToken = sessionCheckJson.data.csrf_token;
    expect(csrfToken).toBeTruthy();
    expect(csrfToken).not.toBe(daemon.authToken);
    expect(JSON.stringify(sessionCheckJson)).not.toContain(daemon.authToken);

    // 6. Browser session cookie is forbidden on CLI-only ticket mint endpoint (403)
    const cookieMintRes = await fetch(`${baseUrl}/api/v1/auth/ticket`, {
      method: "POST",
      headers: {
        Cookie: `bv_session=${sessionCookie}`,
        "X-Blackveil-Csrf": csrfToken,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    expect(cookieMintRes.status).toBe(403);

    // 7. Cookie allows GET, requires valid X-Blackveil-Csrf on POST (missing/wrong CSRF -> 403)
    const getApprovalsRes = await fetch(`${baseUrl}/api/v1/approvals`, {
      headers: { Cookie: `bv_session=${sessionCookie}` },
    });
    expect(getApprovalsRes.status).toBe(200);

    const missingCsrfRes = await fetch(`${baseUrl}/api/v1/panic/resume`, {
      method: "POST",
      headers: {
        Cookie: `bv_session=${sessionCookie}`,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    expect(missingCsrfRes.status).toBe(403);
    expect(missingCsrfRes.headers.get("access-control-allow-origin")).toBeNull();

    const wrongCsrfRes = await fetch(`${baseUrl}/api/v1/panic/resume`, {
      method: "POST",
      headers: {
        Cookie: `bv_session=${sessionCookie}`,
        "X-Blackveil-Csrf": "wrong-csrf-value",
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    expect(wrongCsrfRes.status).toBe(403);

    const validCsrfRes = await fetch(`${baseUrl}/api/v1/panic/resume`, {
      method: "POST",
      headers: {
        Cookie: `bv_session=${sessionCookie}`,
        "X-Blackveil-Csrf": csrfToken,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    expect(validCsrfRes.status).toBe(200);

    // 8. Empty Origin: "" still fails closed with 403 INVALID_ORIGIN
    const emptyOriginRaw = await new Promise<string>((resolve, reject) => {
      const sock = net.connect(daemon.port, "127.0.0.1", () => {
        sock.write(
          `GET /api/v1/approvals HTTP/1.1\r\nHost: 127.0.0.1:${daemon.port}\r\nOrigin: \r\nCookie: bv_session=${sessionCookie}\r\nConnection: close\r\n\r\n`,
        );
      });
      const chunks: Buffer[] = [];
      sock.on("data", (d) => chunks.push(d));
      sock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      sock.on("error", reject);
    });
    expect(emptyOriginRaw).toContain("403 Forbidden");
    expect(emptyOriginRaw).toContain('"INVALID_ORIGIN"');

    // 9. Logout invalidates session immediately
    const logoutRes = await fetch(`${baseUrl}/api/v1/auth/logout`, {
      method: "POST",
      headers: {
        Cookie: `bv_session=${sessionCookie}`,
        "X-Blackveil-Csrf": csrfToken,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    expect(logoutRes.status).toBe(200);

    const postLogoutRes = await fetch(`${baseUrl}/api/v1/approvals`, {
      headers: { Cookie: `bv_session=${sessionCookie}` },
    });
    expect(postLogoutRes.status).toBe(401);

    // 10. POST /api/v1/auth/session ticket exchange + expired ticket rejection + rate limiting
    const mint2Res = await fetch(`${baseUrl}/api/v1/auth/ticket`, {
      method: "POST",
      headers: bearerHeaders,
      body: "{}",
    });
    const ticket2 = ((await mint2Res.json()) as { data: { ticket: string } }).data.ticket;

    const exchangeRes = await fetch(`${baseUrl}/api/v1/auth/session`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ticket: ticket2 }),
    });
    expect(exchangeRes.status).toBe(200);
    const exchangeJson = (await exchangeRes.json()) as {
      data: { csrf_token: string; authenticated: boolean };
    };
    expect(exchangeJson.data.authenticated).toBe(true);
    const cookie2 = extractSetCookieValue(exchangeRes.headers.get("set-cookie"), "bv_session");
    expect(cookie2).not.toBeNull();

    // Ticket2 cannot be replayed on /api/v1/auth/session
    const replay2Res = await fetch(`${baseUrl}/api/v1/auth/session`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ticket: ticket2 }),
    });
    expect(replay2Res.status).toBe(401);

    // Stop daemon and verify raw tickets, session cookies, CSRF tokens NEVER appear in logs or brain.db
    await daemon.stop();

    const filesToScan = [
      path.join(home, "brain.db"),
      ...(await listAllFiles(path.join(home, "logs"))),
    ];
    for (const file of filesToScan) {
      const buf = await fs.readFile(file);
      for (const secret of [
        daemon.authToken,
        ticket1,
        ticket2,
        sessionCookie ?? "",
        cookie2 ?? "",
        csrfToken,
        exchangeJson.data.csrf_token,
      ]) {
        if (secret.length > 0) {
          expect(buf.includes(Buffer.from(secret, "utf8"))).toBe(false);
        }
      }
    }
  }, 25_000);

  it("rejects expired bootstrap tickets with 401 TICKET_INVALID", async () => {
    const home = await makeIsolatedHome();
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
      ticketTtlMs: 40,
    });
    activeDaemons.push(daemon);

    const baseUrl = `http://127.0.0.1:${daemon.port}`;
    const mintRes = await fetch(`${baseUrl}/api/v1/auth/ticket`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    const ticket = ((await mintRes.json()) as { data: { ticket: string } }).data.ticket;

    await new Promise((r) => setTimeout(r, 80));

    const cbRes = await fetch(`${baseUrl}/auth/callback?ticket=${encodeURIComponent(ticket)}`, {
      redirect: "manual",
    });
    expect(cbRes.status).toBe(401);
    const cbJson = (await cbRes.json()) as { error: { code: string } };
    expect(cbJson.error.code).toBe("TICKET_INVALID");
  }, 20_000);
});

describe("Phase 2B Daemon REST Routes (Approvals, Snapshots, Panic & Toast Bridge)", () => {
  it("drives Tier-2 snapshot + rollback + pin and Tier-3 approval + panic revocation via HTTP REST", async () => {
    const home = await makeIsolatedHome();
    const wsDir = path.join(path.dirname(home), "workspace");
    await fs.mkdir(wsDir, { recursive: true });
    const filePath = path.join(wsDir, "notes.txt");
    await fs.writeFile(filePath, "initial-v1\n", "utf8");

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
    });
    activeDaemons.push(daemon);

    const baseUrl = `http://127.0.0.1:${daemon.port}`;
    const headers = {
      Authorization: `Bearer ${daemon.authToken}`,
      "Content-Type": "application/json",
    };

    const ws = daemon.workspaceRepo.register({ rootPath: wsDir, name: "ws" });

    // 1. PolicyPipeline Tier-2 mutation captures snapshot automatically
    const WriteSchema = z.object({ path: z.string(), content: z.string() }).strict();
    const tier2Tool = {
      toolName: "blackveil_fs_write",
      category: "fs" as const,
      operation: "write" as const,
      isMutation: true,
      reversibility: "reversible_snapshot" as const,
      defaultLockMode: "write" as const,
      inputSchema: WriteSchema,
      extractTargets: (i: z.infer<typeof WriteSchema>) => ({
        paths: [{ raw: i.path, lockMode: "write" as const, acquireLock: true }],
      }),
      classifyRisk: () => ({
        baseTier: 2 as const,
        reversibility: "reversible_snapshot" as const,
        reason: "Tier 2 edit",
      }),
    };

    const ctx1 = makeCallContext(ws.id);
    seedTraceAndSpan(daemon, ctx1);

    const res2 = await daemon.policyPipeline.execute(
      tier2Tool,
      { path: "notes.txt", content: "mutated-v2\n" },
      ctx1,
      async (execCtx) => {
        await fs.writeFile(execCtx.canonicalPaths[0]?.canonicalPath ?? "", execCtx.input.content);
        return { ok: true };
      },
    );
    expect(res2.snapshotId).toMatch(/^snp_/);
    expect(await fs.readFile(filePath, "utf8")).toBe("mutated-v2\n");

    // 2. GET /api/v1/snapshots -> lists snapshot
    const listSnapsRes = await fetch(`${baseUrl}/api/v1/snapshots?workspace_id=${ws.id}`, {
      headers,
    });
    expect(listSnapsRes.status).toBe(200);
    const listSnapsJson = (await listSnapsRes.json()) as {
      ok: boolean;
      data: { snapshots: Array<{ snapshot_id: string; pinned: boolean }>; count: number };
    };
    expect(listSnapsJson.data.count).toBe(1);
    const snapId = listSnapsJson.data.snapshots[0]?.snapshot_id ?? "";

    // 3. POST /api/v1/snapshots/:id/pin -> pins snapshot
    const pinRes = await fetch(`${baseUrl}/api/v1/snapshots/${snapId}/pin`, {
      method: "POST",
      headers,
      body: JSON.stringify({ pinned: true }),
    });
    expect(pinRes.status).toBe(200);
    const pinJson = (await pinRes.json()) as { data: { pinned: boolean } };
    expect(pinJson.data.pinned).toBe(true);

    // 4. POST /api/v1/snapshots/:id/rollback -> restores original bytes
    const rollbackRes = await fetch(`${baseUrl}/api/v1/snapshots/${snapId}/rollback`, {
      method: "POST",
      headers,
      body: "{}",
    });
    expect(rollbackRes.status).toBe(200);
    const rollbackJson = (await rollbackRes.json()) as {
      data: { restored_files: number; unlinked_files: number };
    };
    expect(rollbackJson.data.restored_files).toBe(1);
    expect(await fs.readFile(filePath, "utf8")).toBe("initial-v1\n");

    // 5. Tier-3 approval route lifecycle (GET list, GET :id, POST decide, and panic kill revocation)
    const tier3Tool = {
      ...tier2Tool,
      classifyRisk: () => ({
        baseTier: 3 as const,
        riskTrigger: "SHELL_TIER3",
        reversibility: "reversible_snapshot" as const,
        reason: "Requires approval",
      }),
    };

    const ctx2 = makeCallContext(ws.id);
    seedTraceAndSpan(daemon, ctx2);
    const pendingExec = daemon.policyPipeline.execute(
      tier3Tool,
      { path: "notes.txt", content: "approved-v3\n" },
      ctx2,
      async (execCtx) => {
        await fs.writeFile(execCtx.canonicalPaths[0]?.canonicalPath ?? "", execCtx.input.content);
        return { ok: true };
      },
    );

    await new Promise((r) => setTimeout(r, 25));

    const aprListRes = await fetch(`${baseUrl}/api/v1/approvals?status=pending`, { headers });
    expect(aprListRes.status).toBe(200);
    const aprListJson = (await aprListRes.json()) as {
      data: { approvals: Array<{ approval_id: string; status: string; action_hash: string }> };
    };
    expect(aprListJson.data.approvals).toHaveLength(1);
    const aprId = aprListJson.data.approvals[0]?.approval_id ?? "";

    const aprOneRes = await fetch(`${baseUrl}/api/v1/approvals/${aprId}`, { headers });
    expect(aprOneRes.status).toBe(200);

    const decideRes = await fetch(`${baseUrl}/api/v1/approvals/${aprId}/decide`, {
      method: "POST",
      headers,
      body: JSON.stringify({ decision: "approve_once", note: "looks good" }),
    });
    expect(decideRes.status).toBe(200);
    await pendingExec;
    expect(await fs.readFile(filePath, "utf8")).toBe("approved-v3\n");

    // Re-deciding returns 409 ALREADY_DECIDED
    const redecideRes = await fetch(`${baseUrl}/api/v1/approvals/${aprId}/decide`, {
      method: "POST",
      headers,
      body: JSON.stringify({ decision: "deny" }),
    });
    expect(redecideRes.status).toBe(409);

    // 6. Panic kill revokes in-flight pending approval and rejects waiter with PANIC_HALT_ACTIVE
    const ctx3 = makeCallContext(ws.id);
    seedTraceAndSpan(daemon, ctx3);
    const panicWait = daemon.policyPipeline.execute(
      tier3Tool,
      { path: "notes.txt", content: "never-written" },
      ctx3,
      async () => ({ ok: true }),
    );
    const panicWaitExpectation = expect(panicWait).rejects.toMatchObject({
      code: "PANIC_HALT_ACTIVE",
    });
    await new Promise((r) => setTimeout(r, 25));

    const panicKillRes = await fetch(`${baseUrl}/api/v1/panic/kill`, {
      method: "POST",
      headers,
      body: "{}",
    });
    expect(panicKillRes.status).toBe(200);
    const panicJson = (await panicKillRes.json()) as {
      data: { revoked_approvals: number; daemon_mode: string };
    };
    expect(panicJson.data.daemon_mode).toBe("panic_halt");
    expect(panicJson.data.revoked_approvals).toBe(1);
    await panicWaitExpectation;
  }, 25_000);

  it("sends opaque approval_id-only Toast payloads (zero secrets/paths/commands) and handles deny + inspect deep-links", async () => {
    const home = await makeIsolatedHome();
    const wsDir = path.join(path.dirname(home), "ws");
    await fs.mkdir(wsDir, { recursive: true });

    const openedUrls: string[] = [];
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
      openBrowserUrl: (url) => {
        openedUrls.push(url);
      },
    });
    activeDaemons.push(daemon);

    const secretVal = "sk-live-secret-never-in-toast-123456";
    daemon.redactor.registerSecret(secretVal, "test.secret");

    const ws = daemon.workspaceRepo.register({ rootPath: wsDir, name: "ws" });
    const ctx = makeCallContext(ws.id);
    seedTraceAndSpan(daemon, ctx);

    const { approval, decisionPromise } = daemon.approvalManager.requestApproval({
      traceId: ctx.trace_id,
      spanId: ctx.span_id,
      agentId: "claude-code",
      workspaceId: ws.id,
      toolName: "blackveil_shell_exec",
      args: { command: `cat ${path.join(wsDir, ".env")} && echo ${secretVal}` },
      riskTrigger: "SHELL_TIER3",
      reversibility: "reversible_snapshot",
      untrustedSource: null,
      reason: `Secret path ${path.join(wsDir, "secret.txt")} cmd=rm -rf`,
      canonicalPaths: [path.join(wsDir, "secret.txt")],
      canonicalUrls: [],
      shellCommand: `rm -rf ${wsDir} && echo ${secretVal}`,
    });

    // Verify Toast payload sanitization: ZERO secrets, ZERO raw paths, ZERO raw commands
    const toastPayload: ToastShowApprovalParams = buildSafeToastApprovalParams(
      approval,
      daemon.redactor,
    );
    const serializedToast = JSON.stringify(toastPayload);
    expect(toastPayload.approval_id).toBe(approval.approvalId);
    expect(serializedToast).not.toContain(secretVal);
    expect(serializedToast).not.toContain(wsDir);
    expect(serializedToast).not.toContain("secret.txt");
    expect(serializedToast).not.toContain("rm -rf");
    expect(serializedToast).not.toContain(daemon.authToken);

    // Mock driver RPC client to verify showApproval, dismiss, and driver.toast_action handling
    const shownCalls: ToastShowApprovalParams[] = [];
    const dismissedIds: string[] = [];
    const mockDriver = {
      currentStatus: "ready",
      toast: {
        showApproval: async (p: ToastShowApprovalParams) => {
          shownCalls.push(p);
          return { shown: true };
        },
        dismiss: async (p: { approval_id: string }) => {
          dismissedIds.push(p.approval_id);
          return { ok: true };
        },
      },
    } as unknown as RustDriverRpcClient;

    const bridge = new ApprovalToastBridge({
      approvalManager: daemon.approvalManager,
      authService: daemon.authService,
      redactor: daemon.redactor,
      logger: daemon.logger,
      getDriverClient: () => mockDriver,
      getBoundPort: () => daemon.port,
      openBrowserUrl: (url) => {
        openedUrls.push(url);
      },
    });

    await bridge.showApprovalToast(approval);
    expect(shownCalls).toHaveLength(1);
    expect(shownCalls[0]?.approval_id).toBe(approval.approvalId);

    // 1. Toast `inspect` action mints single-use ticket and opens /auth/callback?ticket=...&next=/?approval=...
    await bridge.handleToastAction({
      approval_id: approval.approvalId,
      action: "inspect",
      ts_ms: Date.now(),
    });
    expect(openedUrls).toHaveLength(1);
    const deepLink = new URL(openedUrls[0] ?? "");
    expect(deepLink.pathname).toBe("/auth/callback");
    expect(deepLink.searchParams.get("next")).toBe(`/?approval=${approval.approvalId}`);
    const ticket = deepLink.searchParams.get("ticket");
    expect(ticket).toBeTruthy();

    // Redeeming the Toast deep-link sets bv_session cookie and redirects to /?approval=<id>
    const cbRes = await fetch(deepLink.toString(), { redirect: "manual" });
    expect(cbRes.status).toBe(302);
    expect(cbRes.headers.get("location")).toBe(`/?approval=${approval.approvalId}`);
    expect(extractSetCookieValue(cbRes.headers.get("set-cookie"), "bv_session")).not.toBeNull();

    // 2. Toast `deny` action immediately denies approval and dismisses Toast
    await bridge.handleToastAction({
      approval_id: approval.approvalId,
      action: "deny",
      ts_ms: Date.now(),
    });
    expect(dismissedIds).toContain(approval.approvalId);
    const gateRes = await decisionPromise;
    expect(gateRes.decision).toBe("denied");
  }, 20_000);
});
