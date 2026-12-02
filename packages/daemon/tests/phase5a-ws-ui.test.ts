import { createHash, randomBytes } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { type CallContext, deriveShortId, generateId } from "@blackveil/shared";
import { afterEach, describe, expect, it } from "vitest";
import { runCli } from "../../cli/src/commands.js";
import { BlackveilDaemon } from "../src/index.js";

const tempHomes: string[] = [];
const activeDaemons: BlackveilDaemon[] = [];

async function makeIsolatedHome(): Promise<string> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "bv-daemon-5a-"));
  tempHomes.push(root);
  return path.join(root, "blackveil-home");
}

function getRepoWebDistDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, "..", "..", "..", "web", "dist");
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

function extractSetCookieValue(setCookieHeader: string | null, name: string): string | null {
  if (!setCookieHeader) return null;
  const firstSegment = setCookieHeader.split(";")[0] ?? "";
  const eqIdx = firstSegment.indexOf("=");
  if (eqIdx === -1) return null;
  if (firstSegment.slice(0, eqIdx).trim() !== name) return null;
  return firstSegment.slice(eqIdx + 1).trim();
}

interface RawWsFrame {
  opcode: number;
  payload: Buffer;
}

class TestWsClient {
  readonly socket: net.Socket;
  readonly messages: Array<Record<string, unknown>> = [];
  private rxBuf = Buffer.alloc(0);
  private waiters: Array<() => void> = [];
  closeCode: number | null = null;
  closed = false;

  private constructor(socket: net.Socket, initialData: Buffer) {
    this.socket = socket;
    if (initialData.length > 0) {
      this.onData(initialData);
    }
    socket.on("data", (chunk) => this.onData(chunk));
    socket.on("close", () => {
      this.closed = true;
      this.notify();
    });
  }

  static async upgrade(options: {
    port: number;
    path?: string;
    headers?: Record<string, string>;
  }): Promise<{ statusCode: number; rawHeaders: string; body: string; client?: TestWsClient }> {
    const key = randomBytes(16).toString("base64");
    const reqPath = options.path ?? "/ws";
    const headers: Record<string, string> = {
      Host: `127.0.0.1:${options.port}`,
      Upgrade: "websocket",
      Connection: "Upgrade",
      "Sec-WebSocket-Key": key,
      "Sec-WebSocket-Version": "13",
      ...(options.headers ?? {}),
    };

    const rawReq =
      `GET ${reqPath} HTTP/1.1\r\n` +
      Object.entries(headers)
        .map(([k, v]) => `${k}: ${v}`)
        .join("\r\n") +
      "\r\n\r\n";

    return new Promise((resolve, reject) => {
      const sock = net.connect(options.port, "127.0.0.1", () => {
        sock.write(rawReq);
      });

      let buf = Buffer.alloc(0);
      const onError = (err: Error) => reject(err);
      sock.on("error", onError);

      const onData = (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        const headerEnd = buf.indexOf("\r\n\r\n");
        if (headerEnd === -1) return;

        const headerText = buf.subarray(0, headerEnd).toString("utf8");
        const rest = buf.subarray(headerEnd + 4);
        const statusLine = headerText.split("\r\n")[0] ?? "";
        const statusMatch = /^HTTP\/1\.1\s+(\d+)/.exec(statusLine);
        const statusCode = statusMatch ? Number.parseInt(statusMatch[1] ?? "0", 10) : 0;

        if (statusCode === 101) {
          sock.off("data", onData);
          sock.off("error", onError);
          const expectedAccept = createHash("sha1")
            .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`, "utf8")
            .digest("base64");
          expect(headerText).toContain(`Sec-WebSocket-Accept: ${expectedAccept}`);
          expect(headerText.toLowerCase()).not.toContain("access-control-allow-origin");
          resolve({
            statusCode,
            rawHeaders: headerText,
            body: "",
            client: new TestWsClient(sock, rest),
          });
          return;
        }

        const chunks: Buffer[] = [rest];
        sock.off("data", onData);
        sock.on("data", (d) => chunks.push(d));
        sock.on("end", () => {
          sock.off("error", onError);
          resolve({
            statusCode,
            rawHeaders: headerText,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      };

      sock.on("data", onData);
    });
  }

  private onData(chunk: Buffer): void {
    this.rxBuf = Buffer.concat([this.rxBuf, chunk]);
    while (this.rxBuf.length >= 2) {
      const b0 = this.rxBuf[0] ?? 0;
      const b1 = this.rxBuf[1] ?? 0;
      const opcode = b0 & 0x0f;
      let len = b1 & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (this.rxBuf.length < offset + 2) return;
        len = this.rxBuf.readUInt16BE(offset);
        offset += 2;
      } else if (len === 127) {
        if (this.rxBuf.length < offset + 8) return;
        len = Number(this.rxBuf.readBigUInt64BE(offset));
        offset += 8;
      }
      if (this.rxBuf.length < offset + len) return;
      const payload = this.rxBuf.subarray(offset, offset + len);
      this.rxBuf = this.rxBuf.subarray(offset + len);
      this.handleFrame({ opcode, payload });
    }
  }

  private handleFrame(frame: RawWsFrame): void {
    if (frame.opcode === 0x1) {
      try {
        const parsed = JSON.parse(frame.payload.toString("utf8")) as Record<string, unknown>;
        this.messages.push(parsed);
        this.notify();
      } catch {
        // ignore
      }
    } else if (frame.opcode === 0x8) {
      if (frame.payload.length >= 2) {
        this.closeCode = frame.payload.readUInt16BE(0);
      }
      this.closed = true;
      this.notify();
    } else if (frame.opcode === 0x9) {
      this.sendMaskedFrame(0x0a, frame.payload);
    }
  }

  sendText(text: string): void {
    this.sendMaskedFrame(0x01, Buffer.from(text, "utf8"));
  }

  sendRawFrame(fin: boolean, opcode: number, payload: Buffer): void {
    const mask = randomBytes(4);
    const len = payload.length;
    const finBit = fin ? 0x80 : 0x00;
    const header =
      len < 126
        ? Buffer.from([finBit | opcode, 0x80 | len])
        : Buffer.from([finBit | opcode, 0x80 | 126, (len >> 8) & 0xff, len & 0xff]);
    const masked = Buffer.allocUnsafe(len);
    for (let i = 0; i < len; i++) {
      masked[i] = (payload[i] ?? 0) ^ (mask[i & 3] ?? 0);
    }
    this.socket.write(Buffer.concat([header, mask, masked]));
  }

  private sendMaskedFrame(opcode: number, payload: Buffer): void {
    this.sendRawFrame(true, opcode, payload);
  }

  async waitFor(
    predicate: (msgs: Array<Record<string, unknown>>, client: TestWsClient) => boolean,
    timeoutMs = 3_000,
  ): Promise<void> {
    if (predicate(this.messages, this)) return;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiters = this.waiters.filter((w) => w !== check);
        reject(
          new Error(`Timed out waiting for WebSocket condition (${this.messages.length} msgs)`),
        );
      }, timeoutMs);
      const check = () => {
        if (predicate(this.messages, this)) {
          clearTimeout(timer);
          this.waiters = this.waiters.filter((w) => w !== check);
          resolve();
        }
      };
      this.waiters.push(check);
    });
  }

  private notify(): void {
    for (const w of [...this.waiters]) {
      w();
    }
  }

  close(): void {
    this.socket.destroy();
  }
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

describe("Phase 5A: /ws auth, replay ring, strict CSP static serving & blackveil ui", () => {
  it("enforces /ws Host/Origin/cookie/Bearer auth, redacts secrets, replays via last_seq, emits replay_gap, and handles slow consumers", async () => {
    const home = await makeIsolatedHome();
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
      wsReplayRingCapacity: 5,
      wsMaxBufferedBytes: 512,
    });
    activeDaemons.push(daemon);

    const secretLeak = "sk-proj-testsecret9876543210abcdefghij";
    daemon.redactor.registerSecret(secretLeak, "test.vault.secret");

    const baseUrl = `http://127.0.0.1:${daemon.port}`;
    const expectedOrigin = `http://127.0.0.1:${daemon.port}`;

    // Mint a browser session cookie via ticket exchange
    const ticketRes = await fetch(`${baseUrl}/api/v1/auth/ticket`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    const ticket = ((await ticketRes.json()) as { data: { ticket: string } }).data.ticket;
    const sessionRes = await fetch(`${baseUrl}/api/v1/auth/session`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ticket }),
    });
    const sessionCookie = extractSetCookieValue(sessionRes.headers.get("set-cookie"), "bv_session");
    expect(sessionCookie).toBeTruthy();

    // 1. Missing Origin on cookie upgrade -> 403
    const missingOriginRes = await TestWsClient.upgrade({
      port: daemon.port,
      headers: { Cookie: `bv_session=${sessionCookie}` },
    });
    expect(missingOriginRes.statusCode).toBe(403);

    // 2. Invalid Origin -> 403
    const badOriginRes = await TestWsClient.upgrade({
      port: daemon.port,
      headers: {
        Origin: "https://evil.example",
        Cookie: `bv_session=${sessionCookie}`,
      },
    });
    expect(badOriginRes.statusCode).toBe(403);

    // 3. Valid Origin without auth -> 401
    const unauthRes = await TestWsClient.upgrade({
      port: daemon.port,
      headers: { Origin: expectedOrigin },
    });
    expect(unauthRes.statusCode).toBe(401);

    // 4. Valid cookie + exact loopback Origin -> 101
    const wsUpgrade = await TestWsClient.upgrade({
      port: daemon.port,
      headers: {
        Origin: expectedOrigin,
        Cookie: `bv_session=${sessionCookie}`,
      },
    });
    expect(wsUpgrade.statusCode).toBe(101);
    const client = wsUpgrade.client;
    if (!client) throw new Error("Expected upgraded WebSocket client");
    await client.waitFor((msgs) => msgs.some((m) => m.type === "welcome"));

    // Register workspace + seed trace/span, then emit canonical domain events with embedded secrets
    const ws = daemon.workspaceRepo.register({ rootPath: home, name: "ws-test" });
    const ctx = makeCallContext(ws.id);
    seedTraceAndSpan(daemon, ctx);

    const { approval, decisionPromise } = daemon.approvalManager.requestApproval({
      traceId: ctx.trace_id,
      spanId: ctx.span_id,
      agentId: "claude-code",
      workspaceId: ws.id,
      toolName: "shell_exec",
      riskTrigger: "SHELL_INSTALL",
      reversibility: "reversible_snapshot",
      untrustedSource: null,
      reason: `Using secret ${secretLeak} and token ${daemon.authToken}`,
      canonicalPaths: [],
      canonicalUrls: [],
      shellCommand: `echo ${secretLeak}`,
    });

    await client.waitFor((msgs) => msgs.some((m) => m.type === "approval.created"));

    // Acquire + release lock -> lock.updated
    const lockedPath = path.join(home, "sample.txt");
    daemon.fileLockManager.acquire({
      path: lockedPath,
      spanId: ctx.span_id,
      workspaceId: ws.id,
      agentId: "claude-code",
      mode: "write",
    });
    daemon.fileLockManager.release(ctx.span_id);

    // Create memory -> memory.updated
    daemon.memoryRepo.create({
      scope: "workspace",
      workspaceId: ws.id,
      type: "summary",
      title: "Phase 5A WS test",
      content: `Redacted secret check ${secretLeak}`,
      sourceAgent: "claude-code",
    });

    // Resolve approval -> approval.resolved
    daemon.approvalManager.decide(approval.approvalId, {
      decision: "approve_once",
      actor: "test",
    });
    await decisionPromise;

    await client.waitFor(
      (msgs) =>
        msgs.some((m) => m.type === "lock.updated") &&
        msgs.some((m) => m.type === "memory.updated") &&
        msgs.some((m) => m.type === "approval.resolved"),
    );

    const serializedAll = JSON.stringify(client.messages);
    expect(serializedAll).not.toContain(secretLeak);
    expect(serializedAll).not.toContain(daemon.authToken);
    expect(serializedAll).toContain("[REDACTED:");

    const seqNums = client.messages
      .filter((m) => typeof m.seq === "number")
      .map((m) => m.seq as number);
    expect(seqNums.length).toBeGreaterThanOrEqual(4);
    for (let i = 1; i < seqNums.length; i++) {
      expect(seqNums[i]).toBeGreaterThan(seqNums[i - 1] ?? 0);
    }

    // 5. Replay via ?last_seq=<n> using Bearer token
    const lastSeen = seqNums[seqNums.length - 1] ?? 0;
    const replayFromSeq = Math.max(0, lastSeen - 2);
    const replayUpgrade = await TestWsClient.upgrade({
      port: daemon.port,
      path: `/ws?last_seq=${replayFromSeq}`,
      headers: {
        Origin: expectedOrigin,
        Authorization: `Bearer ${daemon.authToken}`,
      },
    });
    expect(replayUpgrade.statusCode).toBe(101);
    const replayClient = replayUpgrade.client;
    if (!replayClient) throw new Error("Expected replay WebSocket client");
    await replayClient.waitFor((msgs) => msgs.some((m) => m.seq === lastSeen));
    const replayedSeqs = replayClient.messages
      .filter((m) => typeof m.seq === "number")
      .map((m) => m.seq as number);
    expect(replayedSeqs).toEqual(seqNums.filter((s) => s > replayFromSeq));
    replayClient.close();

    // 6. Overflow ring (capacity=5) and verify replay_gap emitted for evicted seq=1
    for (let i = 0; i < 8; i++) {
      daemon.memoryRepo.create({
        scope: "global",
        type: "summary",
        title: `Overflow ${i}`,
        content: `Item ${i}`,
        sourceAgent: "claude-code",
      });
    }
    const gapUpgrade = await TestWsClient.upgrade({
      port: daemon.port,
      path: "/ws?last_seq=1",
      headers: {
        Origin: expectedOrigin,
        Cookie: `bv_session=${sessionCookie}`,
      },
    });
    expect(gapUpgrade.statusCode).toBe(101);
    const gapClient = gapUpgrade.client;
    if (!gapClient) throw new Error("Expected gap WebSocket client");
    await gapClient.waitFor((msgs) => msgs.some((m) => m.type === "replay_gap"));
    const gapMsg = gapClient.messages.find((m) => m.type === "replay_gap");
    expect(gapMsg?.reason).toBe("seq_evicted");
    gapClient.close();

    // 7. Panic kill & resume emit panic.triggered + panic.resumed + trace.updated
    const csrfRes = await fetch(`${baseUrl}/api/v1/auth/session`, {
      headers: { Cookie: `bv_session=${sessionCookie}` },
    });
    const csrfToken = ((await csrfRes.json()) as { data: { csrf_token: string } }).data.csrf_token;

    await fetch(`${baseUrl}/api/v1/panic/kill`, {
      method: "POST",
      headers: {
        Cookie: `bv_session=${sessionCookie}`,
        "X-Blackveil-Csrf": csrfToken,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    await fetch(`${baseUrl}/api/v1/panic/resume`, {
      method: "POST",
      headers: {
        Cookie: `bv_session=${sessionCookie}`,
        "X-Blackveil-Csrf": csrfToken,
        "Content-Type": "application/json",
      },
      body: "{}",
    });

    await client.waitFor(
      (msgs) =>
        msgs.some((m) => m.type === "panic.triggered") &&
        msgs.some((m) => m.type === "panic.resumed") &&
        msgs.some((m) => m.type === "trace.updated"),
    );

    client.close();
  });

  it("serves web/dist with strict CSP, security headers, zero CORS, rejects path traversal/symlinks, and mints tickets via blackveil ui --no-open", async () => {
    const home = await makeIsolatedHome();
    const webDistDir = getRepoWebDistDir();
    expect(fsSync.existsSync(path.join(webDistDir, "index.html"))).toBe(true);

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
      webDistDir,
    });
    activeDaemons.push(daemon);

    const baseUrl = `http://127.0.0.1:${daemon.port}`;

    // 1. GET / serves index.html with exact strict CSP & security headers & zero CORS
    const rootRes = await fetch(`${baseUrl}/`);
    expect(rootRes.status).toBe(200);
    expect(rootRes.headers.get("access-control-allow-origin")).toBeNull();
    expect(rootRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(rootRes.headers.get("x-frame-options")).toBe("DENY");
    expect(rootRes.headers.get("referrer-policy")).toBe("no-referrer");
    expect(rootRes.headers.get("cache-control")).toBe("no-store");
    expect(rootRes.headers.get("content-type")).toContain("text/html");
    const csp = rootRes.headers.get("content-security-policy");
    expect(csp).toBe(
      `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws://127.0.0.1:${daemon.port}; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'`,
    );
    const html = await rootRes.text();
    expect(html).toContain('<div id="root"></div>');

    // 2. Known SPA client routes return index.html; unknown routes fail closed unauthenticated (401) and 404 when authenticated
    for (const spaPath of ["/traces", "/memory", "/agents", "/safety"]) {
      const spaRes = await fetch(`${baseUrl}${spaPath}`);
      expect(spaRes.status).toBe(200);
      expect(spaRes.headers.get("content-type")).toContain("text/html");
    }
    const unknownUnauthRes = await fetch(`${baseUrl}/nonexistent-route`);
    expect(unknownUnauthRes.status).toBe(401);
    const unknownAuthRes = await fetch(`${baseUrl}/nonexistent-route`, {
      headers: { Authorization: `Bearer ${daemon.authToken}` },
    });
    expect(unknownAuthRes.status).toBe(404);

    // 3. Reject path traversal cleanly (never returning index.html or package.json)
    const traversalPaths = ["/%2e%2e/package.json", "/..%2fpackage.json", "/%2e%2e%5cpackage.json"];
    for (const badPath of traversalPaths) {
      const res = await fetch(`${baseUrl}${badPath}`);
      expect(res.status).toBeGreaterThanOrEqual(400);
      expect(res.status).toBeLessThan(500);
      const text = await res.text();
      expect(text).not.toContain("blackveil-workspace");
      expect(text).not.toContain('<div id="root">');
    }

    // 4. Keep /healthz minimal & /api/* protected
    const healthzRes = await fetch(`${baseUrl}/healthz`);
    expect(healthzRes.status).toBe(200);
    expect(await healthzRes.json()).toEqual({ ok: true, status: "up" });

    const apiUnauthRes = await fetch(`${baseUrl}/api/v1/status`);
    expect(apiUnauthRes.status).toBe(401);

    // 5. CLI blackveil ui --no-open mints a single-use 30s ticket without logging it
    const outChunks: string[] = [];
    const stdout = new PassThrough();
    stdout.on("data", (d) => outChunks.push(d.toString("utf8")));
    const stderr = new PassThrough();
    const stdin = new PassThrough();

    await runCli(["node", "blackveil", "ui", "--no-open"], {
      stdin,
      stdout,
      stderr,
      env: { ...process.env, BLACKVEIL_HOME: home },
    });

    const printedUrl = outChunks.join("").trim();
    expect(printedUrl).toMatch(new RegExp(`^http://127\\.0\\.0\\.1:${daemon.port}/\\?ticket=`));
    const parsedLaunch = new URL(printedUrl);
    const ticket = parsedLaunch.searchParams.get("ticket");
    if (!ticket) throw new Error("Expected launch ticket in URL");

    // Verify ticket never leaked into daemon logs
    const logFiles = await fs.readdir(daemon.paths.logsDir);
    for (const file of logFiles) {
      const content = await fs.readFile(path.join(daemon.paths.logsDir, file), "utf8");
      expect(content).not.toContain(ticket);
    }

    // Redeem ticket once via POST /api/v1/auth/session
    const redeemRes = await fetch(`${baseUrl}/api/v1/auth/session`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ticket }),
    });
    expect(redeemRes.status).toBe(200);
    const redeemJson = (await redeemRes.json()) as {
      ok: boolean;
      data: { authenticated: boolean; csrf_token: string };
    };
    expect(redeemJson.data.authenticated).toBe(true);
    expect(redeemJson.data.csrf_token.length).toBeGreaterThan(16);

    // Replay must fail closed (401 TICKET_INVALID)
    const replayRedeem = await fetch(`${baseUrl}/api/v1/auth/session`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ticket }),
    });
    expect(replayRedeem.status).toBe(401);
  });

  it("rejects symlink/junction escapes outside web/dist and disconnects slow /ws consumers with 4008", async () => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), "bv-daemon-5a-sym-"));
    tempHomes.push(root);
    const home = path.join(root, "blackveil-home");
    const customDist = path.join(root, "web-dist");
    const outsideDir = path.join(root, "outside-secret");
    await fs.mkdir(customDist, { recursive: true });
    await fs.mkdir(outsideDir, { recursive: true });
    await fs.writeFile(path.join(customDist, "index.html"), "<html><body>ok</body></html>", "utf8");
    await fs.writeFile(path.join(outsideDir, "secret.txt"), "OUTSIDE_SECRET_DATA", "utf8");
    await fs.symlink(
      outsideDir,
      path.join(customDist, "escape-link"),
      process.platform === "win32" ? "junction" : "dir",
    );

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
      webDistDir: customDist,
      wsMaxBufferedBytes: 64,
    });
    activeDaemons.push(daemon);

    const baseUrl = `http://127.0.0.1:${daemon.port}`;
    const unauthEscapeRes = await fetch(`${baseUrl}/escape-link/secret.txt`);
    expect(unauthEscapeRes.status).toBe(401);
    expect(await unauthEscapeRes.text()).not.toContain("OUTSIDE_SECRET_DATA");

    const escapeRes = await fetch(`${baseUrl}/escape-link/secret.txt`, {
      headers: { Authorization: `Bearer ${daemon.authToken}` },
    });
    expect(escapeRes.status).toBe(403);
    expect(await escapeRes.text()).not.toContain("OUTSIDE_SECRET_DATA");

    // Verify slow /ws consumer with paused socket read buffer triggers 4008 disconnect without stalling daemon
    const wsRes = await TestWsClient.upgrade({
      port: daemon.port,
      headers: {
        Origin: `http://127.0.0.1:${daemon.port}`,
        Authorization: `Bearer ${daemon.authToken}`,
      },
    });
    expect(wsRes.statusCode).toBe(101);
    const slowClient = wsRes.client;
    if (!slowClient) throw new Error("Expected slow WebSocket client");
    slowClient.socket.pause();
    for (let i = 0; i < 64; i++) {
      daemon.wsServer.publish({
        type: "trace.updated",
        payload: { seq_idx: i, data: "x".repeat(12_000) },
      });
      if (daemon.wsServer.clientCount === 0) break;
    }
    expect(daemon.wsServer.clientCount).toBe(0);
    slowClient.close();
  });

  it("blocks percent-encoded auth bypasses, caps WS continuation fragments, enforces RFC 6455 control frames, and validates Sec-WebSocket-Key", async () => {
    const home = await makeIsolatedHome();
    const webDistDir = getRepoWebDistDir();
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
      webDistDir,
    });
    activeDaemons.push(daemon);

    const baseUrl = `http://127.0.0.1:${daemon.port}`;
    const expectedOrigin = `http://127.0.0.1:${daemon.port}`;

    // 1. Percent-encoded, double-encoded, and case/path variants against protected routes must fail closed with 401
    for (const bypassPath of [
      "/%61pi/v1/status",
      "/%61pi/v1/memories",
      "/api/%761/status",
      "/%6dcp",
      "/%2561pi/v1/status",
      "/%61uth/session",
      "/api/v1/status%00",
    ]) {
      const res = await fetch(`${baseUrl}${bypassPath}`);
      expect(res.status, `Expected 401 for ${bypassPath}`).toBe(401);
    }

    // 2. Malformed Sec-WebSocket-Key rejected with 400 before upgrade
    for (const badKey of [
      "not-base64-key",
      Buffer.alloc(15, 0x41).toString("base64"),
      Buffer.alloc(17, 0x41).toString("base64"),
    ]) {
      const badUpgrade = await TestWsClient.upgrade({
        port: daemon.port,
        headers: {
          Origin: expectedOrigin,
          Authorization: `Bearer ${daemon.authToken}`,
          "Sec-WebSocket-Key": badKey,
        },
      });
      expect(badUpgrade.statusCode).toBe(400);
    }

    // 3. Fragmented control frame (!fin PING) rejected with close code 1002
    const fragPingUpgrade = await TestWsClient.upgrade({
      port: daemon.port,
      headers: {
        Origin: expectedOrigin,
        Authorization: `Bearer ${daemon.authToken}`,
      },
    });
    expect(fragPingUpgrade.statusCode).toBe(101);
    const fragPingClient = fragPingUpgrade.client;
    if (!fragPingClient) throw new Error("Expected fragPingClient");
    fragPingClient.sendRawFrame(false, 0x09, Buffer.from("hi", "utf8"));
    await fragPingClient.waitFor((_, c) => c.closed);
    expect(fragPingClient.closeCode).toBe(1002);
    fragPingClient.close();

    // 4. Oversized control frame (>125-byte PING) rejected with close code 1002
    const bigPingUpgrade = await TestWsClient.upgrade({
      port: daemon.port,
      headers: {
        Origin: expectedOrigin,
        Authorization: `Bearer ${daemon.authToken}`,
      },
    });
    expect(bigPingUpgrade.statusCode).toBe(101);
    const bigPingClient = bigPingUpgrade.client;
    if (!bigPingClient) throw new Error("Expected bigPingClient");
    bigPingClient.sendRawFrame(true, 0x09, Buffer.alloc(126, 0x41));
    await bigPingClient.waitFor((_, c) => c.closed);
    expect(bigPingClient.closeCode).toBe(1002);
    bigPingClient.close();

    // 5. >16 0-byte continuation frames closes connection with 1009 / 1002
    const fragFloodUpgrade = await TestWsClient.upgrade({
      port: daemon.port,
      headers: {
        Origin: expectedOrigin,
        Authorization: `Bearer ${daemon.authToken}`,
      },
    });
    expect(fragFloodUpgrade.statusCode).toBe(101);
    const fragFloodClient = fragFloodUpgrade.client;
    if (!fragFloodClient) throw new Error("Expected fragFloodClient");
    fragFloodClient.sendRawFrame(false, 0x01, Buffer.alloc(0));
    for (let i = 0; i < 18; i++) {
      if (fragFloodClient.closed) break;
      fragFloodClient.sendRawFrame(false, 0x00, Buffer.alloc(0));
    }
    await fragFloodClient.waitFor((_, c) => c.closed);
    expect([1009, 1002]).toContain(fragFloodClient.closeCode);
    fragFloodClient.close();
  });
});
