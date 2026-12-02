import { execFileSync, spawn } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseAdapter, MemoryRepository, SecretRedactionFilter } from "@blackveil/core";
import { afterEach, describe, expect, it } from "vitest";
import {
  AclTamperedError,
  BlackveilDaemon,
  bootstrapBlackveilHome,
  DaemonAlreadyRunningError,
  inspectWindowsAcls,
  parseSddlAcl,
  resolveCurrentUserSid,
  verifyOwnerOnlyAcls,
} from "../src/index.js";
import { writeAuthTokenFile, writeDaemonDiscoveryFile } from "../src/lock.js";
import { verifyOwnerOnlyAcl } from "../src/security/acl.js";

const tempHomes: string[] = [];
const activeDaemons: BlackveilDaemon[] = [];

async function makeIsolatedHome(): Promise<string> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "bv-daemon-test-"));
  tempHomes.push(root);
  return path.join(root, "blackveil-home");
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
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

interface HttpCloseResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  bodyText: string;
}

async function httpRequestClose(options: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
}): Promise<HttpCloseResponse> {
  return new Promise((resolve, reject) => {
    let settled = false;
    let responseStarted = false;
    let settledError: Error | null = null;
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

    const bodyBuf =
      options.body === undefined
        ? undefined
        : Buffer.isBuffer(options.body)
          ? options.body
          : Buffer.from(options.body, "utf8");

    const req = http.request(
      {
        host: "127.0.0.1",
        port: options.port,
        method: options.method,
        path: options.path,
        agent: false,
        headers: {
          Connection: "close",
          ...options.headers,
          ...(bodyBuf !== undefined ? { "Content-Length": String(bodyBuf.byteLength) } : {}),
        },
      },
      (res) => {
        responseStarted = true;
        resRef = res;
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.once("end", () => finishResolve(res));
        res.once("close", () => {
          if (!settled) {
            if (res.statusCode && chunks.length > 0) {
              finishResolve(res);
            } else {
              finishReject(settledError ?? new Error("HTTP response closed before completion"));
            }
          }
        });
        res.once("error", (err) => {
          const code = (err as NodeJS.ErrnoException).code;
          if ((code === "ECONNRESET" || code === "EPIPE") && res.statusCode && chunks.length > 0) {
            finishResolve(res);
            return;
          }
          finishReject(err);
        });
      },
    );

    req.on("error", (err) => {
      const code = (err as NodeJS.ErrnoException).code;
      settledError = err;
      // Fastify closes the socket immediately on 413 bodyLimit overflow while oversized uploads are
      // still flushing on Windows loopback, triggering ECONNRESET/EPIPE on `req` before/during `res`.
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

    // Wait briefly after flushing headers so Fastify can emit an early header-based rejection
    // (such as 413 PAYLOAD_TOO_LARGE on Content-Length) before 1 MB of body triggers TCP RST,
    // then stream slices yielding to the event loop between writes so `res` is read promptly.
    req.flushHeaders();
    const chunkSize = 16 * 1024;
    let offset = 0;
    let writeTimer: ReturnType<typeof setTimeout> | null = null;

    const clearWriteTimer = (): void => {
      if (writeTimer !== null) {
        clearTimeout(writeTimer);
        writeTimer = null;
      }
    };

    req.once("response", () => {
      clearWriteTimer();
    });
    req.once("close", () => {
      clearWriteTimer();
    });

    const writeNext = (): void => {
      writeTimer = null;
      if (settled || responseStarted || req.destroyed) {
        return;
      }
      if (offset >= bodyBuf.byteLength) {
        req.end();
        return;
      }
      const slice = bodyBuf.subarray(offset, offset + chunkSize);
      offset += slice.byteLength;
      const canContinue = req.write(slice);
      if (offset >= bodyBuf.byteLength) {
        req.end();
        return;
      }
      if (!canContinue) {
        req.once("drain", () => {
          writeTimer = setTimeout(writeNext, 0);
        });
        return;
      }
      writeTimer = setTimeout(writeNext, 0);
    };

    writeTimer = setTimeout(writeNext, 15);
  });
}

async function rawLoopbackHttp(port: number, rawRequest: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    let settled = false;
    const chunks: Buffer[] = [];
    const sock = net.connect(port, "127.0.0.1", () => {
      sock.write(rawRequest);
    });
    sock.on("data", (d) => chunks.push(d));
    sock.on("end", () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks).toString("utf8"));
      }
    });
    sock.on("close", () => {
      if (!settled && chunks.length > 0) {
        settled = true;
        resolve(Buffer.concat(chunks).toString("utf8"));
      }
    });
    sock.on("error", (err) => {
      const code = (err as NodeJS.ErrnoException).code;
      if ((code === "ECONNRESET" || code === "EPIPE") && chunks.length > 0) {
        if (!settled) {
          settled = true;
          resolve(Buffer.concat(chunks).toString("utf8"));
        }
        return;
      }
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

describe("blackveild perimeter, auth, and security guarantees", () => {
  it("enforces loopback Host/Origin, Bearer timingSafeEqual, zero CORS, /healthz hygiene, and 1 MB limit", async () => {
    const home = await makeIsolatedHome();
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
    });
    activeDaemons.push(daemon);

    // 1. Unauthenticated /healthz omits sensitive fields and emits zero CORS headers
    const healthzRes = await httpRequestClose({
      port: daemon.port,
      method: "GET",
      path: "/healthz",
    });
    expect(healthzRes.status).toBe(200);
    expect(healthzRes.headers["access-control-allow-origin"]).toBeUndefined();
    expect(healthzRes.headers["cache-control"]).toBe("no-store");
    expect(healthzRes.headers["x-blackveil-api-version"]).toBe("1");
    expect(String(healthzRes.headers["x-request-id"] ?? "")).toMatch(/^req_/);
    const healthzJson = JSON.parse(healthzRes.bodyText) as Record<string, unknown>;
    expect(healthzJson).toEqual({ ok: true, status: "up" });
    expect("pid" in healthzJson).toBe(false);

    // 2. Missing / bad Bearer token -> 401 UNAUTHORIZED
    const noAuthRes = await httpRequestClose({
      port: daemon.port,
      method: "GET",
      path: "/api/v1/health",
    });
    expect(noAuthRes.status).toBe(401);
    expect(noAuthRes.headers["access-control-allow-origin"]).toBeUndefined();
    const noAuthJson = JSON.parse(noAuthRes.bodyText) as { ok: boolean; error: { code: string } };
    expect(noAuthJson.ok).toBe(false);
    expect(noAuthJson.error.code).toBe("UNAUTHORIZED");

    const badAuthRes = await httpRequestClose({
      port: daemon.port,
      method: "GET",
      path: "/api/v1/health",
      headers: { Authorization: "Bearer wrong-token-value" },
    });
    expect(badAuthRes.status).toBe(401);

    // Equal-length wrong token must also fail with 401
    const equalLenWrong = "x".repeat(daemon.authToken.length);
    const equalLenRes = await httpRequestClose({
      port: daemon.port,
      method: "GET",
      path: "/api/v1/health",
      headers: { Authorization: `Bearer ${equalLenWrong}` },
    });
    expect(equalLenRes.status).toBe(401);

    // Empty Origin: "" header must fail closed with 403 INVALID_ORIGIN (raw TCP ensures empty header is transmitted)
    const emptyOriginRaw = await rawLoopbackHttp(
      daemon.port,
      `GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:${daemon.port}\r\nOrigin: \r\nAuthorization: Bearer ${daemon.authToken}\r\nConnection: close\r\n\r\n`,
    );
    expect(emptyOriginRaw).toContain("403 Forbidden");
    expect(emptyOriginRaw).toContain('"INVALID_ORIGIN"');

    // 3. Invalid Host header -> 403 INVALID_ORIGIN (raw TCP request so Host can be forged)
    const forgedHostRaw = await rawLoopbackHttp(
      daemon.port,
      `GET /healthz HTTP/1.1\r\nHost: evil.attacker.local:${daemon.port}\r\nConnection: close\r\n\r\n`,
    );
    expect(forgedHostRaw).toContain("403 Forbidden");
    expect(forgedHostRaw).toContain('"INVALID_ORIGIN"');
    expect(forgedHostRaw.toLowerCase()).not.toContain("access-control-allow-origin");

    // 4. Disallowed Origin header -> 403 INVALID_ORIGIN
    const badOriginRes = await httpRequestClose({
      port: daemon.port,
      method: "GET",
      path: "/api/v1/health",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        Origin: "https://evil.example",
      },
    });
    expect(badOriginRes.status).toBe(403);
    const badOriginJson = JSON.parse(badOriginRes.bodyText) as { error: { code: string } };
    expect(badOriginJson.error.code).toBe("INVALID_ORIGIN");

    // 5. > 1 MB payload -> 413 PAYLOAD_TOO_LARGE
    const oversized = JSON.stringify({ data: "a".repeat(1024 * 1024 + 256) });
    const bigRes = await httpRequestClose({
      port: daemon.port,
      method: "POST",
      path: "/api/v1/panic/kill",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
      },
      body: oversized,
    });
    expect(bigRes.status).toBe(413);
    expect(bigRes.headers["access-control-allow-origin"]).toBeUndefined();
    const bigJson = JSON.parse(bigRes.bodyText) as { error: { code: string } };
    expect(bigJson.error.code).toBe("PAYLOAD_TOO_LARGE");
  }, 20_000);

  it("enforces owner-only NTFS ACLs and fails closed with ACL_TAMPERED on permissive Users ACE", async () => {
    const home = await makeIsolatedHome();
    const bootstrap = await bootstrapBlackveilHome({ blackveilHome: home });
    await verifyOwnerOnlyAcls([bootstrap.paths.homeDir, bootstrap.paths.tmpDir]);

    if (process.platform === "win32") {
      const userSid = await resolveCurrentUserSid();
      // Confirm no Users/Everyone/Authenticated Users ACEs exist via icacls SDDL inspection
      const [homeAcl] = await inspectWindowsAcls([home], userSid);
      expect(homeAcl?.protectedDacl).toBe(true);
      const sids = (homeAcl?.rules ?? []).map((r) => r.sid);
      expect(sids).toContain(userSid);
      expect(sids).toContain("S-1-5-18");
      expect(sids).not.toContain("S-1-5-32-545");
      expect(sids).not.toContain("S-1-1-0");
      expect(sids).not.toContain("S-1-5-11");

      // Inject permissive Users (S-1-5-32-545) ACE and verify fail-closed ACL_TAMPERED
      execFileSync("icacls", [home, "/grant", "*S-1-5-32-545:(OI)(CI)R"], {
        windowsHide: true,
      });

      await expect(
        BlackveilDaemon.start({ blackveilHome: home, port: 0, safeMode: true }),
      ).rejects.toBeInstanceOf(AclTamperedError);

      // Repair via repairAcl=true (blackveil init --repair-acl)
      await bootstrapBlackveilHome({ blackveilHome: home, repairAcl: true });
      await verifyOwnerOnlyAcls([bootstrap.paths.homeDir, bootstrap.paths.tmpDir]);

      // Pre-existing unhardened directory with repairAcl=false must NOT be silently auto-remediated
      const existingUnhardened = await fs.mkdtemp(path.join(os.tmpdir(), "bv-unhardened-"));
      tempHomes.push(existingUnhardened);
      await expect(
        bootstrapBlackveilHome({ blackveilHome: existingUnhardened, repairAcl: false }),
      ).rejects.toBeInstanceOf(AclTamperedError);

      // Tampering logs/ subdirectory must also fail boot verification
      execFileSync("icacls", [bootstrap.paths.logsDir, "/grant", "*S-1-5-32-545:(OI)(CI)R"], {
        windowsHide: true,
      });
      await expect(
        BlackveilDaemon.start({ blackveilHome: home, port: 0, safeMode: true }),
      ).rejects.toBeInstanceOf(AclTamperedError);
      await bootstrapBlackveilHome({ blackveilHome: home, repairAcl: true });

      // Explicit Deny ACE on owner SID must fail verification
      execFileSync("icacls", [bootstrap.paths.tmpDir, "/deny", `*${userSid}:(OI)(CI)W`], {
        windowsHide: true,
      });
      await expect(verifyOwnerOnlyAcls([bootstrap.paths.tmpDir])).rejects.toBeInstanceOf(
        AclTamperedError,
      );
      await bootstrapBlackveilHome({ blackveilHome: home, repairAcl: true });

      // NTFS junction at BLACKVEIL_HOME or tmp/ must fail closed with AclTamperedError
      const junctionRoot = await fs.mkdtemp(path.join(os.tmpdir(), "bv-junc-test-"));
      tempHomes.push(junctionRoot);
      const targetDir = path.join(junctionRoot, "real-target");
      const junctionPath = path.join(junctionRoot, "home-junction");
      await fs.mkdir(targetDir, { recursive: true });
      execFileSync("cmd", ["/c", "mklink", "/J", junctionPath, targetDir], { windowsHide: true });
      await expect(
        bootstrapBlackveilHome({ blackveilHome: junctionPath, repairAcl: true }),
      ).rejects.toBeInstanceOf(AclTamperedError);
    }
  }, 30_000);

  it("enforces single-instance probe + exclusive lock and sweeps tmp/ on startup", async () => {
    const home = await makeIsolatedHome();
    const boot = await bootstrapBlackveilHome({ blackveilHome: home });
    const staleTmpFile = path.join(boot.paths.tmpDir, "stale-capture.png");
    await fs.writeFile(staleTmpFile, "leftover", "utf8");

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
    });
    activeDaemons.push(daemon);

    expect(fsSync.existsSync(staleTmpFile)).toBe(false);

    await expect(
      BlackveilDaemon.start({
        blackveilHome: home,
        port: 0,
        safeMode: true,
      }),
    ).rejects.toBeInstanceOf(DaemonAlreadyRunningError);
  }, 20_000);

  it("allows init -> up -> status -> kill -> down when brain.db inherits owner-only ACEs from BLACKVEIL_HOME, enforces strict PROTECTED_DACL on auth.token, and fails closed with ACL_TAMPERED on permissive Users ACE on brain.db", async () => {
    const home = await makeIsolatedHome();

    // 1. init: bootstrap hardened PROTECTED_DACL BLACKVEIL_HOME, then create brain.db inheriting parent ACEs
    const bootstrap = await bootstrapBlackveilHome({ blackveilHome: home, createDefaults: true });
    const db = await DatabaseAdapter.open({
      dbPath: bootstrap.paths.dbPath,
      backupsDir: bootstrap.paths.backupsDir,
      runMigrations: true,
      runCrashRecovery: false,
    });
    db.close();

    if (process.platform === "win32") {
      // Confirm brain.db currently has inheritance enabled (protectedDacl === false)
      // and inherits only owner + SYSTEM FullControl ACEs from BLACKVEIL_HOME.
      const [dbAcl] = await inspectWindowsAcls([bootstrap.paths.dbPath]);
      expect(dbAcl?.protectedDacl).toBe(false);
      expect((dbAcl?.rules ?? []).filter((r) => r.inherited).length).toBeGreaterThanOrEqual(2);
    }

    // 2. up: daemon startup must accept inherited owner-only ACEs on brain.db inside PROTECTED_DACL BLACKVEIL_HOME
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

    // 3. status
    const statusRes = await fetch(`${baseUrl}/api/v1/status`, { headers });
    expect(statusRes.status).toBe(200);
    const statusJson = (await statusRes.json()) as {
      ok: boolean;
      data: { daemon_mode: string };
    };
    expect(statusJson.ok).toBe(true);
    expect(statusJson.data.daemon_mode).toBe("safe_mode");

    // 4. kill
    const killRes = await fetch(`${baseUrl}/api/v1/panic/kill`, {
      method: "POST",
      headers,
      body: "{}",
    });
    expect(killRes.status).toBe(200);
    const killJson = (await killRes.json()) as { data: { daemon_mode: string } };
    expect(killJson.data.daemon_mode).toBe("panic_halt");

    // 5. down
    await daemon.stop();

    if (process.platform === "win32") {
      // auth.token must still strictly require PROTECTED_DACL (inheritance disabled) when present
      await fs.writeFile(bootstrap.paths.authTokenPath, "inherited-token-check", "utf8");
      await expect(
        BlackveilDaemon.start({ blackveilHome: home, port: 0, safeMode: true }),
      ).rejects.toBeInstanceOf(AclTamperedError);
      await fs.unlink(bootstrap.paths.authTokenPath);

      // Reset brain.db back to inherited-only ACEs and inject permissive Users ACE -> must fail closed with ACL_TAMPERED
      execFileSync("icacls", [bootstrap.paths.dbPath, "/reset"], { windowsHide: true });
      await verifyOwnerOnlyAcls([{ path: bootstrap.paths.dbPath, requireProtectedDacl: false }]);

      execFileSync("icacls", [bootstrap.paths.dbPath, "/grant", "*S-1-5-32-545:R"], {
        windowsHide: true,
      });
      await expect(
        BlackveilDaemon.start({ blackveilHome: home, port: 0, safeMode: true }),
      ).rejects.toMatchObject({ code: "ACL_TAMPERED" });
    }
  }, 30_000);

  it("parses icacls SDDL (PROTECTED_DACL, inherited ACEs, SACL boundaries, SID aliases, and Deny rules) without PowerShell Get-Acl", () => {
    const ownerSid = "S-1-5-21-100-200-300-500"; // Built-in Administrator (LA alias)

    const protectedParsed = parseSddlAcl(
      "C:\\bv",
      "D:PAI(A;OICI;FA;;;SY)(A;OICI;0x1f01ff;;;LA)S:AI(ML;;NW;;;ME)",
      ownerSid,
    );
    expect(protectedParsed.error).toBeUndefined();
    expect(protectedParsed.protectedDacl).toBe(true);
    expect(protectedParsed.rules).toEqual([
      { sid: "S-1-5-18", rights: "FullControl", type: "Allow", inherited: false },
      { sid: ownerSid, rights: "FullControl", type: "Allow", inherited: false },
    ]);

    const childInheritedParsed = parseSddlAcl(
      "C:\\bv\\brain.db",
      "D:AI(D;;0x100116;;;LA)(A;;FR;;;BU)(A;ID;FA;;;SY)(A;OICIIOID;FA;;;WD)(A;ID;FA;;;AU)",
      ownerSid,
    );
    expect(childInheritedParsed.protectedDacl).toBe(false);
    expect(childInheritedParsed.rules).toEqual([
      { sid: ownerSid, rights: "0x100116", type: "Deny", inherited: false },
      { sid: "S-1-5-32-545", rights: "FR", type: "Allow", inherited: false },
      { sid: "S-1-5-18", rights: "FullControl", type: "Allow", inherited: true },
      { sid: "S-1-1-0", rights: "FullControl", type: "Allow", inherited: true, inheritOnly: true },
      { sid: "S-1-5-11", rights: "FullControl", type: "Allow", inherited: true },
    ]);

    const nullDacl = parseSddlAcl("C:\\bv\\null", "D:NO_ACCESS_CONTROL", ownerSid);
    expect(nullDacl.error).toContain("NO_ACCESS_CONTROL");
  });
});

describe("blackveild + compiled blackveil-driver.exe Checkpoint 1 E2E", () => {
  it("completes ping/panic/resume lifecycle killing spawned child trees with 0 orphans", async () => {
    const home = await makeIsolatedHome();
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      registerHotkey: false,
    });
    activeDaemons.push(daemon);

    const baseUrl = `http://127.0.0.1:${daemon.port}`;
    const headers = {
      Authorization: `Bearer ${daemon.authToken}`,
      "Content-Type": "application/json",
    };

    const healthRes = await fetch(`${baseUrl}/api/v1/health`, { headers });
    expect(healthRes.status).toBe(200);
    const healthJson = (await healthRes.json()) as {
      ok: boolean;
      data: { driver_status: string; db_status: string };
    };
    expect(healthJson.ok).toBe(true);
    expect(healthJson.data.driver_status).toBe("ready");
    expect(healthJson.data.db_status).toBe("ok");

    const driver = daemon.getDriverClient();
    expect(driver).not.toBeNull();
    if (!driver) return;

    const t0 = performance.now();
    const pong = await driver.ping();
    expect(performance.now() - t0).toBeLessThan(100);
    expect(pong.active_jobs).toBe(0);

    // Spawn a live child process tree through the driver
    const spawned = await driver.proc.spawn({
      span_id: "spn_01JZXPANIC0000000000000001",
      cmd: process.execPath,
      args: ["-e", "setInterval(() => {}, 1000);"],
      cwd: process.cwd(),
      env_allowlist: ["SYSTEMROOT", "WINDIR"],
      pty: false,
    });
    expect(isPidAlive(spawned.pid)).toBe(true);

    // Panic kill -> terminates child tree, latches PANIC_HALT_ACTIVE
    const killRes = await fetch(`${baseUrl}/api/v1/panic/kill`, {
      method: "POST",
      headers,
      body: "{}",
    });
    expect(killRes.status).toBe(200);
    const killJson = (await killRes.json()) as {
      data: { daemon_mode: string; terminated_jobs: number };
    };
    expect(killJson.data.daemon_mode).toBe("panic_halt");
    expect(killJson.data.terminated_jobs).toBe(1);
    expect(isPidAlive(spawned.pid)).toBe(false);

    // Status reflects panic_halt
    const statusRes = await fetch(`${baseUrl}/api/v1/status`, { headers });
    const statusJson = (await statusRes.json()) as {
      data: { daemon_mode: string; last_panic_receipt: { terminated_jobs: number } | null };
    };
    expect(statusJson.data.daemon_mode).toBe("panic_halt");
    expect(statusJson.data.last_panic_receipt?.terminated_jobs).toBe(1);

    // Panic resume -> restores active
    const resumeRes = await fetch(`${baseUrl}/api/v1/panic/resume`, {
      method: "POST",
      headers,
      body: "{}",
    });
    expect(resumeRes.status).toBe(200);
    const resumeJson = (await resumeRes.json()) as {
      data: { daemon_mode: string; resumed: boolean };
    };
    expect(resumeJson.data.daemon_mode).toBe("active");
    expect(resumeJson.data.resumed).toBe(true);
  }, 20_000);

  it("redacts vault secrets and auth.token across brain.db, daemon.jsonl, driver.jsonl, and security.jsonl", async () => {
    const home = await makeIsolatedHome();
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      registerHotkey: false,
    });
    activeDaemons.push(daemon);

    const testSecret = "bv_e2e_secret_value_never_leak_987654";
    daemon.redactor.registerSecret(testSecret, "e2e.vault");
    const tokenCopy = daemon.authToken;

    const ws = daemon.workspaceRepo.register({ rootPath: home, name: "test-ws" });
    const memRepo = new MemoryRepository(daemon.db);
    memRepo.create({
      scope: "workspace",
      workspaceId: ws.id,
      type: "ADR",
      title: `Secret test ${testSecret}`,
      content: `Leaked token=${tokenCopy} and secret=${testSecret}`,
      sourceAgent: "test",
    });

    daemon.logger.info("test.redaction", `Daemon log token=${tokenCopy} secret=${testSecret}`, {
      nested: { secret: testSecret, token: tokenCopy },
    });
    const leakedErr = new Error(`Unhandled token=${tokenCopy} secret=${testSecret}`);
    leakedErr.stack = `Error: ${testSecret}\n    at leak (/src/${tokenCopy}.ts:1:1)`;
    daemon.logger.error("test.redaction", "Error object redaction check", { err: leakedErr });
    daemon.logger.pino.error(leakedErr, "Direct pino Error redaction check");
    daemon.logger.writeDriverLine({
      component: "driver.test",
      msg: `Driver line secret=${testSecret} token=${tokenCopy}`,
    });
    daemon.logger.auditSecurity({
      eventType: "SECRET_REDACTED",
      actor: "test",
      status: "checked",
      summary: `Audit secret=${testSecret} token=${tokenCopy}`,
    });

    await daemon.stop();

    const filesToScan = [
      path.join(home, "brain.db"),
      ...(await listAllFiles(path.join(home, "logs"))),
    ];
    expect(filesToScan.length).toBeGreaterThanOrEqual(4);

    for (const file of filesToScan) {
      const content = await fs.readFile(file);
      expect(content.includes(Buffer.from(testSecret, "utf8"))).toBe(false);
      expect(content.includes(Buffer.from(tokenCopy, "utf8"))).toBe(false);
    }
  }, 20_000);

  it("recovers cleanly after force-kill (SIGKILL/taskkill /F): driver exits on stdin EOF and brain.db passes integrity_check", async () => {
    const home = await makeIsolatedHome();
    const port = await allocateFreeLoopbackPort();
    const daemonEntry = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      "../dist/index.js",
    );

    const child = spawn(process.execPath, [daemonEntry], {
      env: {
        ...process.env,
        BLACKVEIL_HOME: home,
        BLACKVEIL_PORT: String(port),
      },
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });

    let childStderr = "";
    child.stderr?.on("data", (d) => {
      childStderr += String(d);
    });

    const discoveryPath = path.join(home, "daemon.json");
    const deadline = Date.now() + 15_000;
    let discovery: { pid: number; token_path: string; port: number } | null = null;

    while (Date.now() < deadline) {
      if (child.exitCode !== null) {
        throw new Error(`blackveild child exited early (${child.exitCode}): ${childStderr}`);
      }
      if (fsSync.existsSync(discoveryPath)) {
        try {
          discovery = JSON.parse(await fs.readFile(discoveryPath, "utf8")) as {
            pid: number;
            token_path: string;
            port: number;
          };
          const res = await fetch(`http://127.0.0.1:${discovery.port}/healthz`);
          if (res.ok) break;
        } catch {
          // retry
        }
      }
      await new Promise((r) => setTimeout(r, 100));
    }

    expect(discovery).not.toBeNull();
    if (!discovery) throw new Error("Expected daemon.json discovery metadata");
    const token = (await fs.readFile(discovery.token_path, "utf8")).trim();
    const healthRes = await fetch(`http://127.0.0.1:${port}/api/v1/health`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(healthRes.status).toBe(200);

    // Force-kill blackveild ONLY (no /T) so driver must exit via stdin EOF
    if (process.platform === "win32") {
      execFileSync("taskkill", ["/F", "/PID", String(child.pid)], { windowsHide: true });
    } else {
      child.kill("SIGKILL");
    }

    await new Promise<void>((resolve) => {
      if (child.exitCode !== null) {
        resolve();
        return;
      }
      child.once("exit", () => resolve());
    });

    // Give driver OS process brief moment to close on stdin EOF, then verify re-start works and DB intact
    await new Promise((r) => setTimeout(r, 400));

    const restarted = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      registerHotkey: false,
    });
    activeDaemons.push(restarted);

    const integrity = restarted.db.raw.pragma("integrity_check") as Array<{
      integrity_check?: string;
    }>;
    expect(integrity[0]?.integrity_check).toBe("ok");
  }, 25_000);

  it("hardens sibling temp files with PROTECTED_DACL before atomic rename so concurrent probe polling never sees inherited ACLs on daemon.json or auth.token", async () => {
    const home = await makeIsolatedHome();
    const bootstrap = await bootstrapBlackveilHome({ homeDir: home });
    const redactor = new SecretRedactionFilter();

    let polling = true;
    const pollErrors: unknown[] = [];
    const pollPromise = (async () => {
      while (polling) {
        if (fsSync.existsSync(bootstrap.paths.daemonJsonPath)) {
          try {
            await verifyOwnerOnlyAcl(bootstrap.paths.daemonJsonPath, {
              requireProtectedDacl: true,
            });
          } catch (err) {
            pollErrors.push(err);
          }
        }
        if (fsSync.existsSync(bootstrap.paths.authTokenPath)) {
          try {
            await verifyOwnerOnlyAcl(bootstrap.paths.authTokenPath, {
              requireProtectedDacl: true,
            });
          } catch (err) {
            pollErrors.push(err);
          }
        }
        await new Promise((r) => setTimeout(r, 10));
      }
    })();

    try {
      await writeAuthTokenFile(bootstrap.paths.authTokenPath, "test-token-value-1", redactor);
      await writeDaemonDiscoveryFile(bootstrap.paths.daemonJsonPath, {
        pid: process.pid,
        instance_id: "inst_acl_race_1",
        port: 44242,
        version: "0.1.0",
        started_at: new Date().toISOString(),
        token_path: bootstrap.paths.authTokenPath,
      });

      // Overwrite existing files while poller continues checking
      await writeAuthTokenFile(bootstrap.paths.authTokenPath, "test-token-value-2", redactor);
      await writeDaemonDiscoveryFile(bootstrap.paths.daemonJsonPath, {
        pid: process.pid,
        instance_id: "inst_acl_race_2",
        port: 44243,
        version: "0.1.0",
        started_at: new Date().toISOString(),
        token_path: bootstrap.paths.authTokenPath,
      });
    } finally {
      polling = false;
      await pollPromise;
    }

    expect(pollErrors).toEqual([]);
    await verifyOwnerOnlyAcl(bootstrap.paths.authTokenPath, { requireProtectedDacl: true });
    await verifyOwnerOnlyAcl(bootstrap.paths.daemonJsonPath, { requireProtectedDacl: true });

    const homeEntries = await fs.readdir(bootstrap.paths.homeDir);
    expect(homeEntries.some((entry) => entry.endsWith(".tmp"))).toBe(false);
  }, 20_000);
});
