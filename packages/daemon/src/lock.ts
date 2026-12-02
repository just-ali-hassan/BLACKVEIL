import { createHash, randomBytes } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import net from "node:net";
import path from "node:path";
import {
  atomicWriteFile,
  canonicalizeTargetPath,
  isPathWithinRoot,
  type SecretRedactionFilter,
} from "@blackveil/core";
import {
  AclTamperedError,
  assertNotSymlinkOrJunction,
  hardenOwnerOnlyAcl,
  verifyOwnerOnlyAcl,
} from "./security/acl.js";

export interface DaemonDiscoveryInfo {
  pid: number;
  instance_id: string;
  port: number;
  version: string;
  started_at: string;
  token_path: string;
}

export class DaemonAlreadyRunningError extends Error {
  readonly info: DaemonDiscoveryInfo;

  constructor(info: DaemonDiscoveryInfo) {
    super(
      `blackveild is already running (pid=${info.pid}, port=127.0.0.1:${info.port}, instance=${info.instance_id})`,
    );
    this.name = "DaemonAlreadyRunningError";
    this.info = info;
  }
}

export class DaemonLockError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DaemonLockError";
  }
}

export interface DaemonLockHandle {
  lockPath: string;
  release(): Promise<void>;
}

function computeWindowsPipeName(lockPath: string): string {
  const canonical = path.resolve(lockPath).toLowerCase();
  const hash = createHash("sha256").update(canonical, "utf8").digest("hex").slice(0, 24);
  return `\\\\.\\pipe\\blackveil-lock-${hash}`;
}

/**
 * Probes `daemon.json` via an authenticated `GET /api/v1/health` check (`docs/ARCHITECTURE.md` §3.3).
 */
export async function probeLiveDaemon(
  daemonJsonPath: string,
  timeoutMs = 2_000,
): Promise<{ live: true; info: DaemonDiscoveryInfo } | { live: false }> {
  if (!fsSync.existsSync(daemonJsonPath)) {
    return { live: false };
  }

  // Verify daemon.json is not a symlink/junction and holds owner-only PROTECTED_DACL before reading.
  await verifyOwnerOnlyAcl(daemonJsonPath, { requireProtectedDacl: true });

  let info: DaemonDiscoveryInfo;
  try {
    const raw = await fs.readFile(daemonJsonPath, "utf8");
    const parsed = JSON.parse(raw) as Partial<DaemonDiscoveryInfo>;
    if (
      typeof parsed.pid !== "number" ||
      typeof parsed.instance_id !== "string" ||
      typeof parsed.port !== "number" ||
      typeof parsed.token_path !== "string"
    ) {
      return { live: false };
    }
    info = parsed as DaemonDiscoveryInfo;
  } catch {
    return { live: false };
  }

  const homeDir = path.dirname(path.resolve(daemonJsonPath));
  const expectedTokenPath = path.join(homeDir, "auth.token");
  const canonicalHome = canonicalizeTargetPath(homeDir);
  const canonicalToken = canonicalizeTargetPath(info.token_path);
  const canonicalExpected = canonicalizeTargetPath(expectedTokenPath);
  const tokenNorm =
    process.platform === "win32"
      ? canonicalToken.canonicalPath.toLowerCase()
      : canonicalToken.canonicalPath;
  const expectedNorm =
    process.platform === "win32"
      ? canonicalExpected.canonicalPath.toLowerCase()
      : canonicalExpected.canonicalPath;

  if (
    canonicalToken.hadSymlinkOrJunction ||
    !isPathWithinRoot(canonicalToken, canonicalHome) ||
    tokenNorm !== expectedNorm
  ) {
    throw new AclTamperedError(
      info.token_path,
      `daemon.json token_path '${info.token_path}' must match auth.token inside BLACKVEIL_HOME (${homeDir})`,
    );
  }

  // Verify auth.token holds owner-only PROTECTED_DACL BEFORE reading or transmitting it.
  await verifyOwnerOnlyAcl(info.token_path, { requireProtectedDacl: true });

  let token: string;
  try {
    token = (await fs.readFile(info.token_path, "utf8")).trim();
    if (!token) return { live: false };
  } catch {
    return { live: false };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref();

  try {
    const res = await fetch(`http://127.0.0.1:${info.port}/api/v1/health`, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${token}`,
      },
      signal: controller.signal,
    });
    if (!res.ok) {
      return { live: false };
    }
    const body = (await res.json()) as {
      ok?: boolean;
      data?: { pid?: number; instance_id?: string };
    };
    if (
      body.ok === true &&
      body.data?.pid === info.pid &&
      body.data?.instance_id === info.instance_id
    ) {
      return { live: true, info };
    }
    return { live: false };
  } catch {
    return { live: false };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Acquires an OS-level exclusive lock for `daemon.lock`.
 * On Windows, binds an exclusive kernel named-pipe instance (`\\.\pipe\blackveil-lock-<hash>`)
 * which the Windows kernel automatically destroys on crash or `taskkill /F`.
 */
export async function acquireDaemonLock(
  lockPath: string,
  instanceId: string,
): Promise<DaemonLockHandle> {
  const resolvedLockPath = path.resolve(lockPath);
  await assertNotSymlinkOrJunction(resolvedLockPath);
  await fs.mkdir(path.dirname(resolvedLockPath), { recursive: true });

  if (process.platform === "win32") {
    const pipeName = computeWindowsPipeName(resolvedLockPath);
    const server = net.createServer((socket) => {
      socket.destroy();
    });

    await new Promise<void>((resolve, reject) => {
      const onError = (err: NodeJS.ErrnoException) => {
        server.removeListener("listening", onListening);
        if (err.code === "EADDRINUSE" || err.code === "EACCES") {
          reject(
            new DaemonLockError(
              `Unable to acquire exclusive daemon lock on '${resolvedLockPath}': another blackveild instance holds the lock`,
            ),
          );
          return;
        }
        reject(new DaemonLockError(`Failed to acquire daemon lock: ${err.message}`));
      };
      const onListening = () => {
        server.removeListener("error", onError);
        resolve();
      };
      server.once("error", onError);
      server.once("listening", onListening);
      server.listen(pipeName);
    });

    const payload = JSON.stringify({
      pid: process.pid,
      instance_id: instanceId,
      acquired_at: new Date().toISOString(),
    });
    await atomicWriteFile(resolvedLockPath, payload, {
      beforeRename: async (tempPath) => {
        await hardenOwnerOnlyAcl(tempPath, false);
      },
    });
    await verifyOwnerOnlyAcl(resolvedLockPath, { requireProtectedDacl: true });

    let released = false;
    return {
      lockPath: resolvedLockPath,
      async release() {
        if (released) return;
        released = true;
        await new Promise<void>((resolve) => {
          server.close(() => resolve());
        });
        await fs.unlink(resolvedLockPath).catch(() => {});
      },
    };
  }

  // POSIX fallback: exclusive file creation + stale-PID check.
  const payload = JSON.stringify({
    pid: process.pid,
    instance_id: instanceId,
    acquired_at: new Date().toISOString(),
  });
  let handle: fs.FileHandle;
  try {
    handle = await fs.open(resolvedLockPath, "wx", 0o600);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EEXIST") {
      let stale = false;
      try {
        const existing = JSON.parse(await fs.readFile(resolvedLockPath, "utf8")) as {
          pid?: number;
        };
        if (typeof existing.pid === "number") {
          try {
            process.kill(existing.pid, 0);
          } catch {
            stale = true;
          }
        }
      } catch {
        stale = true;
      }
      if (!stale) {
        throw new DaemonLockError(
          `Unable to acquire exclusive daemon lock on '${resolvedLockPath}': another instance is active`,
        );
      }
      await fs.unlink(resolvedLockPath).catch(() => {});
      handle = await fs.open(resolvedLockPath, "wx", 0o600);
    } else {
      throw err;
    }
  }

  await handle.writeFile(payload, "utf8");
  await handle.sync();

  let released = false;
  return {
    lockPath: resolvedLockPath,
    async release() {
      if (released) return;
      released = true;
      await handle.close().catch(() => {});
      await fs.unlink(resolvedLockPath).catch(() => {});
    },
  };
}

/**
 * Generates a 256-bit CSPRNG base64url bearer token (`docs/AUTHENTICATION_AND_SECURITY.md` §2.2).
 */
export function generateAuthToken(): string {
  return randomBytes(32).toString("base64url");
}

/**
 * Atomically writes and ACL-hardens `auth.token` before it becomes visible at `authTokenPath`,
 * and registers it into the redaction vault.
 */
export async function writeAuthTokenFile(
  authTokenPath: string,
  token: string,
  redactor: SecretRedactionFilter,
): Promise<void> {
  await assertNotSymlinkOrJunction(authTokenPath);
  redactor.registerSecret(token, "daemon.auth.token");
  await atomicWriteFile(authTokenPath, token, {
    beforeRename: async (tempPath) => {
      await hardenOwnerOnlyAcl(tempPath, false);
    },
  });
  await verifyOwnerOnlyAcl(authTokenPath, { requireProtectedDacl: true });
}

/**
 * Atomically writes and ACL-hardens `daemon.json` on a sibling temp file BEFORE renaming it
 * onto `daemonJsonPath`, ensuring `probeLiveDaemon` never observes an unhardened file.
 */
export async function writeDaemonDiscoveryFile(
  daemonJsonPath: string,
  info: DaemonDiscoveryInfo,
): Promise<void> {
  await assertNotSymlinkOrJunction(daemonJsonPath);
  await atomicWriteFile(daemonJsonPath, `${JSON.stringify(info, null, 2)}\n`, {
    beforeRename: async (tempPath) => {
      await hardenOwnerOnlyAcl(tempPath, false);
    },
  });
  await verifyOwnerOnlyAcl(daemonJsonPath, { requireProtectedDacl: true });
}
