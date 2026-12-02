import { randomBytes } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";

const RETRY_DELAYS_MS = [50, 100, 200, 300] as const;

export interface RenameRetryOptions {
  delaysMs?: readonly number[];
  renameFn?: (from: string, to: string) => Promise<void>;
  sleepFn?: (ms: number) => Promise<void>;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isTransientWindowsLockError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code = (err as { code?: unknown }).code;
  return code === "EPERM" || code === "EBUSY";
}

/**
 * Renames `fromPath` to `toPath` with up to 5 attempts (50-300 ms backoff)
 * on transient Windows `EPERM` / `EBUSY` file locks.
 */
export async function renameWithRetry(
  fromPath: string,
  toPath: string,
  options: RenameRetryOptions = {},
): Promise<void> {
  const delays = options.delaysMs ?? RETRY_DELAYS_MS;
  const renameFn = options.renameFn ?? ((a, b) => fs.rename(a, b));
  const sleepFn = options.sleepFn ?? defaultSleep;
  const maxAttempts = delays.length + 1;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      await renameFn(fromPath, toPath);
      return;
    } catch (err) {
      if (!isTransientWindowsLockError(err) || attempt === maxAttempts) {
        throw err;
      }
      const delayMs = delays[attempt - 1] ?? 300;
      await sleepFn(delayMs);
    }
  }
}

export interface AtomicWriteOptions extends RenameRetryOptions {
  /**
   * Optional temp filename prefix (defaults to `.basename.<pid>.<rand>.tmp`).
   */
  tempSuffix?: string;
  /**
   * Optional hook invoked on the flushed sibling temp file immediately before atomic rename
   * (e.g., to apply owner-only `PROTECTED_DACL` before the target path becomes visible).
   */
  beforeRename?: (tempPath: string) => Promise<void>;
}

/**
 * Atomically writes UTF-8 `content` to `targetPath` via a same-directory temporary file,
 * flushes via `handle.sync()`, optionally runs `beforeRename`, and renames with Windows `EPERM`/`EBUSY` retry backoff.
 * Unlinks the temp file on any failure.
 */
export async function atomicWriteFile(
  targetPath: string,
  content: string | Uint8Array,
  options: AtomicWriteOptions = {},
): Promise<void> {
  const dir = path.dirname(targetPath);
  const base = path.basename(targetPath);
  const nonce = randomBytes(4).toString("hex");
  const tempPath = path.join(
    dir,
    `.${base}.${process.pid}.${nonce}${options.tempSuffix ?? ".tmp"}`,
  );

  await fs.mkdir(dir, { recursive: true });

  let handle: fs.FileHandle | undefined;
  try {
    handle = await fs.open(tempPath, "w");
    await handle.writeFile(content, typeof content === "string" ? { encoding: "utf8" } : undefined);
    await handle.sync();
    await handle.close();
    handle = undefined;

    if (options.beforeRename) {
      await options.beforeRename(tempPath);
    }

    await renameWithRetry(tempPath, targetPath, options);
  } catch (err) {
    if (handle) {
      await handle.close().catch(() => {});
    }
    await fs.unlink(tempPath).catch(() => {});
    throw err;
  }
}
