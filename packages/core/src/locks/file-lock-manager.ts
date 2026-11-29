import type { FileLockMode } from "@blackveil/shared";
import type { DatabaseAdapter } from "../memory/database.js";
import { canonicalizeTargetPath } from "../policy/canonicalizer.js";
import { PolicyGuardError } from "../policy/errors.js";

export const DEFAULT_FILE_LOCK_TTL_MS = 30_000;

export interface FileLockRecord {
  canonicalPath: string;
  spanId: string;
  workspaceId: string;
  agentId: string;
  mode: FileLockMode;
  acquiredAt: number;
  expiresAt: number;
}

interface FileLockRow {
  canonical_path: string;
  span_id: string;
  workspace_id: string;
  agent_id: string;
  mode: FileLockMode;
  acquired_at: number;
  expires_at: number;
}

export interface AcquireFileLockInput {
  path: string;
  spanId: string;
  workspaceId: string;
  agentId: string;
  mode: FileLockMode;
  ttlMs?: number;
  now?: number;
}

export interface LockChangeEvent {
  action: "acquired" | "released" | "expired";
  lock: FileLockRecord;
}

export interface FileLockManagerOptions {
  defaultTtlMs?: number;
  onLockChanged?: (event: LockChangeEvent) => void;
}

function mapRow(row: FileLockRow): FileLockRecord {
  return {
    canonicalPath: row.canonical_path,
    spanId: row.span_id,
    workspaceId: row.workspace_id,
    agentId: row.agent_id,
    mode: row.mode,
    acquiredAt: row.acquired_at,
    expiresAt: row.expires_at,
  };
}

/**
 * Daemon-enforced file lease lock manager backed by `brain.db` `file_locks`
 * (`docs/DATABASE.md` §4, `docs/ARCHITECTURE.md` §6 Stage 7 & 10):
 * - Shared `read` locks allow concurrent readers on the same canonical path.
 * - Exclusive `write` locks (backed by `uq_file_locks_exclusive`) block all other readers and writers.
 * - Automatic TTL expiry purge inside `BEGIN IMMEDIATE` before lock checks and listings.
 * - Guaranteed release on span finish, `revokeSpanLocks`, or panic halt (`revokeAllLocks`).
 */
export class FileLockManager {
  private readonly db: DatabaseAdapter;
  private readonly defaultTtlMs: number;
  private readonly onLockChanged?: (event: LockChangeEvent) => void;

  constructor(db: DatabaseAdapter, options: FileLockManagerOptions = {}) {
    this.db = db;
    this.defaultTtlMs = options.defaultTtlMs ?? DEFAULT_FILE_LOCK_TTL_MS;
    if (options.onLockChanged !== undefined) {
      this.onLockChanged = options.onLockChanged;
    }
  }

  /**
   * Acquires or refreshes a `read` or `write` lease on `input.path`.
   * Throws `PolicyGuardError("LOCK_CONFLICT")` with holder metadata if contested.
   */
  acquire(input: AcquireFileLockInput): FileLockRecord {
    const ttlMs = input.ttlMs ?? this.defaultTtlMs;
    if (!Number.isInteger(ttlMs) || ttlMs <= 0) {
      throw new PolicyGuardError("VALIDATION_ERROR", `Invalid lock ttlMs: ${ttlMs}`, {
        stage: 7,
      });
    }

    const now = input.now ?? Date.now();
    const expiresAt = now + ttlMs;
    const canonicalPath = canonicalizeTargetPath(input.path).canonicalPath;

    const result = this.db.transaction(() => {
      const expired = this.purgeExpiredInTx(now);

      const activeRows = this.db
        .prepare<[string], FileLockRow>(
          "SELECT * FROM file_locks WHERE canonical_path = ? ORDER BY acquired_at ASC, span_id ASC",
        )
        .all(canonicalPath);

      const others = activeRows.filter((row) => row.span_id !== input.spanId);

      if (input.mode === "read") {
        const blockingWriter = others.find((row) => row.mode === "write");
        if (blockingWriter) {
          throw new PolicyGuardError(
            "LOCK_CONFLICT",
            `Read lease on '${canonicalPath}' blocked by active write lock held by ${blockingWriter.span_id}`,
            {
              stage: 7,
              retryable: true,
              details: {
                canonical_path: canonicalPath,
                requested_mode: "read",
                holder_span_id: blockingWriter.span_id,
                holder_agent_id: blockingWriter.agent_id,
                holder_mode: blockingWriter.mode,
                expires_in_ms: Math.max(0, blockingWriter.expires_at - now),
                expires_at: new Date(blockingWriter.expires_at).toISOString(),
              },
            },
          );
        }
      } else {
        const blocker = others[0];
        if (blocker) {
          throw new PolicyGuardError(
            "LOCK_CONFLICT",
            `Write lease on '${canonicalPath}' is currently held (${blocker.mode}) by ${blocker.span_id}`,
            {
              stage: 7,
              retryable: true,
              details: {
                canonical_path: canonicalPath,
                requested_mode: "write",
                holder_span_id: blocker.span_id,
                holder_agent_id: blocker.agent_id,
                holder_mode: blocker.mode,
                active_holders_count: others.length,
                expires_in_ms: Math.max(0, blocker.expires_at - now),
                expires_at: new Date(blocker.expires_at).toISOString(),
              },
            },
          );
        }
      }

      const ownExisting = activeRows.find((row) => row.span_id === input.spanId);
      const effectiveMode: FileLockMode =
        ownExisting?.mode === "write" && input.mode === "read" ? "write" : input.mode;

      if (ownExisting) {
        this.db
          .prepare(
            `UPDATE file_locks
             SET mode = ?, workspace_id = ?, agent_id = ?, acquired_at = ?, expires_at = ?
             WHERE canonical_path = ? AND span_id = ?`,
          )
          .run(
            effectiveMode,
            input.workspaceId,
            input.agentId,
            now,
            expiresAt,
            canonicalPath,
            input.spanId,
          );
      } else {
        this.db
          .prepare(
            `INSERT INTO file_locks (
              canonical_path, span_id, workspace_id, agent_id, mode, acquired_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            canonicalPath,
            input.spanId,
            input.workspaceId,
            input.agentId,
            effectiveMode,
            now,
            expiresAt,
          );
      }

      const record: FileLockRecord = {
        canonicalPath,
        spanId: input.spanId,
        workspaceId: input.workspaceId,
        agentId: input.agentId,
        mode: effectiveMode,
        acquiredAt: now,
        expiresAt,
      };

      return { record, expired };
    });

    for (const exp of result.expired) {
      this.onLockChanged?.({ action: "expired", lock: exp });
    }
    this.onLockChanged?.({ action: "acquired", lock: result.record });
    return result.record;
  }

  /**
   * Releases a single lease held by `spanId` on `rawPath`, or all locks held by `spanId`
   * if `rawPath` is omitted.
   */
  release(spanId: string, rawPath?: string): number {
    const canonicalPath =
      rawPath !== undefined ? canonicalizeTargetPath(rawPath).canonicalPath : null;

    const released = this.db.transaction(() => {
      const rows =
        canonicalPath !== null
          ? this.db
              .prepare<[string, string], FileLockRow>(
                "SELECT * FROM file_locks WHERE span_id = ? AND canonical_path = ?",
              )
              .all(spanId, canonicalPath)
          : this.db
              .prepare<[string], FileLockRow>("SELECT * FROM file_locks WHERE span_id = ?")
              .all(spanId);

      if (rows.length === 0) return [] as FileLockRecord[];

      if (canonicalPath !== null) {
        this.db
          .prepare("DELETE FROM file_locks WHERE span_id = ? AND canonical_path = ?")
          .run(spanId, canonicalPath);
      } else {
        this.db.prepare("DELETE FROM file_locks WHERE span_id = ?").run(spanId);
      }

      return rows.map(mapRow);
    });

    for (const lock of released) {
      this.onLockChanged?.({ action: "released", lock });
    }
    return released.length;
  }

  /**
   * Revokes every active lease held by `spanId` (e.g. span abort/completion).
   */
  revokeSpanLocks(spanId: string): number {
    return this.release(spanId);
  }

  /**
   * Revokes every active lease across all spans (e.g. `PANIC_HALT_ACTIVE`).
   */
  revokeAllLocks(): number {
    const released = this.db.transaction(() => {
      const rows = this.db.prepare<[], FileLockRow>("SELECT * FROM file_locks").all();
      if (rows.length === 0) return [] as FileLockRecord[];
      this.db.prepare("DELETE FROM file_locks").run();
      return rows.map(mapRow);
    });

    for (const lock of released) {
      this.onLockChanged?.({ action: "released", lock });
    }
    return released.length;
  }

  /**
   * Purges expired leases (`expires_at <= now`) and returns the number removed.
   */
  purgeExpired(now = Date.now()): number {
    const expired = this.db.transaction(() => this.purgeExpiredInTx(now));
    for (const lock of expired) {
      this.onLockChanged?.({ action: "expired", lock });
    }
    return expired.length;
  }

  /**
   * Lists all active unexpired `file_locks` (purging expired rows first; zero `OFFSET`).
   */
  listActiveLocks(options: { workspaceId?: string; now?: number } = {}): FileLockRecord[] {
    const now = options.now ?? Date.now();
    const { active, expired } = this.db.transaction(() => {
      const expiredRows = this.purgeExpiredInTx(now);
      const rows =
        options.workspaceId !== undefined
          ? this.db
              .prepare<[string, number], FileLockRow>(
                `SELECT * FROM file_locks
                 WHERE workspace_id = ? AND expires_at > ?
                 ORDER BY acquired_at ASC, canonical_path ASC`,
              )
              .all(options.workspaceId, now)
          : this.db
              .prepare<[number], FileLockRow>(
                `SELECT * FROM file_locks
                 WHERE expires_at > ?
                 ORDER BY acquired_at ASC, canonical_path ASC`,
              )
              .all(now);
      return { active: rows.map(mapRow), expired: expiredRows };
    });

    for (const lock of expired) {
      this.onLockChanged?.({ action: "expired", lock });
    }
    return active;
  }

  private purgeExpiredInTx(now: number): FileLockRecord[] {
    const expiredRows = this.db
      .prepare<[number], FileLockRow>("SELECT * FROM file_locks WHERE expires_at <= ?")
      .all(now);
    if (expiredRows.length === 0) {
      return [];
    }
    this.db.prepare("DELETE FROM file_locks WHERE expires_at <= ?").run(now);
    return expiredRows.map(mapRow);
  }
}
