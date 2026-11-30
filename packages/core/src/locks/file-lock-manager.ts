import type { FileLockMode } from "@blackveil/shared";
import type { DatabaseAdapter } from "../memory/database.js";
import { canonicalizeTargetPath } from "../policy/canonicalizer.js";
import { PolicyGuardError } from "../policy/errors.js";

export const DEFAULT_FILE_LOCK_TTL_MS = 30_000;

export interface FileLockRecord {
  canonicalPath: string;
  spanId: string;
  workspaceId: string | null;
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
  workspaceId: string | null;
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
  private readonly unboundLocks = new Map<string, FileLockRecord[]>();

  constructor(db: DatabaseAdapter, options: FileLockManagerOptions = {}) {
    this.db = db;
    this.defaultTtlMs = options.defaultTtlMs ?? DEFAULT_FILE_LOCK_TTL_MS;
    if (options.onLockChanged !== undefined) {
      this.onLockChanged = options.onLockChanged;
    }
  }

  private purgeExpiredUnbound(now: number): FileLockRecord[] {
    const expired: FileLockRecord[] = [];
    for (const [key, list] of this.unboundLocks.entries()) {
      const kept: FileLockRecord[] = [];
      for (const rec of list) {
        if (rec.expiresAt <= now) {
          expired.push(rec);
        } else {
          kept.push(rec);
        }
      }
      if (kept.length === 0) {
        this.unboundLocks.delete(key);
      } else if (kept.length !== list.length) {
        this.unboundLocks.set(key, kept);
      }
    }
    return expired;
  }

  private getUnboundForPath(canonicalPath: string): FileLockRecord[] {
    return this.unboundLocks.get(canonicalPath.toLowerCase()) ?? [];
  }

  private upsertUnboundLock(record: FileLockRecord): void {
    const key = record.canonicalPath.toLowerCase();
    const list = this.unboundLocks.get(key) ?? [];
    const idx = list.findIndex((r) => r.spanId === record.spanId);
    if (idx !== -1) {
      list[idx] = record;
    } else {
      list.push(record);
    }
    this.unboundLocks.set(key, list);
  }

  private canPersistInDb(spanId: string, workspaceId: string | null): workspaceId is string {
    if (workspaceId === null) return false;
    const spanExists =
      this.db
        .prepare<[string], { ok: number }>("SELECT 1 AS ok FROM spans WHERE span_id = ? LIMIT 1")
        .get(spanId) !== undefined;
    if (!spanExists) return false;
    const wsExists =
      this.db
        .prepare<[string], { ok: number }>("SELECT 1 AS ok FROM workspaces WHERE id = ? LIMIT 1")
        .get(workspaceId) !== undefined;
    return wsExists;
  }

  /**
   * Acquires or refreshes a `read` or `write` lease on `input.path`.
   * Throws `PolicyGuardError("LOCK_CONFLICT")` with holder metadata if contested.
   * Supports both workspace-bound `brain.db` `file_locks` and unbound canonical path locks.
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
      const expired = [...this.purgeExpiredInTx(now), ...this.purgeExpiredUnbound(now)];

      const dbActiveRows = this.db
        .prepare<[string], FileLockRow>(
          "SELECT * FROM file_locks WHERE canonical_path = ? ORDER BY acquired_at ASC, span_id ASC",
        )
        .all(canonicalPath)
        .map(mapRow);
      const unboundActive = this.getUnboundForPath(canonicalPath);
      const activeRows = [...dbActiveRows, ...unboundActive];

      const others = activeRows.filter((row) => row.spanId !== input.spanId);

      if (input.mode === "read") {
        const blockingWriter = others.find((row) => row.mode === "write");
        if (blockingWriter) {
          throw new PolicyGuardError(
            "LOCK_CONFLICT",
            `Read lease on '${canonicalPath}' blocked by active write lock held by ${blockingWriter.spanId}`,
            {
              stage: 7,
              retryable: true,
              details: {
                canonical_path: canonicalPath,
                requested_mode: "read",
                holder_span_id: blockingWriter.spanId,
                holder_agent_id: blockingWriter.agentId,
                holder_mode: blockingWriter.mode,
                expires_in_ms: Math.max(0, blockingWriter.expiresAt - now),
                expires_at: new Date(blockingWriter.expiresAt).toISOString(),
              },
            },
          );
        }
      } else {
        const blocker = others[0];
        if (blocker) {
          throw new PolicyGuardError(
            "LOCK_CONFLICT",
            `Write lease on '${canonicalPath}' is currently held (${blocker.mode}) by ${blocker.spanId}`,
            {
              stage: 7,
              retryable: true,
              details: {
                canonical_path: canonicalPath,
                requested_mode: "write",
                holder_span_id: blocker.spanId,
                holder_agent_id: blocker.agentId,
                holder_mode: blocker.mode,
                active_holders_count: others.length,
                expires_in_ms: Math.max(0, blocker.expiresAt - now),
                expires_at: new Date(blocker.expiresAt).toISOString(),
              },
            },
          );
        }
      }

      const ownExisting = activeRows.find((row) => row.spanId === input.spanId);
      const effectiveMode: FileLockMode =
        ownExisting?.mode === "write" && input.mode === "read" ? "write" : input.mode;

      const record: FileLockRecord = {
        canonicalPath,
        spanId: input.spanId,
        workspaceId: input.workspaceId,
        agentId: input.agentId,
        mode: effectiveMode,
        acquiredAt: now,
        expiresAt,
      };

      if (this.canPersistInDb(input.spanId, input.workspaceId)) {
        const ownDb = dbActiveRows.find((row) => row.spanId === input.spanId);
        if (ownDb) {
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
      } else {
        this.upsertUnboundLock(record);
      }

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

    const releasedDb = this.db.transaction(() => {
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

    const releasedUnbound: FileLockRecord[] = [];
    for (const [key, list] of this.unboundLocks.entries()) {
      if (canonicalPath !== null && key !== canonicalPath.toLowerCase()) continue;
      const kept: FileLockRecord[] = [];
      for (const rec of list) {
        if (rec.spanId === spanId) {
          releasedUnbound.push(rec);
        } else {
          kept.push(rec);
        }
      }
      if (kept.length === 0) {
        this.unboundLocks.delete(key);
      } else if (kept.length !== list.length) {
        this.unboundLocks.set(key, kept);
      }
    }

    const released = [...releasedDb, ...releasedUnbound];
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
    const releasedDb = this.db.transaction(() => {
      const rows = this.db.prepare<[], FileLockRow>("SELECT * FROM file_locks").all();
      if (rows.length === 0) return [] as FileLockRecord[];
      this.db.prepare("DELETE FROM file_locks").run();
      return rows.map(mapRow);
    });

    const releasedUnbound: FileLockRecord[] = [];
    for (const list of this.unboundLocks.values()) {
      releasedUnbound.push(...list);
    }
    this.unboundLocks.clear();

    const released = [...releasedDb, ...releasedUnbound];
    for (const lock of released) {
      this.onLockChanged?.({ action: "released", lock });
    }
    return released.length;
  }

  /**
   * Purges expired leases (`expires_at <= now`) and returns the number removed.
   */
  purgeExpired(now = Date.now()): number {
    const expiredDb = this.db.transaction(() => this.purgeExpiredInTx(now));
    const expiredUnbound = this.purgeExpiredUnbound(now);
    const expired = [...expiredDb, ...expiredUnbound];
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
      const expiredRows = [...this.purgeExpiredInTx(now), ...this.purgeExpiredUnbound(now)];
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
      const unbound: FileLockRecord[] = [];
      for (const list of this.unboundLocks.values()) {
        for (const rec of list) {
          if (
            rec.expiresAt > now &&
            (options.workspaceId === undefined || rec.workspaceId === options.workspaceId)
          ) {
            unbound.push(rec);
          }
        }
      }
      return { active: [...rows.map(mapRow), ...unbound], expired: expiredRows };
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
