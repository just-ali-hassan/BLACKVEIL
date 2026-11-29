import type { DatabaseAdapter } from "./database.js";
import type { MemoryRepository } from "./repositories/memory-repository.js";

const DEFAULT_BATCH_SIZE = 500;
const DAY_MS = 24 * 60 * 60 * 1000;
const DEFAULT_LOG_TRACE_RETENTION_MS = 30 * DAY_MS;
const DEFAULT_DB_SIZE_CAP_BYTES = 500 * 1024 * 1024;
const DEFAULT_SNAPSHOT_RETENTION_MS = 7 * DAY_MS;
const DEFAULT_SNAPSHOT_CAP_BYTES = 2 * 1024 * 1024 * 1024;
const DEFAULT_INTERVAL_MS = 60 * 60 * 1000;

export interface PruningOptions {
  batchSize?: number;
  logAndTraceRetentionMs?: number;
  dbSizeCapBytes?: number;
  snapshotRetentionMs?: number;
  snapshotCapBytes?: number;
  intervalMs?: number;
  now?: () => number;
  onSnapshotPruned?: (
    snapshots: ReadonlyArray<{ snapshotId: string; manifestPath: string }>,
  ) => void;
}

export interface PruneReport {
  expiredMemoriesDeleted: number;
  agedLogsDeleted: number;
  agedTracesDeleted: number;
  sizeCapLogsDeleted: number;
  sizeCapTracesDeleted: number;
  agedSnapshotsDeleted: number;
  capSnapshotsDeleted: number;
  batchesExecuted: number;
}

function yieldEventLoop(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

/**
 * Chunked background pruning scheduler (`docs/ARCHITECTURE.md` §8.4).
 *
 * Deletes expired `ttl_expires_at` memories (emitting metadata-only `MEMORY_DELETED`),
 * 30-day / 500 MB rolling `action_logs` & terminal `traces`, and 7-day / 2 GB unpinned
 * `snapshots` in 500-row batches yielding via `setImmediate()`, finishing with
 * `PRAGMA incremental_vacuum(200)` and `PRAGMA wal_checkpoint(PASSIVE)`.
 */
export class PruningScheduler {
  private readonly db: DatabaseAdapter;
  private readonly memoryRepo: MemoryRepository;
  private readonly batchSize: number;
  private readonly logAndTraceRetentionMs: number;
  private readonly dbSizeCapBytes: number;
  private readonly snapshotRetentionMs: number;
  private readonly snapshotCapBytes: number;
  private readonly intervalMs: number;
  private readonly now: () => number;
  private readonly onSnapshotPruned?: (
    snapshots: ReadonlyArray<{ snapshotId: string; manifestPath: string }>,
  ) => void;

  private timer: ReturnType<typeof setInterval> | null = null;
  private runningPromise: Promise<PruneReport> | null = null;

  constructor(db: DatabaseAdapter, memoryRepo: MemoryRepository, options: PruningOptions = {}) {
    this.db = db;
    this.memoryRepo = memoryRepo;
    this.batchSize = Math.max(1, options.batchSize ?? DEFAULT_BATCH_SIZE);
    this.logAndTraceRetentionMs = options.logAndTraceRetentionMs ?? DEFAULT_LOG_TRACE_RETENTION_MS;
    this.dbSizeCapBytes = options.dbSizeCapBytes ?? DEFAULT_DB_SIZE_CAP_BYTES;
    this.snapshotRetentionMs = options.snapshotRetentionMs ?? DEFAULT_SNAPSHOT_RETENTION_MS;
    this.snapshotCapBytes = options.snapshotCapBytes ?? DEFAULT_SNAPSHOT_CAP_BYTES;
    this.intervalMs = options.intervalMs ?? DEFAULT_INTERVAL_MS;
    this.now = options.now ?? (() => Date.now());
    if (options.onSnapshotPruned !== undefined) {
      this.onSnapshotPruned = options.onSnapshotPruned;
    }
  }

  start(runImmediately = false): void {
    if (this.timer) return;
    if (runImmediately) {
      void this.runOnce().catch(() => {});
    }
    this.timer = setInterval(() => {
      void this.runOnce().catch(() => {});
    }, this.intervalMs);
    this.timer.unref();
  }

  async stop(): Promise<void> {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    if (this.runningPromise) {
      await this.runningPromise.catch(() => {});
    }
  }

  runOnce(): Promise<PruneReport> {
    if (this.runningPromise) {
      return this.runningPromise;
    }
    const promise = this.executeRun().finally(() => {
      this.runningPromise = null;
    });
    this.runningPromise = promise;
    return promise;
  }

  private async executeRun(): Promise<PruneReport> {
    const report: PruneReport = {
      expiredMemoriesDeleted: 0,
      agedLogsDeleted: 0,
      agedTracesDeleted: 0,
      sizeCapLogsDeleted: 0,
      sizeCapTracesDeleted: 0,
      agedSnapshotsDeleted: 0,
      capSnapshotsDeleted: 0,
      batchesExecuted: 0,
    };

    const tsNow = this.now();

    // 1. Expired TTL memories (metadata-only MEMORY_DELETED receipts)
    while (!this.db.isClosed) {
      const expired = this.db
        .prepare<[number, number], { id: string }>(
          `SELECT id FROM memories
           WHERE ttl_expires_at IS NOT NULL AND ttl_expires_at <= ?
           ORDER BY ttl_expires_at ASC
           LIMIT ?`,
        )
        .all(tsNow, this.batchSize);

      if (expired.length === 0) break;

      const deletedInBatch = this.db.transaction(() => {
        let count = 0;
        for (const row of expired) {
          if (this.memoryRepo.delete(row.id, "system:pruner", "ttl_expired")) {
            count += 1;
          }
        }
        return count;
      });

      report.expiredMemoriesDeleted += deletedInBatch;
      report.batchesExecuted += 1;
      await yieldEventLoop();
      if (expired.length < this.batchSize) break;
    }

    // 2. Aged action_logs (> 30 days)
    const logCutoff = tsNow - this.logAndTraceRetentionMs;
    while (!this.db.isClosed) {
      const deleted = this.db.transaction(() => {
        const res = this.db
          .prepare(
            `DELETE FROM action_logs WHERE log_id IN (
              SELECT log_id FROM action_logs
              WHERE created_at < ?
              ORDER BY created_at ASC, log_id ASC
              LIMIT ?
            )`,
          )
          .run(logCutoff, this.batchSize);
        return res.changes;
      });

      if (deleted === 0) break;
      report.agedLogsDeleted += deleted;
      report.batchesExecuted += 1;
      await yieldEventLoop();
      if (deleted < this.batchSize) break;
    }

    // 3. Aged terminal traces (> 30 days; ON DELETE SET NULL preserves snapshots/action_logs)
    while (!this.db.isClosed) {
      const deleted = this.db.transaction(() => {
        const res = this.db
          .prepare(
            `DELETE FROM traces WHERE trace_id IN (
              SELECT trace_id FROM traces
              WHERE status != 'running' AND started_at < ?
              ORDER BY started_at ASC, trace_id ASC
              LIMIT ?
            )`,
          )
          .run(logCutoff, this.batchSize);
        return res.changes;
      });

      if (deleted === 0) break;
      report.agedTracesDeleted += deleted;
      report.batchesExecuted += 1;
      await yieldEventLoop();
      if (deleted < this.batchSize) break;
    }

    // 4. Rolling 500 MB DB size cap for action_logs & terminal traces
    while (!this.db.isClosed && this.db.getDatabaseByteSize() > this.dbSizeCapBytes) {
      const deletedLogs = this.db.transaction(() => {
        const res = this.db
          .prepare(
            `DELETE FROM action_logs WHERE log_id IN (
              SELECT log_id FROM action_logs
              ORDER BY created_at ASC, log_id ASC
              LIMIT ?
            )`,
          )
          .run(this.batchSize);
        return res.changes;
      });

      const deletedTraces =
        deletedLogs === 0
          ? this.db.transaction(() => {
              const res = this.db
                .prepare(
                  `DELETE FROM traces WHERE trace_id IN (
                    SELECT trace_id FROM traces
                    WHERE status != 'running'
                    ORDER BY started_at ASC, trace_id ASC
                    LIMIT ?
                  )`,
                )
                .run(this.batchSize);
              return res.changes;
            })
          : 0;

      if (deletedLogs === 0 && deletedTraces === 0) break;

      report.sizeCapLogsDeleted += deletedLogs;
      report.sizeCapTracesDeleted += deletedTraces;
      report.batchesExecuted += 1;
      this.db.raw.pragma("incremental_vacuum(200)");
      await yieldEventLoop();
    }

    // 5. Aged unpinned snapshots (> 7 days)
    const snapshotCutoff = tsNow - this.snapshotRetentionMs;
    while (!this.db.isClosed) {
      const pruned = this.db.transaction(() => {
        const rows = this.db
          .prepare<[number, number], { snapshot_id: string; manifest_path: string }>(
            `SELECT snapshot_id, manifest_path FROM snapshots
             WHERE pinned = 0 AND created_at < ?
             ORDER BY created_at ASC
             LIMIT ?`,
          )
          .all(snapshotCutoff, this.batchSize);

        if (rows.length === 0) return [];
        const delStmt = this.db.prepare("DELETE FROM snapshots WHERE snapshot_id = ?");
        for (const r of rows) {
          delStmt.run(r.snapshot_id);
        }
        return rows.map((r) => ({ snapshotId: r.snapshot_id, manifestPath: r.manifest_path }));
      });

      if (pruned.length === 0) break;
      this.onSnapshotPruned?.(pruned);
      report.agedSnapshotsDeleted += pruned.length;
      report.batchesExecuted += 1;
      await yieldEventLoop();
      if (pruned.length < this.batchSize) break;
    }

    // 6. Unpinned snapshots 2 GB storage cap
    while (!this.db.isClosed) {
      const totalRow = this.db
        .prepare<[], { total: number }>(
          "SELECT COALESCE(SUM(size_bytes), 0) AS total FROM snapshots WHERE pinned = 0",
        )
        .get();
      const totalBytes = totalRow?.total ?? 0;
      if (totalBytes <= this.snapshotCapBytes) break;

      const pruned = this.db.transaction(() => {
        const rows = this.db
          .prepare<[number], { snapshot_id: string; manifest_path: string }>(
            `SELECT snapshot_id, manifest_path FROM snapshots
             WHERE pinned = 0
             ORDER BY created_at ASC
             LIMIT ?`,
          )
          .all(this.batchSize);

        if (rows.length === 0) return [];
        const delStmt = this.db.prepare("DELETE FROM snapshots WHERE snapshot_id = ?");
        for (const r of rows) {
          delStmt.run(r.snapshot_id);
        }
        return rows.map((r) => ({ snapshotId: r.snapshot_id, manifestPath: r.manifest_path }));
      });

      if (pruned.length === 0) break;
      this.onSnapshotPruned?.(pruned);
      report.capSnapshotsDeleted += pruned.length;
      report.batchesExecuted += 1;
      await yieldEventLoop();
      if (pruned.length < this.batchSize) break;
    }

    if (!this.db.isClosed) {
      this.db.raw.pragma("incremental_vacuum(200)");
      this.db.raw.pragma("wal_checkpoint(PASSIVE)");
    }

    return report;
  }
}
