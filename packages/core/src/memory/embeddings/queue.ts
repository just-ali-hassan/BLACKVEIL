import type { DatabaseAdapter } from "../database.js";
import type { VectorIndexManager } from "../vector-index.js";
import type { EmbeddingProvider } from "./types.js";

const DEFAULT_BATCH_SIZE = 16;
const DEFAULT_DEBOUNCE_MS = 250;
const DEFAULT_MAX_QUEUE_SIZE = 500;
const DEFAULT_MAX_RETRY_ATTEMPTS = 5;
const DEFAULT_BASE_RETRY_DELAY_MS = 1_000;

export interface EmbeddingQueueOptions {
  readonly db: DatabaseAdapter;
  readonly vectorIndex: VectorIndexManager;
  readonly provider: EmbeddingProvider | null;
  readonly batchSize?: number;
  readonly debounceMs?: number;
  readonly maxQueueSize?: number;
  readonly maxRetryAttempts?: number;
  readonly baseRetryDelayMs?: number;
  readonly now?: () => number;
  readonly onError?: (err: unknown, context: string) => void;
}

export interface EmbeddingQueueStats {
  readonly pendingJobs: number;
  readonly processingJobs: number;
  readonly failedJobs: number;
  readonly totalUnfinished: number;
  readonly backpressured: boolean;
  readonly inFlight: boolean;
  readonly closed: boolean;
}

interface ClaimedEmbeddingJob {
  readonly memory_id: string;
  readonly content_hash: string;
  readonly attempts: number;
  readonly title: string;
  readonly content: string;
  readonly tags_text: string;
}

/**
 * SQLite-backed batched async embedding worker queue (`docs/ARCHITECTURE.md` §8.2).
 *
 * - Debounces rapid writes (`debounceMs`) and drains in bounded batches (`batchSize`)
 * - Enforces a backpressure cap (`maxQueueSize`) to prevent unbounded timer/memory growth
 * - Passes every payload synchronously through `SecretRedactionFilter` before embedding
 * - Aborts in-flight HTTP calls and drains cleanly on `close()` with zero dangling timers
 *   or post-shutdown `SQLITE_BUSY` / closed-DB writes
 */
export class EmbeddingQueue {
  private readonly db: DatabaseAdapter;
  private readonly vectorIndex: VectorIndexManager;
  private readonly provider: EmbeddingProvider | null;
  private readonly batchSize: number;
  private readonly debounceMs: number;
  private readonly maxQueueSize: number;
  private readonly maxRetryAttempts: number;
  private readonly baseRetryDelayMs: number;
  private readonly now: () => number;
  private readonly onError: ((err: unknown, context: string) => void) | undefined;

  private debounceTimer: ReturnType<typeof setTimeout> | null = null;
  private retryTimer: ReturnType<typeof setTimeout> | null = null;
  private drainPromise: Promise<void> | null = null;
  private activeAbortController: AbortController | null = null;
  private closed = false;
  private backpressured = false;

  constructor(options: EmbeddingQueueOptions) {
    this.db = options.db;
    this.vectorIndex = options.vectorIndex;
    this.provider = options.provider;
    this.batchSize = Math.max(1, options.batchSize ?? DEFAULT_BATCH_SIZE);
    this.debounceMs = Math.max(0, options.debounceMs ?? DEFAULT_DEBOUNCE_MS);
    this.maxQueueSize = Math.max(1, options.maxQueueSize ?? DEFAULT_MAX_QUEUE_SIZE);
    this.maxRetryAttempts = Math.max(1, options.maxRetryAttempts ?? DEFAULT_MAX_RETRY_ATTEMPTS);
    this.baseRetryDelayMs = Math.max(50, options.baseRetryDelayMs ?? DEFAULT_BASE_RETRY_DELAY_MS);
    this.now = options.now ?? (() => Date.now());
    this.onError = options.onError;
  }

  get isClosed(): boolean {
    return this.closed;
  }

  isActive(): boolean {
    return (
      !this.closed &&
      !this.db.isClosed &&
      this.vectorIndex.isLoaded &&
      this.provider !== null &&
      this.provider.providerName !== "none"
    );
  }

  /**
   * Notifies the worker that new/updated `embedding_jobs` rows exist.
   * Respects debounce and backpressure cap without spawning overlapping timers.
   */
  notifyEnqueued(): { scheduled: boolean; backpressured: boolean } {
    if (!this.isActive()) {
      return { scheduled: false, backpressured: false };
    }

    const pendingTotal = this.countTotalJobs();
    if (pendingTotal >= this.maxQueueSize) {
      this.backpressured = true;
    }

    if (this.drainPromise !== null) {
      return { scheduled: false, backpressured: this.backpressured };
    }

    if (this.debounceTimer !== null) {
      if (this.backpressured) {
        // Under backpressure, keep existing timer instead of starving drain via endless resets
        return { scheduled: false, backpressured: true };
      }
      clearTimeout(this.debounceTimer);
      this.debounceTimer = null;
    }

    this.debounceTimer = setTimeout(() => {
      this.debounceTimer = null;
      void this.triggerDrain().catch(() => {});
    }, this.debounceMs);
    this.debounceTimer.unref();

    return { scheduled: true, backpressured: this.backpressured };
  }

  /**
   * Enqueues all durable memories missing from `vec_memories` (or all memories when `forceAll=true`),
   * bounded by `maxQueueSize` backpressure.
   */
  enqueueMissingMemories(forceAll = false): { enqueued: number; backpressured: boolean } {
    if (this.closed || this.db.isClosed) {
      return { enqueued: 0, backpressured: false };
    }

    const now = this.now();
    const existingCount = this.countTotalJobs();
    const availableSlots = Math.max(0, this.maxQueueSize - existingCount);
    if (availableSlots === 0) {
      this.backpressured = true;
      return { enqueued: 0, backpressured: true };
    }

    const enqueued = this.db.transaction(() => {
      const hasVec = this.vectorIndex.hasVecTable();
      if (forceAll || !hasVec) {
        const res = this.db
          .prepare(
            `INSERT INTO embedding_jobs (
              memory_id, content_hash, status, attempts, next_retry_at, last_error, updated_at
            )
            SELECT id, content_hash, 'pending', 0, ?, NULL, ?
            FROM memories
            WHERE true
            ORDER BY updated_at DESC, seq DESC
            LIMIT ?
            ON CONFLICT(memory_id) DO UPDATE SET
              content_hash = excluded.content_hash,
              status = 'pending',
              attempts = 0,
              next_retry_at = excluded.next_retry_at,
              last_error = NULL,
              updated_at = excluded.updated_at`,
          )
          .run(now, now, availableSlots);
        return res.changes;
      }

      const res = this.db
        .prepare(
          `INSERT INTO embedding_jobs (
            memory_id, content_hash, status, attempts, next_retry_at, last_error, updated_at
          )
          SELECT m.id, m.content_hash, 'pending', 0, ?, NULL, ?
          FROM memories m
          LEFT JOIN vec_memories v ON v.memory_seq = m.seq
          WHERE v.memory_seq IS NULL
          ORDER BY m.updated_at DESC, m.seq DESC
          LIMIT ?
          ON CONFLICT(memory_id) DO UPDATE SET
            content_hash = excluded.content_hash,
            status = 'pending',
            attempts = 0,
            next_retry_at = excluded.next_retry_at,
            last_error = NULL,
            updated_at = excluded.updated_at`,
        )
        .run(now, now, availableSlots);
      return res.changes;
    });

    const totalAfter = this.countTotalJobs();
    this.backpressured = totalAfter >= this.maxQueueSize;
    if (enqueued > 0) {
      this.notifyEnqueued();
    }
    return { enqueued, backpressured: this.backpressured };
  }

  /**
   * Immediately flushes all ready `embedding_jobs` until none are ready or `close()` is called.
   */
  async flush(): Promise<void> {
    if (this.closed || this.db.isClosed) return;
    if (this.debounceTimer !== null) {
      clearTimeout(this.debounceTimer);
      this.debounceTimer = null;
    }
    if (this.retryTimer !== null) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    await this.triggerDrain();
  }

  /**
   * Aborts any in-flight embedding call, clears all timers, resets `processing` jobs
   * back to `pending` if safe, and waits for active drain to settle before returning.
   */
  async close(): Promise<void> {
    if (this.closed) {
      await this.drainPromise?.catch(() => {});
      return;
    }
    this.closed = true;

    if (this.debounceTimer !== null) {
      clearTimeout(this.debounceTimer);
      this.debounceTimer = null;
    }
    if (this.retryTimer !== null) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }

    if (this.activeAbortController) {
      this.activeAbortController.abort(new Error("EmbeddingQueue closed"));
    }

    if (this.drainPromise) {
      await this.drainPromise.catch(() => {});
    }

    if (!this.db.isClosed) {
      try {
        this.db.transaction(() => {
          this.db
            .prepare(
              "UPDATE embedding_jobs SET status = 'pending', updated_at = ? WHERE status = 'processing'",
            )
            .run(this.now());
        });
      } catch {
        // Ignore if database was already closed externally
      }
    }
  }

  getStats(): EmbeddingQueueStats {
    if (this.db.isClosed) {
      return {
        pendingJobs: 0,
        processingJobs: 0,
        failedJobs: 0,
        totalUnfinished: 0,
        backpressured: false,
        inFlight: this.drainPromise !== null,
        closed: this.closed,
      };
    }

    const rows = this.db
      .prepare<[], { status: string; cnt: number }>(
        "SELECT status, COUNT(*) AS cnt FROM embedding_jobs GROUP BY status",
      )
      .all();

    let pendingJobs = 0;
    let processingJobs = 0;
    let failedJobs = 0;
    for (const row of rows) {
      if (row.status === "pending") pendingJobs = row.cnt;
      else if (row.status === "processing") processingJobs = row.cnt;
      else if (row.status === "failed") failedJobs = row.cnt;
    }

    const totalUnfinished = pendingJobs + processingJobs + failedJobs;
    return {
      pendingJobs,
      processingJobs,
      failedJobs,
      totalUnfinished,
      backpressured: this.backpressured || totalUnfinished >= this.maxQueueSize,
      inFlight: this.drainPromise !== null,
      closed: this.closed,
    };
  }

  private countTotalJobs(): number {
    if (this.db.isClosed) return 0;
    const row = this.db
      .prepare<[], { cnt: number }>("SELECT COUNT(*) AS cnt FROM embedding_jobs")
      .get();
    return row?.cnt ?? 0;
  }

  private triggerDrain(): Promise<void> {
    if (this.drainPromise) {
      return this.drainPromise;
    }
    const promise = this.drainLoop().finally(() => {
      this.drainPromise = null;
    });
    this.drainPromise = promise;
    return promise;
  }

  private async drainLoop(): Promise<void> {
    while (this.isActive()) {
      const processed = await this.processNextBatch();
      if (!processed) {
        break;
      }
      if (this.countTotalJobs() < this.maxQueueSize) {
        this.backpressured = false;
      }
    }
    this.scheduleNextRetryIfNeeded();
  }

  private scheduleNextRetryIfNeeded(): void {
    if (!this.isActive() || this.retryTimer !== null) return;
    const nextRow = this.db
      .prepare<[number], { next_retry_at: number }>(
        `SELECT next_retry_at FROM embedding_jobs
         WHERE status IN ('pending', 'failed') AND attempts < ?
         ORDER BY next_retry_at ASC
         LIMIT 1`,
      )
      .get(this.maxRetryAttempts);

    if (!nextRow) return;
    const delay = Math.max(50, Math.min(60_000, nextRow.next_retry_at - this.now()));
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null;
      void this.triggerDrain().catch(() => {});
    }, delay);
    this.retryTimer.unref();
  }

  private async processNextBatch(): Promise<boolean> {
    if (!this.isActive() || !this.provider) {
      return false;
    }

    const tsNow = this.now();
    const jobs = this.db.transaction(() => {
      const rows = this.db
        .prepare<[number, number, number], ClaimedEmbeddingJob>(
          `SELECT j.memory_id, j.content_hash, j.attempts, m.title, m.content, m.tags_text
           FROM embedding_jobs j
           JOIN memories m ON m.id = j.memory_id
           WHERE j.status IN ('pending', 'failed')
             AND j.next_retry_at <= ?
             AND j.attempts < ?
           ORDER BY j.next_retry_at ASC, j.updated_at ASC
           LIMIT ?`,
        )
        .all(tsNow, this.maxRetryAttempts, this.batchSize);

      if (rows.length === 0) {
        return [];
      }

      const markStmt = this.db.prepare(
        "UPDATE embedding_jobs SET status = 'processing', updated_at = ? WHERE memory_id = ?",
      );
      for (const row of rows) {
        markStmt.run(tsNow, row.memory_id);
      }

      return rows;
    });

    if (jobs.length === 0) {
      return false;
    }

    // Synchronously redact every payload BEFORE handing off to any embedding provider.
    const texts = jobs.map((job) => {
      const raw = [job.title, job.content, job.tags_text].filter((s) => s.length > 0).join("\n");
      return this.db.redactor.redactText(raw).text;
    });

    const controller = new AbortController();
    this.activeAbortController = controller;

    let vectors: Float32Array[];
    try {
      vectors = await this.provider.embedBatch(texts, controller.signal);
    } catch (err) {
      if (this.closed || this.db.isClosed || controller.signal.aborted) {
        if (!this.db.isClosed) {
          try {
            this.db.transaction(() => {
              const resetStmt = this.db.prepare(
                "UPDATE embedding_jobs SET status = 'pending', updated_at = ? WHERE memory_id = ? AND status = 'processing'",
              );
              const t = this.now();
              for (const job of jobs) {
                resetStmt.run(t, job.memory_id);
              }
            });
          } catch {
            // ignore on shutdown
          }
        }
        return false;
      }

      const rawMsg = err instanceof Error ? err.message : String(err);
      const redactedMsg = this.db.redactor.redactText(rawMsg).text.slice(0, 512);
      this.onError?.(err, "embed_batch");

      if (!this.db.isClosed) {
        const failTs = this.now();
        this.db.transaction(() => {
          const failStmt = this.db.prepare(
            `UPDATE embedding_jobs
             SET status = 'failed',
                 attempts = ?,
                 next_retry_at = ?,
                 last_error = ?,
                 updated_at = ?
             WHERE memory_id = ?`,
          );
          for (const job of jobs) {
            const nextAttempts = job.attempts + 1;
            const backoff = this.baseRetryDelayMs * 2 ** Math.min(6, nextAttempts - 1);
            failStmt.run(nextAttempts, failTs + backoff, redactedMsg, failTs, job.memory_id);
          }
        });
      }
      return false;
    } finally {
      if (this.activeAbortController === controller) {
        this.activeAbortController = null;
      }
    }

    if (this.closed || this.db.isClosed) {
      return false;
    }

    if (vectors.length !== jobs.length) {
      const failTs = this.now();
      this.db.transaction(() => {
        const failStmt = this.db.prepare(
          `UPDATE embedding_jobs
           SET status = 'failed', attempts = attempts + 1, next_retry_at = ?, last_error = ?, updated_at = ?
           WHERE memory_id = ?`,
        );
        for (const job of jobs) {
          failStmt.run(
            failTs + this.baseRetryDelayMs,
            `Vector count mismatch (${vectors.length} != ${jobs.length})`,
            failTs,
            job.memory_id,
          );
        }
      });
      return false;
    }

    const providerName = this.provider.providerName;
    const modelId = this.provider.modelId;

    this.db.transaction(() => {
      for (let i = 0; i < jobs.length; i++) {
        const job = jobs[i];
        const vec = vectors[i];
        if (!job || !vec) continue;
        this.vectorIndex.upsertVector({
          memoryId: job.memory_id,
          contentHash: job.content_hash,
          provider: providerName,
          modelId,
          vector: vec,
        });
      }
    });

    return true;
  }
}
