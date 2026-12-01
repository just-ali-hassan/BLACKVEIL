import type BetterSqlite3 from "better-sqlite3";
import type { DatabaseAdapter } from "./database.js";
import type { MemoryRecord, MemoryScope, MemoryType } from "./repositories/memory-repository.js";

export type SqliteVecBackendKind = "vec0" | "sqlite_blob";

export interface SqliteVecLoadResult {
  readonly loaded: boolean;
  readonly backendKind: SqliteVecBackendKind | null;
  readonly reason: string | null;
}

export type SqliteVecLoader = (
  db: BetterSqlite3.Database,
) => Promise<SqliteVecLoadResult> | SqliteVecLoadResult;

export interface VectorCandidate {
  readonly memory: MemoryRecord;
  readonly distance: number;
}

export interface VectorQueryOptions {
  readonly queryVector: Float32Array;
  readonly modelId: string;
  readonly scope?: MemoryScope;
  readonly workspaceId?: string | null;
  readonly type?: MemoryType;
  readonly pinned?: boolean;
  readonly sourceAgent?: string;
  readonly includeExpired?: boolean;
  readonly now?: number;
  readonly k: number;
}

export interface VectorIndexStatus {
  readonly loaded: boolean;
  readonly backendKind: SqliteVecBackendKind | null;
  readonly loadReason: string | null;
  readonly provider: string | null;
  readonly modelId: string | null;
  readonly dimensions: number | null;
  readonly hasTable: boolean;
  readonly indexedVectors: number;
}

/**
 * Default optional `sqlite-vec` loader (`docs/DATABASE.md` §5.2).
 * Attempts dynamic import of `sqlite-vec` without failing boot if absent.
 */
export async function defaultSqliteVecLoader(
  db: BetterSqlite3.Database,
): Promise<SqliteVecLoadResult> {
  const pkgName = "sqlite-vec";
  try {
    const mod = (await import(pkgName)) as {
      load?: (targetDb: BetterSqlite3.Database) => void;
    };
    if (typeof mod.load !== "function") {
      return {
        loaded: false,
        backendKind: null,
        reason: "sqlite-vec module does not export load(db)",
      };
    }
    mod.load(db);
    return {
      loaded: true,
      backendKind: "vec0",
      reason: null,
    };
  } catch (err) {
    return {
      loaded: false,
      backendKind: null,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

export function cosineDistanceFloat32Buffers(aBuf: Buffer, bBuf: Buffer): number {
  if (aBuf.byteLength !== bBuf.byteLength || aBuf.byteLength === 0 || aBuf.byteLength % 4 !== 0) {
    return 2.0;
  }
  const len = aBuf.byteLength / 4;
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < len; i++) {
    const a = aBuf.readFloatLE(i * 4);
    const b = bBuf.readFloatLE(i * 4);
    dot += a * b;
    normA += a * a;
    normB += b * b;
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  if (denom === 0 || !Number.isFinite(denom)) {
    return 1.0;
  }
  const sim = Math.max(-1, Math.min(1, dot / denom));
  return 1 - sim;
}

/**
 * Offline test helper registering `vec_distance_cosine` in `better-sqlite3` so
 * `brain.db` stores real `Float32Array` BLOB rows in `vec_memories` inside
 * `BEGIN IMMEDIATE` transactions without requiring the native `sqlite-vec` DLL.
 */
export function createSqliteBlobTestVectorLoader(): SqliteVecLoader {
  return (db: BetterSqlite3.Database): SqliteVecLoadResult => {
    db.function("vec_distance_cosine", (a: unknown, b: unknown) => {
      if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b)) {
        return 2.0;
      }
      return cosineDistanceFloat32Buffers(a, b);
    });
    return {
      loaded: true,
      backendKind: "sqlite_blob",
      reason: null,
    };
  };
}

function toFloat32Buffer(vec: Float32Array): Buffer {
  return Buffer.from(vec.buffer, vec.byteOffset, vec.byteLength);
}

export function formatScopeKey(scope: MemoryScope, workspaceId: string | null): string {
  return scope === "global" || workspaceId === null ? "global" : workspaceId;
}

interface RawMemoryWithDistanceRow {
  seq: number;
  id: string;
  scope: MemoryScope;
  workspace_id: string | null;
  type: MemoryType;
  title: string;
  content: string;
  content_hash: string;
  tags_json: string;
  tags_text: string;
  source_agent: string;
  pinned: number;
  ttl_expires_at: number | null;
  created_at: number;
  updated_at: number;
  vec_distance: number;
}

function mapRawMemory(row: RawMemoryWithDistanceRow): MemoryRecord {
  let tags: string[] = [];
  try {
    const parsed = JSON.parse(row.tags_json) as unknown;
    if (Array.isArray(parsed)) {
      tags = parsed.filter((x): x is string => typeof x === "string");
    }
  } catch {
    tags = [];
  }
  return {
    seq: row.seq,
    id: row.id,
    scope: row.scope,
    workspaceId: row.workspace_id,
    type: row.type,
    title: row.title,
    content: row.content,
    contentHash: row.content_hash,
    tags,
    tagsText: row.tags_text,
    sourceAgent: row.source_agent,
    pinned: row.pinned === 1,
    ttlExpiresAt: row.ttl_expires_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Manages optional `sqlite-vec` initialization, `brain_meta` embedding tracking,
 * `vec_memories` table lifecycle (including clean model/dimension switches),
 * stale-guarded upserts, and filtered KNN candidate queries (`docs/DATABASE.md` §5.2).
 */
export class VectorIndexManager {
  private readonly db: DatabaseAdapter;
  private readonly loader: SqliteVecLoader;
  private readonly onWarning:
    | ((message: string, meta?: Record<string, unknown>) => void)
    | undefined;

  private loaded = false;
  private backendKind: SqliteVecBackendKind | null = null;
  private loadReason: string | null = null;
  private warningEmitted = false;

  private currentProvider: string | null = null;
  private currentModelId: string | null = null;
  private currentDimensions: number | null = null;

  constructor(
    db: DatabaseAdapter,
    options: {
      loader?: SqliteVecLoader;
      onWarning?: (message: string, meta?: Record<string, unknown>) => void;
    } = {},
  ) {
    this.db = db;
    this.loader = options.loader ?? defaultSqliteVecLoader;
    this.onWarning = options.onWarning;
  }

  get isLoaded(): boolean {
    return this.loaded;
  }

  get dimensions(): number | null {
    return this.currentDimensions;
  }

  get modelId(): string | null {
    return this.currentModelId;
  }

  get provider(): string | null {
    return this.currentProvider;
  }

  async initialize(enabled: boolean): Promise<SqliteVecLoadResult> {
    if (!enabled) {
      this.loaded = false;
      this.backendKind = null;
      this.loadReason = "hybrid_vector_search_disabled";
      return {
        loaded: false,
        backendKind: null,
        reason: this.loadReason,
      };
    }

    let result: SqliteVecLoadResult;
    try {
      result = await this.loader(this.db.raw);
    } catch (err) {
      result = {
        loaded: false,
        backendKind: null,
        reason: err instanceof Error ? err.message : String(err),
      };
    }

    this.loaded = result.loaded;
    this.backendKind = result.backendKind;
    this.loadReason = result.reason;

    if (!result.loaded) {
      if (!this.warningEmitted) {
        this.warningEmitted = true;
        this.onWarning?.("sqlite-vec unavailable; continuing in fts_only mode", {
          reason: result.reason ?? "unavailable",
        });
      }
      return result;
    }

    this.syncMetadataFromBrainMeta();
    return result;
  }

  private syncMetadataFromBrainMeta(): void {
    const rows = this.db
      .prepare<[], { key: string; value: string }>(
        "SELECT key, value FROM brain_meta WHERE key IN ('embed_provider', 'embed_model', 'embed_dim')",
      )
      .all();

    const map = new Map(rows.map((r) => [r.key, r.value]));
    this.currentProvider = map.get("embed_provider") ?? null;
    this.currentModelId = map.get("embed_model") ?? null;
    const rawDim = map.get("embed_dim");
    const parsedDim = rawDim ? Number.parseInt(rawDim, 10) : Number.NaN;
    this.currentDimensions = Number.isInteger(parsedDim) && parsedDim > 0 ? parsedDim : null;
  }

  hasVecTable(): boolean {
    if (this.db.isClosed) return false;
    return (
      this.db
        .prepare(
          "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vec_memories' LIMIT 1",
        )
        .get() !== undefined
    );
  }

  private hasVecMetaTable(): boolean {
    if (this.db.isClosed) return false;
    return (
      this.db
        .prepare(
          "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vec_memories_meta' LIMIT 1",
        )
        .get() !== undefined
    );
  }

  /**
   * Idempotently creates or recreates `vec_memories` for `(provider, modelId, dimensions)`.
   * When model or dimensions change, drops and recreates only vector tables and re-enqueues
   * durable memories into `embedding_jobs` without touching `memories` or `memories_fts`.
   */
  ensureIndex(
    provider: string,
    modelId: string,
    dimensions: number,
  ): { initialized: boolean; recreated: boolean } {
    if (!this.loaded || !this.backendKind) {
      return { initialized: false, recreated: false };
    }
    if (!Number.isInteger(dimensions) || dimensions <= 0 || dimensions > 16_384) {
      throw new Error(`Invalid vector dimensions: ${dimensions}`);
    }

    return this.db.transaction(() => {
      this.syncMetadataFromBrainMeta();
      const exists = this.hasVecTable();
      const matches =
        exists &&
        this.currentModelId === modelId &&
        this.currentDimensions === dimensions &&
        (this.backendKind !== "vec0" || this.hasVecMetaTable());

      if (matches) {
        if (this.currentProvider !== provider) {
          this.upsertMeta("embed_provider", provider, Date.now());
          this.currentProvider = provider;
        }
        return { initialized: true, recreated: false };
      }

      const now = Date.now();
      const wasExisting = exists || this.currentModelId !== null || this.currentDimensions !== null;

      this.db.raw.exec("DROP TABLE IF EXISTS vec_memories_meta;");
      this.db.raw.exec("DROP TABLE IF EXISTS vec_memories;");

      if (this.backendKind === "vec0") {
        this.db.raw.exec(`
          CREATE VIRTUAL TABLE vec_memories USING vec0(
            memory_seq INTEGER PRIMARY KEY,
            scope_key TEXT,
            mem_type TEXT,
            embedding float[${dimensions}] distance_metric=cosine
          );
        `);
        this.db.raw.exec(`
          CREATE TABLE vec_memories_meta (
            memory_seq INTEGER PRIMARY KEY,
            memory_id  TEXT NOT NULL UNIQUE REFERENCES memories(id) ON DELETE CASCADE,
            model_id   TEXT NOT NULL,
            dimensions INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
          ) STRICT;
        `);
      } else {
        this.db.raw.exec(`
          CREATE TABLE vec_memories (
            memory_seq INTEGER PRIMARY KEY,
            memory_id  TEXT NOT NULL UNIQUE REFERENCES memories(id) ON DELETE CASCADE,
            model_id   TEXT NOT NULL,
            dimensions INTEGER NOT NULL,
            scope_key  TEXT NOT NULL,
            mem_type   TEXT NOT NULL,
            embedding  BLOB NOT NULL,
            updated_at INTEGER NOT NULL
          ) STRICT;
          CREATE INDEX idx_vec_memories_scope_type
            ON vec_memories (scope_key, mem_type, model_id, dimensions);
        `);
      }

      this.upsertMeta("embed_provider", provider, now);
      this.upsertMeta("embed_model", modelId, now);
      this.upsertMeta("embed_dim", String(dimensions), now);

      this.currentProvider = provider;
      this.currentModelId = modelId;
      this.currentDimensions = dimensions;

      if (wasExisting) {
        this.db
          .prepare(
            `INSERT INTO embedding_jobs (
              memory_id, content_hash, status, attempts, next_retry_at, last_error, updated_at
            )
            SELECT id, content_hash, 'pending', 0, ?, NULL, ?
            FROM memories
            WHERE true
            ON CONFLICT(memory_id) DO UPDATE SET
              content_hash = excluded.content_hash,
              status = 'pending',
              attempts = 0,
              next_retry_at = excluded.next_retry_at,
              last_error = NULL,
              updated_at = excluded.updated_at`,
          )
          .run(now, now);
      }

      return { initialized: true, recreated: wasExisting };
    });
  }

  /**
   * Atomically writes a vector only if the memory still exists and `content_hash`
   * matches (guarding against stale in-flight embeddings), and removes the completed job.
   */
  upsertVector(params: {
    memoryId: string;
    contentHash: string;
    provider: string;
    modelId: string;
    vector: Float32Array;
  }): boolean {
    if (!this.loaded || !this.backendKind) {
      return false;
    }

    const dimensions = params.vector.length;
    this.ensureIndex(params.provider, params.modelId, dimensions);

    return this.db.transaction(() => {
      const memRow = this.db
        .prepare<
          [string],
          {
            seq: number;
            content_hash: string;
            scope: MemoryScope;
            workspace_id: string | null;
            type: MemoryType;
          }
        >("SELECT seq, content_hash, scope, workspace_id, type FROM memories WHERE id = ? LIMIT 1")
        .get(params.memoryId);

      if (!memRow) {
        this.db.prepare("DELETE FROM embedding_jobs WHERE memory_id = ?").run(params.memoryId);
        return false;
      }

      if (memRow.content_hash !== params.contentHash) {
        // Stale embedding: memory was edited while embedding was in flight
        return false;
      }

      const now = Date.now();
      const scopeKey = formatScopeKey(memRow.scope, memRow.workspace_id);
      const blob = toFloat32Buffer(params.vector);

      if (this.backendKind === "vec0") {
        this.db.prepare("DELETE FROM vec_memories WHERE memory_seq = ?").run(memRow.seq);
        this.db
          .prepare(
            "INSERT INTO vec_memories (memory_seq, scope_key, mem_type, embedding) VALUES (?, ?, ?, ?)",
          )
          .run(memRow.seq, scopeKey, memRow.type, blob);

        this.db
          .prepare(
            `INSERT INTO vec_memories_meta (memory_seq, memory_id, model_id, dimensions, updated_at)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(memory_seq) DO UPDATE SET
               memory_id = excluded.memory_id,
               model_id = excluded.model_id,
               dimensions = excluded.dimensions,
               updated_at = excluded.updated_at`,
          )
          .run(memRow.seq, params.memoryId, params.modelId, dimensions, now);
      } else {
        this.db
          .prepare(
            `INSERT INTO vec_memories (
              memory_seq, memory_id, model_id, dimensions, scope_key, mem_type, embedding, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(memory_seq) DO UPDATE SET
              memory_id = excluded.memory_id,
              model_id = excluded.model_id,
              dimensions = excluded.dimensions,
              scope_key = excluded.scope_key,
              mem_type = excluded.mem_type,
              embedding = excluded.embedding,
              updated_at = excluded.updated_at`,
          )
          .run(
            memRow.seq,
            params.memoryId,
            params.modelId,
            dimensions,
            scopeKey,
            memRow.type,
            blob,
            now,
          );
      }

      this.db.prepare("DELETE FROM embedding_jobs WHERE memory_id = ?").run(params.memoryId);
      return true;
    });
  }

  /**
   * `vec0`-safe `mem_type` metadata update: deletes and re-inserts the vector row
   * (or deletes and re-enqueues if no blob is readable) inside the caller's
   * `BEGIN IMMEDIATE` transaction without executing `UPDATE` on `vec_memories`.
   */
  updateMemoryType(params: {
    memorySeq: number;
    memoryId: string;
    contentHash: string;
    scope: MemoryScope;
    workspaceId: string | null;
    nextType: MemoryType;
    now?: number;
  }): void {
    if (!this.hasVecTable()) {
      return;
    }

    const now = params.now ?? Date.now();
    const existingVec = this.db
      .prepare<[number], { embedding?: unknown }>(
        "SELECT embedding FROM vec_memories WHERE memory_seq = ? LIMIT 1",
      )
      .get(params.memorySeq);

    if (!existingVec) {
      return;
    }

    const rawBlob = existingVec.embedding;
    const blobBuffer = Buffer.isBuffer(rawBlob)
      ? rawBlob
      : rawBlob instanceof Uint8Array
        ? Buffer.from(rawBlob.buffer, rawBlob.byteOffset, rawBlob.byteLength)
        : null;

    this.db.prepare("DELETE FROM vec_memories WHERE memory_seq = ?").run(params.memorySeq);

    if (!blobBuffer || blobBuffer.byteLength === 0) {
      if (this.hasVecMetaTable()) {
        this.db.prepare("DELETE FROM vec_memories_meta WHERE memory_seq = ?").run(params.memorySeq);
      }
      this.db
        .prepare(
          `INSERT INTO embedding_jobs (
            memory_id, content_hash, status, attempts, next_retry_at, last_error, updated_at
          ) VALUES (?, ?, 'pending', 0, ?, NULL, ?)
          ON CONFLICT(memory_id) DO UPDATE SET
            content_hash = excluded.content_hash,
            status = 'pending',
            attempts = 0,
            next_retry_at = excluded.next_retry_at,
            last_error = NULL,
            updated_at = excluded.updated_at`,
        )
        .run(params.memoryId, params.contentHash, now, now);
      return;
    }

    const scopeKey = formatScopeKey(params.scope, params.workspaceId);
    if (this.backendKind === "vec0") {
      this.db
        .prepare(
          "INSERT INTO vec_memories (memory_seq, scope_key, mem_type, embedding) VALUES (?, ?, ?, ?)",
        )
        .run(params.memorySeq, scopeKey, params.nextType, blobBuffer);
      if (this.hasVecMetaTable()) {
        this.db
          .prepare("UPDATE vec_memories_meta SET updated_at = ? WHERE memory_seq = ?")
          .run(now, params.memorySeq);
      }
      return;
    }

    const metaModel = this.currentModelId ?? "unknown";
    const metaDim = this.currentDimensions ?? Math.floor(blobBuffer.byteLength / 4);
    this.db
      .prepare(
        `INSERT INTO vec_memories (
          memory_seq, memory_id, model_id, dimensions, scope_key, mem_type, embedding, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        params.memorySeq,
        params.memoryId,
        metaModel,
        metaDim,
        scopeKey,
        params.nextType,
        blobBuffer,
        now,
      );
  }

  /**
   * Executes filtered vector KNN similarity search over `vec_memories` joined with
   * `memories` so scope, workspace_id, type, pinned, source_agent, and TTL constraints
   * match the FTS5 leg identically.
   */
  querySimilar(options: VectorQueryOptions): VectorCandidate[] {
    if (!this.loaded || !this.backendKind || !this.hasVecTable()) {
      return [];
    }
    if (
      this.currentDimensions === null ||
      this.currentModelId !== options.modelId ||
      options.queryVector.length !== this.currentDimensions
    ) {
      return [];
    }

    const k = Math.max(1, Math.min(200, options.k));
    const now = options.now ?? Date.now();
    const queryBlob = toFloat32Buffer(options.queryVector);

    const conditions: string[] = [];
    const params: unknown[] = [];

    if (!options.includeExpired) {
      conditions.push("(m.ttl_expires_at IS NULL OR m.ttl_expires_at > ?)");
      params.push(now);
    }

    let metadataScopeKey: string | null = null;
    if (options.scope === "global") {
      conditions.push("m.scope = 'global'");
      conditions.push("m.workspace_id IS NULL");
      metadataScopeKey = "global";
    } else if (options.workspaceId !== undefined && options.workspaceId !== null) {
      conditions.push("m.workspace_id = ?");
      params.push(options.workspaceId);
      if (options.scope !== undefined) {
        conditions.push("m.scope = ?");
        params.push(options.scope);
      }
      metadataScopeKey = options.workspaceId;
    } else if (options.scope !== undefined) {
      conditions.push("m.scope = ?");
      params.push(options.scope);
    }

    if (options.type !== undefined) {
      conditions.push("m.type = ?");
      params.push(options.type);
    }
    if (options.pinned !== undefined) {
      conditions.push("m.pinned = ?");
      params.push(options.pinned ? 1 : 0);
    }
    if (options.sourceAgent !== undefined) {
      conditions.push("m.source_agent = ?");
      params.push(options.sourceAgent);
    }

    if (this.backendKind === "vec0") {
      const vecWhere: string[] = ["v.embedding MATCH ?", "k = ?"];
      const vecParams: unknown[] = [queryBlob, k];
      if (metadataScopeKey !== null) {
        vecWhere.push("v.scope_key = ?");
        vecParams.push(metadataScopeKey);
      }
      if (options.type !== undefined) {
        vecWhere.push("v.mem_type = ?");
        vecParams.push(options.type);
      }

      const fullConditions = [...vecWhere, "vm.model_id = ?", "vm.dimensions = ?", ...conditions];
      const fullParams = [...vecParams, options.modelId, this.currentDimensions, ...params];

      const sql = `
        SELECT m.*, v.distance AS vec_distance
        FROM vec_memories v
        JOIN vec_memories_meta vm ON vm.memory_seq = v.memory_seq
        JOIN memories m ON m.seq = v.memory_seq
        WHERE ${fullConditions.join(" AND ")}
        ORDER BY v.distance ASC, m.seq DESC
        LIMIT ?
      `;
      const rows = this.db.prepare<unknown[], RawMemoryWithDistanceRow>(sql).all(...fullParams, k);

      return rows.map((row) => ({
        memory: mapRawMemory(row),
        distance: row.vec_distance,
      }));
    }

    // sqlite_blob test backend
    const blobWhere: string[] = ["v.model_id = ?", "v.dimensions = ?"];
    const blobParams: unknown[] = [queryBlob, options.modelId, this.currentDimensions];
    if (metadataScopeKey !== null) {
      blobWhere.push("v.scope_key = ?");
      blobParams.push(metadataScopeKey);
    }
    if (options.type !== undefined) {
      blobWhere.push("v.mem_type = ?");
      blobParams.push(options.type);
    }

    const sql = `
      SELECT m.*, vec_distance_cosine(v.embedding, ?) AS vec_distance
      FROM vec_memories v
      JOIN memories m ON m.seq = v.memory_seq
      WHERE ${[...blobWhere, ...conditions].join(" AND ")}
      ORDER BY vec_distance ASC, m.seq DESC
      LIMIT ?
    `;

    const rows = this.db
      .prepare<unknown[], RawMemoryWithDistanceRow>(sql)
      .all(...blobParams, ...params, k);

    return rows.map((row) => ({
      memory: mapRawMemory(row),
      distance: row.vec_distance,
    }));
  }

  getStatus(): VectorIndexStatus {
    const hasTable = this.hasVecTable();
    let indexedVectors = 0;
    if (hasTable && !this.db.isClosed) {
      const row = this.db
        .prepare<[], { cnt: number }>("SELECT COUNT(*) AS cnt FROM vec_memories")
        .get();
      indexedVectors = row?.cnt ?? 0;
    }

    return {
      loaded: this.loaded,
      backendKind: this.backendKind,
      loadReason: this.loadReason,
      provider: this.currentProvider,
      modelId: this.currentModelId,
      dimensions: this.currentDimensions,
      hasTable,
      indexedVectors,
    };
  }

  private upsertMeta(key: string, value: string, updatedAt: number): void {
    this.db
      .prepare(
        `INSERT INTO brain_meta (key, value, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      )
      .run(key, value, updatedAt);
  }
}
