import { decodeCursor, encodeCursor, InvalidCursorError } from "@blackveil/shared";
import type { DatabaseAdapter } from "./database.js";
import type { EmbeddingProvider } from "./embeddings/types.js";
import { sanitizeFts5Query } from "./fts.js";
import type {
  MemoryRecord,
  MemoryRepository,
  MemorySearchItem,
  MemorySearchResult,
  SearchMemoriesOptions,
} from "./repositories/memory-repository.js";
import type { VectorIndexManager } from "./vector-index.js";

const DEFAULT_RRF_K = 60;
const DEFAULT_WEIGHT_FTS = 1.0;
const DEFAULT_WEIGHT_VEC = 1.0;
const DEFAULT_PINNED_BOOST = 1.15;
const DEFAULT_QUERY_TIMEOUT_MS = 120;
const DEFAULT_QUERY_CACHE_CAP = 64;
const DEFAULT_CANDIDATE_POOL_K = 200;

export type HybridFallbackReason =
  | "vector_index_disabled"
  | "sqlite_vec_unavailable"
  | "provider_unavailable"
  | "vector_index_empty"
  | "embed_timeout"
  | "dimension_mismatch"
  | "empty_query";

export interface HybridMemorySearchItem extends MemorySearchItem {
  readonly vecDistance?: number;
  readonly rrfScore?: number;
}

export interface HybridMemorySearchResult {
  readonly items: HybridMemorySearchItem[];
  readonly hasMore: boolean;
  readonly nextCursor: string | null;
  readonly mode: "hybrid_rrf" | "fts5_only";
  readonly search_mode: "hybrid" | "fts_only";
  readonly fallback_reason: HybridFallbackReason | null;
  readonly latency_ms: number;
  readonly pending_vectors: number;
}

export interface HybridMemorySearchOptions {
  readonly db: DatabaseAdapter;
  readonly memoryRepo: MemoryRepository;
  readonly vectorIndex: VectorIndexManager;
  readonly getProvider: () => EmbeddingProvider | null;
  readonly rrfK?: number;
  readonly weightFts?: number;
  readonly weightVec?: number;
  readonly pinnedBoost?: number;
  readonly queryTimeoutMs?: number;
  readonly cacheCapacity?: number;
}

function isAbortOrTimeoutError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  return (
    err.name === "TimeoutError" ||
    err.name === "AbortError" ||
    err.message.toLowerCase().includes("aborted") ||
    err.message.toLowerCase().includes("timed out")
  );
}

/**
 * Hybrid FTS5 + `sqlite-vec` Reciprocal Rank Fusion (RRF) search coordinator
 * (`docs/DATABASE.md` §5.2):
 *
 * - Runs synchronous `SecretRedactionFilter` on the query text before embedding
 * - Maintains a 64-entry in-memory LRU cache for query vectors
 * - Enforces a strict `120 ms` query-embedding circuit breaker falling back cleanly to `fts5_only`
 * - Fuses FTS5 + vector ranks via `score = w_fts / (k + rank_fts) + w_vec / (k + rank_vec)` (`k = 60`)
 *   with deterministic `seq DESC` tie-breaking and keyset pagination (zero `OFFSET`)
 */
export class HybridMemorySearchService {
  private readonly db: DatabaseAdapter;
  private readonly memoryRepo: MemoryRepository;
  private readonly vectorIndex: VectorIndexManager;
  private readonly getProvider: () => EmbeddingProvider | null;
  private readonly rrfK: number;
  private readonly weightFts: number;
  private readonly weightVec: number;
  private readonly pinnedBoost: number;
  private readonly queryTimeoutMs: number;
  private readonly cacheCapacity: number;
  private readonly queryVectorCache = new Map<string, Float32Array>();

  constructor(options: HybridMemorySearchOptions) {
    this.db = options.db;
    this.memoryRepo = options.memoryRepo;
    this.vectorIndex = options.vectorIndex;
    this.getProvider = options.getProvider;
    this.rrfK = options.rrfK ?? DEFAULT_RRF_K;
    this.weightFts = options.weightFts ?? DEFAULT_WEIGHT_FTS;
    this.weightVec = options.weightVec ?? DEFAULT_WEIGHT_VEC;
    this.pinnedBoost = options.pinnedBoost ?? DEFAULT_PINNED_BOOST;
    this.queryTimeoutMs = options.queryTimeoutMs ?? DEFAULT_QUERY_TIMEOUT_MS;
    this.cacheCapacity = options.cacheCapacity ?? DEFAULT_QUERY_CACHE_CAP;
  }

  clearCache(): void {
    this.queryVectorCache.clear();
  }

  private getPendingVectorsCount(): number {
    if (this.db.isClosed) return 0;
    const row = this.db
      .prepare<[], { cnt: number }>("SELECT COUNT(*) AS cnt FROM embedding_jobs")
      .get();
    return row?.cnt ?? 0;
  }

  private cacheGet(key: string): Float32Array | undefined {
    const hit = this.queryVectorCache.get(key);
    if (!hit) return undefined;
    // Refresh LRU order
    this.queryVectorCache.delete(key);
    this.queryVectorCache.set(key, hit);
    return hit;
  }

  private cacheSet(key: string, vec: Float32Array): void {
    if (this.queryVectorCache.has(key)) {
      this.queryVectorCache.delete(key);
    } else if (this.queryVectorCache.size >= this.cacheCapacity) {
      const oldestKey = this.queryVectorCache.keys().next().value;
      if (oldestKey !== undefined) {
        this.queryVectorCache.delete(oldestKey);
      }
    }
    this.queryVectorCache.set(key, vec);
  }

  private fallbackFts(
    ftsResult: MemorySearchResult,
    reason: HybridFallbackReason,
    t0: number,
  ): HybridMemorySearchResult {
    return {
      items: ftsResult.items,
      hasMore: ftsResult.hasMore,
      nextCursor: ftsResult.nextCursor,
      mode: "fts5_only",
      search_mode: "fts_only",
      fallback_reason: reason,
      latency_ms: Math.max(0, Math.round(performance.now() - t0)),
      pending_vectors: this.getPendingVectorsCount(),
    };
  }

  async search(
    options: SearchMemoriesOptions & { signal?: AbortSignal },
  ): Promise<HybridMemorySearchResult> {
    const t0 = performance.now();
    const limit = Math.min(200, Math.max(1, options.limit ?? 20));
    const now = options.now ?? Date.now();
    const pendingVectors = this.getPendingVectorsCount();

    const redactedQuery = this.db.redactor.redactText(options.query).text;
    if (redactedQuery.trim().length === 0) {
      return {
        items: [],
        hasMore: false,
        nextCursor: null,
        mode: "fts5_only",
        search_mode: "fts_only",
        fallback_reason: "empty_query",
        latency_ms: Math.max(0, Math.round(performance.now() - t0)),
        pending_vectors: pendingVectors,
      };
    }

    // Validate cursor upfront so malformed cursors fail consistently in both modes.
    let decodedCursor: [number, number] | null = null;
    if (options.cursor !== undefined) {
      const parsed = decodeCursor(options.cursor);
      const [cScore, cSeq] = parsed.k;
      if (parsed.k.length !== 2 || typeof cScore !== "number" || typeof cSeq !== "number") {
        throw new InvalidCursorError("Expected [score, seq] numeric keyset cursor");
      }
      decodedCursor = [cScore, cSeq];
    }

    const provider = this.getProvider();
    if (!this.vectorIndex.isLoaded) {
      const ftsOnly = this.memoryRepo.search({ ...options, query: redactedQuery, now, limit });
      return this.fallbackFts(ftsOnly, "sqlite_vec_unavailable", t0);
    }

    if (!provider || provider.providerName === "none") {
      const ftsOnly = this.memoryRepo.search({ ...options, query: redactedQuery, now, limit });
      return this.fallbackFts(ftsOnly, "provider_unavailable", t0);
    }

    const vecStatus = this.vectorIndex.getStatus();
    if (!vecStatus.hasTable || vecStatus.indexedVectors === 0 || vecStatus.dimensions === null) {
      const ftsOnly = this.memoryRepo.search({ ...options, query: redactedQuery, now, limit });
      return this.fallbackFts(ftsOnly, "vector_index_empty", t0);
    }

    if (vecStatus.modelId !== null && vecStatus.modelId !== provider.modelId) {
      const ftsOnly = this.memoryRepo.search({ ...options, query: redactedQuery, now, limit });
      return this.fallbackFts(ftsOnly, "dimension_mismatch", t0);
    }

    // Embed query with 64-entry LRU cache + strict 120 ms timeout circuit breaker
    const cacheKey = `${provider.modelId}\0${redactedQuery}`;
    let queryVector = this.cacheGet(cacheKey);

    if (!queryVector) {
      const timeoutSignal = AbortSignal.timeout(this.queryTimeoutMs);
      const combinedSignal = options.signal
        ? AbortSignal.any([options.signal, timeoutSignal])
        : timeoutSignal;

      try {
        const vecs = await provider.embedBatch([redactedQuery], combinedSignal);
        const vec = vecs[0];
        if (!vec) {
          const ftsOnly = this.memoryRepo.search({ ...options, query: redactedQuery, now, limit });
          return this.fallbackFts(ftsOnly, "provider_unavailable", t0);
        }
        queryVector = vec;
        this.cacheSet(cacheKey, vec);
      } catch (err) {
        const ftsOnly = this.memoryRepo.search({ ...options, query: redactedQuery, now, limit });
        return this.fallbackFts(
          ftsOnly,
          isAbortOrTimeoutError(err) ? "embed_timeout" : "provider_unavailable",
          t0,
        );
      }
    }

    if (queryVector.length !== vecStatus.dimensions) {
      const ftsOnly = this.memoryRepo.search({ ...options, query: redactedQuery, now, limit });
      return this.fallbackFts(ftsOnly, "dimension_mismatch", t0);
    }

    const poolK = Math.max(DEFAULT_CANDIDATE_POOL_K, limit);

    // 1. FTS5 candidate leg (unpaginated top-K for fusion)
    const ftsPool =
      sanitizeFts5Query(redactedQuery).length > 0
        ? this.memoryRepo.search({
            query: redactedQuery,
            ...(options.scope !== undefined ? { scope: options.scope } : {}),
            ...(options.workspaceId !== undefined ? { workspaceId: options.workspaceId } : {}),
            ...(options.type !== undefined ? { type: options.type } : {}),
            ...(options.pinned !== undefined ? { pinned: options.pinned } : {}),
            ...(options.sourceAgent !== undefined ? { sourceAgent: options.sourceAgent } : {}),
            ...(options.includeExpired !== undefined
              ? { includeExpired: options.includeExpired }
              : {}),
            now,
            limit: poolK,
          }).items
        : [];

    // 2. Vector KNN candidate leg (identical filters)
    const vecPool = this.vectorIndex.querySimilar({
      queryVector,
      modelId: provider.modelId,
      ...(options.scope !== undefined ? { scope: options.scope } : {}),
      ...(options.workspaceId !== undefined ? { workspaceId: options.workspaceId } : {}),
      ...(options.type !== undefined ? { type: options.type } : {}),
      ...(options.pinned !== undefined ? { pinned: options.pinned } : {}),
      ...(options.sourceAgent !== undefined ? { sourceAgent: options.sourceAgent } : {}),
      ...(options.includeExpired !== undefined ? { includeExpired: options.includeExpired } : {}),
      now,
      k: poolK,
    });

    // 3. Reciprocal Rank Fusion (1-indexed ranks, k = 60)
    const fusedMap = new Map<
      number,
      {
        record: MemoryRecord;
        bm25Score: number | undefined;
        vecDistance: number | undefined;
        rankFts: number | null;
        rankVec: number | null;
      }
    >();

    for (let i = 0; i < ftsPool.length; i++) {
      const item = ftsPool[i];
      if (!item) continue;
      fusedMap.set(item.seq, {
        record: item,
        bm25Score: item.bm25Score,
        vecDistance: undefined,
        rankFts: i + 1,
        rankVec: null,
      });
    }

    for (let i = 0; i < vecPool.length; i++) {
      const candidate = vecPool[i];
      if (!candidate) continue;
      const existing = fusedMap.get(candidate.memory.seq);
      if (existing) {
        existing.vecDistance = candidate.distance;
        existing.rankVec = i + 1;
      } else {
        fusedMap.set(candidate.memory.seq, {
          record: candidate.memory,
          bm25Score: undefined,
          vecDistance: candidate.distance,
          rankFts: null,
          rankVec: i + 1,
        });
      }
    }

    const fusedItems: HybridMemorySearchItem[] = [];
    for (const entry of fusedMap.values()) {
      const ftsPart = entry.rankFts !== null ? this.weightFts / (this.rrfK + entry.rankFts) : 0;
      const vecPart = entry.rankVec !== null ? this.weightVec / (this.rrfK + entry.rankVec) : 0;
      const boost = entry.record.pinned ? this.pinnedBoost : 1.0;
      const rrfScore = Number(((ftsPart + vecPart) * boost).toFixed(12));

      fusedItems.push({
        ...entry.record,
        bm25Score: entry.bm25Score ?? 0,
        ...(entry.vecDistance !== undefined ? { vecDistance: entry.vecDistance } : {}),
        rrfScore,
      });
    }

    // Deterministic descending RRF score, tie-broken by seq DESC
    fusedItems.sort((a, b) => {
      const diff = (b.rrfScore ?? 0) - (a.rrfScore ?? 0);
      if (diff !== 0) return diff;
      return b.seq - a.seq;
    });

    // Keyset pagination filter (zero OFFSET)
    let afterCursor = fusedItems;
    if (decodedCursor !== null) {
      const [cursorScore, cursorSeq] = decodedCursor;
      afterCursor = fusedItems.filter((item) => {
        const s = item.rrfScore ?? 0;
        return s < cursorScore || (s === cursorScore && item.seq < cursorSeq);
      });
    }

    const hasMore = afterCursor.length > limit;
    const pageItems = hasMore ? afterCursor.slice(0, limit) : afterCursor;
    const last = pageItems[pageItems.length - 1];
    const nextCursor =
      hasMore && last !== undefined ? encodeCursor([last.rrfScore ?? 0, last.seq]) : null;

    return {
      items: pageItems,
      hasMore,
      nextCursor,
      mode: "hybrid_rrf",
      search_mode: "hybrid",
      fallback_reason: null,
      latency_ms: Math.max(0, Math.round(performance.now() - t0)),
      pending_vectors: pendingVectors,
    };
  }
}
