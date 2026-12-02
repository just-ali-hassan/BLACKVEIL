import { createHash } from "node:crypto";
import { decodeCursor, encodeCursor, generateId, InvalidCursorError } from "@blackveil/shared";
import type { RedactionCategory } from "../../redaction/filter.js";
import type { DatabaseAdapter } from "../database.js";
import { MemoryNotFoundError } from "../errors.js";
import { sanitizeFts5Query } from "../fts.js";

export type MemoryScope = "global" | "workspace";
export type MemoryType = "ADR" | "task" | "summary" | "preference";

export interface MemoryRecord {
  seq: number;
  id: string;
  scope: MemoryScope;
  workspaceId: string | null;
  type: MemoryType;
  title: string;
  content: string;
  contentHash: string;
  tags: string[];
  tagsText: string;
  sourceAgent: string;
  pinned: boolean;
  ttlExpiresAt: number | null;
  createdAt: number;
  updatedAt: number;
}

export interface MemorySearchItem extends MemoryRecord {
  bm25Score: number;
}

export interface MemorySearchResult {
  items: MemorySearchItem[];
  hasMore: boolean;
  nextCursor: string | null;
  mode: "fts5_only";
  search_mode: "fts_only";
  fallback_reason: "vector_index_disabled" | "empty_query";
  latency_ms: number;
}

interface MemoryRow {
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
}

interface MemorySearchRow extends MemoryRow {
  bm25_score: number;
}

export interface CreateMemoryInput {
  scope: MemoryScope;
  workspaceId?: string | null;
  type: MemoryType;
  title: string;
  content: string;
  tags?: readonly string[];
  sourceAgent: string;
  pinned?: boolean;
  ttlExpiresAt?: number | null;
}

export interface UpdateMemoryInput {
  title?: string;
  content?: string;
  tags?: readonly string[];
  type?: MemoryType;
  pinned?: boolean;
  ttlExpiresAt?: number | null;
}

export interface ListMemoriesOptions {
  scope?: MemoryScope;
  workspaceId?: string | null;
  type?: MemoryType;
  pinned?: boolean;
  sourceAgent?: string;
  includeExpired?: boolean;
  now?: number;
  cursor?: string;
  limit?: number;
}

export interface ListMemoriesResult {
  items: MemoryRecord[];
  hasMore: boolean;
  nextCursor: string | null;
}

export interface SearchMemoriesOptions {
  query: string;
  scope?: MemoryScope;
  workspaceId?: string | null;
  type?: MemoryType;
  pinned?: boolean;
  sourceAgent?: string;
  includeExpired?: boolean;
  now?: number;
  cursor?: string;
  limit?: number;
}

function normalizeTags(tags: readonly string[]): {
  tags: string[];
  tagsJson: string;
  tagsText: string;
} {
  const unique = new Set<string>();
  for (const tag of tags) {
    const clean = tag.trim().toLowerCase();
    if (clean.length > 0) {
      unique.add(clean);
    }
  }
  const normalized = [...unique];
  return {
    tags: normalized,
    tagsJson: JSON.stringify(normalized),
    tagsText: normalized.join(" "),
  };
}

function computeContentHash(title: string, content: string, tagsText: string): string {
  return createHash("sha256").update(`${title}\0${content}\0${tagsText}`, "utf8").digest("hex");
}

function mapMemoryRow(row: MemoryRow): MemoryRecord {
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

function mergeRedactionCounts(
  target: Partial<Record<RedactionCategory, number>>,
  source: Partial<Record<RedactionCategory, number>>,
): void {
  for (const [category, count] of Object.entries(source)) {
    if (typeof count === "number" && count > 0) {
      const key = category as RedactionCategory;
      target[key] = (target[key] ?? 0) + count;
    }
  }
}

export interface MemoryChangeEvent {
  readonly action: "created" | "updated" | "deleted";
  readonly memoryId: string;
  readonly scope: MemoryScope;
  readonly workspaceId: string | null;
  readonly type: MemoryType;
}

export interface MemoryRepositoryOptions {
  readonly onMemoryUpdated?: (event: MemoryChangeEvent) => void;
}

export class MemoryRepository {
  private readonly db: DatabaseAdapter;
  private readonly onMemoryUpdated?: (event: MemoryChangeEvent) => void;

  constructor(db: DatabaseAdapter, options: MemoryRepositoryOptions = {}) {
    this.db = db;
    if (options.onMemoryUpdated !== undefined) {
      this.onMemoryUpdated = options.onMemoryUpdated;
    }
  }

  create(input: CreateMemoryInput): MemoryRecord {
    const workspaceId = input.scope === "global" ? null : (input.workspaceId ?? null);
    if (input.scope === "global" && input.workspaceId) {
      throw new Error("Global memories must not specify workspaceId");
    }
    if (input.scope === "workspace" && !workspaceId) {
      throw new Error("Workspace-scoped memories require workspaceId");
    }

    const categories: Partial<Record<RedactionCategory, number>> = {};
    let totalRedacted = 0;

    const titleRes = this.db.redactor.redactText(input.title.trim());
    if (titleRes.text.length === 0) {
      throw new Error("Memory title must be non-empty");
    }
    totalRedacted += titleRes.count;
    mergeRedactionCounts(categories, titleRes.categories);

    const contentRes = this.db.redactor.redactText(input.content);
    totalRedacted += contentRes.count;
    mergeRedactionCounts(categories, contentRes.categories);

    const tagsRes = this.db.redactor.redactValue([...(input.tags ?? [])]);
    totalRedacted += tagsRes.count;
    mergeRedactionCounts(categories, tagsRes.categories);

    const agentRes = this.db.redactor.redactText(input.sourceAgent.trim() || "unknown");
    totalRedacted += agentRes.count;
    mergeRedactionCounts(categories, agentRes.categories);

    const { tags, tagsJson, tagsText } = normalizeTags(tagsRes.value);
    const contentHash = computeContentHash(titleRes.text, contentRes.text, tagsText);
    const id = generateId("mem");
    const now = Date.now();
    const pinnedInt = input.pinned ? 1 : 0;
    const ttlExpiresAt = input.ttlExpiresAt ?? null;

    const created = this.db.transaction(() => {
      const info = this.db
        .prepare(
          `INSERT INTO memories (
            id, scope, workspace_id, type, title, content, content_hash,
            tags_json, tags_text, source_agent, pinned, ttl_expires_at,
            created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          input.scope,
          workspaceId,
          input.type,
          titleRes.text,
          contentRes.text,
          contentHash,
          tagsJson,
          tagsText,
          agentRes.text,
          pinnedInt,
          ttlExpiresAt,
          now,
          now,
        );

      const seq = Number(info.lastInsertRowid);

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
        .run(id, contentHash, now, now);

      if (totalRedacted > 0) {
        this.recordRedactionEvent(id, workspaceId, agentRes.text, totalRedacted, categories, now);
      }

      return {
        seq,
        id,
        scope: input.scope,
        workspaceId,
        type: input.type,
        title: titleRes.text,
        content: contentRes.text,
        contentHash,
        tags,
        tagsText,
        sourceAgent: agentRes.text,
        pinned: pinnedInt === 1,
        ttlExpiresAt,
        createdAt: now,
        updatedAt: now,
      };
    });

    this.onMemoryUpdated?.({
      action: "created",
      memoryId: created.id,
      scope: created.scope,
      workspaceId: created.workspaceId,
      type: created.type,
    });

    return created;
  }

  getById(id: string): MemoryRecord | null {
    const row = this.db
      .prepare<[string], MemoryRow>("SELECT * FROM memories WHERE id = ? LIMIT 1")
      .get(id);
    return row ? mapMemoryRow(row) : null;
  }

  update(id: string, patch: UpdateMemoryInput): MemoryRecord {
    const updated = this.db.transaction(() => {
      const existing = this.getById(id);
      if (!existing) {
        throw new MemoryNotFoundError(id);
      }

      const categories: Partial<Record<RedactionCategory, number>> = {};
      let totalRedacted = 0;

      let nextTitle = existing.title;
      if (patch.title !== undefined) {
        const res = this.db.redactor.redactText(patch.title.trim());
        if (res.text.length === 0) {
          throw new Error("Memory title must be non-empty");
        }
        nextTitle = res.text;
        totalRedacted += res.count;
        mergeRedactionCounts(categories, res.categories);
      }

      let nextContent = existing.content;
      if (patch.content !== undefined) {
        const res = this.db.redactor.redactText(patch.content);
        nextContent = res.text;
        totalRedacted += res.count;
        mergeRedactionCounts(categories, res.categories);
      }

      let nextTags = existing.tags;
      let nextTagsJson = JSON.stringify(existing.tags);
      let nextTagsText = existing.tagsText;
      if (patch.tags !== undefined) {
        const res = this.db.redactor.redactValue([...patch.tags]);
        totalRedacted += res.count;
        mergeRedactionCounts(categories, res.categories);
        const norm = normalizeTags(res.value);
        nextTags = norm.tags;
        nextTagsJson = norm.tagsJson;
        nextTagsText = norm.tagsText;
      }

      const nextType = patch.type ?? existing.type;
      const nextPinned = patch.pinned ?? existing.pinned;
      const nextTtl = patch.ttlExpiresAt !== undefined ? patch.ttlExpiresAt : existing.ttlExpiresAt;
      const nextHash = computeContentHash(nextTitle, nextContent, nextTagsText);
      const now = Date.now();

      this.db
        .prepare(
          `UPDATE memories SET
            type = ?, title = ?, content = ?, content_hash = ?,
            tags_json = ?, tags_text = ?, pinned = ?, ttl_expires_at = ?, updated_at = ?
          WHERE id = ?`,
        )
        .run(
          nextType,
          nextTitle,
          nextContent,
          nextHash,
          nextTagsJson,
          nextTagsText,
          nextPinned ? 1 : 0,
          nextTtl,
          now,
          id,
        );

      if (patch.type !== undefined && patch.type !== existing.type) {
        this.db.vectorIndex.updateMemoryType({
          memorySeq: existing.seq,
          memoryId: existing.id,
          contentHash: nextHash,
          scope: existing.scope,
          workspaceId: existing.workspaceId,
          nextType,
          now,
        });
      }

      if (nextHash !== existing.contentHash) {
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
          .run(id, nextHash, now, now);
      }

      if (totalRedacted > 0) {
        this.recordRedactionEvent(
          id,
          existing.workspaceId,
          existing.sourceAgent,
          totalRedacted,
          categories,
          now,
        );
      }

      return {
        ...existing,
        type: nextType,
        title: nextTitle,
        content: nextContent,
        contentHash: nextHash,
        tags: nextTags,
        tagsText: nextTagsText,
        pinned: nextPinned,
        ttlExpiresAt: nextTtl,
        updatedAt: now,
      };
    });

    this.onMemoryUpdated?.({
      action: "updated",
      memoryId: updated.id,
      scope: updated.scope,
      workspaceId: updated.workspaceId,
      type: updated.type,
    });

    return updated;
  }

  /**
   * Hard-deletes a memory across `memories`, `memories_fts` (trigger), `embedding_jobs` (cascade),
   * and optional `vec_memories`, recording a metadata-only `MEMORY_DELETED` receipt in `action_logs`.
   */
  delete(id: string, actor: string, reason: "user" | "ttl_expired" = "user"): boolean {
    const redactedActor = this.db.redactor.redactText(actor).text;
    const now = Date.now();

    const deletedRecord = this.db.transaction(() => {
      const existing = this.db
        .prepare<
          [string],
          {
            seq: number;
            id: string;
            scope: MemoryScope;
            workspace_id: string | null;
            type: MemoryType;
          }
        >("SELECT seq, id, scope, workspace_id, type FROM memories WHERE id = ? LIMIT 1")
        .get(id);

      if (!existing) {
        return null;
      }

      this.db.prepare("DELETE FROM memories WHERE id = ?").run(id);

      const hasVecTable =
        this.db
          .prepare(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vec_memories' LIMIT 1",
          )
          .get() !== undefined;
      if (hasVecTable) {
        this.db.prepare("DELETE FROM vec_memories WHERE memory_seq = ?").run(existing.seq);
      }
      const hasVecMetaTable =
        this.db
          .prepare(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vec_memories_meta' LIMIT 1",
          )
          .get() !== undefined;
      if (hasVecMetaTable) {
        this.db.prepare("DELETE FROM vec_memories_meta WHERE memory_seq = ?").run(existing.seq);
      }

      const receiptMeta = JSON.stringify({
        memory_id: existing.id,
        scope: existing.scope,
        workspace_id: existing.workspace_id,
        type: existing.type,
        reason,
        actor: redactedActor,
      });

      this.db
        .prepare(
          `INSERT INTO action_logs (
            trace_id, span_id, workspace_id, event_type, actor,
            risk_tier, status, summary, meta_json, created_at
          ) VALUES (NULL, NULL, ?, 'MEMORY_DELETED', ?, NULL, 'completed', ?, ?, ?)`,
        )
        .run(
          existing.workspace_id,
          redactedActor,
          `Memory ${existing.id} deleted (${reason})`,
          receiptMeta,
          now,
        );

      return existing;
    });

    if (deletedRecord === null) {
      return false;
    }

    this.onMemoryUpdated?.({
      action: "deleted",
      memoryId: deletedRecord.id,
      scope: deletedRecord.scope,
      workspaceId: deletedRecord.workspace_id,
      type: deletedRecord.type,
    });

    return true;
  }

  /**
   * Keyset-paginated listing of memories (zero `OFFSET`).
   * When scoped to `(workspaceId, scope)` (or `scope === 'global'`), orders by
   * `pinned DESC, updated_at DESC` using `idx_memories_ws_recent` / `idx_memories_ws_type`.
   * Otherwise orders by `seq DESC` using the primary-key B-tree.
   */
  list(options: ListMemoriesOptions = {}): ListMemoriesResult {
    const limit = Math.min(200, Math.max(1, options.limit ?? 50));
    const now = options.now ?? Date.now();
    const conditions: string[] = [];
    const params: unknown[] = [];

    const hasWorkspaceKey =
      options.scope === "global" ||
      (options.scope === "workspace" &&
        options.workspaceId !== undefined &&
        options.workspaceId !== null);

    if (options.scope === "global") {
      conditions.push("workspace_id IS NULL");
      conditions.push("scope = 'global'");
    } else if (options.workspaceId !== undefined && options.workspaceId !== null) {
      conditions.push("workspace_id = ?");
      params.push(options.workspaceId);
      if (options.scope !== undefined) {
        conditions.push("scope = ?");
        params.push(options.scope);
      } else {
        conditions.push("scope = 'workspace'");
      }
    } else if (options.scope !== undefined) {
      conditions.push("scope = ?");
      params.push(options.scope);
    }

    if (options.type !== undefined) {
      conditions.push("type = ?");
      params.push(options.type);
    }
    if (options.pinned !== undefined) {
      conditions.push("pinned = ?");
      params.push(options.pinned ? 1 : 0);
    }
    if (options.sourceAgent !== undefined) {
      conditions.push("source_agent = ?");
      params.push(options.sourceAgent);
    }
    if (!options.includeExpired) {
      conditions.push("(ttl_expires_at IS NULL OR ttl_expires_at > ?)");
      params.push(now);
    }

    if (options.cursor !== undefined) {
      const decoded = decodeCursor(options.cursor);
      if (hasWorkspaceKey) {
        const [cursorPinned, cursorUpdatedAt, cursorSeq] = decoded.k;
        if (
          decoded.k.length !== 3 ||
          typeof cursorPinned !== "number" ||
          typeof cursorUpdatedAt !== "number" ||
          typeof cursorSeq !== "number"
        ) {
          throw new InvalidCursorError("Expected [pinned, updatedAt, seq] numeric keyset cursor");
        }
        conditions.push("(pinned, updated_at, seq) < (?, ?, ?)");
        params.push(cursorPinned, cursorUpdatedAt, cursorSeq);
      } else {
        const [cursorSeq] = decoded.k;
        if (decoded.k.length !== 1 || typeof cursorSeq !== "number") {
          throw new InvalidCursorError("Expected [seq] numeric keyset cursor");
        }
        conditions.push("seq < ?");
        params.push(cursorSeq);
      }
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    const orderClause = hasWorkspaceKey
      ? "ORDER BY pinned DESC, updated_at DESC, seq DESC"
      : "ORDER BY seq DESC";
    const sql = `SELECT * FROM memories ${whereClause} ${orderClause} LIMIT ?`;
    params.push(limit + 1);

    const rows = this.db.prepare<unknown[], MemoryRow>(sql).all(...params);
    const hasMore = rows.length > limit;
    const pageRows = hasMore ? rows.slice(0, limit) : rows;
    const items = pageRows.map(mapMemoryRow);

    const last = items[items.length - 1];
    let nextCursor: string | null = null;
    if (hasMore && last !== undefined) {
      nextCursor = hasWorkspaceKey
        ? encodeCursor([last.pinned ? 1 : 0, last.updatedAt, last.seq])
        : encodeCursor([last.seq]);
    }

    return { items, hasMore, nextCursor };
  }

  /**
   * Executes sanitized FTS5 search ordered by `bm25(memories_fts, 3.0, 1.0, 2.0) ASC`
   * with TTL filtering.
   */
  search(options: SearchMemoriesOptions): MemorySearchResult {
    const t0 = performance.now();
    const limit = Math.min(200, Math.max(1, options.limit ?? 20));
    const now = options.now ?? Date.now();
    const sanitized = sanitizeFts5Query(options.query);

    if (sanitized.length === 0) {
      return {
        items: [],
        hasMore: false,
        nextCursor: null,
        mode: "fts5_only",
        search_mode: "fts_only",
        fallback_reason: "empty_query",
        latency_ms: Math.max(0, Math.round(performance.now() - t0)),
      };
    }

    const conditions: string[] = ["memories_fts MATCH ?"];
    const params: unknown[] = [sanitized];

    if (!options.includeExpired) {
      conditions.push("(m.ttl_expires_at IS NULL OR m.ttl_expires_at > ?)");
      params.push(now);
    }

    if (options.scope === "global") {
      conditions.push("m.scope = 'global'");
      conditions.push("m.workspace_id IS NULL");
    } else if (options.workspaceId !== undefined && options.workspaceId !== null) {
      conditions.push("m.workspace_id = ?");
      params.push(options.workspaceId);
      if (options.scope !== undefined) {
        conditions.push("m.scope = ?");
        params.push(options.scope);
      }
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

    if (options.cursor !== undefined) {
      const decoded = decodeCursor(options.cursor);
      const [cursorScore, cursorSeq] = decoded.k;
      if (
        decoded.k.length !== 2 ||
        typeof cursorScore !== "number" ||
        typeof cursorSeq !== "number"
      ) {
        throw new InvalidCursorError("Expected [bm25Score, seq] numeric keyset cursor");
      }
      conditions.push(
        "(bm25(memories_fts, 3.0, 1.0, 2.0) > ? OR (bm25(memories_fts, 3.0, 1.0, 2.0) = ? AND m.seq < ?))",
      );
      params.push(cursorScore, cursorScore, cursorSeq);
    }

    const sql = `
      SELECT m.*, bm25(memories_fts, 3.0, 1.0, 2.0) AS bm25_score
      FROM memories_fts
      JOIN memories m ON m.seq = memories_fts.rowid
      WHERE ${conditions.join(" AND ")}
      ORDER BY bm25(memories_fts, 3.0, 1.0, 2.0) ASC, m.seq DESC
      LIMIT ?
    `;
    params.push(limit + 1);

    const rows = this.db.prepare<unknown[], MemorySearchRow>(sql).all(...params);
    const hasMore = rows.length > limit;
    const pageRows = hasMore ? rows.slice(0, limit) : rows;
    const items: MemorySearchItem[] = pageRows.map((row) => ({
      ...mapMemoryRow(row),
      bm25Score: row.bm25_score,
    }));
    const last = items[items.length - 1];
    const nextCursor =
      hasMore && last !== undefined ? encodeCursor([last.bm25Score, last.seq]) : null;

    return {
      items,
      hasMore,
      nextCursor,
      mode: "fts5_only",
      search_mode: "fts_only",
      fallback_reason: "vector_index_disabled",
      latency_ms: Math.max(0, Math.round(performance.now() - t0)),
    };
  }

  /**
   * Rebuilds external-content `memories_fts` index and returns total durable memories count.
   */
  rebuildFtsIndex(): { totalMemories: number } {
    return this.db.transaction(() => {
      this.db.raw.exec("INSERT INTO memories_fts(memories_fts) VALUES('rebuild');");
      const row = this.db
        .prepare<[], { cnt: number }>("SELECT COUNT(*) AS cnt FROM memories")
        .get();
      return { totalMemories: row?.cnt ?? 0 };
    });
  }

  /**
   * Returns total durable memories count (for status/telemetry endpoints).
   */
  countTotalMemories(): number {
    const row = this.db.prepare<[], { cnt: number }>("SELECT COUNT(*) AS cnt FROM memories").get();
    return row?.cnt ?? 0;
  }

  private recordRedactionEvent(
    memoryId: string,
    workspaceId: string | null,
    actor: string,
    count: number,
    categories: Partial<Record<RedactionCategory, number>>,
    now: number,
  ): void {
    const metaJson = JSON.stringify({
      target: "memory",
      memory_id: memoryId,
      count,
      categories,
    });

    this.db
      .prepare(
        `INSERT INTO action_logs (
          trace_id, span_id, workspace_id, event_type, actor,
          risk_tier, status, summary, meta_json, created_at
        ) VALUES (NULL, NULL, ?, 'SECRET_REDACTED', ?, NULL, 'completed', ?, ?, ?)`,
      )
      .run(
        workspaceId,
        actor,
        `Redacted ${count} secret(s) before persisting memory ${memoryId}`,
        metaJson,
        now,
      );
  }
}
