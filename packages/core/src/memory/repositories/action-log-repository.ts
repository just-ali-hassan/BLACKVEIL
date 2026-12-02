import { decodeCursor, encodeCursor, InvalidCursorError } from "@blackveil/shared";
import type { DatabaseAdapter } from "../database.js";

export interface ActionLogRecord {
  logId: number;
  traceId: string | null;
  spanId: string | null;
  workspaceId: string | null;
  eventType: string;
  actor: string;
  riskTier: 1 | 2 | 3 | null;
  status: string;
  summary: string;
  meta: Record<string, unknown> | null;
  createdAt: number;
}

interface ActionLogRow {
  log_id: number;
  trace_id: string | null;
  span_id: string | null;
  workspace_id: string | null;
  event_type: string;
  actor: string;
  risk_tier: 1 | 2 | 3 | null;
  status: string;
  summary: string;
  meta_json: string | null;
  created_at: number;
}

export interface AppendActionLogInput {
  traceId?: string | null;
  spanId?: string | null;
  workspaceId?: string | null;
  eventType: string;
  actor: string;
  riskTier?: 1 | 2 | 3 | null;
  status: string;
  summary: string;
  meta?: Record<string, unknown> | null;
  createdAt?: number;
}

export interface ListActionLogsOptions {
  workspaceId?: string;
  traceId?: string;
  spanId?: string;
  eventType?: string;
  actor?: string;
  riskTier?: 1 | 2 | 3;
  status?: string;
  q?: string;
  cursor?: string;
  limit?: number;
}

export interface ListActionLogsResult {
  items: ActionLogRecord[];
  hasMore: boolean;
  nextCursor: string | null;
}

function mapActionLogRow(row: ActionLogRow): ActionLogRecord {
  let meta: Record<string, unknown> | null = null;
  if (row.meta_json !== null) {
    try {
      meta = JSON.parse(row.meta_json) as Record<string, unknown>;
    } catch {
      meta = null;
    }
  }
  return {
    logId: row.log_id,
    traceId: row.trace_id,
    spanId: row.span_id,
    workspaceId: row.workspace_id,
    eventType: row.event_type,
    actor: row.actor,
    riskTier: row.risk_tier,
    status: row.status,
    summary: row.summary,
    meta,
    createdAt: row.created_at,
  };
}

export class ActionLogRepository {
  private readonly db: DatabaseAdapter;

  constructor(db: DatabaseAdapter) {
    this.db = db;
  }

  append(input: AppendActionLogInput): ActionLogRecord {
    const createdAt = input.createdAt ?? Date.now();
    const redactedActor = this.db.redactor.redactText(input.actor).text;
    const redactedSummary = this.db.redactor.redactText(input.summary).text;
    const redactedMeta =
      input.meta !== undefined && input.meta !== null
        ? this.db.redactor.redactValue(input.meta).value
        : null;
    const metaJson = redactedMeta !== null ? JSON.stringify(redactedMeta) : null;

    return this.db.transaction(() => {
      const info = this.db
        .prepare(
          `INSERT INTO action_logs (
            trace_id, span_id, workspace_id, event_type, actor,
            risk_tier, status, summary, meta_json, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          input.traceId ?? null,
          input.spanId ?? null,
          input.workspaceId ?? null,
          input.eventType,
          redactedActor,
          input.riskTier ?? null,
          input.status,
          redactedSummary,
          metaJson,
          createdAt,
        );

      return {
        logId: Number(info.lastInsertRowid),
        traceId: input.traceId ?? null,
        spanId: input.spanId ?? null,
        workspaceId: input.workspaceId ?? null,
        eventType: input.eventType,
        actor: redactedActor,
        riskTier: input.riskTier ?? null,
        status: input.status,
        summary: redactedSummary,
        meta: redactedMeta,
        createdAt,
      };
    });
  }

  /**
   * Keyset-paginated query over `action_logs` (zero `OFFSET`).
   * Uses composite index `(created_at DESC, log_id DESC)` or `(workspace_id, created_at DESC, log_id DESC)`.
   */
  list(options: ListActionLogsOptions = {}): ListActionLogsResult {
    const limit = Math.min(200, Math.max(1, options.limit ?? 50));
    const conditions: string[] = [];
    const params: unknown[] = [];

    if (options.workspaceId !== undefined) {
      conditions.push("workspace_id = ?");
      params.push(options.workspaceId);
    }
    if (options.traceId !== undefined) {
      conditions.push("trace_id = ?");
      params.push(options.traceId);
    }
    if (options.spanId !== undefined) {
      conditions.push("span_id = ?");
      params.push(options.spanId);
    }
    if (options.eventType !== undefined) {
      conditions.push("event_type = ?");
      params.push(options.eventType);
    }
    if (options.actor !== undefined) {
      conditions.push("actor = ?");
      params.push(options.actor);
    }
    if (options.riskTier !== undefined) {
      conditions.push("risk_tier = ?");
      params.push(options.riskTier);
    }
    if (options.status !== undefined) {
      conditions.push("status = ?");
      params.push(options.status);
    }
    if (options.q !== undefined && options.q.trim().length > 0) {
      const escaped = options.q.trim().replace(/[\\%_]/g, "\\$&");
      const pattern = `%${escaped}%`;
      conditions.push(
        "(event_type LIKE ? ESCAPE '\\' OR actor LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\')",
      );
      params.push(pattern, pattern, pattern);
    }

    if (options.cursor !== undefined) {
      const decoded = decodeCursor(options.cursor);
      const [cursorCreatedAt, cursorLogId] = decoded.k;
      if (
        decoded.k.length !== 2 ||
        typeof cursorCreatedAt !== "number" ||
        typeof cursorLogId !== "number"
      ) {
        throw new InvalidCursorError("Expected [createdAt, logId] numeric keyset cursor");
      }
      conditions.push("(created_at, log_id) < (?, ?)");
      params.push(cursorCreatedAt, cursorLogId);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    const sql = `SELECT * FROM action_logs ${whereClause} ORDER BY created_at DESC, log_id DESC LIMIT ?`;
    params.push(limit + 1);

    const rows = this.db.prepare<unknown[], ActionLogRow>(sql).all(...params);
    const hasMore = rows.length > limit;
    const pageRows = hasMore ? rows.slice(0, limit) : rows;
    const items = pageRows.map(mapActionLogRow);

    const last = items[items.length - 1];
    const nextCursor =
      hasMore && last !== undefined ? encodeCursor([last.createdAt, last.logId]) : null;

    return { items, hasMore, nextCursor };
  }
}
