import {
  type CallContext,
  decodeCursor,
  deriveShortId,
  encodeCursor,
  InvalidCursorError,
  type RiskTier,
  type SpanDetailDto,
  type SpanStatus,
  type SpanSummaryDto,
  type TraceStatus,
  type TraceSummaryDto,
} from "@blackveil/shared";
import type { DatabaseAdapter } from "../memory/database.js";
import { PolicyGuardError } from "../policy/errors.js";
import type { ActiveSpanLookupResult } from "./call-sig.js";
import { type DelegationGuardResult, validateDelegationGuards } from "./guards.js";

const MAX_SPAN_JSON_BYTES = 64 * 1024;

export interface TraceRecord {
  readonly traceId: string;
  readonly shortId: string;
  readonly workspaceId: string;
  readonly rootAgent: string;
  readonly status: TraceStatus;
  readonly tokenCap: number;
  readonly usdCap: number;
  readonly tokensUsed: number;
  readonly usdUsed: number;
  readonly untrustedSource: string | null;
  readonly spanCount: number;
  readonly startedAt: number;
  readonly endedAt: number | null;
}

export interface SpanRecord {
  readonly spanId: string;
  readonly shortId: string;
  readonly traceId: string;
  readonly parentSpanId: string | null;
  readonly depth: number;
  readonly agentId: string;
  readonly toolName: string;
  readonly taskHash: string | null;
  readonly riskTier: RiskTier;
  readonly status: SpanStatus;
  readonly guardCode: string | null;
  readonly untrustedSource: string | null;
  readonly worktreePath: string | null;
  readonly inputJson: string | null;
  readonly outputJson: string | null;
  readonly errorJson: string | null;
  readonly lockWaitMs: number;
  readonly durationMs: number;
  readonly tokensIn: number;
  readonly tokensOut: number;
  readonly usdCost: number;
  readonly startedAt: number;
  readonly endedAt: number | null;
}

interface TraceRow {
  trace_id: string;
  short_id: string;
  workspace_id: string;
  root_agent: string;
  status: TraceStatus;
  token_cap: number;
  usd_cap: number;
  tokens_used: number;
  usd_used: number;
  untrusted_source: string | null;
  span_count: number;
  started_at: number;
  ended_at: number | null;
}

interface SpanRow {
  span_id: string;
  short_id: string;
  trace_id: string;
  parent_span_id: string | null;
  depth: number;
  agent_id: string;
  tool_name: string;
  task_hash: string | null;
  risk_tier: RiskTier;
  status: SpanStatus;
  guard_code: string | null;
  untrusted_source: string | null;
  worktree_path: string | null;
  input_json: string | null;
  output_json: string | null;
  error_json: string | null;
  lock_wait_ms: number;
  duration_ms: number;
  tokens_in: number;
  tokens_out: number;
  usd_cost: number;
  started_at: number;
  ended_at: number | null;
}

export interface CreateTraceInput {
  readonly traceId: string;
  readonly workspaceId: string;
  readonly rootAgent: string;
  readonly tokenCap: number;
  readonly usdCap: number;
  readonly startedAt?: number;
}

export interface StartSpanInput {
  readonly spanId: string;
  readonly traceId: string;
  readonly parentSpanId: string | null;
  readonly depth: number;
  readonly agentId: string;
  readonly toolName: string;
  readonly taskHash?: string | null;
  readonly riskTier?: RiskTier;
  readonly untrustedSource?: string | null;
  readonly inputSummary?: unknown;
  readonly startedAt?: number;
}

export interface SettleSpanInput {
  readonly spanId: string;
  readonly status: Exclude<SpanStatus, "running">;
  readonly riskTier?: RiskTier;
  readonly guardCode?: string | null;
  readonly untrustedSource?: string | null;
  readonly outputSummary?: unknown;
  readonly errorSummary?: unknown;
  readonly lockWaitMs?: number;
  readonly durationMs?: number;
  readonly tokensIn?: number;
  readonly tokensOut?: number;
  readonly usdCost?: number;
  readonly endedAt?: number;
}

export interface ListTracesOptions {
  readonly workspaceId?: string;
  readonly status?: TraceStatus;
  readonly since?: number;
  readonly until?: number;
  readonly cursor?: string;
  readonly limit?: number;
}

export interface ListTracesResult {
  readonly items: TraceRecord[];
  readonly hasMore: boolean;
  readonly nextCursor: string | null;
}

export interface TraceRemainingBudget {
  readonly traceId: string;
  readonly status: TraceStatus;
  readonly tokenCap: number;
  readonly usdCap: number;
  readonly tokensUsed: number;
  readonly usdUsed: number;
  readonly remainingTokens: number;
  readonly remainingUsd: number;
  readonly untrustedSource: string | null;
  readonly activeChildSpans: number;
  readonly totalSpans: number;
}

function mapTraceRow(row: TraceRow): TraceRecord {
  return {
    traceId: row.trace_id,
    shortId: row.short_id,
    workspaceId: row.workspace_id,
    rootAgent: row.root_agent,
    status: row.status,
    tokenCap: row.token_cap,
    usdCap: row.usd_cap,
    tokensUsed: row.tokens_used,
    usdUsed: row.usd_used,
    untrustedSource: row.untrusted_source ?? null,
    spanCount: row.span_count ?? 0,
    startedAt: row.started_at,
    endedAt: row.ended_at,
  };
}

function mapSpanRow(row: SpanRow): SpanRecord {
  return {
    spanId: row.span_id,
    shortId: row.short_id,
    traceId: row.trace_id,
    parentSpanId: row.parent_span_id,
    depth: row.depth,
    agentId: row.agent_id,
    toolName: row.tool_name,
    taskHash: row.task_hash,
    riskTier: row.risk_tier,
    status: row.status,
    guardCode: row.guard_code,
    untrustedSource: row.untrusted_source,
    worktreePath: row.worktree_path ?? null,
    inputJson: row.input_json,
    outputJson: row.output_json,
    errorJson: row.error_json,
    lockWaitMs: row.lock_wait_ms,
    durationMs: row.duration_ms,
    tokensIn: row.tokens_in,
    tokensOut: row.tokens_out,
    usdCost: row.usd_cost,
    startedAt: row.started_at,
    endedAt: row.ended_at,
  };
}

export function toTraceSummaryDto(rec: TraceRecord): TraceSummaryDto {
  return {
    trace_id: rec.traceId,
    short_id: rec.shortId,
    workspace_id: rec.workspaceId,
    root_agent: rec.rootAgent,
    status: rec.status,
    token_cap: rec.tokenCap,
    usd_cap: rec.usdCap,
    tokens_used: rec.tokensUsed,
    usd_used: rec.usdUsed,
    untrusted_source: rec.untrustedSource,
    span_count: rec.spanCount,
    started_at: new Date(rec.startedAt).toISOString(),
    ended_at: rec.endedAt !== null ? new Date(rec.endedAt).toISOString() : null,
  };
}

export function toSpanSummaryDto(rec: SpanRecord): SpanSummaryDto {
  return {
    span_id: rec.spanId,
    short_id: rec.shortId,
    trace_id: rec.traceId,
    parent_span_id: rec.parentSpanId,
    depth: rec.depth,
    agent_id: rec.agentId,
    tool_name: rec.toolName,
    risk_tier: rec.riskTier,
    status: rec.status,
    guard_code: rec.guardCode,
    untrusted_source: rec.untrustedSource,
    worktree_path: rec.worktreePath,
    lock_wait_ms: rec.lockWaitMs,
    duration_ms: rec.durationMs,
    tokens_in: rec.tokensIn,
    tokens_out: rec.tokensOut,
    usd_cost: rec.usdCost,
    started_at: new Date(rec.startedAt).toISOString(),
    ended_at: rec.endedAt !== null ? new Date(rec.endedAt).toISOString() : null,
  };
}

export function toSpanDetailDto(rec: SpanRecord): SpanDetailDto {
  return {
    ...toSpanSummaryDto(rec),
    input_json: rec.inputJson,
    output_json: rec.outputJson,
    error_json: rec.errorJson,
  };
}

export interface ReserveAndStartChildSpanInput {
  readonly parentContext: CallContext;
  readonly workspaceId: string | null;
  readonly rootAgent: string;
  readonly traceTokenCap: number;
  readonly traceUsdCap: number;
  readonly childSpanId: string;
  readonly targetAgentId: string;
  readonly targetRequiresCloud: boolean;
  readonly targetMaxRevisits?: 0 | 1;
  readonly targetBudgetMaxTokens?: number;
  readonly targetBudgetMaxUsd?: number;
  readonly requestedMaxTokens?: number;
  readonly requestedMaxUsd?: number;
  readonly configuredMaxDepth?: number;
  readonly configuredMaxConcurrentChildren?: number;
  readonly configuredMaxTraceSpans?: number;
  readonly riskTier?: RiskTier;
  readonly untrustedSource?: string | null;
  readonly inputSummary?: unknown;
  readonly startedAt?: number;
}

export interface ReserveAndStartChildSpanResult {
  readonly guards: DelegationGuardResult;
  readonly span: SpanRecord | null;
  readonly persisted: boolean;
}

interface SpanReservation {
  readonly spanId: string;
  readonly traceId: string;
  readonly parentSpanId: string | null;
  readonly carvedFromSpanId: string | null;
  readonly carvedFromTokens: number;
  readonly carvedFromUsd: number;
  readonly initialTokens: number;
  readonly initialUsd: number;
  tokens: number;
  usd: number;
}

interface UnboundTraceState {
  tokensUsed: number;
  usdUsed: number;
  totalSpans: number;
}

export interface TraceUpdatedEvent {
  readonly traceId: string;
  readonly workspaceId: string;
  readonly status: TraceStatus;
  readonly tokensUsed?: number;
  readonly usdUsed?: number;
  readonly spanCount?: number;
  readonly endedAt?: number | null;
}

export interface TraceRepositoryOptions {
  readonly onTraceUpdated?: (event: TraceUpdatedEvent) => void;
}

/**
 * Persistent Call-Tree repository over `brain.db` `traces` and `spans` tables.
 * Enforces synchronous redaction, atomic budget reservation & parent totals, keyset pagination
 * (zero `OFFSET`), and panic/cancel status transitions.
 */
export class TraceRepository {
  private readonly db: DatabaseAdapter;
  private readonly activeReservations = new Map<string, SpanReservation>();
  private readonly unboundTraces = new Map<string, UnboundTraceState>();
  private readonly onTraceUpdated?: (event: TraceUpdatedEvent) => void;

  constructor(db: DatabaseAdapter, options: TraceRepositoryOptions = {}) {
    this.db = db;
    if (options.onTraceUpdated !== undefined) {
      this.onTraceUpdated = options.onTraceUpdated;
    }
  }

  private emitTraceUpdate(traceId: string): void {
    if (!this.onTraceUpdated) return;
    const rec = this.getTrace(traceId);
    if (!rec) return;
    this.onTraceUpdated({
      traceId: rec.traceId,
      workspaceId: rec.workspaceId,
      status: rec.status,
      tokensUsed: rec.tokensUsed,
      usdUsed: rec.usdUsed,
      spanCount: rec.spanCount,
      endedAt: rec.endedAt,
    });
  }

  private serializeRedactedJson(value: unknown): string | null {
    if (value === undefined || value === null) return null;
    const redactedVal = this.db.redactor.redactValue(value).value;
    const raw = typeof redactedVal === "string" ? redactedVal : JSON.stringify(redactedVal);
    if (Buffer.byteLength(raw, "utf8") <= MAX_SPAN_JSON_BYTES) {
      return typeof redactedVal === "string" ? JSON.stringify({ summary: redactedVal }) : raw;
    }
    const truncatedText = Buffer.from(raw, "utf8")
      .subarray(0, MAX_SPAN_JSON_BYTES - 128)
      .toString("utf8");
    return JSON.stringify({ truncated: true, preview: truncatedText });
  }

  createTrace(input: CreateTraceInput): TraceRecord {
    const startedAt = input.startedAt ?? Date.now();
    const shortId = deriveShortId(input.traceId);
    const safeRootAgent = this.db.redactor.redactText(input.rootAgent).text;
    const tokenCap = Math.max(1, Math.round(input.tokenCap));
    const usdCap = Math.max(0, input.usdCap);

    this.db.transaction(() => {
      this.db
        .prepare(
          `INSERT INTO traces (
            trace_id, short_id, workspace_id, root_agent, status,
            token_cap, usd_cap, started_at
          ) VALUES (?, ?, ?, ?, 'running', ?, ?, ?)`,
        )
        .run(input.traceId, shortId, input.workspaceId, safeRootAgent, tokenCap, usdCap, startedAt);
    });

    const rec: TraceRecord = {
      traceId: input.traceId,
      shortId,
      workspaceId: input.workspaceId,
      rootAgent: safeRootAgent,
      status: "running",
      tokenCap,
      usdCap,
      tokensUsed: 0,
      usdUsed: 0,
      untrustedSource: null,
      spanCount: 0,
      startedAt,
      endedAt: null,
    };
    this.onTraceUpdated?.({
      traceId: rec.traceId,
      workspaceId: rec.workspaceId,
      status: rec.status,
      tokensUsed: rec.tokensUsed,
      usdUsed: rec.usdUsed,
      spanCount: rec.spanCount,
      endedAt: rec.endedAt,
    });
    return rec;
  }

  ensureTrace(input: CreateTraceInput): void {
    const startedAt = input.startedAt ?? Date.now();
    const shortId = deriveShortId(input.traceId);
    const safeRootAgent = this.db.redactor.redactText(input.rootAgent).text;
    this.db.transaction(() => {
      this.db
        .prepare(
          `INSERT OR IGNORE INTO traces (
            trace_id, short_id, workspace_id, root_agent, status,
            token_cap, usd_cap, started_at
          ) VALUES (?, ?, ?, ?, 'running', ?, ?, ?)`,
        )
        .run(
          input.traceId,
          shortId,
          input.workspaceId,
          safeRootAgent,
          Math.max(1, Math.round(input.tokenCap)),
          Math.max(0, input.usdCap),
          startedAt,
        );
    });
  }

  startSpan(input: StartSpanInput): SpanRecord {
    const startedAt = input.startedAt ?? Date.now();
    const shortId = deriveShortId(input.spanId);
    const safeAgent = this.db.redactor.redactText(input.agentId).text;
    const safeTool = this.db.redactor.redactText(input.toolName).text;
    const clampedDepth = Math.min(5, Math.max(0, Math.round(input.depth)));
    const riskTier: RiskTier = input.riskTier ?? 1;
    const inputJson = this.serializeRedactedJson(input.inputSummary);
    const untrustedSource = input.untrustedSource ?? null;

    this.db.transaction(() => {
      const safeParent =
        input.parentSpanId !== null &&
        this.db
          .prepare<[string], { span_id: string }>(
            "SELECT span_id FROM spans WHERE span_id = ? LIMIT 1",
          )
          .get(input.parentSpanId) !== undefined
          ? input.parentSpanId
          : null;

      this.db
        .prepare(
          `INSERT INTO spans (
            span_id, short_id, trace_id, parent_span_id, depth, agent_id,
            tool_name, task_hash, risk_tier, status, untrusted_source, input_json, started_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?)`,
        )
        .run(
          input.spanId,
          shortId,
          input.traceId,
          safeParent,
          clampedDepth,
          safeAgent,
          safeTool,
          input.taskHash ?? null,
          riskTier,
          untrustedSource,
          inputJson,
          startedAt,
        );
    });

    return {
      spanId: input.spanId,
      shortId,
      traceId: input.traceId,
      parentSpanId: input.parentSpanId,
      depth: clampedDepth,
      agentId: safeAgent,
      toolName: safeTool,
      taskHash: input.taskHash ?? null,
      riskTier,
      status: "running",
      guardCode: null,
      untrustedSource,
      worktreePath: null,
      inputJson,
      outputJson: null,
      errorJson: null,
      lockWaitMs: 0,
      durationMs: 0,
      tokensIn: 0,
      tokensOut: 0,
      usdCost: 0,
      startedAt,
      endedAt: null,
    };
  }

  private sumActiveReservationsForTrace(
    traceId: string,
    validActiveIds?: Set<string>,
  ): {
    tokens: number;
    usd: number;
    count: number;
  } {
    let tokens = 0;
    let usd = 0;
    let count = 0;
    for (const [sid, res] of this.activeReservations) {
      if (res.traceId !== traceId) continue;
      if (validActiveIds !== undefined && !validActiveIds.has(sid)) {
        this.activeReservations.delete(sid);
        continue;
      }
      tokens += res.tokens;
      usd += res.usd;
      count += 1;
    }
    return { tokens, usd, count };
  }

  private findNearestAncestorReservation(
    traceId: string,
    startingSpanId: string | null,
    fallbackParentSpanId: string | null,
  ): SpanReservation | null {
    const candidates = [startingSpanId, fallbackParentSpanId];
    const visited = new Set<string>();

    for (const start of candidates) {
      let current = start;
      let hops = 0;
      while (current !== null && !visited.has(current) && hops < 8) {
        visited.add(current);
        hops += 1;
        const direct = this.activeReservations.get(current);
        if (direct && direct.traceId === traceId) {
          return direct;
        }
        const row = this.db
          .prepare<[string], { parent_span_id: string | null }>(
            "SELECT parent_span_id FROM spans WHERE span_id = ? LIMIT 1",
          )
          .get(current);
        current = row?.parent_span_id ?? null;
      }
    }

    return null;
  }

  /**
   * Atomically validates `LOOP_BLOCKED`, `DEPTH_CAP`, fan-out limits, and `BUDGET_CAP` inside a single
   * `BEGIN IMMEDIATE` SQLite transaction, reserves the child's token/USD budget slice upfront, and
   * inserts the `'running'` child span row before committing.
   */
  reserveAndStartChildSpan(input: ReserveAndStartChildSpanInput): ReserveAndStartChildSpanResult {
    const startedAt = input.startedAt ?? Date.now();
    const traceId = input.parentContext.trace_id;
    const shortId = deriveShortId(input.childSpanId);
    const safeAgent = this.db.redactor.redactText(input.targetAgentId).text;
    const inputJson = this.serializeRedactedJson(input.inputSummary);
    const riskTier: RiskTier = input.riskTier ?? 1;
    const untrustedSource = input.untrustedSource ?? null;

    if (input.workspaceId === null) {
      const state = this.unboundTraces.get(traceId) ?? {
        tokensUsed: 0,
        usdUsed: 0,
        totalSpans: 0,
      };
      const reserved = this.sumActiveReservationsForTrace(traceId);
      const ancestorRes = this.findNearestAncestorReservation(
        traceId,
        input.parentContext.span_id,
        input.parentContext.parent_span_id,
      );
      const unreservedTokens = Math.max(
        0,
        input.parentContext.remaining_tokens - state.tokensUsed - reserved.tokens,
      );
      const unreservedUsd = Math.max(
        0,
        input.parentContext.remaining_usd - state.usdUsed - reserved.usd,
      );
      const liveRemainingTokens = ancestorRes
        ? Math.min(ancestorRes.tokens, unreservedTokens + ancestorRes.tokens)
        : unreservedTokens;
      const liveRemainingUsd = ancestorRes
        ? Math.min(ancestorRes.usd, unreservedUsd + ancestorRes.usd)
        : unreservedUsd;

      const guards = validateDelegationGuards({
        parentContext: input.parentContext,
        targetAgentId: input.targetAgentId,
        targetRequiresCloud: input.targetRequiresCloud,
        ...(input.targetMaxRevisits !== undefined
          ? { targetMaxRevisits: input.targetMaxRevisits }
          : {}),
        ...(input.targetBudgetMaxTokens !== undefined
          ? { targetBudgetMaxTokens: input.targetBudgetMaxTokens }
          : {}),
        ...(input.targetBudgetMaxUsd !== undefined
          ? { targetBudgetMaxUsd: input.targetBudgetMaxUsd }
          : {}),
        ...(input.requestedMaxTokens !== undefined
          ? { requestedMaxTokens: input.requestedMaxTokens }
          : {}),
        ...(input.requestedMaxUsd !== undefined ? { requestedMaxUsd: input.requestedMaxUsd } : {}),
        ...(input.configuredMaxDepth !== undefined
          ? { configuredMaxDepth: input.configuredMaxDepth }
          : {}),
        ...(input.configuredMaxConcurrentChildren !== undefined
          ? { configuredMaxConcurrentChildren: input.configuredMaxConcurrentChildren }
          : {}),
        ...(input.configuredMaxTraceSpans !== undefined
          ? { configuredMaxTraceSpans: input.configuredMaxTraceSpans }
          : {}),
        liveRemainingTokens,
        liveRemainingUsd,
        activeChildSpansCount: reserved.count,
        totalTraceSpansCount: state.totalSpans,
      });

      let carvedTokens = 0;
      let carvedUsd = 0;
      if (ancestorRes) {
        carvedTokens = Math.min(ancestorRes.tokens, guards.childBudgetTokens);
        carvedUsd = Math.min(ancestorRes.usd, guards.childBudgetUsd);
        ancestorRes.tokens = Math.max(0, ancestorRes.tokens - carvedTokens);
        ancestorRes.usd = Math.max(0, ancestorRes.usd - carvedUsd);
      }

      this.activeReservations.set(input.childSpanId, {
        spanId: input.childSpanId,
        traceId,
        parentSpanId: input.parentContext.span_id,
        carvedFromSpanId: ancestorRes?.spanId ?? null,
        carvedFromTokens: carvedTokens,
        carvedFromUsd: carvedUsd,
        initialTokens: guards.childBudgetTokens,
        initialUsd: guards.childBudgetUsd,
        tokens: guards.childBudgetTokens,
        usd: guards.childBudgetUsd,
      });
      state.totalSpans += 1;
      this.unboundTraces.set(traceId, state);

      return { guards, span: null, persisted: false };
    }

    const wsId = input.workspaceId;
    const safeRootAgent = this.db.redactor.redactText(input.rootAgent).text;
    const traceShortId = deriveShortId(traceId);
    const tokenCap = Math.max(1, Math.round(input.traceTokenCap));
    const usdCap = Math.max(0, input.traceUsdCap);

    return this.db.transaction(() => {
      this.db
        .prepare(
          `INSERT OR IGNORE INTO traces (
            trace_id, short_id, workspace_id, root_agent, status,
            token_cap, usd_cap, started_at
          ) VALUES (?, ?, ?, ?, 'running', ?, ?, ?)`,
        )
        .run(traceId, traceShortId, wsId, safeRootAgent, tokenCap, usdCap, startedAt);

      const traceRow = this.db
        .prepare<
          [string],
          {
            status: TraceStatus;
            token_cap: number;
            usd_cap: number;
            tokens_used: number;
            usd_used: number;
          }
        >(
          "SELECT status, token_cap, usd_cap, tokens_used, usd_used FROM traces WHERE trace_id = ? LIMIT 1",
        )
        .get(traceId);

      if (traceRow?.status !== "running") {
        throw new PolicyGuardError(
          "POLICY_DENIED",
          `Trace '${traceId}' is not running (status=${traceRow?.status ?? "missing"})`,
          { stage: 1 },
        );
      }

      const activeSpanRows = this.db
        .prepare<[string], { span_id: string }>(
          "SELECT span_id FROM spans WHERE trace_id = ? AND depth > 0 AND status IN ('running', 'waiting_approval')",
        )
        .all(traceId);
      const activeSpanIds = new Set(activeSpanRows.map((r) => r.span_id));

      const totalRow = this.db
        .prepare<[string], { cnt: number }>("SELECT COUNT(*) AS cnt FROM spans WHERE trace_id = ?")
        .get(traceId);
      const totalTraceSpansCount = totalRow?.cnt ?? 0;

      const reserved = this.sumActiveReservationsForTrace(traceId, activeSpanIds);
      const ancestorRes = this.findNearestAncestorReservation(
        traceId,
        input.parentContext.span_id,
        input.parentContext.parent_span_id,
      );

      const unreservedTokens = Math.max(
        0,
        traceRow.token_cap - traceRow.tokens_used - reserved.tokens,
      );
      const unreservedUsd = Math.max(0, traceRow.usd_cap - traceRow.usd_used - reserved.usd);

      const liveRemainingTokens = ancestorRes
        ? Math.min(ancestorRes.tokens, unreservedTokens + ancestorRes.tokens)
        : unreservedTokens;
      const liveRemainingUsd = ancestorRes
        ? Math.min(ancestorRes.usd, unreservedUsd + ancestorRes.usd)
        : unreservedUsd;

      const guards = validateDelegationGuards({
        parentContext: input.parentContext,
        targetAgentId: input.targetAgentId,
        targetRequiresCloud: input.targetRequiresCloud,
        ...(input.targetMaxRevisits !== undefined
          ? { targetMaxRevisits: input.targetMaxRevisits }
          : {}),
        ...(input.targetBudgetMaxTokens !== undefined
          ? { targetBudgetMaxTokens: input.targetBudgetMaxTokens }
          : {}),
        ...(input.targetBudgetMaxUsd !== undefined
          ? { targetBudgetMaxUsd: input.targetBudgetMaxUsd }
          : {}),
        ...(input.requestedMaxTokens !== undefined
          ? { requestedMaxTokens: input.requestedMaxTokens }
          : {}),
        ...(input.requestedMaxUsd !== undefined ? { requestedMaxUsd: input.requestedMaxUsd } : {}),
        ...(input.configuredMaxDepth !== undefined
          ? { configuredMaxDepth: input.configuredMaxDepth }
          : {}),
        ...(input.configuredMaxConcurrentChildren !== undefined
          ? { configuredMaxConcurrentChildren: input.configuredMaxConcurrentChildren }
          : {}),
        ...(input.configuredMaxTraceSpans !== undefined
          ? { configuredMaxTraceSpans: input.configuredMaxTraceSpans }
          : {}),
        liveRemainingTokens,
        liveRemainingUsd,
        activeChildSpansCount: activeSpanIds.size,
        totalTraceSpansCount,
      });

      const clampedDepth = Math.min(5, Math.max(0, Math.round(guards.nextDepth)));
      const safeParent =
        input.parentContext.span_id !== null &&
        this.db
          .prepare<[string], { span_id: string }>(
            "SELECT span_id FROM spans WHERE span_id = ? LIMIT 1",
          )
          .get(input.parentContext.span_id) !== undefined
          ? input.parentContext.span_id
          : null;

      this.db
        .prepare(
          `INSERT INTO spans (
            span_id, short_id, trace_id, parent_span_id, depth, agent_id,
            tool_name, task_hash, risk_tier, status, untrusted_source, input_json, started_at
          ) VALUES (?, ?, ?, ?, ?, ?, 'blackveil_delegate_task', NULL, ?, 'running', ?, ?, ?)`,
        )
        .run(
          input.childSpanId,
          shortId,
          traceId,
          safeParent,
          clampedDepth,
          safeAgent,
          riskTier,
          untrustedSource,
          inputJson,
          startedAt,
        );

      let carvedTokens = 0;
      let carvedUsd = 0;
      if (ancestorRes) {
        carvedTokens = Math.min(ancestorRes.tokens, guards.childBudgetTokens);
        carvedUsd = Math.min(ancestorRes.usd, guards.childBudgetUsd);
        ancestorRes.tokens = Math.max(0, ancestorRes.tokens - carvedTokens);
        ancestorRes.usd = Math.max(0, ancestorRes.usd - carvedUsd);
      }

      this.activeReservations.set(input.childSpanId, {
        spanId: input.childSpanId,
        traceId,
        parentSpanId: input.parentContext.span_id,
        carvedFromSpanId: ancestorRes?.spanId ?? null,
        carvedFromTokens: carvedTokens,
        carvedFromUsd: carvedUsd,
        initialTokens: guards.childBudgetTokens,
        initialUsd: guards.childBudgetUsd,
        tokens: guards.childBudgetTokens,
        usd: guards.childBudgetUsd,
      });

      return {
        guards,
        persisted: true,
        span: {
          spanId: input.childSpanId,
          shortId,
          traceId,
          parentSpanId: safeParent,
          depth: clampedDepth,
          agentId: safeAgent,
          toolName: "blackveil_delegate_task",
          taskHash: null,
          riskTier,
          status: "running",
          guardCode: null,
          untrustedSource,
          worktreePath: null,
          inputJson,
          outputJson: null,
          errorJson: null,
          lockWaitMs: 0,
          durationMs: 0,
          tokensIn: 0,
          tokensOut: 0,
          usdCost: 0,
          startedAt,
          endedAt: null,
        },
      };
    });
  }

  releaseUnboundReservation(
    spanId: string,
    usage: { tokensIn?: number; tokensOut?: number; usdCost?: number } = {},
  ): void {
    const res = this.activeReservations.get(spanId);
    if (!res) return;
    this.activeReservations.delete(spanId);

    const tokenDelta =
      Math.max(0, Math.round(usage.tokensIn ?? 0)) + Math.max(0, Math.round(usage.tokensOut ?? 0));
    const usdDelta = Math.max(0, usage.usdCost ?? 0);

    if (res.carvedFromSpanId !== null) {
      const parentRes = this.activeReservations.get(res.carvedFromSpanId);
      if (parentRes) {
        const unusedTokens = Math.max(0, res.initialTokens - tokenDelta);
        const unusedUsd = Math.max(0, res.initialUsd - usdDelta);
        parentRes.tokens += Math.min(res.carvedFromTokens, unusedTokens);
        parentRes.usd += Math.min(res.carvedFromUsd, unusedUsd);
      }
    }

    const state = this.unboundTraces.get(res.traceId);
    if (state) {
      state.tokensUsed += tokenDelta;
      state.usdUsed += usdDelta;
    }
  }

  /**
   * Atomically settles a span, releases any upfront budget reservation, and increments
   * parent trace `tokens_used` and `usd_used` totals.
   */
  settleSpan(input: SettleSpanInput): boolean {
    const endedAt = input.endedAt ?? Date.now();
    const tokensIn = Math.max(0, Math.round(input.tokensIn ?? 0));
    const tokensOut = Math.max(0, Math.round(input.tokensOut ?? 0));
    const usdCost = Math.max(0, input.usdCost ?? 0);
    const lockWaitMs = Math.max(0, Math.round(input.lockWaitMs ?? 0));
    const durationMs = Math.max(0, Math.round(input.durationMs ?? 0));
    const outputJson = this.serializeRedactedJson(input.outputSummary);
    const errorJson = this.serializeRedactedJson(input.errorSummary);

    const settled = this.db.transaction(() => {
      const reservation = this.activeReservations.get(input.spanId);
      this.activeReservations.delete(input.spanId);

      const existing = this.db
        .prepare<
          [string],
          { trace_id: string; status: SpanStatus; untrusted_source: string | null }
        >("SELECT trace_id, status, untrusted_source FROM spans WHERE span_id = ? LIMIT 1")
        .get(input.spanId);

      if (!existing) return false;
      if (existing.status !== "running" && existing.status !== "waiting_approval") {
        return false;
      }

      // Monotonic taint: preserve existing span untrusted_source if already tainted.
      const finalUntrusted = existing.untrusted_source ?? input.untrustedSource ?? null;

      const res = this.db
        .prepare(
          `UPDATE spans
           SET status = ?,
               risk_tier = COALESCE(?, risk_tier),
               guard_code = COALESCE(?, guard_code),
               untrusted_source = ?,
               output_json = COALESCE(?, output_json),
               error_json = COALESCE(?, error_json),
               lock_wait_ms = ?,
               duration_ms = ?,
               tokens_in = ?,
               tokens_out = ?,
               usd_cost = ?,
               ended_at = COALESCE(ended_at, ?)
           WHERE span_id = ? AND status IN ('running', 'waiting_approval')`,
        )
        .run(
          input.status,
          input.riskTier ?? null,
          input.guardCode ?? null,
          finalUntrusted,
          outputJson,
          errorJson,
          lockWaitMs,
          durationMs,
          tokensIn,
          tokensOut,
          usdCost,
          endedAt,
          input.spanId,
        );

      if (res.changes === 0) {
        return false;
      }

      const tokenDelta = tokensIn + tokensOut;
      if (tokenDelta > 0 || usdCost > 0) {
        this.db
          .prepare(
            "UPDATE traces SET tokens_used = tokens_used + ?, usd_used = usd_used + ? WHERE trace_id = ?",
          )
          .run(tokenDelta, usdCost, existing.trace_id);
      }

      if (reservation && reservation.carvedFromSpanId !== null) {
        const parentRes = this.activeReservations.get(reservation.carvedFromSpanId);
        if (parentRes) {
          const unusedTokens = Math.max(0, reservation.initialTokens - tokenDelta);
          const unusedUsd = Math.max(0, reservation.initialUsd - usdCost);
          parentRes.tokens += Math.min(reservation.carvedFromTokens, unusedTokens);
          parentRes.usd += Math.min(reservation.carvedFromUsd, unusedUsd);
        }
      }

      return existing.trace_id;
    });

    if (typeof settled === "string") {
      this.emitTraceUpdate(settled);
      return true;
    }
    return false;
  }

  settleTrace(
    traceId: string,
    status: Exclude<TraceStatus, "running">,
    endedAt = Date.now(),
  ): boolean {
    const changed = this.db.transaction(() => {
      const res = this.db
        .prepare(
          "UPDATE traces SET status = ?, ended_at = COALESCE(ended_at, ?) WHERE trace_id = ? AND status = 'running'",
        )
        .run(status, endedAt, traceId);
      return res.changes > 0;
    });
    if (changed) {
      this.emitTraceUpdate(traceId);
    }
    return changed;
  }

  cancelTrace(
    traceId: string,
    now = Date.now(),
  ): { cancelled: boolean; cancelledSpans: number; trace: TraceRecord | null } {
    const cancelErrJson = JSON.stringify({
      code: "CANCELLED",
      message: "Trace cancelled by user",
    });

    const result = this.db.transaction(() => {
      const traceRes = this.db
        .prepare(
          "UPDATE traces SET status = 'cancelled', ended_at = COALESCE(ended_at, ?) WHERE trace_id = ? AND status = 'running'",
        )
        .run(now, traceId);

      const spansRes = this.db
        .prepare(
          `UPDATE spans
           SET status = 'halted_kill',
               guard_code = COALESCE(guard_code, 'CANCELLED'),
               error_json = COALESCE(error_json, ?),
               ended_at = COALESCE(ended_at, ?)
           WHERE trace_id = ? AND status IN ('running', 'waiting_approval')`,
        )
        .run(cancelErrJson, now, traceId);

      for (const [sid, res] of this.activeReservations) {
        if (res.traceId === traceId) {
          this.activeReservations.delete(sid);
        }
      }

      return {
        cancelled: traceRes.changes > 0 || spansRes.changes > 0,
        cancelledSpans: spansRes.changes,
      };
    });

    const updatedTrace = this.getTrace(traceId);
    if (result.cancelled && updatedTrace) {
      this.onTraceUpdated?.({
        traceId: updatedTrace.traceId,
        workspaceId: updatedTrace.workspaceId,
        status: updatedTrace.status,
        tokensUsed: updatedTrace.tokensUsed,
        usdUsed: updatedTrace.usdUsed,
        spanCount: updatedTrace.spanCount,
        endedAt: updatedTrace.endedAt,
      });
    }

    return {
      ...result,
      trace: updatedTrace,
    };
  }

  markPanicKilled(now = Date.now()): { killedTraces: number; killedSpans: number } {
    const panicErrJson = JSON.stringify({
      code: "PANIC_HALT_ACTIVE",
      message: "Terminated by emergency panic halt",
    });

    const result = this.db.transaction(() => {
      const runningRows = this.db
        .prepare<[], { trace_id: string }>("SELECT trace_id FROM traces WHERE status = 'running'")
        .all();
      const tRes = this.db
        .prepare(
          "UPDATE traces SET status = 'halted_kill', ended_at = COALESCE(ended_at, ?) WHERE status = 'running'",
        )
        .run(now);
      const sRes = this.db
        .prepare(
          `UPDATE spans
           SET status = 'halted_kill',
               guard_code = COALESCE(guard_code, 'PANIC_HALT_ACTIVE'),
               error_json = COALESCE(error_json, ?),
               ended_at = COALESCE(ended_at, ?)
           WHERE status IN ('running', 'waiting_approval')`,
        )
        .run(panicErrJson, now);
      this.activeReservations.clear();
      return {
        killedTraces: tRes.changes,
        killedSpans: sRes.changes,
        killedTraceIds: runningRows.map((r) => r.trace_id),
      };
    });

    for (const traceId of result.killedTraceIds) {
      this.emitTraceUpdate(traceId);
    }

    return {
      killedTraces: result.killedTraces,
      killedSpans: result.killedSpans,
    };
  }

  lookupActiveSpanForCallSig(spanId: string): ActiveSpanLookupResult | null {
    const row = this.db
      .prepare<
        [string],
        {
          trace_id: string;
          span_status: string;
          trace_status: string;
          depth: number;
          agent_id: string;
          span_untrusted_source: string | null;
          trace_untrusted_source: string | null;
          token_cap: number;
          tokens_used: number;
          usd_cap: number;
          usd_used: number;
          worktree_path: string | null;
        }
      >(
        `SELECT s.trace_id,
                s.status AS span_status,
                t.status AS trace_status,
                s.depth,
                s.agent_id,
                s.untrusted_source AS span_untrusted_source,
                (SELECT s2.untrusted_source FROM spans s2
                 WHERE s2.trace_id = s.trace_id AND s2.untrusted_source IS NOT NULL
                 ORDER BY s2.started_at ASC LIMIT 1) AS trace_untrusted_source,
                t.token_cap,
                t.tokens_used,
                t.usd_cap,
                t.usd_used,
                (SELECT w.worktree_path FROM worktrees w
                 WHERE w.span_id = s.span_id AND w.status = 'active'
                 ORDER BY w.created_at DESC LIMIT 1) AS worktree_path
         FROM spans s
         JOIN traces t ON t.trace_id = s.trace_id
         WHERE s.span_id = ?
         LIMIT 1`,
      )
      .get(spanId);

    if (!row) return null;
    const reserved = this.sumActiveReservationsForTrace(row.trace_id);
    const spanRes = this.activeReservations.get(spanId);
    const effectiveRemTokens = spanRes
      ? Math.min(
          spanRes.tokens,
          Math.max(0, row.token_cap - row.tokens_used - reserved.tokens) + spanRes.tokens,
        )
      : Math.max(0, row.token_cap - row.tokens_used - reserved.tokens);
    const effectiveRemUsd = spanRes
      ? Math.min(spanRes.usd, Math.max(0, row.usd_cap - row.usd_used - reserved.usd) + spanRes.usd)
      : Math.max(0, row.usd_cap - row.usd_used - reserved.usd);

    return {
      traceId: row.trace_id,
      spanStatus: row.span_status,
      traceStatus: row.trace_status,
      depth: row.depth,
      agentId: row.agent_id,
      spanUntrustedSource: row.span_untrusted_source,
      traceUntrustedSource: row.trace_untrusted_source,
      traceRemainingTokens: effectiveRemTokens,
      traceRemainingUsd: effectiveRemUsd,
      worktreePath: row.worktree_path ?? null,
    };
  }

  getTraceRemainingBudget(traceId: string): TraceRemainingBudget | null {
    const row = this.db
      .prepare<
        [string],
        {
          trace_id: string;
          status: TraceStatus;
          token_cap: number;
          usd_cap: number;
          tokens_used: number;
          usd_used: number;
          untrusted_source: string | null;
          active_child_spans: number;
          total_spans: number;
        }
      >(
        `SELECT t.trace_id,
                t.status,
                t.token_cap,
                t.usd_cap,
                t.tokens_used,
                t.usd_used,
                (SELECT s.untrusted_source FROM spans s
                 WHERE s.trace_id = t.trace_id AND s.untrusted_source IS NOT NULL
                 ORDER BY s.started_at ASC LIMIT 1) AS untrusted_source,
                (SELECT COUNT(*) FROM spans s
                 WHERE s.trace_id = t.trace_id AND s.depth > 0 AND s.status IN ('running', 'waiting_approval')) AS active_child_spans,
                (SELECT COUNT(*) FROM spans s WHERE s.trace_id = t.trace_id) AS total_spans
         FROM traces t
         WHERE t.trace_id = ?
         LIMIT 1`,
      )
      .get(traceId);

    if (!row) return null;
    const reserved = this.sumActiveReservationsForTrace(traceId);
    return {
      traceId: row.trace_id,
      status: row.status,
      tokenCap: row.token_cap,
      usdCap: row.usd_cap,
      tokensUsed: row.tokens_used,
      usdUsed: row.usd_used,
      remainingTokens: Math.max(0, row.token_cap - row.tokens_used - reserved.tokens),
      remainingUsd: Math.max(0, row.usd_cap - row.usd_used - reserved.usd),
      untrustedSource: row.untrusted_source,
      activeChildSpans: row.active_child_spans,
      totalSpans: row.total_spans,
    };
  }

  getTrace(traceId: string): TraceRecord | null {
    const row = this.db
      .prepare<[string], TraceRow>(
        `SELECT t.*,
                (SELECT s.untrusted_source FROM spans s
                 WHERE s.trace_id = t.trace_id AND s.untrusted_source IS NOT NULL
                 ORDER BY s.started_at ASC LIMIT 1) AS untrusted_source,
                (SELECT COUNT(*) FROM spans s WHERE s.trace_id = t.trace_id) AS span_count
         FROM traces t
         WHERE t.trace_id = ?
         LIMIT 1`,
      )
      .get(traceId);
    return row ? mapTraceRow(row) : null;
  }

  getTraceWithSpans(traceId: string): { trace: TraceRecord; spans: SpanRecord[] } | null {
    const trace = this.getTrace(traceId);
    if (!trace) return null;

    const spanRows = this.db
      .prepare<[string], SpanRow>(
        `SELECT s.*,
                (SELECT w.worktree_path FROM worktrees w WHERE w.span_id = s.span_id LIMIT 1) AS worktree_path
         FROM spans s
         WHERE s.trace_id = ?
         ORDER BY s.started_at ASC, s.span_id ASC`,
      )
      .all(traceId);

    return {
      trace,
      spans: spanRows.map(mapSpanRow),
    };
  }

  getSpan(spanId: string): SpanRecord | null {
    const row = this.db
      .prepare<[string], SpanRow>(
        `SELECT s.*,
                (SELECT w.worktree_path FROM worktrees w WHERE w.span_id = s.span_id LIMIT 1) AS worktree_path
         FROM spans s
         WHERE s.span_id = ?
         LIMIT 1`,
      )
      .get(spanId);
    return row ? mapSpanRow(row) : null;
  }

  /**
   * Keyset-paginated listing of root `traces` (zero `OFFSET`), ordered by `started_at DESC, trace_id DESC`.
   */
  listTraces(options: ListTracesOptions = {}): ListTracesResult {
    const limit = Math.min(200, Math.max(1, options.limit ?? 50));
    const conditions: string[] = [];
    const params: unknown[] = [];

    if (options.workspaceId !== undefined) {
      conditions.push("t.workspace_id = ?");
      params.push(options.workspaceId);
    }
    if (options.status !== undefined) {
      conditions.push("t.status = ?");
      params.push(options.status);
    }
    if (options.since !== undefined) {
      conditions.push("t.started_at >= ?");
      params.push(options.since);
    }
    if (options.until !== undefined) {
      conditions.push("t.started_at <= ?");
      params.push(options.until);
    }
    if (options.cursor !== undefined) {
      const decoded = decodeCursor(options.cursor);
      const [cursorStartedAt, cursorTraceId] = decoded.k;
      if (
        decoded.k.length !== 2 ||
        typeof cursorStartedAt !== "number" ||
        typeof cursorTraceId !== "string"
      ) {
        throw new InvalidCursorError("Expected [startedAt, traceId] keyset cursor");
      }
      conditions.push("(t.started_at, t.trace_id) < (?, ?)");
      params.push(cursorStartedAt, cursorTraceId);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    const sql = `SELECT t.*,
                        (SELECT s.untrusted_source FROM spans s
                         WHERE s.trace_id = t.trace_id AND s.untrusted_source IS NOT NULL
                         ORDER BY s.started_at ASC LIMIT 1) AS untrusted_source,
                        (SELECT COUNT(*) FROM spans s WHERE s.trace_id = t.trace_id) AS span_count
                 FROM traces t
                 ${whereClause}
                 ORDER BY t.started_at DESC, t.trace_id DESC
                 LIMIT ?`;
    params.push(limit + 1);

    const rows = this.db.prepare<unknown[], TraceRow>(sql).all(...params);
    const hasMore = rows.length > limit;
    const pageRows = hasMore ? rows.slice(0, limit) : rows;
    const items = pageRows.map(mapTraceRow);
    const last = items[items.length - 1];
    const nextCursor =
      hasMore && last !== undefined ? encodeCursor([last.startedAt, last.traceId]) : null;

    return { items, hasMore, nextCursor };
  }
}
