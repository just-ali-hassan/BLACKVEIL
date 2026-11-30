import {
  type ApprovalDecisionKind,
  type ApprovalFilterStatus,
  type ApprovalStatus,
  decodeCursor,
  encodeCursor,
  generateId,
  InvalidCursorError,
  type Reversibility,
} from "@blackveil/shared";
import type { DatabaseAdapter } from "../memory/database.js";
import { ActionLogRepository } from "../memory/repositories/action-log-repository.js";
import type { CanonicalPathResult, CanonicalUrlResult } from "../policy/canonicalizer.js";
import { PolicyGuardError } from "../policy/errors.js";
import type { Tier3GateDecision } from "../policy/pipeline.js";
import { assertApproveForTraceAllowed, evaluateTaintAndTraceGrantPolicy } from "../policy/taint.js";
import { computeApprovalActionHash } from "./action-hash.js";

export const DEFAULT_APPROVAL_TTL_MS = 300_000; // 5 minutes

export interface ApprovalScopeGrant {
  readonly tool_name: string;
  readonly reversibility: Reversibility;
  readonly workspace_id?: string | null;
  readonly action_hash?: string;
  readonly shell_command?: string | null;
  readonly canonical_paths?: readonly string[];
  readonly canonical_urls?: readonly string[];
}

export interface ApprovalRecord {
  readonly approvalId: string;
  readonly traceId: string;
  readonly spanId: string;
  readonly agentId: string;
  readonly riskTrigger: string;
  readonly reversibility: Reversibility;
  readonly untrustedSource: string | null;
  readonly actionHash: string;
  readonly allowApproveForTrace: boolean;
  readonly payloadPreview: Record<string, unknown>;
  readonly scopeGrant: ApprovalScopeGrant | null;
  readonly status: ApprovalStatus;
  readonly decisionNote: string | null;
  readonly expiresAt: number;
  readonly createdAt: number;
  readonly decidedAt: number | null;
}

interface ApprovalRow {
  approval_id: string;
  trace_id: string;
  span_id: string;
  agent_id: string;
  risk_trigger: string;
  reversibility: Reversibility;
  untrusted_source: string | null;
  payload_preview_json: string;
  scope_grant_json: string | null;
  status: ApprovalStatus;
  decision_note: string | null;
  expires_at: number;
  created_at: number;
  decided_at: number | null;
}

export interface CreateApprovalInput {
  readonly traceId: string;
  readonly spanId: string;
  readonly agentId: string;
  readonly workspaceId: string | null;
  readonly toolName: string;
  readonly args?: unknown;
  readonly riskTrigger: string;
  readonly reversibility: Reversibility;
  readonly untrustedSource: string | null;
  readonly reason: string;
  readonly canonicalPaths: readonly string[];
  readonly canonicalUrls: readonly string[];
  readonly shellCommand: string | null;
  readonly actionHash?: string;
  readonly ttlMs?: number;
  readonly now?: number;
}

export interface DecideApprovalInput {
  readonly decision: ApprovalDecisionKind;
  readonly note?: string;
  readonly actor?: string;
  readonly now?: number;
}

export interface ListApprovalsOptions {
  readonly status?: ApprovalFilterStatus;
  readonly traceId?: string;
  readonly cursor?: string;
  readonly limit?: number;
}

export interface ListApprovalsResult {
  readonly items: ApprovalRecord[];
  readonly hasMore: boolean;
  readonly nextCursor: string | null;
}

export interface ApprovalManagerOptions {
  readonly defaultTtlMs?: number;
  readonly actionLogRepo?: ActionLogRepository;
  readonly onApprovalCreated?: (approval: ApprovalRecord) => void | Promise<void>;
  readonly onApprovalResolved?: (approval: ApprovalRecord) => void | Promise<void>;
  readonly now?: () => number;
}

interface PendingWaiter {
  readonly approvalId: string;
  readonly actionHash: string;
  readonly timer: ReturnType<typeof setTimeout>;
  readonly resolve: (decision: Tier3GateDecision) => void;
  readonly reject: (err: Error) => void;
}

function parseJsonObject(raw: string | null): Record<string, unknown> | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

function mapApprovalRow(row: ApprovalRow): ApprovalRecord {
  const payloadPreview = parseJsonObject(row.payload_preview_json) ?? {};
  const rawActionHash = payloadPreview.action_hash;
  const actionHash =
    typeof rawActionHash === "string" && /^[0-9a-f]{64}$/.test(rawActionHash)
      ? rawActionHash
      : "0".repeat(64);
  const allowApproveForTrace =
    typeof payloadPreview.allow_approve_for_trace === "boolean"
      ? payloadPreview.allow_approve_for_trace
      : row.untrusted_source === null && row.reversibility !== "irreversible";

  const scopeGrantRaw = parseJsonObject(row.scope_grant_json);
  const scopeGrant: ApprovalScopeGrant | null =
    scopeGrantRaw && typeof scopeGrantRaw.tool_name === "string"
      ? {
          tool_name: scopeGrantRaw.tool_name,
          reversibility:
            scopeGrantRaw.reversibility === "irreversible" ? "irreversible" : "reversible_snapshot",
          ...(typeof scopeGrantRaw.workspace_id === "string" || scopeGrantRaw.workspace_id === null
            ? { workspace_id: scopeGrantRaw.workspace_id }
            : {}),
          ...(typeof scopeGrantRaw.action_hash === "string"
            ? { action_hash: scopeGrantRaw.action_hash }
            : {}),
          ...(typeof scopeGrantRaw.shell_command === "string" ||
          scopeGrantRaw.shell_command === null
            ? { shell_command: scopeGrantRaw.shell_command }
            : {}),
          ...(Array.isArray(scopeGrantRaw.canonical_paths)
            ? { canonical_paths: scopeGrantRaw.canonical_paths.map(String) }
            : {}),
          ...(Array.isArray(scopeGrantRaw.canonical_urls)
            ? { canonical_urls: scopeGrantRaw.canonical_urls.map(String) }
            : {}),
        }
      : null;

  return {
    approvalId: row.approval_id,
    traceId: row.trace_id,
    spanId: row.span_id,
    agentId: row.agent_id,
    riskTrigger: row.risk_trigger,
    reversibility: row.reversibility,
    untrustedSource: row.untrusted_source,
    actionHash,
    allowApproveForTrace,
    payloadPreview,
    scopeGrant,
    status: row.status,
    decisionNote: row.decision_note,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
    decidedAt: row.decided_at,
  };
}

/**
 * Tier-3 Approval Manager backed by `brain.db` `approvals` table.
 *
 * - Binds every approval request to a deterministic SHA-256 `action_hash`.
 * - Suspends Policy Pipeline Stage 6 callers until decided, expired (TTL), or revoked on panic.
 * - Rejects `approve_for_trace` with `422 POLICY_DENIED` on `UNTRUSTED` or irreversible actions.
 */
export class ApprovalManager {
  private readonly db: DatabaseAdapter;
  private readonly defaultTtlMs: number;
  private readonly actionLogRepo: ActionLogRepository;
  private readonly onApprovalCreated?: (approval: ApprovalRecord) => void | Promise<void>;
  private readonly onApprovalResolved?: (approval: ApprovalRecord) => void | Promise<void>;
  private readonly now: () => number;
  private readonly waiters = new Map<string, PendingWaiter>();
  private readonly unboundApprovals = new Map<string, ApprovalRecord>();
  private disposed = false;

  private hasPersistedTraceAndSpan(traceId: string, spanId: string): boolean {
    const traceOk =
      this.db
        .prepare<[string], { ok: number }>("SELECT 1 AS ok FROM traces WHERE trace_id = ? LIMIT 1")
        .get(traceId) !== undefined;
    if (!traceOk) return false;
    const spanOk =
      this.db
        .prepare<[string], { ok: number }>("SELECT 1 AS ok FROM spans WHERE span_id = ? LIMIT 1")
        .get(spanId) !== undefined;
    return spanOk;
  }

  constructor(db: DatabaseAdapter, options: ApprovalManagerOptions = {}) {
    this.db = db;
    this.defaultTtlMs = options.defaultTtlMs ?? DEFAULT_APPROVAL_TTL_MS;
    this.actionLogRepo = options.actionLogRepo ?? new ActionLogRepository(db);
    if (options.onApprovalCreated !== undefined) {
      this.onApprovalCreated = options.onApprovalCreated;
    }
    if (options.onApprovalResolved !== undefined) {
      this.onApprovalResolved = options.onApprovalResolved;
    }
    this.now = options.now ?? (() => Date.now());
  }

  /**
   * Creates a `pending` approval in `brain.db` and returns both the persisted record
   * and a `decisionPromise` that resolves/rejects when decided, expired, or revoked.
   */
  requestApproval(input: CreateApprovalInput): {
    approval: ApprovalRecord;
    decisionPromise: Promise<Tier3GateDecision>;
  } {
    if (this.disposed) {
      throw new PolicyGuardError("PANIC_HALT_ACTIVE", "ApprovalManager is disposed", { stage: 6 });
    }

    const createdAt = input.now ?? this.now();
    const ttlMs = input.ttlMs ?? this.defaultTtlMs;
    if (!Number.isInteger(ttlMs) || ttlMs <= 0) {
      throw new PolicyGuardError("VALIDATION_ERROR", `Invalid approval TTL: ${ttlMs}`, {
        stage: 6,
      });
    }

    const expiresAt = createdAt + ttlMs;
    const approvalId = generateId("apr");
    const actionHash =
      input.actionHash ??
      computeApprovalActionHash({
        toolName: input.toolName,
        args: input.args ?? {},
        canonicalPaths: input.canonicalPaths,
        workspaceId: input.workspaceId,
      });

    const taintEval = evaluateTaintAndTraceGrantPolicy({
      baseTier: 3,
      isMutation: true,
      reversibility: input.reversibility,
      riskTrigger: input.riskTrigger,
      context: {
        trace_id: input.traceId,
        span_id: input.spanId,
        parent_span_id: null,
        agent_id: input.agentId,
        call_chain: [input.agentId],
        depth: 0,
        max_depth: 3,
        max_revisits: 0,
        max_concurrent_children: 3,
        active_children_count: 0,
        remaining_tokens: 1,
        remaining_usd: 0,
        untrusted_source: input.untrustedSource,
        workspace_id: input.workspaceId,
        trust_preset: "balanced",
        trace_grants: [],
      },
    });

    const rawPreview: Record<string, unknown> = {
      tool_name: input.toolName,
      reason: input.reason,
      risk_trigger: input.riskTrigger,
      reversibility: input.reversibility,
      allow_approve_for_trace: taintEval.allowApproveForTrace,
      action_hash: actionHash,
      workspace_id: input.workspaceId,
      canonical_paths: [...input.canonicalPaths],
      canonical_urls: [...input.canonicalUrls],
      shell_command: input.shellCommand,
      untrusted_source: input.untrustedSource,
    };

    const redactedPreview = this.db.redactor.redactValue(rawPreview).value;
    const redactedAgent = this.db.redactor.redactText(input.agentId).text;
    const redactedUntrusted =
      input.untrustedSource !== null
        ? this.db.redactor.redactText(input.untrustedSource).text
        : null;

    const record: ApprovalRecord = {
      approvalId,
      traceId: input.traceId,
      spanId: input.spanId,
      agentId: redactedAgent,
      riskTrigger: input.riskTrigger,
      reversibility: input.reversibility,
      untrustedSource: redactedUntrusted,
      actionHash,
      allowApproveForTrace: taintEval.allowApproveForTrace,
      payloadPreview: redactedPreview,
      scopeGrant: null,
      status: "pending",
      decisionNote: null,
      expiresAt,
      createdAt,
      decidedAt: null,
    };

    const persistInDb = this.hasPersistedTraceAndSpan(input.traceId, input.spanId);

    this.db.transaction(() => {
      if (persistInDb) {
        this.db
          .prepare(
            `INSERT INTO approvals (
              approval_id, trace_id, span_id, agent_id, risk_trigger, reversibility,
              untrusted_source, payload_preview_json, scope_grant_json, status,
              decision_note, expires_at, created_at, decided_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, 'pending', NULL, ?, ?, NULL)`,
          )
          .run(
            approvalId,
            input.traceId,
            input.spanId,
            redactedAgent,
            input.riskTrigger,
            input.reversibility,
            redactedUntrusted,
            JSON.stringify(redactedPreview),
            expiresAt,
            createdAt,
          );
      } else {
        this.unboundApprovals.set(approvalId, record);
      }

      this.actionLogRepo.append({
        traceId: persistInDb ? input.traceId : null,
        spanId: persistInDb ? input.spanId : null,
        workspaceId: input.workspaceId,
        eventType: "APPROVAL_CREATED",
        actor: redactedAgent,
        riskTier: 3,
        status: "waiting_approval",
        summary: `Tier-3 approval ${approvalId} created for ${input.toolName} (${input.riskTrigger})`,
        meta: {
          approval_id: approvalId,
          trace_id: input.traceId,
          span_id: input.spanId,
          tool_name: input.toolName,
          risk_trigger: input.riskTrigger,
          action_hash: actionHash,
          expires_at: expiresAt,
        },
        createdAt,
      });
    });

    const decisionPromise = new Promise<Tier3GateDecision>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.expireApproval(approvalId);
      }, ttlMs);
      timer.unref();

      this.waiters.set(approvalId, {
        approvalId,
        actionHash,
        timer,
        resolve,
        reject,
      });
    });

    if (this.onApprovalCreated) {
      void Promise.resolve(this.onApprovalCreated(record)).catch(() => {});
    }

    return { approval: record, decisionPromise };
  }

  /**
   * Creates an approval request and awaits its resolution.
   */
  requestApprovalAndWait(input: CreateApprovalInput): Promise<Tier3GateDecision> {
    const { decisionPromise } = this.requestApproval(input);
    return decisionPromise;
  }

  /**
   * Resolves a `pending` approval with `approve_once`, `approve_for_trace`, or `deny`.
   */
  decide(approvalId: string, input: DecideApprovalInput): ApprovalRecord {
    const now = input.now ?? this.now();
    this.expireStale(now);

    const updated = this.db.transaction(() => {
      const unboundExisting = this.unboundApprovals.get(approvalId);
      const row = unboundExisting
        ? undefined
        : this.db
            .prepare<[string], ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ? LIMIT 1")
            .get(approvalId);

      if (!unboundExisting && !row) {
        throw new PolicyGuardError("NOT_FOUND", `Approval not found: ${approvalId}`, { stage: 6 });
      }

      const existingRecord = unboundExisting ?? mapApprovalRow(row as ApprovalRow);

      if (existingRecord.status !== "pending") {
        throw new PolicyGuardError(
          "ALREADY_DECIDED",
          `Approval '${approvalId}' already resolved with status '${existingRecord.status}'`,
          { stage: 6, details: { status: existingRecord.status } },
        );
      }

      if (input.decision === "approve_for_trace") {
        assertApproveForTraceAllowed({
          context: {
            trace_id: existingRecord.traceId,
            span_id: existingRecord.spanId,
            parent_span_id: null,
            agent_id: existingRecord.agentId,
            call_chain: [existingRecord.agentId],
            depth: 0,
            max_depth: 3,
            max_revisits: 0,
            max_concurrent_children: 3,
            active_children_count: 0,
            remaining_tokens: 1,
            remaining_usd: 0,
            untrusted_source: existingRecord.untrustedSource,
            workspace_id:
              typeof existingRecord.payloadPreview.workspace_id === "string"
                ? existingRecord.payloadPreview.workspace_id
                : null,
            trust_preset: "balanced",
            trace_grants: [],
          },
          reversibility: existingRecord.reversibility,
          riskTrigger: existingRecord.riskTrigger,
        });
      }

      const nextStatus: ApprovalStatus =
        input.decision === "approve_once"
          ? "approved_once"
          : input.decision === "approve_for_trace"
            ? "approved_for_trace"
            : "denied";

      const scopeGrant: ApprovalScopeGrant | null =
        input.decision === "approve_for_trace"
          ? {
              tool_name:
                typeof existingRecord.payloadPreview.tool_name === "string"
                  ? existingRecord.payloadPreview.tool_name
                  : "*",
              reversibility: existingRecord.reversibility,
              workspace_id:
                typeof existingRecord.payloadPreview.workspace_id === "string"
                  ? existingRecord.payloadPreview.workspace_id
                  : null,
              action_hash: existingRecord.actionHash,
              shell_command:
                typeof existingRecord.payloadPreview.shell_command === "string"
                  ? existingRecord.payloadPreview.shell_command
                  : null,
              ...(Array.isArray(existingRecord.payloadPreview.canonical_paths)
                ? {
                    canonical_paths: existingRecord.payloadPreview.canonical_paths.map(String),
                  }
                : {}),
              ...(Array.isArray(existingRecord.payloadPreview.canonical_urls)
                ? {
                    canonical_urls: existingRecord.payloadPreview.canonical_urls.map(String),
                  }
                : {}),
            }
          : null;

      const redactedNote =
        input.note !== undefined ? this.db.redactor.redactText(input.note).text : null;

      const auditEventType =
        nextStatus === "approved_once"
          ? "APPROVED_ONCE"
          : nextStatus === "approved_for_trace"
            ? "APPROVED_FOR_TRACE"
            : "DENIED";

      const workspaceId =
        typeof existingRecord.payloadPreview.workspace_id === "string"
          ? existingRecord.payloadPreview.workspace_id
          : null;

      if (unboundExisting) {
        const nextRecord: ApprovalRecord = {
          ...existingRecord,
          scopeGrant,
          status: nextStatus,
          decisionNote: redactedNote,
          decidedAt: now,
        };
        this.unboundApprovals.set(approvalId, nextRecord);

        this.actionLogRepo.append({
          traceId: null,
          spanId: null,
          workspaceId,
          eventType: auditEventType,
          actor: input.actor ?? "user:control_center",
          riskTier: 3,
          status: nextStatus,
          summary: `Approval ${approvalId} -> ${nextStatus}`,
          meta: {
            approval_id: approvalId,
            trace_id: existingRecord.traceId,
            span_id: existingRecord.spanId,
            action_hash: existingRecord.actionHash,
            decision_note: redactedNote,
          },
          createdAt: now,
        });

        return nextRecord;
      }

      const res = this.db
        .prepare(
          `UPDATE approvals
           SET status = ?, scope_grant_json = ?, decision_note = ?, decided_at = ?
           WHERE approval_id = ? AND status = 'pending'`,
        )
        .run(
          nextStatus,
          scopeGrant ? JSON.stringify(scopeGrant) : null,
          redactedNote,
          now,
          approvalId,
        );

      if (res.changes === 0) {
        throw new PolicyGuardError(
          "ALREADY_DECIDED",
          `Approval '${approvalId}' was already decided`,
          { stage: 6 },
        );
      }

      this.actionLogRepo.append({
        traceId: existingRecord.traceId,
        spanId: existingRecord.spanId,
        workspaceId,
        eventType: auditEventType,
        actor: input.actor ?? "user:control_center",
        riskTier: 3,
        status: nextStatus,
        summary: `Approval ${approvalId} -> ${nextStatus}`,
        meta: {
          approval_id: approvalId,
          action_hash: existingRecord.actionHash,
          decision_note: redactedNote,
        },
        createdAt: now,
      });

      const updatedRow = this.db
        .prepare<[string], ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ? LIMIT 1")
        .get(approvalId);

      if (!updatedRow) {
        throw new PolicyGuardError("NOT_FOUND", `Approval not found: ${approvalId}`, { stage: 6 });
      }
      return mapApprovalRow(updatedRow);
    });

    const waiter = this.waiters.get(approvalId);
    if (waiter) {
      clearTimeout(waiter.timer);
      this.waiters.delete(approvalId);
      if (updated.status === "approved_once") {
        waiter.resolve({ decision: "approved_once", approvedActionHash: updated.actionHash });
      } else if (updated.status === "approved_for_trace") {
        waiter.resolve({ decision: "approved_for_trace", approvedActionHash: updated.actionHash });
      } else {
        waiter.resolve({
          decision: "denied",
          ...(updated.decisionNote !== null ? { note: updated.decisionNote } : {}),
        });
      }
    }

    if (this.onApprovalResolved) {
      void Promise.resolve(this.onApprovalResolved(updated)).catch(() => {});
    }

    return updated;
  }

  /**
   * Immediately expires any `pending` approval whose `expires_at <= now` and resolves its waiter as `timeout`.
   */
  expireStale(now = this.now()): ApprovalRecord[] {
    if (this.db.isClosed) return [];

    const expiredRecords = this.db.transaction(() => {
      const records: ApprovalRecord[] = [];
      for (const [id, rec] of this.unboundApprovals.entries()) {
        if (rec.status === "pending" && rec.expiresAt <= now) {
          const expiredRec: ApprovalRecord = { ...rec, status: "expired", decidedAt: now };
          this.unboundApprovals.set(id, expiredRec);
          records.push(expiredRec);
          this.actionLogRepo.append({
            traceId: null,
            spanId: null,
            workspaceId: null,
            eventType: "EXPIRED",
            actor: "system:approval_ttl",
            riskTier: 3,
            status: "expired",
            summary: `Approval ${rec.approvalId} expired after TTL`,
            meta: {
              approval_id: rec.approvalId,
              trace_id: rec.traceId,
              span_id: rec.spanId,
              action_hash: rec.actionHash,
            },
            createdAt: now,
          });
        }
      }

      const rows = this.db
        .prepare<[number], ApprovalRow>(
          "SELECT * FROM approvals WHERE status = 'pending' AND expires_at <= ?",
        )
        .all(now);
      if (rows.length === 0) return records;

      this.db
        .prepare(
          "UPDATE approvals SET status = 'expired', decided_at = COALESCE(decided_at, ?) WHERE status = 'pending' AND expires_at <= ?",
        )
        .run(now, now);

      for (const row of rows) {
        const rec: ApprovalRecord = {
          ...mapApprovalRow(row),
          status: "expired",
          decidedAt: row.decided_at ?? now,
        };
        records.push(rec);

        const workspaceId =
          typeof rec.payloadPreview.workspace_id === "string"
            ? rec.payloadPreview.workspace_id
            : null;

        this.actionLogRepo.append({
          traceId: rec.traceId,
          spanId: rec.spanId,
          workspaceId,
          eventType: "EXPIRED",
          actor: "system:approval_ttl",
          riskTier: 3,
          status: "expired",
          summary: `Approval ${rec.approvalId} expired after TTL`,
          meta: { approval_id: rec.approvalId, action_hash: rec.actionHash },
          createdAt: now,
        });
      }
      return records;
    });

    for (const rec of expiredRecords) {
      const waiter = this.waiters.get(rec.approvalId);
      if (waiter) {
        clearTimeout(waiter.timer);
        this.waiters.delete(rec.approvalId);
        waiter.resolve({ decision: "timeout" });
      }
      if (this.onApprovalResolved) {
        void Promise.resolve(this.onApprovalResolved(rec)).catch(() => {});
      }
    }

    return expiredRecords;
  }

  private expireApproval(approvalId: string): void {
    const now = this.now();
    if (this.db.isClosed) return;

    const expiredRecord = this.db.transaction(() => {
      const unbound = this.unboundApprovals.get(approvalId);
      if (unbound) {
        if (unbound.status !== "pending") return null;
        const rec: ApprovalRecord = { ...unbound, status: "expired", decidedAt: now };
        this.unboundApprovals.set(approvalId, rec);
        this.actionLogRepo.append({
          traceId: null,
          spanId: null,
          workspaceId: null,
          eventType: "EXPIRED",
          actor: "system:approval_ttl",
          riskTier: 3,
          status: "expired",
          summary: `Approval ${approvalId} expired after TTL`,
          meta: {
            approval_id: approvalId,
            trace_id: rec.traceId,
            span_id: rec.spanId,
            action_hash: rec.actionHash,
          },
          createdAt: now,
        });
        return rec;
      }

      const row = this.db
        .prepare<[string], ApprovalRow>(
          "SELECT * FROM approvals WHERE approval_id = ? AND status = 'pending' LIMIT 1",
        )
        .get(approvalId);
      if (!row) return null;

      this.db
        .prepare(
          "UPDATE approvals SET status = 'expired', decided_at = COALESCE(decided_at, ?) WHERE approval_id = ? AND status = 'pending'",
        )
        .run(now, approvalId);

      const rec: ApprovalRecord = {
        ...mapApprovalRow(row),
        status: "expired",
        decidedAt: now,
      };
      const workspaceId =
        typeof rec.payloadPreview.workspace_id === "string"
          ? rec.payloadPreview.workspace_id
          : null;

      this.actionLogRepo.append({
        traceId: rec.traceId,
        spanId: rec.spanId,
        workspaceId,
        eventType: "EXPIRED",
        actor: "system:approval_ttl",
        riskTier: 3,
        status: "expired",
        summary: `Approval ${approvalId} expired after TTL`,
        meta: { approval_id: approvalId, action_hash: rec.actionHash },
        createdAt: now,
      });

      return rec;
    });

    const waiter = this.waiters.get(approvalId);
    if (waiter) {
      clearTimeout(waiter.timer);
      this.waiters.delete(approvalId);
      waiter.resolve({ decision: "timeout" });
    }

    if (expiredRecord && this.onApprovalResolved) {
      void Promise.resolve(this.onApprovalResolved(expiredRecord)).catch(() => {});
    }
  }

  /**
   * Immediately marks all `pending` approvals `revoked_kill` in `brain.db` and rejects
   * every in-flight awaiting promise with `PolicyGuardError("PANIC_HALT_ACTIVE")`.
   */
  revokeAllPending(reason = "PANIC_HALT_ACTIVE", now = this.now()): ApprovalRecord[] {
    const unboundRevoked: ApprovalRecord[] = [];
    for (const [id, rec] of this.unboundApprovals.entries()) {
      if (rec.status === "pending") {
        const updated: ApprovalRecord = { ...rec, status: "revoked_kill", decidedAt: now };
        this.unboundApprovals.set(id, updated);
        unboundRevoked.push(updated);
      }
    }

    const dbRevoked = this.db.isClosed
      ? ([] as ApprovalRecord[])
      : this.db.transaction(() => {
          const rows = this.db
            .prepare<[], ApprovalRow>("SELECT * FROM approvals WHERE status = 'pending'")
            .all();
          if (rows.length === 0) return [] as ApprovalRecord[];

          this.db
            .prepare(
              "UPDATE approvals SET status = 'revoked_kill', decided_at = COALESCE(decided_at, ?) WHERE status = 'pending'",
            )
            .run(now);

          return rows.map((row) => ({
            ...mapApprovalRow(row),
            status: "revoked_kill" as const,
            decidedAt: row.decided_at ?? now,
          }));
        });
    const revokedRecords = [...unboundRevoked, ...dbRevoked];

    for (const waiter of this.waiters.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(
        new PolicyGuardError(
          "PANIC_HALT_ACTIVE",
          `Tier-3 approval '${waiter.approvalId}' revoked (${reason})`,
          { stage: 6 },
        ),
      );
    }
    this.waiters.clear();

    for (const rec of revokedRecords) {
      if (this.onApprovalResolved) {
        void Promise.resolve(this.onApprovalResolved(rec)).catch(() => {});
      }
    }

    return revokedRecords;
  }

  /**
   * Returns true if `traceId` holds a persisted `approved_for_trace` grant covering `toolName`,
   * `workspaceId`, and canonical paths/URLs (strictly ignoring any tainted approval row).
   * Non-path/non-URL grants (shell, window, etc.) require exact `actionHash` match so differing
   * args, commands, or window targets cannot bypass Stage 6 human approval.
   */
  hasApprovedTraceGrant(params: {
    readonly traceId: string;
    readonly toolName: string;
    readonly canonicalPaths: readonly CanonicalPathResult[];
    readonly canonicalUrls: readonly CanonicalUrlResult[];
    readonly workspaceId?: string | null;
    readonly shellCommand?: string | null;
    readonly actionHash?: string;
  }): boolean {
    const rows = this.db
      .prepare<[string], ApprovalRow>(
        `SELECT * FROM approvals
         WHERE trace_id = ? AND status = 'approved_for_trace' AND untrusted_source IS NULL`,
      )
      .all(params.traceId);

    for (const row of rows) {
      const rec = mapApprovalRow(row);
      const grant = rec.scopeGrant;
      if (!grant || grant.reversibility === "irreversible") {
        continue;
      }
      if (grant.tool_name !== params.toolName && grant.tool_name !== "*") {
        continue;
      }
      if (grant.workspace_id !== undefined) {
        const incomingWorkspaceId = params.workspaceId ?? null;
        if (params.workspaceId === undefined && grant.workspace_id !== null) {
          continue;
        }
        if (incomingWorkspaceId !== grant.workspace_id) {
          continue;
        }
      }
      const grantShell = grant.shell_command ?? null;
      const incomingShell = params.shellCommand ?? null;
      if (grantShell !== null || incomingShell !== null) {
        if (grantShell !== incomingShell) {
          continue;
        }
      }

      const grantedPathList = grant.canonical_paths ?? [];
      const grantedUrlList = grant.canonical_urls ?? [];
      const hasPathScope = grantedPathList.length > 0;
      const hasUrlScope = grantedUrlList.length > 0;

      if (!hasPathScope && !hasUrlScope) {
        // Non-path/non-URL grants must match exact action_hash (binds args, windows, shell, workspace).
        if (
          params.canonicalPaths.length > 0 ||
          params.canonicalUrls.length > 0 ||
          !grant.action_hash ||
          !params.actionHash ||
          params.actionHash !== grant.action_hash
        ) {
          continue;
        }
        return true;
      }

      if (params.canonicalPaths.length > 0) {
        if (!hasPathScope) continue;
        const grantedPaths = new Set(
          grantedPathList.map((p) => p.replace(/\\/g, "/").toLowerCase()),
        );
        if (!params.canonicalPaths.every((p) => grantedPaths.has(p.posixLower))) {
          continue;
        }
      } else if (hasPathScope && !hasUrlScope) {
        // Path-scoped grant must not vacuously match a call with zero paths.
        continue;
      }

      if (params.canonicalUrls.length > 0) {
        if (!hasUrlScope) continue;
        const grantedUrls = new Set(grantedUrlList.map((u) => u.toLowerCase()));
        if (!params.canonicalUrls.every((u) => grantedUrls.has(u.href.toLowerCase()))) {
          continue;
        }
      } else if (hasUrlScope && !hasPathScope) {
        // URL-scoped grant must not vacuously match a call with zero URLs.
        continue;
      }

      return true;
    }

    return false;
  }

  getById(approvalId: string): ApprovalRecord | null {
    this.expireStale();
    const unbound = this.unboundApprovals.get(approvalId);
    if (unbound) return unbound;
    const row = this.db
      .prepare<[string], ApprovalRow>("SELECT * FROM approvals WHERE approval_id = ? LIMIT 1")
      .get(approvalId);
    return row ? mapApprovalRow(row) : null;
  }

  /**
   * Keyset-paginated listing over `approvals` (zero `OFFSET`).
   * - `status === 'pending'` orders by `(expires_at ASC, approval_id ASC)`.
   * - All other filters order by `(created_at DESC, approval_id DESC)`.
   */
  list(options: ListApprovalsOptions = {}): ListApprovalsResult {
    this.expireStale();
    const limit = Math.min(200, Math.max(1, options.limit ?? 50));
    const conditions: string[] = [];
    const params: unknown[] = [];

    if (options.traceId !== undefined) {
      conditions.push("trace_id = ?");
      params.push(options.traceId);
    }

    if (options.status !== undefined) {
      if (options.status === "approved") {
        conditions.push("status IN ('approved_once', 'approved_for_trace')");
      } else if (options.status === "revoked") {
        conditions.push("status = 'revoked_kill'");
      } else {
        conditions.push("status = ?");
        params.push(options.status);
      }
    }

    const pendingOrder = options.status === "pending";

    if (options.cursor !== undefined) {
      const decoded = decodeCursor(options.cursor);
      const [cursorTs, cursorApprovalId] = decoded.k;
      if (
        decoded.k.length !== 2 ||
        typeof cursorTs !== "number" ||
        typeof cursorApprovalId !== "string"
      ) {
        throw new InvalidCursorError("Expected [timestamp, approvalId] keyset cursor");
      }
      if (pendingOrder) {
        conditions.push("(expires_at, approval_id) > (?, ?)");
      } else {
        conditions.push("(created_at, approval_id) < (?, ?)");
      }
      params.push(cursorTs, cursorApprovalId);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    const orderClause = pendingOrder
      ? "ORDER BY expires_at ASC, approval_id ASC"
      : "ORDER BY created_at DESC, approval_id DESC";
    const sql = `SELECT * FROM approvals ${whereClause} ${orderClause} LIMIT ?`;
    params.push(limit + 1);

    const rows = this.db.prepare<unknown[], ApprovalRow>(sql).all(...params);
    const dbItems = rows.map(mapApprovalRow);

    const matchingUnbound: ApprovalRecord[] = [];
    for (const rec of this.unboundApprovals.values()) {
      if (options.traceId !== undefined && rec.traceId !== options.traceId) continue;
      if (options.status !== undefined) {
        if (options.status === "approved") {
          if (rec.status !== "approved_once" && rec.status !== "approved_for_trace") continue;
        } else if (options.status === "revoked") {
          if (rec.status !== "revoked_kill") continue;
        } else if (rec.status !== options.status) {
          continue;
        }
      }
      matchingUnbound.push(rec);
    }

    const merged = [...dbItems, ...matchingUnbound].sort((a, b) => {
      if (pendingOrder) {
        return a.expiresAt !== b.expiresAt
          ? a.expiresAt - b.expiresAt
          : a.approvalId.localeCompare(b.approvalId);
      }
      return b.createdAt !== a.createdAt
        ? b.createdAt - a.createdAt
        : b.approvalId.localeCompare(a.approvalId);
    });

    const hasMore = merged.length > limit;
    const items = hasMore ? merged.slice(0, limit) : merged;
    const last = items[items.length - 1];
    const nextCursor =
      hasMore && last !== undefined
        ? encodeCursor([pendingOrder ? last.expiresAt : last.createdAt, last.approvalId])
        : null;

    return { items, hasMore, nextCursor };
  }

  /**
   * Clears all pending TTL timers and rejects any still-open waiters on daemon shutdown.
   */
  dispose(): void {
    this.disposed = true;
    for (const waiter of this.waiters.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(
        new PolicyGuardError("PANIC_HALT_ACTIVE", "Daemon shutting down during approval wait", {
          stage: 6,
        }),
      );
    }
    this.waiters.clear();
  }
}
