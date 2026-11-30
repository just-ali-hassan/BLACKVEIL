import type { CallContext } from "@blackveil/shared";
import { PolicyGuardError } from "../policy/errors.js";

export const KERNEL_MAX_DELEGATION_DEPTH = 5;

export interface DelegationGuardInput {
  readonly parentContext: CallContext;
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
  readonly liveRemainingTokens?: number;
  readonly liveRemainingUsd?: number;
  readonly activeChildSpansCount?: number;
  readonly totalTraceSpansCount?: number;
}

export interface DelegationGuardResult {
  readonly nextDepth: number;
  readonly effectiveMaxDepth: number;
  readonly nextCallChain: readonly string[];
  readonly childBudgetTokens: number;
  readonly childBudgetUsd: number;
}

/**
 * Enforces canonical delegation guards before dispatching any child agent:
 * - Loop / cycle guard (`LOOP_BLOCKED`): rejects self-delegation and A -> B -> A cycles.
 * - Depth cap (`DEPTH_CAP`): enforces configured max depth clamped to kernel ceiling 5.
 * - Fan-out / trace span cap (`POLICY_DENIED`).
 * - Monotonic budget cap (`BUDGET_CAP`): caps child token/USD budgets to parent's remaining budget.
 */
export function validateDelegationGuards(input: DelegationGuardInput): DelegationGuardResult {
  const { parentContext, targetAgentId } = input;
  const callerAgentId =
    parentContext.call_chain[parentContext.call_chain.length - 1] ?? parentContext.agent_id;

  // 1. Self-delegation is unconditionally blocked.
  if (callerAgentId === targetAgentId || parentContext.agent_id === targetAgentId) {
    throw new PolicyGuardError(
      "LOOP_BLOCKED",
      `Self-delegation blocked: '${callerAgentId}' cannot delegate to itself`,
      {
        stage: 1,
        details: {
          caller_agent: callerAgentId,
          target_agent: targetAgentId,
          call_chain: parentContext.call_chain,
        },
      },
    );
  }

  // 2. Cycle guard (A -> B -> A exceeding max_revisits).
  const effectiveMaxRevisits = Math.min(
    parentContext.max_revisits,
    input.targetMaxRevisits ?? parentContext.max_revisits,
  );
  const priorAppearances = parentContext.call_chain.filter((a) => a === targetAgentId).length;
  if (priorAppearances > effectiveMaxRevisits) {
    throw new PolicyGuardError(
      "LOOP_BLOCKED",
      `Delegation cycle blocked for '${targetAgentId}' (${[...parentContext.call_chain, targetAgentId].join(" -> ")}; max_revisits=${effectiveMaxRevisits})`,
      {
        stage: 1,
        details: {
          target_agent: targetAgentId,
          call_chain: parentContext.call_chain,
          max_revisits: effectiveMaxRevisits,
        },
      },
    );
  }

  // 3. Depth cap.
  const effectiveMaxDepth = Math.min(
    parentContext.max_depth,
    input.configuredMaxDepth ?? KERNEL_MAX_DELEGATION_DEPTH,
    KERNEL_MAX_DELEGATION_DEPTH,
  );
  const nextDepth = parentContext.depth + 1;
  if (nextDepth > effectiveMaxDepth) {
    throw new PolicyGuardError(
      "DEPTH_CAP",
      `Delegation depth ${nextDepth} exceeds max_depth=${effectiveMaxDepth}`,
      {
        stage: 1,
        details: {
          depth: nextDepth,
          max_depth: effectiveMaxDepth,
        },
      },
    );
  }

  // 4. Fan-out & span count caps.
  const maxConcurrent = Math.min(
    parentContext.max_concurrent_children,
    input.configuredMaxConcurrentChildren ?? parentContext.max_concurrent_children,
  );
  const activeChildren = Math.max(
    parentContext.active_children_count,
    input.activeChildSpansCount ?? 0,
  );
  if (activeChildren >= maxConcurrent) {
    throw new PolicyGuardError(
      "POLICY_DENIED",
      `Concurrent child span limit reached (${activeChildren}/${maxConcurrent})`,
      {
        stage: 1,
        details: {
          active_children: activeChildren,
          max_concurrent_children: maxConcurrent,
        },
      },
    );
  }

  if (
    input.configuredMaxTraceSpans !== undefined &&
    input.totalTraceSpansCount !== undefined &&
    input.totalTraceSpansCount >= input.configuredMaxTraceSpans
  ) {
    throw new PolicyGuardError(
      "POLICY_DENIED",
      `Trace span ceiling reached (${input.totalTraceSpansCount}/${input.configuredMaxTraceSpans})`,
      {
        stage: 1,
        details: {
          total_spans: input.totalTraceSpansCount,
          max_trace_spans: input.configuredMaxTraceSpans,
        },
      },
    );
  }

  // 5. Monotonic budget cap.
  const parentRemainingTokens =
    input.liveRemainingTokens !== undefined
      ? Math.min(parentContext.remaining_tokens, Math.max(0, input.liveRemainingTokens))
      : parentContext.remaining_tokens;
  const parentRemainingUsd =
    input.liveRemainingUsd !== undefined
      ? Math.min(parentContext.remaining_usd, Math.max(0, input.liveRemainingUsd))
      : parentContext.remaining_usd;

  if (
    parentRemainingTokens <= 0 ||
    parentRemainingUsd < 0 ||
    (input.targetRequiresCloud && parentRemainingUsd <= 0)
  ) {
    throw new PolicyGuardError(
      "BUDGET_CAP",
      `Trace budget exhausted (remaining_tokens=${parentRemainingTokens}, remaining_usd=${parentRemainingUsd})`,
      {
        stage: 1,
        details: {
          remaining_tokens: parentRemainingTokens,
          remaining_usd: parentRemainingUsd,
        },
      },
    );
  }

  const childBudgetTokens = Math.min(
    parentRemainingTokens,
    input.requestedMaxTokens ?? parentRemainingTokens,
    input.targetBudgetMaxTokens ?? parentRemainingTokens,
  );
  const childBudgetUsd = Math.min(
    parentRemainingUsd,
    input.requestedMaxUsd ?? parentRemainingUsd,
    input.targetBudgetMaxUsd ?? parentRemainingUsd,
  );

  if (
    childBudgetTokens <= 0 ||
    childBudgetUsd < 0 ||
    (input.targetRequiresCloud && childBudgetUsd <= 0)
  ) {
    throw new PolicyGuardError(
      "BUDGET_CAP",
      `Delegated child budget exhausted (tokens=${childBudgetTokens}, usd=${childBudgetUsd})`,
      {
        stage: 1,
        details: {
          remaining_tokens: childBudgetTokens,
          remaining_usd: childBudgetUsd,
        },
      },
    );
  }

  return {
    nextDepth,
    effectiveMaxDepth,
    nextCallChain: [...parentContext.call_chain, targetAgentId],
    childBudgetTokens,
    childBudgetUsd,
  };
}

interface ActiveSpanHandle {
  readonly spanId: string;
  readonly traceId: string;
  readonly controller: AbortController;
  readonly nonces: Map<string, number>; // nonce -> expMs
}

/**
 * Tracks active delegation `AbortController`s, per-nonce session bindings, and revoked
 * `BLACKVEIL_CALL_SIG` nonces so timeouts, trace cancellation, and daemon panic halts
 * terminate child adapters with 0 orphans and block replay.
 */
export class DelegationControllerRegistry {
  private readonly spans = new Map<string, ActiveSpanHandle>();
  private readonly revokedNonces = new Map<string, number>(); // nonce -> expiresAtMs
  private readonly nonceSessions = new Map<string, { sessionId: string; expMs: number }>();

  register(params: {
    spanId: string;
    traceId: string;
    controller: AbortController;
    nonce?: string;
    nonceExpMs?: number;
  }): void {
    const nonces = new Map<string, number>();
    if (params.nonce) {
      nonces.set(params.nonce, params.nonceExpMs ?? Date.now() + 30 * 60 * 1000);
    }
    this.spans.set(params.spanId, {
      spanId: params.spanId,
      traceId: params.traceId,
      controller: params.controller,
      nonces,
    });
  }

  attachNonce(spanId: string, nonce: string, expMs = Date.now() + 30 * 60 * 1000): void {
    const handle = this.spans.get(spanId);
    if (handle) {
      handle.nonces.set(nonce, expMs);
    }
  }

  /**
   * Returns true if `nonce` has not been revoked and has not yet been bound to any session.
   */
  canBindNonceToNewSession(nonce: string, now = Date.now()): boolean {
    if (this.isNonceRevoked(nonce, now)) return false;
    const bound = this.nonceSessions.get(nonce);
    if (!bound) return true;
    if (bound.expMs <= now) {
      this.nonceSessions.delete(nonce);
      return true;
    }
    return false;
  }

  /**
   * Binds `nonce` to `sessionId` on session creation or verifies subsequent calls originate
   * strictly from that bound session. Returns false on any cross-session/replay mismatch.
   */
  verifyOrBindNonceSession(
    nonce: string,
    sessionId: string,
    expMs = Date.now() + 30 * 60 * 1000,
    now = Date.now(),
  ): boolean {
    if (this.isNonceRevoked(nonce, now)) return false;
    this.pruneExpiredNonces(now);

    const existing = this.nonceSessions.get(nonce);
    if (!existing) {
      this.nonceSessions.set(nonce, { sessionId, expMs });
      return true;
    }
    if (existing.expMs <= now) {
      this.nonceSessions.set(nonce, { sessionId, expMs });
      return true;
    }
    return existing.sessionId === sessionId;
  }

  bindNonceToSession(
    nonce: string,
    sessionId: string,
    expMs = Date.now() + 30 * 60 * 1000,
    now = Date.now(),
  ): boolean {
    if (!this.canBindNonceToNewSession(nonce, now)) {
      return false;
    }
    this.pruneExpiredNonces(now);
    this.nonceSessions.set(nonce, { sessionId, expMs });
    return true;
  }

  unregister(spanId: string, nonceExpMs?: number): void {
    const handle = this.spans.get(spanId);
    if (handle) {
      for (const [nonce, storedExp] of handle.nonces) {
        this.revokeNonce(nonce, nonceExpMs ?? storedExp);
      }
      this.spans.delete(spanId);
    }
  }

  revokeNonce(nonce: string, expMs = Date.now() + 30 * 60 * 1000): void {
    this.pruneExpiredNonces();
    this.revokedNonces.set(nonce, expMs);
  }

  isNonceRevoked(nonce: string, now = Date.now()): boolean {
    const exp = this.revokedNonces.get(nonce);
    if (exp === undefined) return false;
    if (exp <= now) {
      this.revokedNonces.delete(nonce);
      return false;
    }
    return true;
  }

  abortSpan(spanId: string, reason: Error): boolean {
    const handle = this.spans.get(spanId);
    if (!handle) return false;
    for (const [nonce, expMs] of handle.nonces) {
      this.revokeNonce(nonce, expMs);
    }
    if (!handle.controller.signal.aborted) {
      handle.controller.abort(reason);
    }
    return true;
  }

  abortTrace(traceId: string, reason: Error): number {
    let aborted = 0;
    for (const handle of this.spans.values()) {
      if (handle.traceId === traceId) {
        for (const [nonce, expMs] of handle.nonces) {
          this.revokeNonce(nonce, expMs);
        }
        if (!handle.controller.signal.aborted) {
          handle.controller.abort(reason);
        }
        aborted += 1;
      }
    }
    return aborted;
  }

  abortAll(reason: Error): number {
    let aborted = 0;
    for (const handle of this.spans.values()) {
      for (const [nonce, expMs] of handle.nonces) {
        this.revokeNonce(nonce, expMs);
      }
      if (!handle.controller.signal.aborted) {
        handle.controller.abort(reason);
      }
      aborted += 1;
    }
    return aborted;
  }

  get activeCount(): number {
    return this.spans.size;
  }

  private pruneExpiredNonces(now = Date.now()): void {
    if (this.revokedNonces.size >= 64) {
      for (const [nonce, exp] of this.revokedNonces) {
        if (exp <= now) {
          this.revokedNonces.delete(nonce);
        }
      }
    }
    if (this.nonceSessions.size >= 64) {
      for (const [nonce, binding] of this.nonceSessions) {
        if (binding.expMs <= now) {
          this.nonceSessions.delete(nonce);
        }
      }
    }
  }
}
