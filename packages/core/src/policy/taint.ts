import type { CallContext, Reversibility, RiskTier } from "@blackveil/shared";
import { wrapUntrustedData } from "../redaction/untrusted.js";
import { PolicyGuardError } from "./errors.js";

const IRREVERSIBLE_ONLY_TRIGGERS = new Set([
  "CURSOR_HANDOFF",
  "CLOUD_VLM_UPLOAD",
  "LIVE_BROWSER_ATTACH",
  "IRREVERSIBLE_DELETE",
]);

export interface TaintEscalationResult {
  readonly effectiveTier: RiskTier;
  readonly escalatedByTaint: boolean;
  readonly allowApproveForTrace: boolean;
  readonly untrustedSource: string | null;
}

/**
 * Returns true if the `CallContext` carries `UNTRUSTED` provenance taint.
 */
export function isContextTainted(ctx: CallContext): boolean {
  return ctx.untrusted_source !== null && ctx.untrusted_source.trim().length > 0;
}

/**
 * Propagates `untrusted_source` provenance from a parent span to a child `CallContext`
 * (`docs/AUTHENTICATION_AND_SECURITY.md` §4.2).
 * Once tainted, downstream spans cannot shed their untrusted provenance.
 */
export function propagateChildCallContext(
  parent: CallContext,
  child: {
    span_id: string;
    agent_id: string;
    remaining_tokens?: number;
    remaining_usd?: number;
    untrusted_source?: string | null;
    scope_paths?: string[];
  },
): CallContext {
  const parentSource = parent.untrusted_source?.trim() || null;
  const childSource = child.untrusted_source?.trim() || null;
  const inheritedSource = parentSource ?? childSource;

  return {
    ...parent,
    span_id: child.span_id,
    parent_span_id: parent.span_id,
    agent_id: child.agent_id,
    call_chain: [...parent.call_chain, child.agent_id],
    depth: parent.depth + 1,
    remaining_tokens: child.remaining_tokens ?? parent.remaining_tokens,
    remaining_usd: child.remaining_usd ?? parent.remaining_usd,
    untrusted_source: inheritedSource,
    ...(child.scope_paths !== undefined ? { scope_paths: child.scope_paths } : {}),
    // Tainted contexts never inherit trace_grants for escalated mutations.
    trace_grants: inheritedSource !== null ? [] : parent.trace_grants,
  };
}

/**
 * Applies taint escalation & `approve_for_trace` eligibility rules
 * (`docs/AUTHENTICATION_AND_SECURITY.md` §4.2, `docs/MCP_CONNECTION.md` §2.2):
 * - If tainted and `isMutation` is true (including Tier-2 mutations and `blackveil_memory_write`),
 *   escalate Tier 1/2 -> Tier 3 and forbid `approve_for_trace`.
 * - Irreversible actions, `CURSOR_HANDOFF`, `CLOUD_VLM_UPLOAD`, and `LIVE_BROWSER_ATTACH`
 *   also forbid `approve_for_trace`.
 */
export function evaluateTaintAndTraceGrantPolicy(params: {
  baseTier: RiskTier;
  isMutation: boolean;
  reversibility: Reversibility;
  riskTrigger?: string;
  context: CallContext;
}): TaintEscalationResult {
  const tainted = isContextTainted(params.context);
  const escalatedByTaint = tainted && params.isMutation && params.baseTier < 3;
  const effectiveTier: RiskTier = escalatedByTaint ? 3 : params.baseTier;

  const triggerForbidden =
    params.riskTrigger !== undefined && IRREVERSIBLE_ONLY_TRIGGERS.has(params.riskTrigger);

  const allowApproveForTrace =
    !tainted && params.reversibility !== "irreversible" && !triggerForbidden;

  return {
    effectiveTier,
    escalatedByTaint,
    allowApproveForTrace,
    untrustedSource: params.context.untrusted_source,
  };
}

/**
 * Enforces `422 POLICY_DENIED` when `approve_for_trace` is attempted on an untrusted,
 * irreversible, or restricted Tier-3 trigger (`docs/API.md` §2.5, §4.2).
 */
export function assertApproveForTraceAllowed(params: {
  context: CallContext;
  reversibility: Reversibility;
  riskTrigger?: string;
}): void {
  if (isContextTainted(params.context)) {
    throw new PolicyGuardError(
      "POLICY_DENIED",
      `approve_for_trace is forbidden on UNTRUSTED-tainted span (source=${params.context.untrusted_source}); only Approve Once or Deny is permitted`,
      { stage: 6, details: { untrusted_source: params.context.untrusted_source } },
    );
  }
  if (params.reversibility === "irreversible") {
    throw new PolicyGuardError(
      "POLICY_DENIED",
      "approve_for_trace is forbidden for irreversible actions; only Approve Once or Deny is permitted",
      { stage: 6, details: { reversibility: params.reversibility } },
    );
  }
  if (params.riskTrigger !== undefined && IRREVERSIBLE_ONLY_TRIGGERS.has(params.riskTrigger)) {
    throw new PolicyGuardError(
      "POLICY_DENIED",
      `approve_for_trace is forbidden for trigger '${params.riskTrigger}'; only Approve Once or Deny is permitted`,
      { stage: 6, details: { risk_trigger: params.riskTrigger } },
    );
  }
}

/**
 * Wraps untrusted ingress text in a nonce-hardened `<blackveil_untrusted_data>` tag
 * and returns the normalized provenance marker.
 */
export function tagUntrustedIngress(params: {
  content: string;
  source: string;
  spanId: string;
  nonce?: string;
}): { wrapped: string; nonce: string; untrustedSource: string } {
  const { wrapped, nonce } = wrapUntrustedData({
    content: params.content,
    source: params.source,
    spanId: params.spanId,
    ...(params.nonce !== undefined ? { nonce: params.nonce } : {}),
  });
  return {
    wrapped,
    nonce,
    untrustedSource: params.source,
  };
}
