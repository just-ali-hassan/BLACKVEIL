import { z } from "zod";
import { AgentSecretStatusSchema } from "./agents.js";
import { PaginationQuerySchema } from "./api.js";
import { FeatureFlagsSchema, TrustPresetSchema } from "./config.js";
import { SpanIdSchema, TraceIdSchema, WorkspaceIdSchema } from "./ids.js";

/**
 * Canonical guard error codes enforced by the 10-stage Policy Kernel
 * (`docs/API.md` §1.4 & `docs/AUTHENTICATION_AND_SECURITY.md`).
 */
export const CANONICAL_GUARD_ERROR_CODES = [
  "BLACKLIST_DENIED",
  "LOCAL_ONLY_BLOCKED",
  "FEATURE_DISABLED",
  "POLICY_DENIED",
  "LOCK_CONFLICT",
  "LOOP_BLOCKED",
  "DEPTH_CAP",
  "BUDGET_CAP",
  "IDLE_TIMEOUT",
  "UIPI_ELEVATED_WINDOW",
] as const;

export const GuardErrorCodeSchema = z.enum(CANONICAL_GUARD_ERROR_CODES);

export type GuardErrorCode = z.infer<typeof GuardErrorCodeSchema>;

/**
 * Risk classification tiers (`docs/AUTHENTICATION_AND_SECURITY.md` §3.1).
 */
export const RiskTierSchema = z.union([z.literal(1), z.literal(2), z.literal(3)]);

export type RiskTier = z.infer<typeof RiskTierSchema>;

export const ReversibilitySchema = z.enum(["reversible_snapshot", "irreversible"]);

export type Reversibility = z.infer<typeof ReversibilitySchema>;

/**
 * Scoped Tier-3 grant approved for the remainder of an active `trace_id`
 * (never valid for `UNTRUSTED`-tainted spans or irreversible actions).
 */
export const TraceGrantSchema = z
  .object({
    tool_name: z.string().min(1),
    path_pattern: z.string().min(1).optional(),
    domain_pattern: z.string().min(1).optional(),
    reversibility: ReversibilitySchema.default("reversible_snapshot"),
  })
  .strict();

export type TraceGrant = z.infer<typeof TraceGrantSchema>;

/**
 * Execution & delegation governance context propagated through every tool call
 * (`docs/ARCHITECTURE.md` §6, `docs/AUTHENTICATION_AND_SECURITY.md` §4.2).
 */
export const CallContextSchema = z
  .object({
    trace_id: TraceIdSchema,
    span_id: SpanIdSchema,
    parent_span_id: SpanIdSchema.nullable().default(null),
    agent_id: z.string().min(1),
    call_chain: z.array(z.string().min(1)).min(1),
    depth: z.number().int().nonnegative(),
    max_depth: z.number().int().min(1).max(5).default(3),
    max_revisits: z.union([z.literal(0), z.literal(1)]).default(0),
    max_concurrent_children: z.number().int().positive().max(16).default(3),
    active_children_count: z.number().int().nonnegative().default(0),
    remaining_tokens: z.number().int().nonnegative(),
    remaining_usd: z.number().nonnegative(),
    untrusted_source: z.string().min(1).nullable().default(null),
    workspace_id: WorkspaceIdSchema.nullable().default(null),
    trust_preset: TrustPresetSchema.default("balanced"),
    scope_paths: z.array(z.string().min(1)).optional(),
    worktree_span_id: SpanIdSchema.optional(),
    effective_workspace_root: z.string().min(1).optional(),
    trace_grants: z.array(TraceGrantSchema).default([]),
  })
  .strict();

export type CallContext = z.infer<typeof CallContextSchema>;

export const FileLockModeSchema = z.enum(["read", "write"]);

export type FileLockMode = z.infer<typeof FileLockModeSchema>;

/**
 * Wire DTO for `GET /api/v1/locks` (`docs/API.md` §1.1, §2.4).
 * Uses ISO-8601 UTC timestamps and integer `*_ms` durations.
 */
export const FileLockDtoSchema = z
  .object({
    canonical_path: z.string().min(1),
    span_id: SpanIdSchema,
    workspace_id: WorkspaceIdSchema,
    agent_id: z.string().min(1),
    mode: FileLockModeSchema,
    acquired_at: z.string().datetime(),
    expires_at: z.string().datetime(),
    expires_in_ms: z.number().int().nonnegative(),
  })
  .strict();

export type FileLockDto = z.infer<typeof FileLockDtoSchema>;

export const LocksQuerySchema = z
  .object({
    workspace_id: WorkspaceIdSchema.optional(),
  })
  .strict();

export type LocksQuery = z.infer<typeof LocksQuerySchema>;

export const LocksListDataSchema = z
  .object({
    locks: z.array(FileLockDtoSchema),
    count: z.number().int().nonnegative(),
  })
  .strict();

export type LocksListData = z.infer<typeof LocksListDataSchema>;

export const AuditDecisionSchema = z.enum(["ALLOW", "DENY", "APPROVE", "PANIC", "INFO"]);
export type AuditDecision = z.infer<typeof AuditDecisionSchema>;

export const AuditLogsQuerySchema = PaginationQuerySchema.extend({
  workspace_id: WorkspaceIdSchema.optional(),
  trace_id: TraceIdSchema.optional(),
  span_id: SpanIdSchema.optional(),
  event_type: z.string().min(1).max(120).optional(),
  actor: z.string().min(1).max(120).optional(),
  agent: z.string().min(1).max(120).optional(),
  risk_tier: z.coerce.number().int().min(1).max(3).optional(),
  tier: z.coerce.number().int().min(1).max(3).optional(),
  status: z.string().min(1).max(64).optional(),
  q: z.string().min(1).max(200).optional(),
}).strict();

export type AuditLogsQuery = z.infer<typeof AuditLogsQuerySchema>;

export const AuditLogDtoSchema = z
  .object({
    log_id: z.number().int().positive(),
    trace_id: TraceIdSchema.nullable(),
    span_id: SpanIdSchema.nullable(),
    workspace_id: WorkspaceIdSchema.nullable(),
    event_type: z.string().min(1),
    tool_name: z.string().nullable(),
    actor: z.string().min(1),
    risk_tier: RiskTierSchema.nullable(),
    status: z.string().min(1),
    decision: AuditDecisionSchema,
    summary: z.string(),
    meta: z.record(z.string(), z.unknown()).nullable(),
    created_at: z.string().datetime(),
  })
  .strict();

export type AuditLogDto = z.infer<typeof AuditLogDtoSchema>;

export const AuditLogsListDataSchema = z
  .object({
    logs: z.array(AuditLogDtoSchema),
    count: z.number().int().nonnegative(),
  })
  .strict();

export type AuditLogsListData = z.infer<typeof AuditLogsListDataSchema>;

export const PolicyInfoDtoSchema = z
  .object({
    version: z.literal(1),
    default_trust_preset: TrustPresetSchema,
    approval_ttl_ms: z.number().int().positive(),
    local_only: z.boolean(),
    local_only_locked: z.boolean(),
    features: FeatureFlagsSchema,
    kernel_immutable_summary: z
      .object({
        sensitive_paths_count: z.number().int().nonnegative(),
        sensitive_windows_count: z.number().int().nonnegative(),
        sensitive_domains_count: z.number().int().nonnegative(),
      })
      .strict(),
    custom_blacklists: z
      .object({
        paths: z.array(z.string()),
        windows: z.array(z.string()),
        domains: z.array(z.string()),
      })
      .strict(),
  })
  .strict();

export type PolicyInfoDto = z.infer<typeof PolicyInfoDtoSchema>;

export const LocalOnlyPatchBodySchema = z
  .object({
    local_only: z.boolean(),
  })
  .strict();

export type LocalOnlyPatchBody = z.infer<typeof LocalOnlyPatchBodySchema>;

export const LocalOnlyPatchDataSchema = z
  .object({
    local_only: z.boolean(),
    local_only_locked: z.boolean(),
  })
  .strict();

export type LocalOnlyPatchData = z.infer<typeof LocalOnlyPatchDataSchema>;

export const ReferencedSecretKeyDtoSchema = z
  .object({
    key_name: z.string().min(1),
    agent_id: z.string().min(1),
    secret_status: AgentSecretStatusSchema,
  })
  .strict();

export type ReferencedSecretKeyDto = z.infer<typeof ReferencedSecretKeyDtoSchema>;

export const SecretsListDataSchema = z
  .object({
    keys: z.array(z.string().min(1)),
    referenced_keys: z.array(ReferencedSecretKeyDtoSchema),
    count: z.number().int().nonnegative(),
    source: z.enum(["credential_manager", "unavailable"]),
    driver_status: z.string().min(1),
  })
  .strict();

export type SecretsListData = z.infer<typeof SecretsListDataSchema>;
