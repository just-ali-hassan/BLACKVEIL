import { z } from "zod";
import { TrustPresetSchema } from "./config.js";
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
