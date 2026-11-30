import { z } from "zod";
import { PaginationQuerySchema } from "./api.js";
import { AgentIdSchema } from "./config.js";
import { SpanIdSchema, TraceIdSchema, WorkspaceIdSchema, WorktreeIdSchema } from "./ids.js";

export const TraceStatusSchema = z.enum([
  "running",
  "completed",
  "failed",
  "cancelled",
  "halted_kill",
  "aborted_crash",
]);
export type TraceStatus = z.infer<typeof TraceStatusSchema>;

export const SpanStatusSchema = z.enum([
  "running",
  "waiting_approval",
  "completed",
  "denied",
  "blocked",
  "failed",
  "timeout",
  "halted_kill",
  "aborted_crash",
]);
export type SpanStatus = z.infer<typeof SpanStatusSchema>;

export const WorktreeStatusSchema = z.enum(["active", "merged", "pruned", "retained_dirty"]);
export type WorktreeStatus = z.infer<typeof WorktreeStatusSchema>;

/**
 * Signed `BLACKVEIL_CALL_SIG` payload embedded as `v1.<payload_b64url>.<hmac_b64url>`.
 */
export const SignedCallContextPayloadSchema = z
  .object({
    v: z.literal(1),
    trace_id: TraceIdSchema,
    parent_span_id: SpanIdSchema,
    depth: z.number().int().min(0).max(5),
    parent_agent: z.string().min(1),
    client_id: z.string().min(1),
    call_chain: z.array(z.string().min(1)).min(1),
    remaining_tokens: z.number().int().nonnegative(),
    remaining_usd: z.number().nonnegative(),
    untrusted_source: z.string().min(1).nullable(),
    workspace_id: WorkspaceIdSchema.nullable(),
    scope_paths: z.array(z.string().min(1)).optional(),
    worktree_path: z.string().min(1).optional(),
    exp_ms: z.number().int().positive(),
    nonce: z.string().min(8),
  })
  .strict();

export type SignedCallContextPayload = z.infer<typeof SignedCallContextPayloadSchema>;

const OptionalEpochMsSchema = z
  .union([
    z.coerce.number().int().nonnegative(),
    z
      .string()
      .datetime()
      .transform((iso) => Date.parse(iso)),
  ])
  .optional();

export const TracesQuerySchema = PaginationQuerySchema.extend({
  workspace_id: WorkspaceIdSchema.optional(),
  status: TraceStatusSchema.optional(),
  since: OptionalEpochMsSchema,
  until: OptionalEpochMsSchema,
}).strict();

export type TracesQuery = z.infer<typeof TracesQuerySchema>;

export const TraceSummaryDtoSchema = z
  .object({
    trace_id: TraceIdSchema,
    short_id: z.string().length(12),
    workspace_id: WorkspaceIdSchema,
    root_agent: z.string().min(1),
    status: TraceStatusSchema,
    token_cap: z.number().int().positive(),
    usd_cap: z.number().nonnegative(),
    tokens_used: z.number().int().nonnegative(),
    usd_used: z.number().nonnegative(),
    untrusted_source: z.string().nullable(),
    span_count: z.number().int().nonnegative(),
    started_at: z.string().datetime(),
    ended_at: z.string().datetime().nullable(),
  })
  .strict();

export type TraceSummaryDto = z.infer<typeof TraceSummaryDtoSchema>;

export const SpanSummaryDtoSchema = z
  .object({
    span_id: SpanIdSchema,
    short_id: z.string().length(12),
    trace_id: TraceIdSchema,
    parent_span_id: SpanIdSchema.nullable(),
    depth: z.number().int().min(0).max(5),
    agent_id: z.string().min(1),
    tool_name: z.string().min(1),
    risk_tier: z.union([z.literal(1), z.literal(2), z.literal(3)]),
    status: SpanStatusSchema,
    guard_code: z.string().nullable(),
    untrusted_source: z.string().nullable(),
    worktree_path: z.string().nullable(),
    lock_wait_ms: z.number().int().nonnegative(),
    duration_ms: z.number().int().nonnegative(),
    tokens_in: z.number().int().nonnegative(),
    tokens_out: z.number().int().nonnegative(),
    usd_cost: z.number().nonnegative(),
    started_at: z.string().datetime(),
    ended_at: z.string().datetime().nullable(),
  })
  .strict();

export type SpanSummaryDto = z.infer<typeof SpanSummaryDtoSchema>;

export const SpanDetailDtoSchema = SpanSummaryDtoSchema.extend({
  input_json: z.string().nullable(),
  output_json: z.string().nullable(),
  error_json: z.string().nullable(),
}).strict();

export type SpanDetailDto = z.infer<typeof SpanDetailDtoSchema>;

export const TracesListDataSchema = z
  .object({
    traces: z.array(TraceSummaryDtoSchema),
    count: z.number().int().nonnegative(),
  })
  .strict();

export type TracesListData = z.infer<typeof TracesListDataSchema>;

export const TraceDetailDataSchema = z
  .object({
    trace: TraceSummaryDtoSchema,
    spans: z.array(SpanSummaryDtoSchema),
  })
  .strict();

export type TraceDetailData = z.infer<typeof TraceDetailDataSchema>;

export const TraceCancelDataSchema = z
  .object({
    trace: TraceSummaryDtoSchema,
    cancelled_spans: z.number().int().nonnegative(),
    aborted_controllers: z.number().int().nonnegative(),
  })
  .strict();

export type TraceCancelData = z.infer<typeof TraceCancelDataSchema>;

export const WorktreeDtoSchema = z
  .object({
    worktree_id: WorktreeIdSchema,
    workspace_id: WorkspaceIdSchema,
    span_id: SpanIdSchema.nullable(),
    branch_name: z.string().min(1),
    worktree_path: z.string().min(1),
    base_head: z.string().min(1),
    status: WorktreeStatusSchema,
    created_at: z.string().datetime(),
    updated_at: z.string().datetime(),
  })
  .strict();

export type WorktreeDto = z.infer<typeof WorktreeDtoSchema>;

export const WorktreesQuerySchema = z
  .object({
    workspace_id: WorkspaceIdSchema.optional(),
    status: WorktreeStatusSchema.optional(),
  })
  .strict();

export type WorktreesQuery = z.infer<typeof WorktreesQuerySchema>;

export const DelegateTaskRequestBodySchema = z
  .object({
    agent_id: AgentIdSchema.optional(),
    capability: z.string().min(1).optional(),
    prompt: z.string().min(1).max(256_000),
    system_prompt: z.string().min(1).max(64_000).optional(),
    scope: z.union([z.string().min(1), z.array(z.string().min(1)).min(1)]),
    isolation: z.enum(["none", "worktree"]).default("none"),
    retain_worktree: z.boolean().default(false),
    workspace_id: WorkspaceIdSchema.optional(),
    max_tokens: z.number().int().positive().optional(),
    max_usd: z.number().nonnegative().optional(),
    timeout_ms: z.number().int().positive().max(900_000).optional(),
    idle_timeout_ms: z.number().int().positive().max(900_000).optional(),
    mcp_tool_name: z.string().min(1).optional(),
    mcp_tool_args: z.record(z.string(), z.unknown()).optional(),
  })
  .strict()
  .refine((d) => d.agent_id !== undefined || d.capability !== undefined, {
    message: "Either agent_id or capability must be provided",
  });

export type DelegateTaskRequestBody = z.infer<typeof DelegateTaskRequestBodySchema>;
