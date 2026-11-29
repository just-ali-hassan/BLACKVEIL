import { z } from "zod";
import { PaginationQuerySchema } from "./api.js";
import { ApprovalIdSchema, SpanIdSchema, TraceIdSchema } from "./ids.js";
import { ReversibilitySchema } from "./policy.js";

export const ApprovalStatusSchema = z.enum([
  "pending",
  "approved_once",
  "approved_for_trace",
  "denied",
  "expired",
  "revoked_kill",
]);

export type ApprovalStatus = z.infer<typeof ApprovalStatusSchema>;

export const ApprovalDecisionKindSchema = z.enum(["approve_once", "approve_for_trace", "deny"]);

export type ApprovalDecisionKind = z.infer<typeof ApprovalDecisionKindSchema>;

export const ApprovalFilterStatusSchema = z.enum([
  "pending",
  "approved_once",
  "approved_for_trace",
  "approved",
  "denied",
  "expired",
  "revoked_kill",
  "revoked",
]);

export type ApprovalFilterStatus = z.infer<typeof ApprovalFilterStatusSchema>;

export const ApprovalsQuerySchema = PaginationQuerySchema.extend({
  status: ApprovalFilterStatusSchema.optional(),
  trace_id: TraceIdSchema.optional(),
}).strict();

export type ApprovalsQuery = z.infer<typeof ApprovalsQuerySchema>;

export const ApprovalDecideBodySchema = z
  .object({
    decision: ApprovalDecisionKindSchema,
    note: z.string().max(1024).optional(),
  })
  .strict();

export type ApprovalDecideBody = z.infer<typeof ApprovalDecideBodySchema>;

export const ApprovalDtoSchema = z
  .object({
    approval_id: ApprovalIdSchema,
    trace_id: TraceIdSchema,
    span_id: SpanIdSchema,
    agent_id: z.string().min(1),
    risk_trigger: z.string().min(1),
    reversibility: ReversibilitySchema,
    untrusted_source: z.string().min(1).nullable(),
    action_hash: z.string().regex(/^[0-9a-f]{64}$/),
    allow_approve_for_trace: z.boolean(),
    payload_preview: z.record(z.string(), z.unknown()),
    scope_grant: z.record(z.string(), z.unknown()).nullable(),
    status: ApprovalStatusSchema,
    decision_note: z.string().nullable(),
    expires_at: z.string().datetime(),
    created_at: z.string().datetime(),
    decided_at: z.string().datetime().nullable(),
  })
  .strict();

export type ApprovalDto = z.infer<typeof ApprovalDtoSchema>;

export const ApprovalsListDataSchema = z
  .object({
    approvals: z.array(ApprovalDtoSchema),
    count: z.number().int().nonnegative(),
  })
  .strict();

export type ApprovalsListData = z.infer<typeof ApprovalsListDataSchema>;
