import { z } from "zod";
import { PaginationQuerySchema } from "./api.js";
import { SnapshotIdSchema, SpanIdSchema, TraceIdSchema, WorkspaceIdSchema } from "./ids.js";

export const SnapshotKindSchema = z.enum(["tier2_pre_mutation", "pre_restore_safety"]);

export type SnapshotKind = z.infer<typeof SnapshotKindSchema>;

export const SnapshotsQuerySchema = PaginationQuerySchema.extend({
  workspace_id: WorkspaceIdSchema.optional(),
  trace_id: TraceIdSchema.optional(),
  span_id: SpanIdSchema.optional(),
  pinned: z
    .enum(["true", "false", "1", "0"])
    .transform((val) => val === "true" || val === "1")
    .optional(),
}).strict();

export type SnapshotsQuery = z.infer<typeof SnapshotsQuerySchema>;

export const SnapshotRollbackBodySchema = z
  .object({
    create_pre_restore_snapshot: z.boolean().default(false),
    force_on_drift: z.boolean().default(true),
  })
  .strict();

export type SnapshotRollbackBody = z.infer<typeof SnapshotRollbackBodySchema>;

export const SnapshotPinBodySchema = z
  .object({
    pinned: z.boolean().default(true),
  })
  .strict();

export type SnapshotPinBody = z.infer<typeof SnapshotPinBodySchema>;

export const SnapshotDtoSchema = z
  .object({
    snapshot_id: SnapshotIdSchema,
    trace_id: TraceIdSchema.nullable(),
    span_id: SpanIdSchema.nullable(),
    workspace_id: WorkspaceIdSchema,
    agent_id: z.string().min(1),
    kind: SnapshotKindSchema,
    manifest_path: z.string().min(1),
    git_head: z.string().nullable(),
    file_count: z.number().int().nonnegative(),
    size_bytes: z.number().int().nonnegative(),
    pinned: z.boolean(),
    restored_at: z.string().datetime().nullable(),
    created_at: z.string().datetime(),
  })
  .strict();

export type SnapshotDto = z.infer<typeof SnapshotDtoSchema>;

export const SnapshotsListDataSchema = z
  .object({
    snapshots: z.array(SnapshotDtoSchema),
    count: z.number().int().nonnegative(),
    storage_used_bytes: z.number().int().nonnegative(),
    storage_cap_bytes: z.number().int().positive(),
  })
  .strict();

export type SnapshotsListData = z.infer<typeof SnapshotsListDataSchema>;

export const SnapshotRollbackDataSchema = z
  .object({
    snapshot_id: SnapshotIdSchema,
    workspace_id: WorkspaceIdSchema,
    restored_at: z.string().datetime(),
    restored_files: z.number().int().nonnegative(),
    unlinked_files: z.number().int().nonnegative(),
    pre_restore_snapshot_id: SnapshotIdSchema.nullable(),
  })
  .strict();

export type SnapshotRollbackData = z.infer<typeof SnapshotRollbackDataSchema>;
