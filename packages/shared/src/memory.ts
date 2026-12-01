import { z } from "zod";
import { PaginationQuerySchema } from "./api.js";
import { MemoryIdSchema, WorkspaceIdSchema } from "./ids.js";

export const MemoryScopeSchema = z.enum(["global", "workspace"]);
export type MemoryScopeDto = z.infer<typeof MemoryScopeSchema>;

export const MemoryTypeSchema = z.enum(["ADR", "task", "summary", "preference"]);
export type MemoryTypeDto = z.infer<typeof MemoryTypeSchema>;

export const MemorySearchModeSchema = z.enum(["hybrid", "fts_only"]);
export type MemorySearchMode = z.infer<typeof MemorySearchModeSchema>;

export const MemoryWireSearchModeSchema = z.enum(["hybrid_rrf", "fts5_only"]);
export type MemoryWireSearchMode = z.infer<typeof MemoryWireSearchModeSchema>;

const OptionalBooleanQuerySchema = z.preprocess((v) => {
  if (v === "true") return true;
  if (v === "false") return false;
  return v;
}, z.boolean().optional());

export const MemoriesListQuerySchema = PaginationQuerySchema.extend({
  scope: MemoryScopeSchema.optional(),
  workspace_id: WorkspaceIdSchema.optional(),
  type: MemoryTypeSchema.optional(),
  pinned: OptionalBooleanQuerySchema,
  source_agent: z.string().min(1).max(80).optional(),
}).strict();

export type MemoriesListQuery = z.infer<typeof MemoriesListQuerySchema>;

export const MemorySearchQuerySchema = z
  .object({
    q: z.string().min(1).max(1000),
    scope: MemoryScopeSchema.optional(),
    workspace_id: WorkspaceIdSchema.optional(),
    type: MemoryTypeSchema.optional(),
    pinned: OptionalBooleanQuerySchema,
    source_agent: z.string().min(1).max(80).optional(),
    cursor: z.string().min(1).optional(),
    limit: z.coerce.number().int().min(1).max(200).default(20),
  })
  .strict();

export type MemorySearchQuery = z.infer<typeof MemorySearchQuerySchema>;

export const MemoryCreateBodySchema = z
  .object({
    scope: MemoryScopeSchema.default("workspace"),
    workspace_id: WorkspaceIdSchema.nullable().optional(),
    type: MemoryTypeSchema.default("summary"),
    title: z.string().min(1).max(256),
    content: z.string().min(1).max(65_536),
    tags: z.array(z.string().min(1).max(64)).max(32).default([]),
    source_agent: z.string().min(1).max(80).default("user:api"),
    pinned: z.boolean().default(false),
    ttl_ms: z.number().int().positive().optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.scope === "global" && val.workspace_id !== undefined && val.workspace_id !== null) {
      ctx.addIssue({
        code: "custom",
        path: ["workspace_id"],
        message: "Global memories must not specify workspace_id",
      });
    }
    if (val.scope === "workspace" && !val.workspace_id) {
      ctx.addIssue({
        code: "custom",
        path: ["workspace_id"],
        message: "Workspace-scoped memories require workspace_id",
      });
    }
  });

export type MemoryCreateBody = z.infer<typeof MemoryCreateBodySchema>;

export const MemoryPatchBodySchema = z
  .object({
    title: z.string().min(1).max(256).optional(),
    content: z.string().min(1).max(65_536).optional(),
    tags: z.array(z.string().min(1).max(64)).max(32).optional(),
    type: MemoryTypeSchema.optional(),
    pinned: z.boolean().optional(),
    ttl_ms: z.number().int().positive().nullable().optional(),
  })
  .strict();

export type MemoryPatchBody = z.infer<typeof MemoryPatchBodySchema>;

export const MemoryDtoSchema = z
  .object({
    id: MemoryIdSchema,
    scope: MemoryScopeSchema,
    workspace_id: WorkspaceIdSchema.nullable(),
    type: MemoryTypeSchema,
    title: z.string().min(1),
    content: z.string(),
    tags: z.array(z.string()),
    source_agent: z.string().min(1),
    pinned: z.boolean(),
    ttl_expires_at: z.string().datetime().nullable(),
    created_at: z.string().datetime(),
    updated_at: z.string().datetime(),
    bm25_score: z.number().optional(),
    vec_distance: z.number().optional(),
    rrf_score: z.number().optional(),
  })
  .strict();

export type MemoryDto = z.infer<typeof MemoryDtoSchema>;

export const EmbeddingProviderHealthDtoSchema = z
  .object({
    status: z.enum(["ready", "unavailable", "degraded"]),
    provider: z.enum(["ollama", "onnx", "none"]),
    model_id: z.string().min(1),
    dimensions: z.number().int().positive().nullable(),
    reason: z.string().nullable(),
    latency_ms: z.number().int().nonnegative(),
  })
  .strict();

export type EmbeddingProviderHealthDto = z.infer<typeof EmbeddingProviderHealthDtoSchema>;

export const MemoryStatusDtoSchema = z
  .object({
    search_mode: MemorySearchModeSchema,
    mode: MemoryWireSearchModeSchema,
    hybrid_enabled: z.boolean(),
    sqlite_vec_loaded: z.boolean(),
    fallback_reason: z.string().nullable(),
    provider: z.enum(["ollama", "onnx", "none"]),
    model: z.string().min(1),
    dimensions: z.number().int().positive().nullable(),
    provider_health: EmbeddingProviderHealthDtoSchema,
    total_memories: z.number().int().nonnegative(),
    indexed_vectors: z.number().int().nonnegative(),
    pending_vectors: z.number().int().nonnegative(),
    failed_vectors: z.number().int().nonnegative(),
  })
  .strict();

export type MemoryStatusDto = z.infer<typeof MemoryStatusDtoSchema>;

export const MemorySearchDataSchema = z
  .object({
    items: z.array(MemoryDtoSchema),
    count: z.number().int().nonnegative(),
    mode: MemoryWireSearchModeSchema,
    search_mode: MemorySearchModeSchema,
    fallback_reason: z.string().nullable(),
    latency_ms: z.number().int().nonnegative(),
    pending_vectors: z.number().int().nonnegative(),
  })
  .strict();

export type MemorySearchData = z.infer<typeof MemorySearchDataSchema>;
