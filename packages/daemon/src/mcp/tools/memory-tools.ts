import { PolicyGuardError, type SecretRedactionFilter } from "@blackveil/core";
import { MemoryIdSchema, WorkspaceIdSchema, z } from "@blackveil/shared";
import { buildMcpInputJsonSchema, type McpToolDefinition } from "./types.js";

const MemoryScopeSchema = z.enum(["global", "workspace"]);
const MemoryTypeSchema = z.enum(["ADR", "task", "summary", "preference"]);

const MemorySearchInputSchema = z
  .object({
    query: z.string().min(1).max(1000).describe("FTS5 search query string"),
    scope: MemoryScopeSchema.optional().describe("Filter by global or workspace scope"),
    workspace_id: WorkspaceIdSchema.optional().describe("Workspace ID filter"),
    type: MemoryTypeSchema.optional().describe("Filter by memory type"),
    pinned: z.boolean().optional().describe("Filter by pinned status"),
    cursor: z.string().min(1).optional().describe("Opaque keyset pagination cursor"),
    limit: z.number().int().min(1).max(50).default(20).describe("Maximum items per page (1..50)"),
  })
  .strict();

type MemorySearchInput = z.infer<typeof MemorySearchInputSchema>;

const MemoryStoreInputSchema = z
  .object({
    scope: MemoryScopeSchema.default("workspace").describe(
      "Storage scope ('workspace' or 'global')",
    ),
    workspace_id: WorkspaceIdSchema.optional().describe(
      "Target workspace ID (defaults to active session workspace)",
    ),
    type: MemoryTypeSchema.default("summary").describe("Durable memory category"),
    title: z.string().min(1).max(256).describe("Short memory title"),
    content: z.string().min(1).max(65536).describe("Memory body (max 64 KB)"),
    tags: z.array(z.string().min(1).max(64)).max(32).default([]).describe("Normalized tags"),
    pinned: z.boolean().default(false).describe("Pin memory in BLACKVEIL.md sync"),
    ttl_ms: z.number().int().positive().optional().describe("Optional expiration TTL in ms"),
  })
  .strict();

type MemoryStoreInput = z.infer<typeof MemoryStoreInputSchema>;

const MemoryGetInputSchema = z
  .object({
    id: MemoryIdSchema.describe("Memory ID (mem_<ulid>)"),
  })
  .strict();

type MemoryGetInput = z.infer<typeof MemoryGetInputSchema>;

const MemoryDeleteInputSchema = z
  .object({
    id: MemoryIdSchema.describe("Memory ID (mem_<ulid>) to permanently delete"),
    reason: z.enum(["user", "ttl_expired"]).default("user").describe("Deletion reason"),
  })
  .strict();

type MemoryDeleteInput = z.infer<typeof MemoryDeleteInputSchema>;

function formatMemoryDto(
  rec: {
    id: string;
    scope: string;
    workspaceId: string | null;
    type: string;
    title: string;
    content: string;
    tags: string[];
    sourceAgent: string;
    pinned: boolean;
    ttlExpiresAt: number | null;
    createdAt: number;
    updatedAt: number;
    bm25Score?: number;
    vecDistance?: number;
    rrfScore?: number;
  },
  redactor: SecretRedactionFilter,
) {
  return {
    id: rec.id,
    scope: rec.scope,
    workspace_id: rec.workspaceId,
    type: rec.type,
    title: redactor.redactText(rec.title).text,
    content: redactor.redactText(rec.content).text,
    tags: redactor.redactValue([...rec.tags]).value,
    source_agent: redactor.redactText(rec.sourceAgent).text,
    pinned: rec.pinned,
    ttl_expires_at: rec.ttlExpiresAt !== null ? new Date(rec.ttlExpiresAt).toISOString() : null,
    created_at: new Date(rec.createdAt).toISOString(),
    updated_at: new Date(rec.updatedAt).toISOString(),
    ...(rec.bm25Score !== undefined ? { bm25_score: rec.bm25Score } : {}),
    ...(rec.vecDistance !== undefined ? { vec_distance: rec.vecDistance } : {}),
    ...(rec.rrfScore !== undefined ? { rrf_score: rec.rrfScore } : {}),
  };
}

export function createMemoryTools(): McpToolDefinition[] {
  const memorySearch: McpToolDefinition<MemorySearchInput, Record<string, unknown>> = {
    name: "memory_search",
    aliases: ["blackveil_memory_search"],
    description:
      "Search shared brain.db memories via sanitized FTS5 with keyset pagination and zero OFFSET.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    profiles: ["bridge", "coding", "operator", "full"],
    inputZodSchema: MemorySearchInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, MemorySearchInputSchema),
    policyDescriptor: {
      toolName: "memory_search",
      category: "memory",
      operation: "read",
      isMutation: false,
      reversibility: "reversible_snapshot",
      inputSchema: MemorySearchInputSchema,
      classifyRisk: () => ({
        baseTier: 1,
        reason: "Read-only FTS5 memory search",
      }),
    },
    execute: async (execCtx, runtime) => {
      const isBound = execCtx.context.workspace_id !== null;
      let effectiveScope = execCtx.input.scope;
      let targetWorkspaceId: string | null = null;

      if (!isBound) {
        if (execCtx.input.scope === "workspace" || execCtx.input.workspace_id !== undefined) {
          throw new PolicyGuardError(
            "POLICY_DENIED",
            "Unbound MCP session cannot search workspace-scoped memories (use scope='global' or bind a workspace)",
            { stage: 8 },
          );
        }
        effectiveScope = "global";
        targetWorkspaceId = null;
      } else if (execCtx.input.scope === "global") {
        if (execCtx.input.workspace_id !== undefined) {
          throw new PolicyGuardError(
            "VALIDATION_ERROR",
            "Global memory_search must not specify workspace_id",
            { stage: 8 },
          );
        }
        effectiveScope = "global";
        targetWorkspaceId = null;
      } else {
        targetWorkspaceId = execCtx.input.workspace_id ?? execCtx.context.workspace_id;
      }

      const searchOpts = {
        query: execCtx.input.query,
        ...(effectiveScope !== undefined ? { scope: effectiveScope } : {}),
        ...(targetWorkspaceId !== null ? { workspaceId: targetWorkspaceId } : {}),
        ...(execCtx.input.type !== undefined ? { type: execCtx.input.type } : {}),
        ...(execCtx.input.pinned !== undefined ? { pinned: execCtx.input.pinned } : {}),
        ...(execCtx.input.cursor !== undefined ? { cursor: execCtx.input.cursor } : {}),
        limit: execCtx.input.limit,
      };

      const res = runtime.hybridSearch
        ? await runtime.hybridSearch.search(searchOpts)
        : {
            ...runtime.memoryRepo.search(searchOpts),
            pending_vectors: 0,
          };

      return {
        items: res.items.map((item) => formatMemoryDto(item, runtime.redactor)),
        count: res.items.length,
        has_more: res.hasMore,
        next_cursor: res.nextCursor,
        mode: res.mode,
        search_mode: res.search_mode,
        fallback_reason: res.fallback_reason,
        latency_ms: res.latency_ms,
        pending_vectors: res.pending_vectors,
      };
    },
  };

  const memoryStore: McpToolDefinition<MemoryStoreInput, Record<string, unknown>> = {
    name: "memory_store",
    aliases: ["blackveil_memory_write"],
    description:
      "Persist a durable memory (ADR, task, summary, preference) to shared brain.db with synchronous secret redaction.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    profiles: ["bridge", "coding", "operator", "full"],
    inputZodSchema: MemoryStoreInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, MemoryStoreInputSchema),
    policyDescriptor: {
      toolName: "memory_store",
      category: "memory",
      operation: "write",
      isMutation: true,
      reversibility: "reversible_snapshot",
      inputSchema: MemoryStoreInputSchema,
      classifyRisk: ({ trustPreset }) => ({
        baseTier: trustPreset === "strict" ? 3 : 1,
        ...(trustPreset === "strict" ? { riskTrigger: "STRICT_MEMORY_WRITE" } : {}),
        reason:
          trustPreset === "strict"
            ? "strict preset requires approval for brain.db writes"
            : "Shared brain.db memory write",
      }),
    },
    execute: async (execCtx, runtime) => {
      const scope = execCtx.input.scope;
      const workspaceId =
        scope === "global" ? null : (execCtx.input.workspace_id ?? execCtx.context.workspace_id);
      if (scope === "workspace" && !workspaceId) {
        throw new PolicyGuardError(
          "VALIDATION_ERROR",
          "Workspace-scoped memory_store requires a bound workspace_id or scope='global'",
          { stage: 8 },
        );
      }
      if (workspaceId !== null && !runtime.workspaceRepo.getById(workspaceId)) {
        throw new PolicyGuardError("NOT_FOUND", `Workspace not found: ${workspaceId}`, {
          stage: 8,
        });
      }

      const ttlExpiresAt =
        execCtx.input.ttl_ms !== undefined ? Date.now() + execCtx.input.ttl_ms : null;

      const created = runtime.memoryRepo.create({
        scope,
        workspaceId,
        type: execCtx.input.type,
        title: execCtx.input.title,
        content: execCtx.input.content,
        tags: execCtx.input.tags,
        sourceAgent: execCtx.context.agent_id,
        pinned: execCtx.input.pinned,
        ttlExpiresAt,
      });

      if (workspaceId !== null) {
        runtime.syncer.scheduleSync(workspaceId);
      }
      runtime.embeddingQueue?.notifyEnqueued();

      return {
        memory: formatMemoryDto(created, runtime.redactor),
      };
    },
  };

  const memoryGet: McpToolDefinition<MemoryGetInput, Record<string, unknown>> = {
    name: "memory_get",
    description: "Fetch a single shared memory record by ID from brain.db.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    profiles: ["bridge", "coding", "operator", "full"],
    inputZodSchema: MemoryGetInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, MemoryGetInputSchema),
    policyDescriptor: {
      toolName: "memory_get",
      category: "memory",
      operation: "read",
      isMutation: false,
      reversibility: "reversible_snapshot",
      inputSchema: MemoryGetInputSchema,
      classifyRisk: () => ({
        baseTier: 1,
        reason: "Read-only memory lookup",
      }),
    },
    execute: async (execCtx, runtime) => {
      const record = runtime.memoryRepo.getById(execCtx.input.id);
      if (!record) {
        throw new PolicyGuardError("NOT_FOUND", `Memory not found: ${execCtx.input.id}`, {
          stage: 8,
        });
      }
      return {
        memory: formatMemoryDto(record, runtime.redactor),
      };
    },
  };

  const memoryDelete: McpToolDefinition<MemoryDeleteInput, Record<string, unknown>> = {
    name: "memory_delete",
    aliases: ["blackveil_memory_delete"],
    description:
      "Hard-delete a memory record across brain.db, FTS5, and embedding queue with a metadata-only MEMORY_DELETED audit receipt.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    profiles: ["bridge", "coding", "operator", "full"],
    inputZodSchema: MemoryDeleteInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, MemoryDeleteInputSchema),
    policyDescriptor: {
      toolName: "memory_delete",
      category: "memory",
      operation: "delete",
      isMutation: true,
      reversibility: "irreversible",
      inputSchema: MemoryDeleteInputSchema,
      classifyRisk: ({ trustPreset }) => ({
        baseTier: trustPreset === "strict" ? 3 : 2,
        ...(trustPreset === "strict" ? { riskTrigger: "STRICT_MEMORY_DELETE" } : {}),
        reversibility: "irreversible",
        reason: "Hard deletion of brain.db memory record",
      }),
    },
    execute: async (execCtx, runtime) => {
      const existing = runtime.memoryRepo.getById(execCtx.input.id);
      if (!existing) {
        throw new PolicyGuardError("NOT_FOUND", `Memory not found: ${execCtx.input.id}`, {
          stage: 8,
        });
      }
      const deleted = runtime.memoryRepo.delete(
        execCtx.input.id,
        execCtx.context.agent_id,
        execCtx.input.reason,
      );
      if (deleted && existing.workspaceId !== null) {
        runtime.syncer.scheduleSync(existing.workspaceId);
      }
      return {
        deleted,
        id: execCtx.input.id,
      };
    },
  };

  return [memorySearch, memoryStore, memoryGet, memoryDelete] as McpToolDefinition[];
}
