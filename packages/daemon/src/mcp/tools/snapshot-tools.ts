import { PolicyGuardError, type SnapshotRecord } from "@blackveil/core";
import { SpanIdSchema, TraceIdSchema, WorkspaceIdSchema, z } from "@blackveil/shared";
import { buildMcpInputJsonSchema, type McpToolDefinition } from "./types.js";

const SnapshotCreateInputSchema = z
  .object({
    paths: z
      .array(z.string().min(1))
      .min(1)
      .max(100)
      .describe("Workspace file paths to capture in the shadow snapshot"),
    workspace_id: WorkspaceIdSchema.optional().describe("Target workspace ID"),
  })
  .strict();

type SnapshotCreateInput = z.infer<typeof SnapshotCreateInputSchema>;

const SnapshotListInputSchema = z
  .object({
    workspace_id: WorkspaceIdSchema.optional().describe("Filter by workspace ID"),
    trace_id: TraceIdSchema.optional().describe("Filter by trace ID"),
    span_id: SpanIdSchema.optional().describe("Filter by span ID"),
    pinned: z.boolean().optional().describe("Filter by pinned status"),
    cursor: z.string().min(1).optional().describe("Keyset pagination cursor"),
    limit: z.number().int().min(1).max(100).default(20).describe("Max items per page (1..100)"),
  })
  .strict();

type SnapshotListInput = z.infer<typeof SnapshotListInputSchema>;

function formatSnapshotDto(rec: SnapshotRecord) {
  return {
    snapshot_id: rec.snapshotId,
    trace_id: rec.traceId,
    span_id: rec.spanId,
    workspace_id: rec.workspaceId,
    agent_id: rec.agentId,
    kind: rec.kind,
    manifest_path: rec.manifestPath,
    git_head: rec.gitHead,
    file_count: rec.fileCount,
    size_bytes: rec.sizeBytes,
    pinned: rec.pinned,
    restored_at: rec.restoredAt !== null ? new Date(rec.restoredAt).toISOString() : null,
    created_at: new Date(rec.createdAt).toISOString(),
  };
}

export function createSnapshotTools(): McpToolDefinition[] {
  const snapshotCreate: McpToolDefinition<SnapshotCreateInput, Record<string, unknown>> = {
    name: "snapshot_create",
    description:
      "Capture an explicit pre-mutation shadow snapshot for one or more workspace files.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    profiles: ["coding", "operator", "full"],
    inputZodSchema: SnapshotCreateInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, SnapshotCreateInputSchema),
    policyDescriptor: {
      toolName: "snapshot_create",
      category: "workspace",
      operation: "read",
      isMutation: false,
      reversibility: "reversible_snapshot",
      defaultLockMode: "read",
      inputSchema: SnapshotCreateInputSchema,
      extractTargets: (input) => ({
        paths: input.paths.map((p) => ({ raw: p, lockMode: "read" as const, acquireLock: true })),
      }),
      classifyRisk: ({ trustPreset, isOutsideWorkspace }) => {
        if (isOutsideWorkspace) {
          return {
            baseTier: 3,
            riskTrigger: "OUTSIDE_ROOT_FS",
            reason: "Snapshotting files outside workspace root requires Tier 3 approval",
          };
        }
        return {
          baseTier: trustPreset === "strict" ? 3 : 1,
          ...(trustPreset === "strict" ? { riskTrigger: "STRICT_SNAPSHOT_CREATE" } : {}),
          reason: "Capture shadow snapshot of workspace files",
        };
      },
    },
    execute: async (execCtx, runtime) => {
      const workspaceId = execCtx.input.workspace_id ?? execCtx.context.workspace_id;
      if (!workspaceId) {
        throw new PolicyGuardError(
          "VALIDATION_ERROR",
          "snapshot_create requires a bound workspace_id",
          { stage: 8 },
        );
      }

      const targetPaths = execCtx.canonicalPaths.map((p) => p.canonicalPath);
      const snapshot = await runtime.snapshotManager.capture({
        workspaceId,
        traceId: execCtx.context.trace_id,
        spanId: execCtx.context.span_id,
        agentId: execCtx.context.agent_id,
        kind: "tier2_pre_mutation",
        targetPaths,
      });

      return {
        snapshot: formatSnapshotDto(snapshot),
      };
    },
  };

  const snapshotList: McpToolDefinition<SnapshotListInput, Record<string, unknown>> = {
    name: "snapshot_list",
    aliases: ["blackveil_snapshot_list"],
    description: "List shadow snapshots with keyset pagination (zero OFFSET).",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    profiles: ["bridge", "coding", "operator", "full"],
    inputZodSchema: SnapshotListInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, SnapshotListInputSchema),
    policyDescriptor: {
      toolName: "snapshot_list",
      category: "workspace",
      operation: "read",
      isMutation: false,
      reversibility: "reversible_snapshot",
      inputSchema: SnapshotListInputSchema,
      classifyRisk: () => ({
        baseTier: 1,
        reason: "Read-only snapshot listing",
      }),
    },
    execute: async (execCtx, runtime) => {
      const workspaceId = execCtx.input.workspace_id ?? execCtx.context.workspace_id ?? undefined;
      const result = runtime.snapshotManager.list({
        ...(workspaceId !== undefined ? { workspaceId } : {}),
        ...(execCtx.input.trace_id !== undefined ? { traceId: execCtx.input.trace_id } : {}),
        ...(execCtx.input.span_id !== undefined ? { spanId: execCtx.input.span_id } : {}),
        ...(execCtx.input.pinned !== undefined ? { pinned: execCtx.input.pinned } : {}),
        ...(execCtx.input.cursor !== undefined ? { cursor: execCtx.input.cursor } : {}),
        limit: execCtx.input.limit,
      });

      return {
        snapshots: result.items.map(formatSnapshotDto),
        count: result.items.length,
        has_more: result.hasMore,
        next_cursor: result.nextCursor,
        storage_used_bytes: result.storageUsedBytes,
        storage_cap_bytes: result.storageCapBytes,
      };
    },
  };

  // Per docs/MCP_CONNECTION.md §2.1, `snapshot_rollback` is human-only via CLI / Control Center REST API.
  return [snapshotCreate, snapshotList] as McpToolDefinition[];
}
