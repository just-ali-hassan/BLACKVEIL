import type { RustDriverRpcClient } from "@blackveil/adapters";
import type {
  ActionLogRepository,
  AgentRegistry,
  ApprovalManager,
  ContextSyncer,
  DelegationControllerRegistry,
  EffectivePolicy,
  EmbeddingQueue,
  ExecutorContext,
  FileLockManager,
  HybridMemorySearchService,
  MemoryRepository,
  PolicyPipeline,
  PolicyToolDescriptor,
  SecretRedactionFilter,
  SignCallContextInput,
  SnapshotManager,
  TraceRepository,
  WorkspaceRepository,
  WorktreeManager,
} from "@blackveil/core";
import type { CallContext, ConfigYaml, z } from "@blackveil/shared";
import type { DaemonBrowserManager } from "../../browser-manager.js";
import type { DaemonMode } from "../../daemon.js";

export const MCP_PROFILES = ["bridge", "coding", "operator", "full"] as const;
export type McpProfile = (typeof MCP_PROFILES)[number];

export interface ActiveHandoffInfo {
  readonly handoff_id: string;
  readonly hwnd: string;
  readonly expected_pid: number;
  readonly action_type?: string;
  readonly state: "arming" | "active";
  readonly arming_delay_ms: number;
  readonly started_at: string;
}

export type HandoffStateUpdate =
  | { readonly action: "claim"; readonly state: ActiveHandoffInfo }
  | { readonly action: "release"; readonly handoff_id: string };

export interface McpToolAnnotations {
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface McpToolProgressEvent {
  readonly message: string;
  readonly stream?: "stdout" | "stderr" | "pty";
  readonly chunk?: string;
}

export interface McpToolRuntime {
  readonly workspaceRepo: WorkspaceRepository;
  readonly memoryRepo: MemoryRepository;
  readonly hybridSearch?: HybridMemorySearchService;
  readonly embeddingQueue?: EmbeddingQueue;
  readonly actionLogRepo: ActionLogRepository;
  readonly fileLockManager: FileLockManager;
  readonly snapshotManager: SnapshotManager;
  readonly approvalManager: ApprovalManager;
  readonly policyPipeline: PolicyPipeline;
  readonly syncer: ContextSyncer;
  readonly redactor: SecretRedactionFilter;
  readonly agentRegistry: AgentRegistry;
  readonly traceRepo: TraceRepository;
  readonly worktreeManager: WorktreeManager;
  readonly delegationControllers: DelegationControllerRegistry;
  readonly signDelegationCallSig: (payload: SignCallContextInput) => string;
  readonly getLocalOnly: () => boolean;
  readonly getDaemonMode: () => DaemonMode;
  readonly getConfig: () => ConfigYaml;
  readonly getEffectivePolicy?: () => EffectivePolicy;
  readonly getDriverClient: () => RustDriverRpcClient | null;
  readonly browserManager?: DaemonBrowserManager;
  readonly tmpDir?: string;
  readonly onHandoffStateChange?: (update: HandoffStateUpdate) => void;
  readonly onProgress?: (event: McpToolProgressEvent) => void;
}

/**
 * Concrete tool definition. Each tool is authored with specific `TInput`/`TOutput`
 * generics, but collections use `McpToolDefinition` (defaults to `unknown`) —
 * the `// eslint-disable-next-line` casts in factory return arrays are safe because
 * the registry only passes Zod-validated data to `execute`.
 */
export interface McpToolDefinition<TInput = unknown, TOutput = unknown> {
  readonly name: string;
  readonly aliases?: readonly string[];
  readonly description: string;
  readonly annotations: McpToolAnnotations;
  readonly profiles: readonly McpProfile[];
  readonly inputZodSchema: z.ZodType<TInput>;
  readonly inputJsonSchema: Record<string, unknown>;
  readonly policyDescriptor: PolicyToolDescriptor<TInput, TOutput>;
  readonly execute: (execCtx: ExecutorContext<TInput>, runtime: McpToolRuntime) => Promise<TOutput>;
}

export interface McpToolCallEnvelope {
  readonly content: Array<{ type: "text"; text: string }>;
  readonly structuredContent: Record<string, unknown>;
  readonly isError?: boolean;
}

export function zodToMcpInputJsonSchema(schema: z.ZodType): Record<string, unknown> {
  const raw = schema._zod
    ? // Use Zod v4 global `toJSONSchema` via caller passing `z.toJSONSchema`
      null
    : null;
  void raw;
  return {};
}

export function buildMcpInputJsonSchema(
  zInstance: typeof import("@blackveil/shared").z,
  schema: z.ZodType,
): Record<string, unknown> {
  const jsonSchema = zInstance.toJSONSchema(schema, { io: "input" }) as Record<string, unknown>;
  const cleaned: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(jsonSchema)) {
    if (k !== "$schema") {
      cleaned[k] = v;
    }
  }
  return cleaned;
}

export function extractTargetPathHints(
  toolName: string,
  args: Record<string, unknown> | undefined,
): string[] {
  if (!args) return [];
  const hints: string[] = [];
  if (typeof args.path === "string" && args.path.trim().length > 0) {
    hints.push(args.path);
  }
  if (typeof args.cwd === "string" && args.cwd.trim().length > 0) {
    hints.push(args.cwd);
  }
  if (toolName === "snapshot_create" && Array.isArray(args.paths)) {
    for (const p of args.paths) {
      if (typeof p === "string" && p.trim().length > 0) {
        hints.push(p);
      }
    }
  }
  return hints;
}

export interface ToolExecutionContext {
  readonly callContext: CallContext;
}
