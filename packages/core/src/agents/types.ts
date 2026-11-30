import type {
  AgentAdapterKind,
  AgentHealthResultDto,
  AgentSecretStatus,
  CallContext,
  MergedAgentEntry,
} from "@blackveil/shared";

export interface AgentUsageMetrics {
  readonly tokensIn: number;
  readonly tokensOut: number;
  readonly cachedTokensIn: number;
  readonly totalTokens: number;
  readonly usdCost: number;
  readonly usageEstimated: boolean;
}

export type AgentStreamEvent =
  | {
      readonly type: "assistant_delta";
      readonly text: string;
    }
  | {
      readonly type: "tool_call";
      readonly toolName: string;
      readonly args: unknown;
      readonly callId?: string;
    }
  | {
      readonly type: "usage";
      readonly usage: AgentUsageMetrics;
    }
  | {
      readonly type: "stderr_diagnostic";
      readonly text: string;
    }
  | {
      readonly type: "final_result";
      readonly text: string;
    }
  | {
      readonly type: "error";
      readonly code: string;
      readonly message: string;
    };

export interface AgentTaskRequest {
  readonly prompt: string;
  readonly systemPrompt?: string;
  readonly workspaceRoot?: string;
  readonly cwd?: string;
  readonly maxTokens?: number;
  readonly temperature?: number;
  readonly mcpToolName?: string;
  readonly mcpToolArgs?: Record<string, unknown>;
  readonly metadata?: Record<string, unknown>;
}

export interface AgentInvocationResult {
  readonly agentId: string;
  readonly adapterKind: AgentAdapterKind;
  readonly outputText: string;
  readonly wrappedOutput: string;
  readonly untrustedSource: string | null;
  readonly nonce: string | null;
  readonly usage: AgentUsageMetrics;
  readonly durationMs: number;
  readonly exitCode?: number;
  readonly events: readonly AgentStreamEvent[];
}

export interface AgentHealthCheckResult {
  readonly agentId: string;
  readonly status: AgentHealthResultDto["status"];
  readonly latencyMs: number;
  readonly checkedAt: number;
  readonly detectedVersion: string | null;
  readonly errorCode: AgentHealthResultDto["error_code"];
  readonly message: string | null;
  readonly pinnedToolsCount?: number;
  readonly driftDetected?: boolean;
}

export interface AgentAdapter {
  readonly agentId: string;
  readonly adapterKind: AgentAdapterKind;
  invoke(
    task: AgentTaskRequest,
    callCtx: CallContext,
    signal: AbortSignal,
    onEvent?: (event: AgentStreamEvent) => void,
  ): Promise<AgentInvocationResult>;
  healthCheck(signal?: AbortSignal): Promise<AgentHealthCheckResult>;
  cancel(spanId: string): Promise<void>;
  dispose(): Promise<void>;
}

export type ParsedSecretRef =
  | { readonly kind: "cred"; readonly key: string }
  | { readonly kind: "env"; readonly envVar: string };

export interface SecretResolver {
  resolveSecretRef(secretRef: string): Promise<string | null>;
  hasSecretRef(secretRef: string): Promise<AgentSecretStatus>;
}

export interface SecretStoreReader {
  get(key: string): Promise<{ found: boolean; value?: string }>;
  listKeys?(): Promise<{ keys: string[] }>;
}

export interface YamlCodec {
  parse(raw: string): unknown;
  stringify(value: unknown): string;
}

export type AgentAdapterFactory = (entry: MergedAgentEntry) => AgentAdapter;
