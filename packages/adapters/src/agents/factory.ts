import type {
  AgentAdapter,
  McpSchemaPinStore,
  SecretRedactionFilter,
  SecretResolver,
} from "@blackveil/core";
import type { MergedAgentEntry } from "@blackveil/shared";
import type { RustDriverRpcClient } from "../rust-driver-rpc/client.js";
import { HeadlessCliAdapter } from "./headless-cli-adapter.js";
import { McpClientAdapter } from "./mcp-client-adapter.js";
import type { DnsLookupFn } from "./network-guard.js";
import { OpenAiHttpAdapter } from "./openai-http-adapter.js";

export interface DelegationSigPayloadInput {
  readonly traceId: string;
  readonly spanId: string;
  readonly depth: number;
  readonly parentAgent: string;
  readonly clientId: string;
  readonly callChain?: readonly string[];
  readonly remainingTokens?: number;
  readonly remainingUsd?: number;
  readonly untrustedSource?: string | null;
  readonly workspaceId?: string | null;
  readonly scopePaths?: readonly string[];
  readonly worktreePath?: string;
  readonly ttlMs?: number;
}

export interface AdapterFactoryDependencies {
  readonly getDriverClient: () => RustDriverRpcClient | null;
  readonly secretResolver: SecretResolver;
  readonly redactor: SecretRedactionFilter;
  readonly pinStore: McpSchemaPinStore;
  readonly tmpDir?: string;
  readonly getLocalOnly?: () => boolean;
  readonly getDaemonPort?: () => number;
  readonly fetchFn?: typeof fetch;
  readonly lookupFn?: DnsLookupFn;
  readonly signDelegationCallSig?: (payload: DelegationSigPayloadInput) => string;
  readonly onSecurityAudit?: (event: {
    eventType: string;
    errorCode?: string;
    status?: "blocked" | "ok";
    level?: "info" | "warn" | "error";
    summary: string;
    meta?: Record<string, unknown>;
  }) => void;
}

export function createAgentAdapter(
  entry: MergedAgentEntry,
  deps: AdapterFactoryDependencies,
): AgentAdapter {
  switch (entry.config.transport) {
    case "cli":
      return new HeadlessCliAdapter({
        agent: entry as MergedAgentEntry & {
          readonly config: Extract<MergedAgentEntry["config"], { transport: "cli" }>;
        },
        getDriverClient: deps.getDriverClient,
        secretResolver: deps.secretResolver,
        redactor: deps.redactor,
        ...(deps.tmpDir !== undefined ? { tmpDir: deps.tmpDir } : {}),
        ...(deps.getLocalOnly !== undefined ? { getLocalOnly: deps.getLocalOnly } : {}),
        ...(deps.signDelegationCallSig !== undefined
          ? { signDelegationCallSig: deps.signDelegationCallSig }
          : {}),
      });
    case "openai_http":
      return new OpenAiHttpAdapter({
        agent: entry as MergedAgentEntry & {
          readonly config: Extract<MergedAgentEntry["config"], { transport: "openai_http" }>;
        },
        secretResolver: deps.secretResolver,
        redactor: deps.redactor,
        ...(deps.getLocalOnly !== undefined ? { getLocalOnly: deps.getLocalOnly } : {}),
        ...(deps.getDaemonPort !== undefined ? { getDaemonPort: deps.getDaemonPort } : {}),
        ...(deps.fetchFn !== undefined ? { fetchFn: deps.fetchFn } : {}),
        ...(deps.lookupFn !== undefined ? { lookupFn: deps.lookupFn } : {}),
        ...(deps.signDelegationCallSig !== undefined
          ? { signDelegationCallSig: deps.signDelegationCallSig }
          : {}),
        ...(deps.onSecurityAudit !== undefined ? { onSecurityAudit: deps.onSecurityAudit } : {}),
      });
    case "mcp":
      return new McpClientAdapter({
        agent: entry as MergedAgentEntry & {
          readonly config: Extract<MergedAgentEntry["config"], { transport: "mcp" }>;
        },
        getDriverClient: deps.getDriverClient,
        secretResolver: deps.secretResolver,
        redactor: deps.redactor,
        pinStore: deps.pinStore,
        ...(deps.getLocalOnly !== undefined ? { getLocalOnly: deps.getLocalOnly } : {}),
        ...(deps.getDaemonPort !== undefined ? { getDaemonPort: deps.getDaemonPort } : {}),
        ...(deps.fetchFn !== undefined ? { fetchFn: deps.fetchFn } : {}),
        ...(deps.lookupFn !== undefined ? { lookupFn: deps.lookupFn } : {}),
        ...(deps.signDelegationCallSig !== undefined
          ? { signDelegationCallSig: deps.signDelegationCallSig }
          : {}),
        ...(deps.onSecurityAudit !== undefined ? { onSecurityAudit: deps.onSecurityAudit } : {}),
      });
  }
}
