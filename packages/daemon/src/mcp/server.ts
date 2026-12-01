import { randomBytes } from "node:crypto";
import type { RustDriverRpcClient } from "@blackveil/adapters";
import {
  type ActionLogRepository,
  type AgentRegistry,
  type ApprovalManager,
  type ContextSyncer,
  canonicalizeTargetPath,
  type DatabaseAdapter,
  type DelegationControllerRegistry,
  type EffectivePolicy,
  type EmbeddingQueue,
  type FileLockManager,
  type HybridMemorySearchService,
  InvalidCallSigError,
  isPathWithinRoot,
  type MemoryRepository,
  type PolicyPipeline,
  type SecretRedactionFilter,
  type SignCallContextInput,
  type SnapshotManager,
  type SpanFinalizeReceipt,
  signCallContext,
  signCallContextWithMeta,
  type TraceRepository,
  type VerifiedCallContext,
  verifyCallContext,
  type WorkspaceRepository,
  type WorktreeManager,
} from "@blackveil/core";
import {
  BLACKVEIL_API_VERSION,
  type CallContext,
  type ConfigYaml,
  generateId,
  z,
} from "@blackveil/shared";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { DaemonBrowserManager } from "../browser-manager.js";
import type { AgentsYaml } from "../config/schemas.js";
import type { DaemonMode } from "../daemon.js";
import type { DaemonLogger } from "../logging/logger.js";
import {
  getMcpPrompt,
  MCP_PROMPTS,
  MCP_RESOURCE_TEMPLATES,
  MCP_RESOURCES,
  readMcpResource,
} from "./resources-and-prompts.js";
import { type McpSession, McpSessionManager, normalizeMcpClientId } from "./session-manager.js";
import { McpToolRegistry, ToolNotFoundError, ToolNotInProfileError } from "./tools/registry.js";
import {
  type HandoffStateUpdate,
  MCP_PROFILES,
  type McpProfile,
  type McpToolProgressEvent,
  type McpToolRuntime,
} from "./tools/types.js";

export const MCP_PROTOCOL_VERSION = "2024-11-05" as const;
const SUPPORTED_MCP_VERSIONS = new Set(["2024-11-05", "2025-03-26", "2025-06-18"]);

const JsonRpcRequestSchema = z
  .object({
    jsonrpc: z.literal("2.0"),
    id: z.union([z.string(), z.number().int()]).optional(),
    method: z.string().min(1),
    params: z.unknown().optional(),
  })
  .strict();

export interface McpServerDeps {
  readonly instanceId: string;
  readonly version: string;
  readonly db: DatabaseAdapter;
  readonly workspaceRepo: WorkspaceRepository;
  readonly memoryRepo: MemoryRepository;
  readonly hybridSearch?: HybridMemorySearchService;
  readonly embeddingQueue?: EmbeddingQueue;
  readonly actionLogRepo: ActionLogRepository;
  readonly fileLockManager: FileLockManager;
  readonly snapshotManager: SnapshotManager;
  readonly approvalManager: ApprovalManager;
  readonly policyPipeline: PolicyPipeline;
  readonly agentRegistry: AgentRegistry;
  readonly traceRepo: TraceRepository;
  readonly worktreeManager: WorktreeManager;
  readonly delegationControllers: DelegationControllerRegistry;
  readonly syncer: ContextSyncer;
  readonly redactor: SecretRedactionFilter;
  readonly logger: DaemonLogger;
  readonly callSigKey?: Buffer;
  readonly getDriverClient: () => RustDriverRpcClient | null;
  readonly browserManager?: DaemonBrowserManager;
  readonly tmpDir?: string;
  readonly onHandoffStateChange?: (update: HandoffStateUpdate) => void;
  readonly getEffectivePolicy: () => EffectivePolicy;
  readonly getLocalOnly: () => boolean;
  readonly getDaemonMode: () => DaemonMode;
  readonly getConfig: () => ConfigYaml;
  readonly getAgents: () => AgentsYaml;
}

export type { SignCallContextInput as DelegationSigPayload };
export { InvalidCallSigError };
export const signDelegationCallSig = signCallContext;
export const signDelegationCallSigWithMeta = signCallContextWithMeta;

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

function parseProfileParam(raw: unknown): McpProfile {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    return "full";
  }
  const normalized = raw.trim().toLowerCase();
  if ((MCP_PROFILES as readonly string[]).includes(normalized)) {
    return normalized as McpProfile;
  }
  return "full";
}

function headerString(val: string | string[] | undefined): string | undefined {
  if (Array.isArray(val)) return val[0];
  return val;
}

function acceptsEventStream(acceptHeader: string | undefined): {
  wantsSse: boolean;
  sseOnly: boolean;
} {
  if (!acceptHeader) return { wantsSse: false, sseOnly: false };
  const lower = acceptHeader.toLowerCase();
  const wantsSse = lower.includes("text/event-stream");
  const wantsJson = lower.includes("application/json");
  return { wantsSse, sseOnly: wantsSse && !wantsJson };
}

function jsonRpcResult(id: string | number, result: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, result };
}

function jsonRpcError(
  id: string | number,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message,
      ...(data !== undefined ? { data } : {}),
    },
  };
}

/**
 * Streamable HTTP `/mcp` server implementing MCP `2024-11-05` (`docs/MCP_CONNECTION.md`)
 * over `POST /mcp`, `GET /mcp` (SSE notifications), and `DELETE /mcp` (session teardown).
 */
export class BlackveilMcpServer {
  readonly sessionManager: McpSessionManager;
  readonly toolRegistry: McpToolRegistry;
  private readonly deps: McpServerDeps;
  private readonly callSigKey: Buffer;

  constructor(deps: McpServerDeps) {
    this.deps = deps;
    this.callSigKey = deps.callSigKey ?? randomBytes(32);
    this.sessionManager = new McpSessionManager({ instanceId: deps.instanceId });
    this.toolRegistry = new McpToolRegistry();
  }

  private getCallerPrincipal(request: FastifyRequest): {
    authMode: "bearer" | "session" | "unauthenticated";
    authSessionId: string | null;
  } {
    return {
      authMode: request.bvContext.authMode,
      authSessionId:
        request.bvContext.authMode === "session"
          ? (request.bvContext.session?.sessionId ?? null)
          : null,
    };
  }

  private verifyDelegationHeadersIfPresent(request: FastifyRequest): VerifiedCallContext | null {
    const rawSig = headerString(request.headers["x-blackveil-call-sig"]);
    if (rawSig === undefined) {
      // Without BLACKVEIL_CALL_SIG, ignore all caller-supplied X-Blackveil-* delegation/identity headers.
      return null;
    }

    const traceIdHeader = headerString(request.headers["x-blackveil-trace-id"]);
    const spanIdHeader = headerString(request.headers["x-blackveil-span-id"]);
    const depthHeader = headerString(request.headers["x-blackveil-depth"]);
    const parentAgentHeader = headerString(request.headers["x-blackveil-parent-agent"]);
    const clientIdHeader = headerString(request.headers["x-blackveil-client-id"]);

    return verifyCallContext(this.callSigKey, rawSig, {
      claimedHeaders: {
        ...(traceIdHeader !== undefined ? { traceId: traceIdHeader } : {}),
        ...(spanIdHeader !== undefined ? { parentSpanId: spanIdHeader } : {}),
        ...(depthHeader !== undefined ? { depth: depthHeader } : {}),
        ...(parentAgentHeader !== undefined ? { parentAgent: parentAgentHeader } : {}),
        ...(clientIdHeader !== undefined ? { clientId: clientIdHeader } : {}),
      },
      activeSpanLookup: (spanId) => this.deps.traceRepo.lookupActiveSpanForCallSig(spanId),
      isNonceRevoked: (nonce) => this.deps.delegationControllers.isNonceRevoked(nonce),
      normalizeClientId: (raw) => normalizeMcpClientId(raw),
    });
  }

  registerRoutes(app: FastifyInstance): void {
    app.post("/mcp", (request, reply) => this.handlePost(request, reply));
    app.get("/mcp", (request, reply) => this.handleGet(request, reply));
    app.delete("/mcp", (request, reply) => this.handleDelete(request, reply));
  }

  dispose(): void {
    this.sessionManager.dispose();
  }

  private validateProtocolHeader(request: FastifyRequest): string | null {
    const raw = headerString(request.headers["mcp-protocol-version"]);
    if (!raw) return null;
    if (!SUPPORTED_MCP_VERSIONS.has(raw.trim())) {
      return raw.trim();
    }
    return null;
  }

  private resolveWorkspaceFromPath(rawPath: string): string | null {
    let canonicalTarget: ReturnType<typeof canonicalizeTargetPath>;
    try {
      canonicalTarget = canonicalizeTargetPath(rawPath);
    } catch {
      return null;
    }

    const workspaces = this.deps.workspaceRepo.list();
    let bestMatchId: string | null = null;
    let bestMatchLen = -1;

    for (const ws of workspaces) {
      try {
        const canonicalWs = canonicalizeTargetPath(ws.rootPath);
        if (isPathWithinRoot(canonicalTarget, canonicalWs)) {
          if (canonicalWs.posixLower.length > bestMatchLen) {
            bestMatchLen = canonicalWs.posixLower.length;
            bestMatchId = ws.id;
          }
        }
      } catch {
        // ignore invalid workspace path
      }
    }

    return bestMatchId;
  }

  private resolveWorkspaceId(params: {
    request: FastifyRequest;
    session: McpSession | null;
    verifiedDelegation?: VerifiedCallContext | null;
    allowPathInference?: boolean;
  }): string | null {
    if (params.verifiedDelegation) {
      // Strictly enforce the signed workspace_id (even when null); never trust unsigned headers.
      return params.verifiedDelegation.workspaceId;
    }

    if (params.session !== null) {
      // Active sessions keep their server-bound workspace_id (never silently elevate unbound sessions via target paths/headers).
      return params.session.workspaceId;
    }

    if (params.allowPathInference) {
      const cwdHeader = headerString(params.request.headers["x-blackveil-cwd"]);
      if (cwdHeader && cwdHeader.trim().length > 0) {
        const matchedFromCwd = this.resolveWorkspaceFromPath(cwdHeader);
        if (matchedFromCwd !== null) {
          return matchedFromCwd;
        }
      }
    }

    return null;
  }

  private buildCallContext(params: {
    session: McpSession;
    verifiedDelegation: VerifiedCallContext | null;
    workspaceId: string | null;
  }): CallContext {
    const delegation = params.verifiedDelegation;
    const isDelegated = delegation !== null || params.session.delegated;
    const traceId = delegation ? delegation.traceId : params.session.traceId;
    const parentSpanId = delegation
      ? delegation.parentSpanId
      : params.session.delegated
        ? params.session.parentSpanId
        : null;
    const spanId = generateId("spn");
    const depth = delegation
      ? delegation.depth
      : params.session.delegated
        ? params.session.delegatedDepth
        : 0;
    const agentId = delegation ? delegation.clientId : params.session.clientId;
    const callChain = delegation
      ? [...delegation.callChain]
      : params.session.delegated
        ? [...params.session.callChain]
        : [agentId];

    // Monotonic taint inheritance from session, verified parent delegation span, AND DB trace row.
    const dbTraceUntrusted = this.deps.traceRepo.getTrace(traceId)?.untrustedSource ?? null;
    if (dbTraceUntrusted !== null && params.session.untrustedSource === null) {
      params.session.untrustedSource = dbTraceUntrusted;
    }
    const inheritedUntrustedSource =
      params.session.untrustedSource ?? delegation?.untrustedSource ?? dbTraceUntrusted ?? null;

    const remainingTokens = delegation
      ? Math.min(params.session.remainingTokens, delegation.remainingTokens)
      : params.session.remainingTokens;
    const remainingUsd = delegation
      ? Math.min(params.session.remainingUsd, delegation.remainingUsd)
      : params.session.remainingUsd;

    const workspace =
      workspaceIdOrNull(params.workspaceId) !== null
        ? this.deps.workspaceRepo.getById(params.workspaceId as string)
        : null;
    const defaults = this.deps.getAgents().defaults;
    const trustPreset = workspace?.trustPreset ?? this.deps.getEffectivePolicy().defaultTrustPreset;

    const activeWorktreePath =
      delegation?.worktreePath ?? (isDelegated ? params.session.worktreePath : null);
    const activeDelegatedSpanId =
      delegation?.parentSpanId ?? (isDelegated ? params.session.delegatedSpanId : null);
    const activeScopePaths = delegation?.scopePaths
      ? [...delegation.scopePaths]
      : isDelegated && params.session.scopePaths !== undefined
        ? [...params.session.scopePaths]
        : activeWorktreePath !== null
          ? [activeWorktreePath]
          : undefined;

    return {
      trace_id: traceId,
      span_id: spanId,
      parent_span_id: parentSpanId,
      agent_id: agentId,
      call_chain: callChain,
      depth,
      max_depth: defaults.max_depth,
      max_revisits: defaults.max_revisits,
      max_concurrent_children: defaults.max_concurrent_children,
      active_children_count: 0,
      remaining_tokens: remainingTokens,
      remaining_usd: remainingUsd,
      untrusted_source: inheritedUntrustedSource,
      workspace_id: params.workspaceId,
      trust_preset: trustPreset,
      ...(activeScopePaths !== undefined ? { scope_paths: activeScopePaths } : {}),
      ...(activeWorktreePath !== null && activeDelegatedSpanId !== null
        ? {
            worktree_span_id: activeDelegatedSpanId,
            effective_workspace_root: activeWorktreePath,
          }
        : {}),
      trace_grants: [],
    };
  }

  private ensureTraceAndSpanRows(ctx: CallContext, toolName: string): boolean {
    if (ctx.workspace_id === null) {
      return false;
    }
    const workspace = this.deps.workspaceRepo.getById(ctx.workspace_id);
    if (!workspace) {
      return false;
    }

    const defaults = this.deps.getAgents().defaults;
    this.deps.traceRepo.ensureTrace({
      traceId: ctx.trace_id,
      workspaceId: ctx.workspace_id,
      rootAgent: ctx.call_chain[0] ?? ctx.agent_id,
      tokenCap: Math.max(1, defaults.max_trace_tokens),
      usdCap: Math.max(0, defaults.max_trace_usd),
    });

    this.deps.traceRepo.startSpan({
      spanId: ctx.span_id,
      traceId: ctx.trace_id,
      parentSpanId: ctx.parent_span_id,
      depth: ctx.depth,
      agentId: ctx.agent_id,
      toolName,
      riskTier: 1,
      untrustedSource: ctx.untrusted_source,
    });
    return true;
  }

  private finalizeSpanRow(spanId: string, receipt: SpanFinalizeReceipt): void {
    if (this.deps.db.isClosed) return;
    try {
      this.deps.traceRepo.settleSpan({
        spanId,
        status: receipt.status,
        riskTier: receipt.riskTier,
        guardCode: receipt.guardCode,
        untrustedSource: receipt.untrustedSource,
        lockWaitMs: receipt.lockWaitMs,
        durationMs: receipt.durationMs,
      });
    } catch {
      // ignore if DB closing during shutdown
    }
  }

  private async handlePost(request: FastifyRequest, reply: FastifyReply): Promise<unknown> {
    const unsupportedVersion = this.validateProtocolHeader(request);
    if (unsupportedVersion !== null) {
      return reply
        .code(400)
        .send(
          jsonRpcError(
            0,
            -32600,
            `Unsupported MCP-Protocol-Version '${unsupportedVersion}'; expected '${MCP_PROTOCOL_VERSION}'`,
          ),
        );
    }

    const sessionIdHeader = headerString(request.headers["mcp-session-id"]);
    const callerPrincipal = this.getCallerPrincipal(request);
    let session: McpSession | null = null;
    if (sessionIdHeader !== undefined) {
      session = this.sessionManager.getSession(sessionIdHeader);
      if (!session) {
        return reply
          .code(404)
          .send(jsonRpcError(0, -32001, "MCP session not found or expired (404)"));
      }
      if (!this.sessionManager.matchesPrincipal(session, callerPrincipal)) {
        this.deps.logger.auditSecurity({
          eventType: "AUTH_FAILED",
          actor: callerPrincipal.authMode,
          status: "denied",
          level: "warn",
          component: "mcp.session",
          requestId: request.bvContext.requestId,
          errorCode: "UNAUTHORIZED",
          summary: "Rejected cross-principal access to Mcp-Session-Id on POST /mcp",
        });
        return reply
          .code(403)
          .send(jsonRpcError(0, -32003, "MCP session belongs to a different auth principal"));
      }
    }

    const parsedBody = JsonRpcRequestSchema.safeParse(request.body);
    if (!parsedBody.success) {
      return reply
        .code(400)
        .send(
          jsonRpcError(
            0,
            -32600,
            this.deps.redactor.redactText(`Invalid JSON-RPC 2.0 frame: ${parsedBody.error.message}`)
              .text,
          ),
        );
    }

    const frame = parsedBody.data;
    const isNotification = frame.id === undefined;

    let verifiedDelegation: VerifiedCallContext | null = null;
    try {
      verifiedDelegation = this.verifyDelegationHeadersIfPresent(request);
    } catch (err) {
      if (err instanceof InvalidCallSigError) {
        this.deps.logger.auditSecurity({
          eventType: "AUTH_FAILED",
          actor: callerPrincipal.authMode,
          status: "denied",
          level: "warn",
          component: "mcp.delegation",
          requestId: request.bvContext.requestId,
          errorCode: err.code,
          summary: `Rejected invalid BLACKVEIL_CALL_SIG: ${err.message}`,
        });
        return reply.code(403).send(
          jsonRpcError(frame.id ?? 0, -32003, err.message, {
            code: err.code,
            reason: "INVALID_CALL_SIG",
          }),
        );
      }
      throw err;
    }

    if (verifiedDelegation !== null) {
      if (frame.method === "initialize" && session === null) {
        if (!this.deps.delegationControllers.canBindNonceToNewSession(verifiedDelegation.nonce)) {
          this.deps.logger.auditSecurity({
            eventType: "AUTH_FAILED",
            actor: callerPrincipal.authMode,
            status: "denied",
            level: "warn",
            component: "mcp.delegation",
            requestId: request.bvContext.requestId,
            errorCode: "UNAUTHORIZED",
            summary: "Rejected replayed BLACKVEIL_CALL_SIG nonce during MCP initialize",
          });
          return reply
            .code(403)
            .send(
              jsonRpcError(
                frame.id ?? 0,
                -32003,
                "BLACKVEIL_CALL_SIG nonce has already been used or revoked",
                { code: "UNAUTHORIZED", reason: "NONCE_REPLAYED" },
              ),
            );
        }
      } else if (session !== null) {
        if (
          !session.delegated ||
          session.traceId !== verifiedDelegation.traceId ||
          session.delegatedSpanId !== verifiedDelegation.parentSpanId ||
          !this.deps.delegationControllers.verifyOrBindNonceSession(
            verifiedDelegation.nonce,
            session.sessionId,
            verifiedDelegation.expMs,
          )
        ) {
          this.deps.logger.auditSecurity({
            eventType: "AUTH_FAILED",
            actor: callerPrincipal.authMode,
            status: "denied",
            level: "warn",
            component: "mcp.delegation",
            requestId: request.bvContext.requestId,
            errorCode: "POLICY_DENIED",
            summary: "Rejected cross-session or mismatched BLACKVEIL_CALL_SIG replay on POST /mcp",
          });
          return reply
            .code(403)
            .send(
              jsonRpcError(
                frame.id ?? 0,
                -32003,
                "BLACKVEIL_CALL_SIG nonce does not match bound MCP session",
                { code: "POLICY_DENIED", reason: "NONCE_REPLAYED" },
              ),
            );
        }
      }
    } else if (session?.delegated && session.delegatedSpanId !== null) {
      const activeSpan = this.deps.traceRepo.lookupActiveSpanForCallSig(session.delegatedSpanId);
      if (activeSpan !== null) {
        if (activeSpan.spanStatus !== "running" || activeSpan.traceStatus !== "running") {
          return reply.code(403).send(
            jsonRpcError(frame.id ?? 0, -32003, "Delegated parent span is no longer running", {
              code: "POLICY_DENIED",
              reason: "INACTIVE_DELEGATED_SPAN",
            }),
          );
        }
        const liveTaint = activeSpan.spanUntrustedSource ?? activeSpan.traceUntrustedSource;
        if (liveTaint !== null && session.untrustedSource === null) {
          session.untrustedSource = liveTaint;
        }
        session.remainingTokens = Math.min(
          session.remainingTokens,
          Math.max(0, activeSpan.traceRemainingTokens),
        );
        session.remainingUsd = Math.min(
          session.remainingUsd,
          Math.max(0, activeSpan.traceRemainingUsd),
        );
      }
    }

    if ((isNotification || frame.method !== "initialize") && session === null) {
      return reply
        .code(400)
        .send(
          jsonRpcError(
            frame.id ?? 0,
            -32600,
            "Mcp-Session-Id header is required for non-initialize requests",
          ),
        );
    }

    if (isNotification) {
      if (
        frame.method === "notifications/initialized" ||
        frame.method === "notifications/cancelled"
      ) {
        this.deps.logger.log(
          "debug",
          {
            component: "mcp.protocol",
            request_id: request.bvContext.requestId,
            session_id: session?.sessionId ?? null,
          },
          `Received notification ${frame.method}`,
        );
      }
      reply.header("Content-Type", "application/json; charset=utf-8");
      if (session) {
        reply.header("Mcp-Session-Id", session.sessionId);
      }
      return reply.code(202).send("");
    }

    const rpcId = frame.id as string | number;
    const acceptInfo = acceptsEventStream(headerString(request.headers.accept));
    const toolCallParams =
      frame.method === "tools/call" && frame.params !== null && typeof frame.params === "object"
        ? (frame.params as Record<string, unknown>)
        : null;
    const toolNameForSse = typeof toolCallParams?.name === "string" ? toolCallParams.name : "";
    const progressToken =
      toolCallParams?._meta !== null &&
      typeof toolCallParams?._meta === "object" &&
      (typeof (toolCallParams._meta as Record<string, unknown>).progressToken === "string" ||
        typeof (toolCallParams._meta as Record<string, unknown>).progressToken === "number")
        ? ((toolCallParams._meta as Record<string, unknown>).progressToken as string | number)
        : undefined;

    const useSseResponse =
      acceptInfo.sseOnly ||
      (acceptInfo.wantsSse &&
        frame.method === "tools/call" &&
        (toolNameForSse === "execute_command" ||
          toolNameForSse === "blackveil_shell_exec" ||
          progressToken !== undefined));

    if (useSseResponse) {
      const abortController = new AbortController();
      const onClientClose = (): void => {
        if (!reply.raw.writableEnded) {
          abortController.abort();
        }
      };
      reply.raw.once("close", onClientClose);

      reply.hijack();
      const rawRes = reply.raw;
      const headers: Record<string, string> = {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-store",
        Connection: "keep-alive",
        "X-Request-Id": request.bvContext.requestId,
        "X-Blackveil-Api-Version": BLACKVEIL_API_VERSION,
      };
      if (session) {
        headers["Mcp-Session-Id"] = session.sessionId;
      }

      const sseWrite = (payload: unknown): void => {
        if (!rawRes.writableEnded && !rawRes.destroyed) {
          rawRes.write(`event: message\ndata: ${JSON.stringify(payload)}\n\n`);
        }
      };

      try {
        const { response, newSessionId } = await this.dispatchJsonRpcRequest(
          rpcId,
          frame.method,
          frame.params,
          request,
          session,
          {
            abortController,
            signal: abortController.signal,
            verifiedDelegation,
            onProgress: (evt) => {
              if (!rawRes.headersSent) {
                rawRes.writeHead(200, headers);
              }
              sseWrite({
                jsonrpc: "2.0",
                method: "notifications/progress",
                params: {
                  progressToken: progressToken ?? rpcId,
                  progress: 0,
                  message: evt.message,
                  ...(evt.stream !== undefined ? { stream: evt.stream } : {}),
                  ...(evt.chunk !== undefined ? { chunk: evt.chunk } : {}),
                },
              });
            },
          },
        );

        if (newSessionId) {
          headers["Mcp-Session-Id"] = newSessionId;
        }
        if (!rawRes.headersSent) {
          rawRes.writeHead(200, headers);
        }
        sseWrite(response);
        rawRes.end();
      } finally {
        rawRes.off("close", onClientClose);
        if (!rawRes.writableEnded && !rawRes.destroyed) {
          rawRes.end();
        }
      }
      return reply;
    }

    const abortController = new AbortController();
    const onClientClose = (): void => {
      if (!reply.raw.writableEnded) {
        abortController.abort();
      }
    };
    reply.raw.once("close", onClientClose);

    let dispatched: { response: JsonRpcResponse; newSessionId?: string };
    try {
      dispatched = await this.dispatchJsonRpcRequest(
        rpcId,
        frame.method,
        frame.params,
        request,
        session,
        { abortController, signal: abortController.signal, verifiedDelegation },
      );
    } finally {
      reply.raw.off("close", onClientClose);
    }
    const { response, newSessionId } = dispatched;

    if (newSessionId) {
      reply.header("Mcp-Session-Id", newSessionId);
    } else if (session) {
      reply.header("Mcp-Session-Id", session.sessionId);
    }
    reply.header("Content-Type", "application/json; charset=utf-8");
    return reply.code(200).send(response);
  }

  private async handleGet(request: FastifyRequest, reply: FastifyReply): Promise<unknown> {
    const accept = headerString(request.headers.accept) ?? "";
    if (!accept.toLowerCase().includes("text/event-stream")) {
      return reply.code(406).send({
        ok: false,
        error: {
          code: "VALIDATION_ERROR",
          message: "GET /mcp requires Accept: text/event-stream",
          retryable: false,
          request_id: request.bvContext.requestId,
        },
      });
    }

    const sessionIdHeader = headerString(request.headers["mcp-session-id"]);
    if (!sessionIdHeader) {
      return reply.code(400).send({
        ok: false,
        error: {
          code: "VALIDATION_ERROR",
          message: "GET /mcp requires Mcp-Session-Id header",
          retryable: false,
          request_id: request.bvContext.requestId,
        },
      });
    }

    const session = this.sessionManager.getSession(sessionIdHeader);
    if (!session) {
      return reply.code(404).send({
        ok: false,
        error: {
          code: "NOT_FOUND",
          message: "MCP session not found or expired",
          retryable: false,
          request_id: request.bvContext.requestId,
        },
      });
    }

    const callerPrincipal = this.getCallerPrincipal(request);
    if (!this.sessionManager.matchesPrincipal(session, callerPrincipal)) {
      this.deps.logger.auditSecurity({
        eventType: "AUTH_FAILED",
        actor: callerPrincipal.authMode,
        status: "denied",
        level: "warn",
        component: "mcp.session",
        requestId: request.bvContext.requestId,
        errorCode: "UNAUTHORIZED",
        summary: "Rejected cross-principal access to Mcp-Session-Id on GET /mcp",
      });
      return reply.code(403).send({
        ok: false,
        error: {
          code: "UNAUTHORIZED",
          message: "MCP session belongs to a different auth principal",
          retryable: false,
          request_id: request.bvContext.requestId,
        },
      });
    }

    reply.hijack();
    const rawRes = reply.raw;
    rawRes.writeHead(200, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-store",
      Connection: "keep-alive",
      "Mcp-Session-Id": session.sessionId,
      "X-Request-Id": request.bvContext.requestId,
      "X-Blackveil-Api-Version": BLACKVEIL_API_VERSION,
    });
    rawRes.write(": connected\n\n");

    const streamHandle = this.sessionManager.attachSseStream(session, rawRes);
    rawRes.once("close", () => {
      this.sessionManager.detachSseStream(session, streamHandle);
    });

    return reply;
  }

  private async handleDelete(request: FastifyRequest, reply: FastifyReply): Promise<unknown> {
    const sessionIdHeader = headerString(request.headers["mcp-session-id"]);
    if (!sessionIdHeader) {
      return reply.code(400).send({
        ok: false,
        error: {
          code: "VALIDATION_ERROR",
          message: "DELETE /mcp requires Mcp-Session-Id header",
          retryable: false,
          request_id: request.bvContext.requestId,
        },
      });
    }

    const existingSession = this.sessionManager.getSession(sessionIdHeader);
    if (!existingSession) {
      return reply.code(404).send({
        ok: false,
        error: {
          code: "NOT_FOUND",
          message: "MCP session not found or expired",
          retryable: false,
          request_id: request.bvContext.requestId,
        },
      });
    }

    const callerPrincipal = this.getCallerPrincipal(request);
    if (!this.sessionManager.matchesPrincipal(existingSession, callerPrincipal)) {
      this.deps.logger.auditSecurity({
        eventType: "AUTH_FAILED",
        actor: callerPrincipal.authMode,
        status: "denied",
        level: "warn",
        component: "mcp.session",
        requestId: request.bvContext.requestId,
        errorCode: "UNAUTHORIZED",
        summary: "Rejected cross-principal DELETE /mcp on Mcp-Session-Id",
      });
      return reply.code(403).send({
        ok: false,
        error: {
          code: "UNAUTHORIZED",
          message: "MCP session belongs to a different auth principal",
          retryable: false,
          request_id: request.bvContext.requestId,
        },
      });
    }

    this.sessionManager.deleteSession(sessionIdHeader);
    await this.deps.browserManager
      ?.closeTrace(existingSession.traceId, "mcp_session_deleted")
      .catch(() => {});

    reply.header("Content-Type", "application/json; charset=utf-8");
    return reply.code(200).send({ ok: true, closed: true });
  }

  private async dispatchJsonRpcRequest(
    id: string | number,
    method: string,
    params: unknown,
    request: FastifyRequest,
    existingSession: McpSession | null,
    execOpts: {
      abortController: AbortController;
      signal: AbortSignal;
      verifiedDelegation: VerifiedCallContext | null;
      onProgress?: (evt: McpToolProgressEvent) => void;
    },
  ): Promise<{ response: JsonRpcResponse; newSessionId?: string }> {
    const query = (request.query ?? {}) as Record<string, unknown>;
    const activeProfile: McpProfile = existingSession
      ? existingSession.profile
      : parseProfileParam(query.profile);

    switch (method) {
      case "initialize": {
        const initParams =
          params !== null && typeof params === "object" ? (params as Record<string, unknown>) : {};
        const clientInfo =
          initParams.clientInfo !== null && typeof initParams.clientInfo === "object"
            ? (initParams.clientInfo as Record<string, unknown>)
            : undefined;
        // Never trust unsigned X-Blackveil-Client-Id; derive clientId from verified BLACKVEIL_CALL_SIG or clientInfo.name.
        const clientId = execOpts.verifiedDelegation
          ? execOpts.verifiedDelegation.clientId
          : normalizeMcpClientId(
              undefined,
              typeof clientInfo?.name === "string" ? clientInfo.name : undefined,
            );
        const workspaceId = this.resolveWorkspaceId({
          request,
          session: null,
          verifiedDelegation: execOpts.verifiedDelegation,
          allowPathInference: true,
        });

        const defaults = this.deps.getAgents().defaults;
        const principal = this.getCallerPrincipal(request);
        const session = this.sessionManager.createSession({
          clientId,
          profile: activeProfile,
          workspaceId,
          authMode: principal.authMode === "session" ? "session" : "bearer",
          authSessionId: principal.authSessionId,
          maxTokens: execOpts.verifiedDelegation
            ? Math.min(defaults.max_trace_tokens, execOpts.verifiedDelegation.remainingTokens)
            : defaults.max_trace_tokens,
          maxUsd: execOpts.verifiedDelegation
            ? Math.min(defaults.max_trace_usd, execOpts.verifiedDelegation.remainingUsd)
            : defaults.max_trace_usd,
          ...(execOpts.verifiedDelegation ? { traceId: execOpts.verifiedDelegation.traceId } : {}),
          untrustedSource: execOpts.verifiedDelegation?.untrustedSource ?? null,
          delegated: execOpts.verifiedDelegation !== null,
          delegatedDepth: execOpts.verifiedDelegation?.depth ?? 0,
          parentSpanId: execOpts.verifiedDelegation?.parentSpanId ?? null,
          delegatedSpanId: execOpts.verifiedDelegation?.parentSpanId ?? null,
          callChain: execOpts.verifiedDelegation
            ? [...execOpts.verifiedDelegation.callChain]
            : [clientId],
          ...(execOpts.verifiedDelegation?.scopePaths !== undefined
            ? { scopePaths: execOpts.verifiedDelegation.scopePaths }
            : {}),
          worktreePath: execOpts.verifiedDelegation?.worktreePath ?? null,
        });

        if (execOpts.verifiedDelegation !== null) {
          const bound = this.deps.delegationControllers.bindNonceToSession(
            execOpts.verifiedDelegation.nonce,
            session.sessionId,
            execOpts.verifiedDelegation.expMs,
          );
          if (!bound) {
            this.sessionManager.deleteSession(session.sessionId);
            return {
              response: jsonRpcError(
                id,
                -32003,
                "BLACKVEIL_CALL_SIG nonce has already been bound to another session",
                { code: "UNAUTHORIZED", reason: "NONCE_REPLAYED" },
              ),
            };
          }
        }

        this.deps.logger.info("mcp.session", "Initialized MCP session", {
          request_id: request.bvContext.requestId,
          session_id: session.sessionId,
          client_id: clientId,
          profile: activeProfile,
          workspace_id: workspaceId,
        });

        return {
          newSessionId: session.sessionId,
          response: jsonRpcResult(id, {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: {
              tools: { listChanged: true },
              resources: {},
              prompts: {},
            },
            serverInfo: {
              name: "blackveil-kernel",
              version: this.deps.version,
            },
          }),
        };
      }

      case "ping": {
        return { response: jsonRpcResult(id, {}) };
      }

      case "tools/list": {
        const tools = this.toolRegistry.listToolsForProfile(activeProfile);
        return { response: jsonRpcResult(id, { tools }) };
      }

      case "tools/call": {
        const callParams =
          params !== null && typeof params === "object"
            ? (params as Record<string, unknown>)
            : null;
        const toolName = typeof callParams?.name === "string" ? callParams.name : "";
        if (!toolName) {
          return {
            response: jsonRpcError(id, -32602, "tools/call requires non-empty 'name' parameter"),
          };
        }

        if (!existingSession) {
          return {
            response: jsonRpcError(id, -32600, "Mcp-Session-Id header is required for tools/call"),
          };
        }

        const workspaceId = this.resolveWorkspaceId({
          request,
          session: existingSession,
          verifiedDelegation: execOpts.verifiedDelegation,
        });

        const callContext = this.buildCallContext({
          session: existingSession,
          verifiedDelegation: execOpts.verifiedDelegation,
          workspaceId,
        });

        const persistedSpan = this.ensureTraceAndSpanRows(callContext, toolName);

        const runtime: McpToolRuntime = {
          workspaceRepo: this.deps.workspaceRepo,
          memoryRepo: this.deps.memoryRepo,
          ...(this.deps.hybridSearch !== undefined ? { hybridSearch: this.deps.hybridSearch } : {}),
          ...(this.deps.embeddingQueue !== undefined
            ? { embeddingQueue: this.deps.embeddingQueue }
            : {}),
          actionLogRepo: this.deps.actionLogRepo,
          fileLockManager: this.deps.fileLockManager,
          snapshotManager: this.deps.snapshotManager,
          approvalManager: this.deps.approvalManager,
          policyPipeline: this.deps.policyPipeline,
          agentRegistry: this.deps.agentRegistry,
          traceRepo: this.deps.traceRepo,
          worktreeManager: this.deps.worktreeManager,
          delegationControllers: this.deps.delegationControllers,
          signDelegationCallSig: (payload) => {
            const signed = signCallContextWithMeta(this.callSigKey, payload);
            this.deps.delegationControllers.attachNonce(
              payload.parentSpanId,
              signed.nonce,
              signed.expMs,
            );
            return signed.token;
          },
          getLocalOnly: this.deps.getLocalOnly,
          getDaemonMode: this.deps.getDaemonMode,
          getConfig: this.deps.getConfig,
          getEffectivePolicy: this.deps.getEffectivePolicy,
          syncer: this.deps.syncer,
          redactor: this.deps.redactor,
          getDriverClient: this.deps.getDriverClient,
          ...(this.deps.browserManager !== undefined
            ? { browserManager: this.deps.browserManager }
            : {}),
          ...(this.deps.tmpDir !== undefined ? { tmpDir: this.deps.tmpDir } : {}),
          ...(this.deps.onHandoffStateChange !== undefined
            ? { onHandoffStateChange: this.deps.onHandoffStateChange }
            : {}),
          ...(execOpts.onProgress !== undefined ? { onProgress: execOpts.onProgress } : {}),
        };

        this.deps.delegationControllers.register({
          spanId: callContext.span_id,
          traceId: callContext.trace_id,
          controller: execOpts.abortController,
        });

        try {
          const envelope = await this.toolRegistry.invokeTool({
            name: toolName,
            args: callParams?.arguments ?? {},
            profile: activeProfile,
            callContext,
            runtime,
            signal: execOpts.signal,
          });

          const responseUntrustedSource =
            typeof envelope.structuredContent.untrusted_source === "string"
              ? envelope.structuredContent.untrusted_source
              : null;
          const dbTraceUntrustedAfter = persistedSpan
            ? (this.deps.traceRepo.getTrace(callContext.trace_id)?.untrustedSource ?? null)
            : null;
          const mergedUntrustedSource = responseUntrustedSource ?? dbTraceUntrustedAfter;

          const dataObj =
            envelope.structuredContent.data !== null &&
            typeof envelope.structuredContent.data === "object"
              ? (envelope.structuredContent.data as Record<string, unknown>)
              : null;
          const usageObj =
            dataObj?.usage !== null && typeof dataObj?.usage === "object"
              ? (dataObj.usage as Record<string, unknown>)
              : null;
          const outputBytes = Buffer.byteLength(envelope.content[0]?.text ?? "", "utf8");
          const reportedTokens =
            typeof usageObj?.total_tokens === "number"
              ? Math.max(0, Math.round(usageObj.total_tokens))
              : Math.max(1, Math.ceil(outputBytes / 4));
          const reportedUsd =
            typeof usageObj?.usd_cost === "number" ? Math.max(0, usageObj.usd_cost) : 0;

          this.sessionManager.recordToolOutcome(existingSession, {
            untrustedSource: mergedUntrustedSource,
            tokensUsed: reportedTokens,
            usdUsed: reportedUsd,
          });

          if (persistedSpan) {
            this.finalizeSpanRow(callContext.span_id, {
              toolName,
              context: callContext,
              riskTier:
                typeof envelope.structuredContent.risk_tier === "number"
                  ? (envelope.structuredContent.risk_tier as 1 | 2 | 3)
                  : 3,
              status: envelope.isError ? "denied" : "completed",
              guardCode:
                envelope.isError &&
                envelope.structuredContent.error !== null &&
                typeof envelope.structuredContent.error === "object"
                  ? (((envelope.structuredContent.error as Record<string, unknown>)
                      .code as SpanFinalizeReceipt["guardCode"]) ?? null)
                  : null,
              untrustedSource: mergedUntrustedSource,
              durationMs:
                typeof envelope.structuredContent.duration_ms === "number"
                  ? envelope.structuredContent.duration_ms
                  : 0,
              lockWaitMs: 0,
              snapshotId:
                typeof envelope.structuredContent.snapshot_id === "string"
                  ? envelope.structuredContent.snapshot_id
                  : null,
            });
          }

          return { response: jsonRpcResult(id, envelope) };
        } catch (err) {
          if (err instanceof ToolNotInProfileError) {
            return {
              response: jsonRpcError(id, -32601, err.message, {
                code: "TOOL_NOT_IN_PROFILE",
                tool: err.toolName,
                profile: err.profile,
              }),
            };
          }
          if (err instanceof ToolNotFoundError) {
            return {
              response: jsonRpcError(id, -32601, err.message, {
                code: "TOOL_NOT_FOUND",
                tool: err.toolName,
              }),
            };
          }
          const safeMsg = this.deps.redactor.redactText(
            err instanceof Error ? err.message : String(err),
          ).text;
          return { response: jsonRpcError(id, -32603, safeMsg) };
        } finally {
          this.deps.delegationControllers.unregister(callContext.span_id);
        }
      }

      case "resources/list": {
        return { response: jsonRpcResult(id, { resources: MCP_RESOURCES }) };
      }

      case "resources/templates/list": {
        return { response: jsonRpcResult(id, { resourceTemplates: MCP_RESOURCE_TEMPLATES }) };
      }

      case "resources/read": {
        const uri =
          params !== null && typeof params === "object"
            ? (params as Record<string, unknown>).uri
            : undefined;
        if (typeof uri !== "string" || uri.trim().length === 0) {
          return {
            response: jsonRpcError(id, -32602, "resources/read requires 'uri' string"),
          };
        }
        const result = await readMcpResource(uri.trim(), existingSession, {
          workspaceRepo: this.deps.workspaceRepo,
          memoryRepo: this.deps.memoryRepo,
          fileLockManager: this.deps.fileLockManager,
          syncer: this.deps.syncer,
          redactor: this.deps.redactor,
          getEffectivePolicy: this.deps.getEffectivePolicy,
          getLocalOnly: this.deps.getLocalOnly,
          getAgents: this.deps.getAgents,
        });
        if (!result) {
          return {
            response: jsonRpcError(id, -32002, `Resource not found: ${uri}`),
          };
        }
        return { response: jsonRpcResult(id, result) };
      }

      case "resources/subscribe": {
        const uri =
          params !== null && typeof params === "object"
            ? (params as Record<string, unknown>).uri
            : undefined;
        if (typeof uri !== "string" || uri.trim().length === 0) {
          return {
            response: jsonRpcError(id, -32602, "resources/subscribe requires 'uri' string"),
          };
        }
        if (existingSession) {
          existingSession.subscriptions.add(uri.trim());
        }
        return { response: jsonRpcResult(id, {}) };
      }

      case "resources/unsubscribe": {
        const uri =
          params !== null && typeof params === "object"
            ? (params as Record<string, unknown>).uri
            : undefined;
        if (typeof uri === "string" && existingSession) {
          existingSession.subscriptions.delete(uri.trim());
        }
        return { response: jsonRpcResult(id, {}) };
      }

      case "prompts/list": {
        return { response: jsonRpcResult(id, { prompts: MCP_PROMPTS }) };
      }

      case "prompts/get": {
        const p =
          params !== null && typeof params === "object" ? (params as Record<string, unknown>) : {};
        const name = typeof p.name === "string" ? p.name : "";
        const args =
          p.arguments !== null && typeof p.arguments === "object"
            ? (p.arguments as Record<string, unknown>)
            : {};
        const prompt = getMcpPrompt(name, args);
        if (!prompt) {
          return { response: jsonRpcError(id, -32602, `Unknown prompt: ${name}`) };
        }
        return { response: jsonRpcResult(id, prompt) };
      }

      default: {
        return {
          response: jsonRpcError(id, -32601, `Method not found: '${method}'`),
        };
      }
    }
  }
}

function workspaceIdOrNull(val: string | null): string | null {
  return val !== null && val.length > 0 ? val : null;
}
