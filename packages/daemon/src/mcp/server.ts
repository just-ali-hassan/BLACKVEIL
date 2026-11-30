import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { RustDriverRpcClient } from "@blackveil/adapters";
import {
  type ActionLogRepository,
  type ApprovalManager,
  type ContextSyncer,
  canonicalizeTargetPath,
  type DatabaseAdapter,
  type EffectivePolicy,
  type FileLockManager,
  isPathWithinRoot,
  type MemoryRepository,
  type PolicyPipeline,
  type SecretRedactionFilter,
  type SnapshotManager,
  type SpanFinalizeReceipt,
  type WorkspaceRepository,
} from "@blackveil/core";
import {
  BLACKVEIL_API_VERSION,
  type CallContext,
  deriveShortId,
  generateId,
  SpanIdSchema,
  TraceIdSchema,
  WorkspaceIdSchema,
  z,
} from "@blackveil/shared";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { AgentsYaml } from "../config/schemas.js";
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
  readonly actionLogRepo: ActionLogRepository;
  readonly fileLockManager: FileLockManager;
  readonly snapshotManager: SnapshotManager;
  readonly approvalManager: ApprovalManager;
  readonly policyPipeline: PolicyPipeline;
  readonly syncer: ContextSyncer;
  readonly redactor: SecretRedactionFilter;
  readonly logger: DaemonLogger;
  readonly callSigKey?: Buffer;
  readonly getDriverClient: () => RustDriverRpcClient | null;
  readonly getEffectivePolicy: () => EffectivePolicy;
  readonly getLocalOnly: () => boolean;
  readonly getAgents: () => AgentsYaml;
}

export class InvalidCallSigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidCallSigError";
  }
}

export interface DelegationSigPayload {
  readonly traceId: string;
  readonly spanId: string;
  readonly depth: number;
  readonly parentAgent: string;
  readonly clientId: string;
}

export function signDelegationCallSig(key: Buffer, payload: DelegationSigPayload): string {
  const canonical = `${payload.traceId}|${payload.spanId}|${payload.depth}|${payload.parentAgent}|${payload.clientId}`;
  return createHmac("sha256", key).update(canonical, "utf8").digest("base64url");
}

interface VerifiedDelegationContext {
  readonly traceId: string;
  readonly parentSpanId: string;
  readonly depth: number;
  readonly parentAgent: string;
  readonly clientId: string;
  readonly untrustedSource: string | null;
}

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

  private verifyDelegationHeadersIfPresent(
    request: FastifyRequest,
  ): VerifiedDelegationContext | null {
    const rawSig = headerString(request.headers["x-blackveil-call-sig"]);
    if (rawSig === undefined) {
      // Without BLACKVEIL_CALL_SIG, ignore all caller-supplied X-Blackveil-* delegation/identity headers.
      return null;
    }

    const traceId = headerString(request.headers["x-blackveil-trace-id"])?.trim() ?? "";
    const parentSpanId = headerString(request.headers["x-blackveil-span-id"])?.trim() ?? "";
    const rawDepth = headerString(request.headers["x-blackveil-depth"])?.trim() ?? "";
    const parentAgent = headerString(request.headers["x-blackveil-parent-agent"])?.trim() ?? "";
    const explicitClient = headerString(request.headers["x-blackveil-client-id"])?.trim() ?? "";

    if (
      !TraceIdSchema.safeParse(traceId).success ||
      !SpanIdSchema.safeParse(parentSpanId).success ||
      parentAgent.length === 0 ||
      explicitClient.length === 0
    ) {
      throw new InvalidCallSigError("BLACKVEIL_CALL_SIG missing required delegation headers");
    }

    const claimedParentDepth = Number.parseInt(rawDepth, 10);
    if (!Number.isInteger(claimedParentDepth) || claimedParentDepth < 0 || claimedParentDepth > 5) {
      throw new InvalidCallSigError("BLACKVEIL_CALL_SIG invalid depth header");
    }

    const expectedSig = signDelegationCallSig(this.callSigKey, {
      traceId,
      spanId: parentSpanId,
      depth: claimedParentDepth,
      parentAgent,
      clientId: explicitClient,
    });

    const actualBuf = Buffer.from(rawSig.trim(), "utf8");
    const expectedBuf = Buffer.from(expectedSig, "utf8");
    if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
      throw new InvalidCallSigError("Invalid BLACKVEIL_CALL_SIG signature");
    }

    // Verify active parent span and compute child depth + inherited taint server-side.
    const parentRow = this.deps.db.raw
      .prepare<
        [string],
        {
          trace_id: string;
          depth: number;
          agent_id: string;
          status: string;
          untrusted_source: string | null;
        }
      >(
        "SELECT trace_id, depth, agent_id, status, untrusted_source FROM spans WHERE span_id = ? LIMIT 1",
      )
      .get(parentSpanId);

    if (
      !parentRow ||
      parentRow.trace_id !== traceId ||
      parentRow.status !== "running" ||
      parentRow.depth !== claimedParentDepth ||
      parentRow.agent_id !== parentAgent
    ) {
      throw new InvalidCallSigError("BLACKVEIL_CALL_SIG parent span is not active or mismatched");
    }

    const childDepth = parentRow.depth + 1;
    if (childDepth > 5) {
      throw new InvalidCallSigError(`Delegation depth ${childDepth} exceeds max ceiling 5`);
    }

    return {
      traceId,
      parentSpanId,
      depth: childDepth,
      parentAgent,
      clientId: normalizeMcpClientId(explicitClient),
      untrustedSource: parentRow.untrusted_source,
    };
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
    verifiedDelegation?: VerifiedDelegationContext | null;
    allowPathInference?: boolean;
  }): string | null {
    if (params.session !== null) {
      // Active sessions keep their server-bound workspace_id (never silently elevate unbound sessions via target paths).
      return params.session.workspaceId;
    }

    if (params.verifiedDelegation) {
      const headerWs = headerString(params.request.headers["x-blackveil-workspace-id"]);
      if (headerWs && WorkspaceIdSchema.safeParse(headerWs).success) {
        return headerWs;
      }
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
    verifiedDelegation: VerifiedDelegationContext | null;
    workspaceId: string | null;
  }): CallContext {
    const delegation = params.verifiedDelegation;
    const traceId = delegation ? delegation.traceId : params.session.traceId;
    const parentSpanId = delegation ? delegation.parentSpanId : null;
    const spanId = generateId("spn");
    const depth = delegation ? delegation.depth : 0;
    const agentId = delegation ? delegation.clientId : params.session.clientId;
    const callChain =
      delegation && delegation.parentAgent !== agentId
        ? [delegation.parentAgent, agentId]
        : [agentId];

    // Monotonic taint inheritance from session AND verified parent delegation span.
    const inheritedUntrustedSource =
      params.session.untrustedSource ?? delegation?.untrustedSource ?? null;

    const workspace =
      workspaceIdOrNull(params.workspaceId) !== null
        ? this.deps.workspaceRepo.getById(params.workspaceId as string)
        : null;
    const defaults = this.deps.getAgents().defaults;
    const trustPreset = workspace?.trustPreset ?? this.deps.getEffectivePolicy().defaultTrustPreset;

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
      remaining_tokens: params.session.remainingTokens,
      remaining_usd: params.session.remainingUsd,
      untrusted_source: inheritedUntrustedSource,
      workspace_id: params.workspaceId,
      trust_preset: trustPreset,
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

    const now = Date.now();
    this.deps.db.transaction(() => {
      this.deps.db.raw
        .prepare(
          `INSERT OR IGNORE INTO traces (
            trace_id, short_id, workspace_id, root_agent, status,
            token_cap, usd_cap, started_at
          ) VALUES (?, ?, ?, ?, 'running', ?, ?, ?)`,
        )
        .run(
          ctx.trace_id,
          deriveShortId(ctx.trace_id),
          ctx.workspace_id,
          ctx.agent_id,
          Math.max(1, ctx.remaining_tokens),
          Math.max(0, ctx.remaining_usd),
          now,
        );

      const safeParent =
        ctx.parent_span_id !== null &&
        this.deps.db.raw
          .prepare("SELECT 1 FROM spans WHERE span_id = ? LIMIT 1")
          .get(ctx.parent_span_id) !== undefined
          ? ctx.parent_span_id
          : null;

      this.deps.db.raw
        .prepare(
          `INSERT OR IGNORE INTO spans (
            span_id, short_id, trace_id, parent_span_id, depth, agent_id,
            tool_name, risk_tier, status, started_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 'running', ?)`,
        )
        .run(
          ctx.span_id,
          deriveShortId(ctx.span_id),
          ctx.trace_id,
          safeParent,
          Math.min(5, Math.max(0, ctx.depth)),
          ctx.agent_id,
          toolName,
          now,
        );
    });
    return true;
  }

  private finalizeSpanRow(spanId: string, receipt: SpanFinalizeReceipt): void {
    if (this.deps.db.isClosed) return;
    try {
      this.deps.db.transaction(() => {
        this.deps.db.raw
          .prepare(
            `UPDATE spans
             SET risk_tier = ?, status = ?, guard_code = ?, untrusted_source = ?,
                 lock_wait_ms = ?, duration_ms = ?, ended_at = ?
             WHERE span_id = ?`,
          )
          .run(
            receipt.riskTier,
            receipt.status,
            receipt.guardCode,
            receipt.untrustedSource,
            receipt.lockWaitMs,
            receipt.durationMs,
            Date.now(),
            spanId,
          );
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

    let verifiedDelegation: VerifiedDelegationContext | null = null;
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
          errorCode: "POLICY_DENIED",
          summary: `Rejected invalid BLACKVEIL_CALL_SIG: ${err.message}`,
        });
        return reply
          .code(403)
          .send(jsonRpcError(frame.id ?? 0, -32003, err.message, { code: "INVALID_CALL_SIG" }));
      }
      throw err;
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
        { signal: abortController.signal, verifiedDelegation },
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
      signal: AbortSignal;
      verifiedDelegation: VerifiedDelegationContext | null;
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
          maxTokens: defaults.max_trace_tokens,
          maxUsd: defaults.max_trace_usd,
          untrustedSource: execOpts.verifiedDelegation?.untrustedSource ?? null,
        });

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
          actionLogRepo: this.deps.actionLogRepo,
          fileLockManager: this.deps.fileLockManager,
          snapshotManager: this.deps.snapshotManager,
          approvalManager: this.deps.approvalManager,
          policyPipeline: this.deps.policyPipeline,
          syncer: this.deps.syncer,
          redactor: this.deps.redactor,
          getDriverClient: this.deps.getDriverClient,
          ...(execOpts.onProgress !== undefined ? { onProgress: execOpts.onProgress } : {}),
        };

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
          const outputBytes = Buffer.byteLength(envelope.content[0]?.text ?? "", "utf8");
          const estimatedTokens = Math.max(1, Math.ceil(outputBytes / 4));
          this.sessionManager.recordToolOutcome(existingSession, {
            untrustedSource: responseUntrustedSource,
            tokensUsed: estimatedTokens,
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
              untrustedSource: responseUntrustedSource,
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
