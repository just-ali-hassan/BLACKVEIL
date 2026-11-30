import {
  type AgentAdapter,
  type AgentHealthCheckResult,
  type AgentInvocationResult,
  type AgentStreamEvent,
  type AgentTaskRequest,
  buildExternalMcpToolName,
  computeToolSchemaHash,
  type McpSchemaPinStore,
  type McpToolPinRecord,
  PolicyGuardError,
  type SecretRedactionFilter,
  type SecretResolver,
  sanitizeMcpToolDescription,
  wrapUntrustedData,
} from "@blackveil/core";
import type { CallContext, McpAgentConfig, MergedAgentEntry } from "@blackveil/shared";
import type { RustDriverRpcClient } from "../rust-driver-rpc/client.js";
import type { JobExitedNotification, ProcOutputNotification } from "../rust-driver-rpc/types.js";
import { assertDirectExecutable, SAFE_ENV_ALLOWLIST } from "./headless-cli-adapter.js";
import {
  assertNoUnsafeRedirect,
  type DnsLookupFn,
  type OutboundUrlGuardOptions,
  validateOutboundUrl,
} from "./network-guard.js";

const MCP_PROTOCOL_VERSION = "2024-11-05" as const;
const MAX_MCP_RESULT_BYTES = 64 * 1024;
const FORBIDDEN_ALLOWLIST_ENV_KEYS = new Set([
  "BLACKVEIL_AUTH_TOKEN",
  "NODE_OPTIONS",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
]);

export interface McpDiscoveredTool {
  readonly name: string;
  readonly namespacedName: string;
  readonly description: string;
  readonly sanitizedDescription: string;
  readonly inputSchema: Record<string, unknown>;
  readonly annotations?: Record<string, unknown>;
  readonly schemaSha256: string;
  readonly pinnedSha256: string | null;
  readonly driftDetected: boolean;
}

export interface McpClientAdapterOptions {
  readonly agent: MergedAgentEntry & { readonly config: McpAgentConfig };
  readonly getDriverClient: () => RustDriverRpcClient | null;
  readonly secretResolver: SecretResolver;
  readonly redactor: SecretRedactionFilter;
  readonly pinStore: McpSchemaPinStore;
  readonly autoPinOnFirstTrust?: boolean;
  readonly getLocalOnly?: () => boolean;
  readonly getDaemonPort?: () => number;
  readonly fetchFn?: typeof fetch;
  readonly lookupFn?: DnsLookupFn;
  readonly signDelegationCallSig?: (payload: {
    traceId: string;
    spanId: string;
    depth: number;
    parentAgent: string;
    clientId: string;
    callChain?: readonly string[];
    remainingTokens?: number;
    remainingUsd?: number;
    untrustedSource?: string | null;
    workspaceId?: string | null;
    scopePaths?: readonly string[];
    worktreePath?: string;
    ttlMs?: number;
  }) => string;
  readonly onSecurityAudit?: (event: {
    eventType: string;
    errorCode?: string;
    status?: "blocked" | "ok";
    level?: "info" | "warn" | "error";
    summary: string;
    meta?: Record<string, unknown>;
  }) => void;
}

interface RawMcpTool {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

interface PendingRpc {
  resolve: (val: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

function buildStdioAllowlist(extra: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const key of [...SAFE_ENV_ALLOWLIST, ...extra]) {
    const upper = key.trim().toUpperCase();
    if (!upper || FORBIDDEN_ALLOWLIST_ENV_KEYS.has(upper) || seen.has(upper)) continue;
    seen.add(upper);
    out.push(upper);
  }
  return out;
}

function isToolPermittedByFilters(toolName: string, config: McpAgentConfig): boolean {
  if (config.blocked_tools.includes(toolName)) {
    return false;
  }
  if (config.allowed_tools.length > 0 && !config.allowed_tools.includes(toolName)) {
    return false;
  }
  return true;
}

function extractMcpContentText(
  result: unknown,
  redactor: SecretRedactionFilter,
): { text: string; truncated: boolean } {
  if (result === null || typeof result !== "object") {
    const raw = redactor.redactText(String(result ?? "")).text;
    return {
      text: raw.slice(0, MAX_MCP_RESULT_BYTES),
      truncated: raw.length > MAX_MCP_RESULT_BYTES,
    };
  }

  const obj = result as Record<string, unknown>;
  const parts: string[] = [];

  if (Array.isArray(obj.content)) {
    for (const item of obj.content) {
      if (!item || typeof item !== "object") continue;
      const block = item as Record<string, unknown>;
      const type = typeof block.type === "string" ? block.type : "unknown";
      if (type === "text" && typeof block.text === "string") {
        parts.push(redactor.redactText(block.text).text);
      } else if (type === "image" || type === "audio") {
        const mime = typeof block.mimeType === "string" ? block.mimeType : "unknown";
        parts.push(`[BINARY_MEDIA_STRIPPED:${type}:${mime}]`);
      } else if (type === "resource") {
        const resObj =
          typeof block.resource === "object" && block.resource !== null
            ? (block.resource as Record<string, unknown>)
            : null;
        if (resObj && typeof resObj.text === "string") {
          parts.push(redactor.redactText(resObj.text).text);
        } else {
          const mime =
            resObj && typeof resObj.mimeType === "string"
              ? resObj.mimeType
              : "application/octet-stream";
          parts.push(`[BINARY_RESOURCE_STRIPPED:${mime}]`);
        }
      } else {
        parts.push(redactor.redactText(JSON.stringify(block)).text);
      }
    }
  } else {
    parts.push(redactor.redactText(JSON.stringify(obj)).text);
  }

  const combined = parts.join("\n");
  const byteLen = Buffer.byteLength(combined, "utf8");
  if (byteLen <= MAX_MCP_RESULT_BYTES) {
    return { text: combined, truncated: false };
  }
  const capped = Buffer.from(combined, "utf8").subarray(0, MAX_MCP_RESULT_BYTES).toString("utf8");
  return { text: `${capped}\n[TRUNCATED:64KB_CAP]`, truncated: true };
}

/**
 * `McpClientAdapter` (`docs/MCP_CONNECTION.md` §4):
 * Connects to external MCP servers via `stdio` (spawned inside `blackveil-driver` Job Objects)
 * or `streamable_http` (gated by `LOCAL_ONLY_BLOCKED` & loopback/redirect guards),
 * enforcing deterministic SHA-256 tool schema pinning (anti-rug-pull) and untrusted provenance tagging.
 */
export class McpClientAdapter implements AgentAdapter {
  readonly agentId: string;
  readonly adapterKind = "mcp_client" as const;

  private readonly agent: MergedAgentEntry & { readonly config: McpAgentConfig };
  private readonly getDriverClient: () => RustDriverRpcClient | null;
  private readonly secretResolver: SecretResolver;
  private readonly redactor: SecretRedactionFilter;
  private readonly pinStore: McpSchemaPinStore;
  private readonly autoPinOnFirstTrust: boolean;
  private readonly getLocalOnly: () => boolean;
  private readonly getDaemonPort: () => number;
  private readonly fetchFn: typeof fetch;
  private readonly lookupFn: DnsLookupFn | undefined;
  private readonly signDelegationCallSig: McpClientAdapterOptions["signDelegationCallSig"];
  private readonly onSecurityAudit: McpClientAdapterOptions["onSecurityAudit"];

  private nextRpcId = 1;
  private initialized = false;
  private serverVersion: string | null = null;
  private httpSessionId: string | null = null;
  private cachedHttpApiKey: string | null = null;
  private activeHttpControllers = new Map<string, AbortController>();

  // Stdio transport state
  private stdioJobId: string | null = null;
  private stdioSpanId: string | null = null;
  private stdioStdoutBuf = "";
  private stdioPending = new Map<number, PendingRpc>();
  private offProcOutput: (() => void) | null = null;
  private offJobExited: (() => void) | null = null;

  constructor(options: McpClientAdapterOptions) {
    this.agent = options.agent;
    this.agentId = options.agent.id;
    this.getDriverClient = options.getDriverClient;
    this.secretResolver = options.secretResolver;
    this.redactor = options.redactor;
    this.pinStore = options.pinStore;
    this.autoPinOnFirstTrust = options.autoPinOnFirstTrust ?? true;
    this.getLocalOnly = options.getLocalOnly ?? (() => false);
    this.getDaemonPort = options.getDaemonPort ?? (() => 0);
    this.fetchFn = options.fetchFn ?? fetch;
    this.lookupFn = options.lookupFn;
    this.signDelegationCallSig = options.signDelegationCallSig;
    this.onSecurityAudit = options.onSecurityAudit;
  }

  private getUrlGuardOptions(): OutboundUrlGuardOptions {
    return {
      agentId: this.agentId,
      networkScope: this.agent.config.network_scope,
      localOnlyCompatible: this.agent.local_only_compatible,
      localOnly: this.getLocalOnly(),
      daemonPort: this.getDaemonPort(),
      ...(this.lookupFn !== undefined ? { lookupFn: this.lookupFn } : {}),
      onBlocked: (code, reason, url) => {
        this.onSecurityAudit?.({
          eventType: code,
          errorCode: code,
          summary: reason,
          meta: { agent_id: this.agentId, target_origin: url },
        });
      },
    };
  }

  private async ensureConnected(
    signal?: AbortSignal,
    timeoutMsOverride?: number,
    delegationContext?: { callCtx: CallContext; cwd?: string },
  ): Promise<void> {
    if (this.getLocalOnly() && !this.agent.local_only_compatible) {
      const reason = `MCP server '${this.agentId}' (${this.agent.config.network_scope}) blocked in Local-Only Mode`;
      this.onSecurityAudit?.({
        eventType: "LOCAL_ONLY_BLOCKED",
        errorCode: "LOCAL_ONLY_BLOCKED",
        summary: reason,
        meta: { agent_id: this.agentId },
      });
      throw new PolicyGuardError("LOCAL_ONLY_BLOCKED", reason, { stage: 1 });
    }

    if (this.initialized) {
      if (this.agent.config.mcp_mode === "stdio" && this.stdioJobId === null) {
        this.initialized = false;
      } else {
        return;
      }
    }

    if (this.agent.config.mcp_mode === "streamable_http") {
      if (!this.agent.config.server_url) {
        throw new PolicyGuardError(
          "VALIDATION_ERROR",
          `MCP server '${this.agentId}' missing server_url`,
          { stage: 2 },
        );
      }
      await validateOutboundUrl(this.agent.config.server_url, this.getUrlGuardOptions());

      if (this.agent.config.secret_ref) {
        const key = await this.secretResolver.resolveSecretRef(this.agent.config.secret_ref);
        if (key === null || key.length === 0) {
          throw new PolicyGuardError(
            "UNAUTHORIZED",
            `Missing credential for MCP server '${this.agentId}' (${this.agent.config.secret_ref})`,
            { stage: 1 },
          );
        }
        this.redactor.registerSecret(key, `agent:${this.agentId}`);
        this.cachedHttpApiKey = key;
      }
    } else {
      await this.spawnStdioServer(delegationContext, signal);
    }

    const timeoutMs = timeoutMsOverride ?? this.agent.timeout_ms;
    const initResult = (await this.sendRpc(
      "initialize",
      {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: {
          name: "blackveil-os",
          version: "0.3.0",
        },
      },
      timeoutMs,
      signal,
      delegationContext?.callCtx,
    )) as { serverInfo?: { version?: string; name?: string } } | undefined;

    this.serverVersion = initResult?.serverInfo?.version ?? initResult?.serverInfo?.name ?? null;
    await this.sendNotification("notifications/initialized", {}, signal);
    this.initialized = true;
  }

  private async spawnStdioServer(
    delegationContext?: {
      callCtx: CallContext;
      cwd?: string;
    },
    signal?: AbortSignal,
  ): Promise<void> {
    if (signal?.aborted) {
      throw new PolicyGuardError("IDLE_TIMEOUT", `Stdio MCP server '${this.agentId}' aborted`, {
        stage: 8,
      });
    }

    const driver = this.getDriverClient();
    if (driver?.currentStatus !== "ready") {
      throw new PolicyGuardError(
        "SAFE_MODE_ACTIVE",
        `blackveil-driver unavailable; stdio MCP server '${this.agentId}' requires Job Object containment`,
        { stage: 8, retryable: true },
      );
    }

    const command = this.agent.config.command;
    if (!command) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `Stdio MCP server '${this.agentId}' missing command`,
        { stage: 2 },
      );
    }

    assertDirectExecutable(command, this.agent.config.args);

    const envOverrides: Record<string, string> = {
      TERM: "dumb",
      NO_COLOR: "1",
      CI: "1",
    };

    if (delegationContext?.callCtx) {
      const ctx = delegationContext.callCtx;
      envOverrides.BLACKVEIL_TRACE_ID = ctx.trace_id;
      envOverrides.BLACKVEIL_SPAN_ID = ctx.span_id;
      envOverrides.BLACKVEIL_DEPTH = String(ctx.depth);
      envOverrides.BLACKVEIL_PARENT_AGENT = ctx.agent_id;
      envOverrides.BLACKVEIL_CLIENT_ID = this.agentId;
      if (this.signDelegationCallSig) {
        envOverrides.BLACKVEIL_CALL_SIG = this.signDelegationCallSig({
          traceId: ctx.trace_id,
          spanId: ctx.span_id,
          depth: ctx.depth,
          parentAgent: ctx.agent_id,
          clientId: this.agentId,
          callChain: ctx.call_chain,
          remainingTokens: ctx.remaining_tokens,
          remainingUsd: ctx.remaining_usd,
          untrustedSource: ctx.untrusted_source,
          workspaceId: ctx.workspace_id,
          ...(ctx.scope_paths !== undefined ? { scopePaths: ctx.scope_paths } : {}),
          ...(ctx.effective_workspace_root !== undefined
            ? { worktreePath: ctx.effective_workspace_root }
            : {}),
          ttlMs: this.agent.timeout_ms + 60_000,
        });
      }
    }

    if (this.agent.config.secret_ref) {
      const secretVal = await this.secretResolver.resolveSecretRef(this.agent.config.secret_ref);
      if (secretVal === null || secretVal.length === 0) {
        throw new PolicyGuardError(
          "UNAUTHORIZED",
          `Missing credential for MCP server '${this.agentId}' (${this.agent.config.secret_ref})`,
          { stage: 1 },
        );
      }
      this.redactor.registerSecret(secretVal, `agent:${this.agentId}`);
      const envName = this.agent.config.secret_env_var ?? "MCP_API_KEY";
      envOverrides[envName] = secretVal;
    }

    if (signal?.aborted) {
      throw new PolicyGuardError("IDLE_TIMEOUT", `Stdio MCP server '${this.agentId}' aborted`, {
        stage: 8,
      });
    }

    const spanId = `spn_mcp_${this.agentId}_${Date.now()}`;
    this.stdioSpanId = spanId;
    this.stdioStdoutBuf = "";

    this.offProcOutput = driver.on("proc_output", (evt) => this.handleStdioOutput(evt));
    this.offJobExited = driver.on("job_exited", (evt) => this.handleStdioExit(evt));

    const spawned = await driver.proc.spawn({
      span_id: spanId,
      cmd: command,
      args: [...this.agent.config.args],
      cwd: delegationContext?.cwd ?? process.cwd(),
      env_allowlist: buildStdioAllowlist(this.agent.config.env_allowlist),
      env_overrides: envOverrides,
      pty: false,
    });
    if (signal?.aborted) {
      await driver.proc.killJob({ job_id: spawned.job_id, reason: "aborted" }).catch(() => {});
      this.offProcOutput?.();
      this.offProcOutput = null;
      this.offJobExited?.();
      this.offJobExited = null;
      throw new PolicyGuardError("IDLE_TIMEOUT", `Stdio MCP server '${this.agentId}' aborted`, {
        stage: 8,
      });
    }
    this.stdioJobId = spawned.job_id;
  }

  private handleStdioOutput(evt: ProcOutputNotification): void {
    if (evt.span_id !== this.stdioSpanId || evt.job_id !== this.stdioJobId) return;
    if (evt.stream === "stderr") return;

    const text =
      evt.encoding === "base64" ? Buffer.from(evt.chunk, "base64").toString("utf8") : evt.chunk;
    this.stdioStdoutBuf += text;

    let nlIdx = this.stdioStdoutBuf.indexOf("\n");
    while (nlIdx !== -1) {
      const line = this.stdioStdoutBuf.slice(0, nlIdx).trim();
      this.stdioStdoutBuf = this.stdioStdoutBuf.slice(nlIdx + 1);
      nlIdx = this.stdioStdoutBuf.indexOf("\n");
      if (!line) continue;
      this.processStdioFrame(line);
    }
  }

  private processStdioFrame(line: string): void {
    let frame: Record<string, unknown>;
    try {
      frame = JSON.parse(line) as Record<string, unknown>;
    } catch {
      return;
    }

    const id = frame.id;
    const method = typeof frame.method === "string" ? frame.method : null;

    // Reject unsolicited server-initiated sampling/elicitation requests per docs/MCP_CONNECTION.md §4.1.
    if (method !== null && (typeof id === "number" || typeof id === "string")) {
      const driver = this.getDriverClient();
      if (driver?.currentStatus === "ready" && this.stdioJobId) {
        const reply = JSON.stringify({
          jsonrpc: "2.0",
          id,
          error: {
            code: -32601,
            message: `Client does not support server-initiated '${method}'`,
          },
        });
        void driver.proc
          .writeStdin({
            job_id: this.stdioJobId,
            data: `${reply}\n`,
            encoding: "utf8",
            close_stdin: false,
          })
          .catch(() => {});
      }
      return;
    }

    if (typeof id === "number") {
      const pending = this.stdioPending.get(id);
      if (!pending) return;
      this.stdioPending.delete(id);
      clearTimeout(pending.timer);
      if (frame.error && typeof frame.error === "object") {
        const errObj = frame.error as { code?: number; message?: string };
        pending.reject(
          new PolicyGuardError(
            "INTERNAL_ERROR",
            this.redactor.redactText(errObj.message ?? "MCP server error").text,
            { stage: 8, details: { mcp_error_code: errObj.code } },
          ),
        );
      } else {
        pending.resolve(frame.result);
      }
    }
  }

  private handleStdioExit(evt: JobExitedNotification): void {
    if (evt.span_id !== this.stdioSpanId || evt.job_id !== this.stdioJobId) return;
    this.stdioJobId = null;
    this.initialized = false;
    for (const [id, pending] of this.stdioPending.entries()) {
      clearTimeout(pending.timer);
      pending.reject(
        new PolicyGuardError(
          "INTERNAL_ERROR",
          `Stdio MCP server '${this.agentId}' exited (${evt.killed_by}, code=${evt.exit_code})`,
          { stage: 8 },
        ),
      );
      this.stdioPending.delete(id);
    }
  }

  private async sendNotification(
    method: string,
    params: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<void> {
    const payload = { jsonrpc: "2.0", method, params };
    if (this.agent.config.mcp_mode === "stdio") {
      if (signal?.aborted) {
        throw new PolicyGuardError("IDLE_TIMEOUT", `MCP RPC '${method}' aborted`, { stage: 8 });
      }
      const driver = this.getDriverClient();
      if (driver?.currentStatus !== "ready" || !this.stdioJobId) return;
      await driver.proc.writeStdin({
        job_id: this.stdioJobId,
        data: `${JSON.stringify(payload)}\n`,
        encoding: "utf8",
        close_stdin: false,
      });
      return;
    }

    if (!this.agent.config.server_url) return;
    const guardOpts = this.getUrlGuardOptions();
    const { url, fetchUrl, hostHeader } = await validateOutboundUrl(
      this.agent.config.server_url,
      guardOpts,
    );
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...(hostHeader !== null ? { Host: hostHeader } : {}),
    };
    if (this.httpSessionId) headers["Mcp-Session-Id"] = this.httpSessionId;
    if (this.cachedHttpApiKey) headers.Authorization = `Bearer ${this.cachedHttpApiKey}`;

    const res = await this.fetchFn(fetchUrl.href, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      redirect: "manual",
      ...(signal ? { signal } : {}),
    });
    await assertNoUnsafeRedirect(res, url, guardOpts);
    await res.body?.cancel().catch(() => {});
  }

  private async sendRpc(
    method: string,
    params: Record<string, unknown>,
    timeoutMs: number,
    signal?: AbortSignal,
    callCtx?: CallContext,
  ): Promise<unknown> {
    const id = this.nextRpcId++;
    const payload = { jsonrpc: "2.0", id, method, params };

    if (this.agent.config.mcp_mode === "stdio") {
      if (signal?.aborted) {
        throw new PolicyGuardError("IDLE_TIMEOUT", `MCP RPC '${method}' aborted`, { stage: 8 });
      }
      const driver = this.getDriverClient();
      if (driver?.currentStatus !== "ready" || !this.stdioJobId) {
        throw new PolicyGuardError("SAFE_MODE_ACTIVE", "Stdio MCP process is not running", {
          stage: 8,
        });
      }

      return new Promise<unknown>((resolve, reject) => {
        const onAbort = (): void => {
          const entry = this.stdioPending.get(id);
          if (entry) {
            this.stdioPending.delete(id);
            clearTimeout(entry.timer);
          }
          reject(new PolicyGuardError("IDLE_TIMEOUT", `MCP RPC '${method}' aborted`, { stage: 8 }));
        };

        const timer = setTimeout(() => {
          this.stdioPending.delete(id);
          signal?.removeEventListener("abort", onAbort);
          reject(
            new PolicyGuardError(
              "IDLE_TIMEOUT",
              `MCP RPC '${method}' timed out after ${timeoutMs} ms`,
              { stage: 8 },
            ),
          );
        }, timeoutMs);
        timer.unref();

        signal?.addEventListener("abort", onAbort, { once: true });

        this.stdioPending.set(id, {
          timer,
          resolve: (v) => {
            signal?.removeEventListener("abort", onAbort);
            resolve(v);
          },
          reject: (e) => {
            signal?.removeEventListener("abort", onAbort);
            reject(e);
          },
        });

        void driver.proc
          .writeStdin({
            job_id: this.stdioJobId as string,
            data: `${JSON.stringify(payload)}\n`,
            encoding: "utf8",
            close_stdin: false,
          })
          .catch((err) => {
            const entry = this.stdioPending.get(id);
            if (entry) {
              this.stdioPending.delete(id);
              clearTimeout(entry.timer);
              signal?.removeEventListener("abort", onAbort);
              entry.reject(err instanceof Error ? err : new Error(String(err)));
            }
          });
      });
    }

    // Streamable HTTP transport
    const serverUrl = this.agent.config.server_url;
    if (!serverUrl) {
      throw new PolicyGuardError("VALIDATION_ERROR", `Missing server_url for '${this.agentId}'`, {
        stage: 2,
      });
    }

    const guardOpts = this.getUrlGuardOptions();
    const { url, fetchUrl, hostHeader } = await validateOutboundUrl(serverUrl, guardOpts);
    const controller = new AbortController();
    const ctrlKey = `${method}:${id}`;
    this.activeHttpControllers.set(ctrlKey, controller);

    const onParentAbort = (): void => controller.abort(signal?.reason);
    signal?.addEventListener("abort", onParentAbort, { once: true });
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    timer.unref();

    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        ...(hostHeader !== null ? { Host: hostHeader } : {}),
      };
      if (this.httpSessionId) headers["Mcp-Session-Id"] = this.httpSessionId;
      if (this.cachedHttpApiKey) headers.Authorization = `Bearer ${this.cachedHttpApiKey}`;
      if (callCtx && this.signDelegationCallSig) {
        headers["X-Blackveil-Trace-Id"] = callCtx.trace_id;
        headers["X-Blackveil-Span-Id"] = callCtx.span_id;
        headers["X-Blackveil-Depth"] = String(callCtx.depth);
        headers["X-Blackveil-Parent-Agent"] = callCtx.agent_id;
        headers["X-Blackveil-Client-Id"] = this.agentId;
        headers["X-Blackveil-Call-Sig"] = this.signDelegationCallSig({
          traceId: callCtx.trace_id,
          spanId: callCtx.span_id,
          depth: callCtx.depth,
          parentAgent: callCtx.agent_id,
          clientId: this.agentId,
          callChain: callCtx.call_chain,
          remainingTokens: callCtx.remaining_tokens,
          remainingUsd: callCtx.remaining_usd,
          untrustedSource: callCtx.untrusted_source,
          workspaceId: callCtx.workspace_id,
          ...(callCtx.scope_paths !== undefined ? { scopePaths: callCtx.scope_paths } : {}),
          ...(callCtx.effective_workspace_root !== undefined
            ? { worktreePath: callCtx.effective_workspace_root }
            : {}),
          ttlMs: this.agent.timeout_ms + 60_000,
        });
      }

      const res = await this.fetchFn(fetchUrl.href, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        redirect: "manual",
        signal: controller.signal,
      });

      await assertNoUnsafeRedirect(res, url, guardOpts);

      const sessionHeader = res.headers.get("mcp-session-id");
      if (sessionHeader) {
        this.httpSessionId = sessionHeader;
      }

      if (!res.ok) {
        const errText = this.redactor.redactText(await res.text().catch(() => "")).text;
        throw new PolicyGuardError(
          res.status === 401 || res.status === 403 ? "UNAUTHORIZED" : "INTERNAL_ERROR",
          `MCP HTTP ${res.status} from '${this.agentId}': ${errText.slice(0, 256)}`,
          { stage: 8 },
        );
      }

      const contentType = (res.headers.get("content-type") ?? "").toLowerCase();
      let rpcResponse: Record<string, unknown> | null = null;

      if (contentType.includes("text/event-stream")) {
        const sseText = await res.text();
        const blocks = sseText.split(/\r?\n\r?\n/);
        for (const block of blocks) {
          const dataLines = block
            .split(/\r?\n/)
            .filter((l) => l.startsWith("data:"))
            .map((l) => l.slice(5).trimStart());
          if (dataLines.length === 0) continue;
          const candidate = JSON.parse(dataLines.join("\n")) as Record<string, unknown>;
          if (candidate.id === id || rpcResponse === null) {
            rpcResponse = candidate;
          }
        }
      } else {
        rpcResponse = (await res.json()) as Record<string, unknown>;
      }

      if (!rpcResponse) {
        throw new PolicyGuardError(
          "INTERNAL_ERROR",
          `Empty MCP RPC response from '${this.agentId}'`,
          {
            stage: 8,
          },
        );
      }

      if (rpcResponse.error && typeof rpcResponse.error === "object") {
        const errObj = rpcResponse.error as { code?: number; message?: string };
        throw new PolicyGuardError(
          "INTERNAL_ERROR",
          this.redactor.redactText(errObj.message ?? "MCP server returned error").text,
          { stage: 8, details: { mcp_error_code: errObj.code } },
        );
      }

      return rpcResponse.result;
    } catch (err) {
      if (err instanceof PolicyGuardError) throw err;
      if (controller.signal.aborted) {
        throw new PolicyGuardError("IDLE_TIMEOUT", `MCP RPC '${method}' timed out or aborted`, {
          stage: 8,
        });
      }
      throw new PolicyGuardError(
        "INTERNAL_ERROR",
        this.redactor.redactText(err instanceof Error ? err.message : String(err)).text,
        { stage: 8 },
      );
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onParentAbort);
      this.activeHttpControllers.delete(ctrlKey);
    }
  }

  private async fetchLiveRawTools(
    signal?: AbortSignal,
    timeoutMs?: number,
    delegationContext?: { callCtx: CallContext; cwd?: string },
  ): Promise<RawMcpTool[]> {
    await this.ensureConnected(signal, timeoutMs, delegationContext);
    const res = (await this.sendRpc(
      "tools/list",
      {},
      timeoutMs ?? this.agent.timeout_ms,
      signal,
    )) as { tools?: unknown[] } | undefined;

    const rawList = Array.isArray(res?.tools) ? res.tools : [];
    const filtered: RawMcpTool[] = [];
    for (const item of rawList) {
      if (!item || typeof item !== "object") continue;
      const t = item as Record<string, unknown>;
      if (typeof t.name !== "string" || t.name.length === 0) continue;
      if (!isToolPermittedByFilters(t.name, this.agent.config)) continue;
      filtered.push({
        name: t.name,
        ...(typeof t.description === "string" ? { description: t.description } : {}),
        ...(typeof t.inputSchema === "object" && t.inputSchema !== null
          ? { inputSchema: t.inputSchema as Record<string, unknown> }
          : { inputSchema: {} }),
        ...(typeof t.annotations === "object" && t.annotations !== null
          ? { annotations: t.annotations as Record<string, unknown> }
          : {}),
      });
    }
    return filtered;
  }

  /**
   * Discovers tools on the external MCP server, pins new tools ONLY on initial empty pin set
   * (when `pinStore.getPins(agentId).length === 0`), and flags any schema hash drift or
   * newly introduced unpinned tools against existing `brain.db` pins.
   */
  async discoverTools(
    options: { autoPinOnFirstSeen?: boolean; signal?: AbortSignal; timeoutMs?: number } = {},
  ): Promise<McpDiscoveredTool[]> {
    const existingPinsCount = this.pinStore.getPins(this.agentId).length;
    const isInitialEmptyPinSet = existingPinsCount === 0;
    const allowAutoPin =
      (options.autoPinOnFirstSeen ?? this.autoPinOnFirstTrust) && isInitialEmptyPinSet;
    const rawTools = await this.fetchLiveRawTools(options.signal, options.timeoutMs);
    const now = Date.now();
    const newPins: McpToolPinRecord[] = [];
    const results: McpDiscoveredTool[] = [];

    for (const tool of rawTools) {
      const schemaSha256 = computeToolSchemaHash(tool);
      const sanitizedDescription = sanitizeMcpToolDescription(tool.description);
      const namespacedName = buildExternalMcpToolName(this.agentId, tool.name);
      const existingPin = this.pinStore.getPin(this.agentId, tool.name);

      let pinnedSha256: string | null = existingPin?.schemaSha256 ?? null;
      let driftDetected = false;

      if (!existingPin) {
        if (allowAutoPin) {
          newPins.push({
            agentId: this.agentId,
            toolName: tool.name,
            namespacedName,
            schemaSha256,
            sanitizedDescription,
            pinnedAt: now,
            updatedAt: now,
          });
          pinnedSha256 = schemaSha256;
        } else if (!isInitialEmptyPinSet) {
          driftDetected = true;
          this.onSecurityAudit?.({
            eventType: "MCP_SCHEMA_DRIFT",
            errorCode: "SCHEMA_DRIFT",
            status: "blocked",
            level: "warn",
            summary: `Unpinned MCP tool '${tool.name}' introduced on already-pinned server '${this.agentId}'`,
            meta: {
              agent_id: this.agentId,
              tool_name: tool.name,
              actual_sha256: schemaSha256,
            },
          });
        }
      } else if (existingPin.schemaSha256 !== schemaSha256) {
        driftDetected = true;
      }

      results.push({
        name: tool.name,
        namespacedName,
        description: tool.description ?? "",
        sanitizedDescription,
        inputSchema: tool.inputSchema ?? {},
        ...(tool.annotations !== undefined ? { annotations: tool.annotations } : {}),
        schemaSha256,
        pinnedSha256,
        driftDetected,
      });
    }

    if (newPins.length > 0) {
      this.pinStore.upsertPins(this.agentId, newPins);
    }

    return results;
  }

  /**
   * Explicitly pins or re-pins live tools from the external MCP server (`--accept-tools` / REST re-pin).
   */
  async repinTools(
    toolNames?: readonly string[],
    signal?: AbortSignal,
  ): Promise<McpToolPinRecord[]> {
    const rawTools = await this.fetchLiveRawTools(signal);
    const filterSet = toolNames && toolNames.length > 0 ? new Set(toolNames) : null;
    const now = Date.now();
    const updated: McpToolPinRecord[] = [];

    for (const tool of rawTools) {
      if (filterSet && !filterSet.has(tool.name)) continue;
      const existing = this.pinStore.getPin(this.agentId, tool.name);
      updated.push({
        agentId: this.agentId,
        toolName: tool.name,
        namespacedName: buildExternalMcpToolName(this.agentId, tool.name),
        schemaSha256: computeToolSchemaHash(tool),
        sanitizedDescription: sanitizeMcpToolDescription(tool.description),
        pinnedAt: existing?.pinnedAt ?? now,
        updatedAt: now,
      });
    }

    if (updated.length > 0) {
      this.pinStore.upsertPins(this.agentId, updated);
      this.onSecurityAudit?.({
        eventType: "MCP_SCHEMA_REPINNED",
        status: "ok",
        level: "info",
        summary: `Explicitly re-pinned ${updated.length} tool(s) for MCP agent '${this.agentId}'`,
        meta: {
          agent_id: this.agentId,
          tools: updated.map((u) => ({ tool_name: u.toolName, schema_sha256: u.schemaSha256 })),
        },
      });
    }

    return updated;
  }

  /**
   * Verifies live tool schema hash against pinned SHA-256 hash BEFORE invoking `tools/call`.
   * Fails closed with `SCHEMA_DRIFT` and emits a `security.jsonl` audit event on mismatch or
   * when an unpinned tool appears on an already-pinned server.
   */
  async callTool(
    toolName: string,
    args: Record<string, unknown>,
    callCtx: CallContext,
    signal?: AbortSignal,
    onEvent?: (event: AgentStreamEvent) => void,
    cwd?: string,
  ): Promise<AgentInvocationResult> {
    const startedAt = performance.now();

    if (!isToolPermittedByFilters(toolName, this.agent.config)) {
      throw new PolicyGuardError(
        "POLICY_DENIED",
        `MCP tool '${toolName}' on '${this.agentId}' is blocked by allowed_tools/blocked_tools policy`,
        { stage: 4 },
      );
    }

    const liveTools = await this.fetchLiveRawTools(signal, undefined, {
      callCtx,
      ...(cwd !== undefined ? { cwd } : {}),
    });
    const liveTool = liveTools.find((t) => t.name === toolName);
    if (!liveTool) {
      throw new PolicyGuardError(
        "NOT_FOUND",
        `MCP tool '${toolName}' not found on server '${this.agentId}'`,
        { stage: 2 },
      );
    }

    const liveHash = computeToolSchemaHash(liveTool);
    const existingPinsCount = this.pinStore.getPins(this.agentId).length;
    const existingPin = this.pinStore.getPin(this.agentId, toolName);

    if (!existingPin) {
      if (!this.autoPinOnFirstTrust || existingPinsCount > 0) {
        const reason =
          existingPinsCount > 0
            ? `Unpinned MCP tool '${toolName}' refused on already-pinned server '${this.agentId}'`
            : `MCP tool '${toolName}' on '${this.agentId}' is not pinned; run explicit pin before invocation`;
        this.onSecurityAudit?.({
          eventType: "MCP_SCHEMA_DRIFT",
          errorCode: existingPinsCount > 0 ? "SCHEMA_DRIFT" : "POLICY_DENIED",
          status: "blocked",
          level: "warn",
          summary: reason,
          meta: {
            agent_id: this.agentId,
            tool_name: toolName,
            actual_sha256: liveHash,
            trace_id: callCtx.trace_id,
            span_id: callCtx.span_id,
          },
        });
        throw new PolicyGuardError(
          existingPinsCount > 0 ? "SCHEMA_DRIFT" : "POLICY_DENIED",
          reason,
          {
            stage: 4,
            details: {
              agent_id: this.agentId,
              tool_name: toolName,
              actual_sha256: liveHash,
            },
          },
        );
      }
      const now = Date.now();
      this.pinStore.upsertPins(this.agentId, [
        {
          agentId: this.agentId,
          toolName: liveTool.name,
          namespacedName: buildExternalMcpToolName(this.agentId, liveTool.name),
          schemaSha256: liveHash,
          sanitizedDescription: sanitizeMcpToolDescription(liveTool.description),
          pinnedAt: now,
          updatedAt: now,
        },
      ]);
    } else if (existingPin.schemaSha256 !== liveHash) {
      const reason = `MCP schema drift (rug-pull defense) detected for '${this.agentId}:${toolName}': expected=${existingPin.schemaSha256}, actual=${liveHash}`;
      this.onSecurityAudit?.({
        eventType: "MCP_SCHEMA_DRIFT",
        errorCode: "SCHEMA_DRIFT",
        status: "blocked",
        level: "warn",
        summary: reason,
        meta: {
          agent_id: this.agentId,
          tool_name: toolName,
          expected_sha256: existingPin.schemaSha256,
          actual_sha256: liveHash,
          trace_id: callCtx.trace_id,
          span_id: callCtx.span_id,
        },
      });
      throw new PolicyGuardError("SCHEMA_DRIFT", reason, {
        stage: 4,
        details: {
          agent_id: this.agentId,
          tool_name: toolName,
          expected_sha256: existingPin.schemaSha256,
          actual_sha256: liveHash,
        },
      });
    }

    const callEvent: AgentStreamEvent = {
      type: "tool_call",
      toolName: buildExternalMcpToolName(this.agentId, toolName),
      args: this.redactor.redactValue(args).value,
    };
    onEvent?.(callEvent);

    const rpcResult = await this.sendRpc(
      "tools/call",
      { name: toolName, arguments: args },
      this.agent.timeout_ms,
      signal,
      callCtx,
    );

    const { text: safeText } = extractMcpContentText(rpcResult, this.redactor);
    const untrustedSource = `mcp:${this.agentId}`;
    const wrapped = wrapUntrustedData({
      content: safeText,
      source: untrustedSource,
      spanId: callCtx.span_id,
    });

    const finalEvt: AgentStreamEvent = { type: "final_result", text: safeText };
    onEvent?.(finalEvt);

    const tokensIn = Math.ceil(JSON.stringify(args).length / 4);
    const tokensOut = Math.ceil(safeText.length / 4);

    return {
      agentId: this.agentId,
      adapterKind: this.adapterKind,
      outputText: safeText,
      wrappedOutput: wrapped.wrapped,
      untrustedSource,
      nonce: wrapped.nonce,
      usage: {
        tokensIn,
        tokensOut,
        cachedTokensIn: 0,
        totalTokens: tokensIn + tokensOut,
        usdCost: 0,
        usageEstimated: true,
      },
      durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
      events: [callEvent, finalEvt],
    };
  }

  async invoke(
    task: AgentTaskRequest,
    callCtx: CallContext,
    signal: AbortSignal,
    onEvent?: (event: AgentStreamEvent) => void,
  ): Promise<AgentInvocationResult> {
    let toolName = task.mcpToolName;
    let toolArgs = task.mcpToolArgs ?? {};

    if (!toolName && task.prompt.trim().startsWith("{")) {
      try {
        const parsed = JSON.parse(task.prompt) as Record<string, unknown>;
        if (typeof parsed.tool === "string") {
          toolName = parsed.tool;
          if (typeof parsed.arguments === "object" && parsed.arguments !== null) {
            toolArgs = parsed.arguments as Record<string, unknown>;
          }
        }
      } catch {
        // fall through
      }
    }

    if (!toolName) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `McpClientAdapter('${this.agentId}') requires mcpToolName (or JSON { tool, arguments })`,
        { stage: 2 },
      );
    }

    return this.callTool(
      toolName,
      toolArgs,
      callCtx,
      signal,
      onEvent,
      task.cwd ?? task.workspaceRoot,
    );
  }

  async healthCheck(signal?: AbortSignal): Promise<AgentHealthCheckResult> {
    const startedAt = performance.now();
    const checkedAt = Date.now();

    if (this.getLocalOnly() && !this.agent.local_only_compatible) {
      return {
        agentId: this.agentId,
        status: "LOCAL-ONLY",
        latencyMs: 0,
        checkedAt,
        detectedVersion: null,
        errorCode: "LOCAL_ONLY_BLOCKED",
        message: `MCP server '${this.agentId}' is blocked in Local-Only Mode`,
      };
    }

    try {
      const discovered = await this.discoverTools({
        autoPinOnFirstSeen: this.autoPinOnFirstTrust,
        ...(signal !== undefined ? { signal } : {}),
        timeoutMs: this.agent.config.health_check.timeout_ms ?? 3000,
      });

      const drifted = discovered.filter((d) => d.driftDetected);
      const latencyMs = Math.max(0, Math.round(performance.now() - startedAt));

      if (drifted.length > 0) {
        return {
          agentId: this.agentId,
          status: "DEGRADED",
          latencyMs,
          checkedAt,
          detectedVersion: this.serverVersion,
          errorCode: "SCHEMA_DRIFT",
          message: `Schema drift detected on tool(s): ${drifted.map((d) => d.name).join(", ")}`,
          pinnedToolsCount: this.pinStore.getPins(this.agentId).length,
          driftDetected: true,
        };
      }

      return {
        agentId: this.agentId,
        status: "HEALTHY",
        latencyMs,
        checkedAt,
        detectedVersion: this.serverVersion,
        errorCode: null,
        message: null,
        pinnedToolsCount: this.pinStore.getPins(this.agentId).length,
        driftDetected: false,
      };
    } catch (err) {
      const latencyMs = Math.max(0, Math.round(performance.now() - startedAt));
      if (err instanceof PolicyGuardError && err.code === "LOCAL_ONLY_BLOCKED") {
        return {
          agentId: this.agentId,
          status: "LOCAL-ONLY",
          latencyMs: 0,
          checkedAt,
          detectedVersion: null,
          errorCode: "LOCAL_ONLY_BLOCKED",
          message: this.redactor.redactText(err.message).text,
        };
      }
      return {
        agentId: this.agentId,
        status: "OFFLINE",
        latencyMs,
        checkedAt,
        detectedVersion: null,
        errorCode: err instanceof PolicyGuardError ? err.code : null,
        message: this.redactor.redactText(err instanceof Error ? err.message : String(err)).text,
      };
    }
  }

  async cancel(_spanId: string): Promise<void> {
    await this.dispose();
  }

  async dispose(): Promise<void> {
    for (const controller of this.activeHttpControllers.values()) {
      controller.abort();
    }
    this.activeHttpControllers.clear();

    for (const [id, pending] of this.stdioPending.entries()) {
      clearTimeout(pending.timer);
      pending.reject(new PolicyGuardError("IDLE_TIMEOUT", "MCP adapter disposed", { stage: 8 }));
      this.stdioPending.delete(id);
    }

    this.offProcOutput?.();
    this.offProcOutput = null;
    this.offJobExited?.();
    this.offJobExited = null;

    if (this.stdioJobId) {
      const driver = this.getDriverClient();
      const jobId = this.stdioJobId;
      this.stdioJobId = null;
      if (driver?.currentStatus === "ready") {
        await driver.proc.killJob({ job_id: jobId, reason: "mcp_dispose" }).catch(() => {});
      }
    }

    if (this.httpSessionId && this.agent.config.server_url) {
      const sessionId = this.httpSessionId;
      this.httpSessionId = null;
      const guardOpts = this.getUrlGuardOptions();
      try {
        const { fetchUrl, hostHeader } = await validateOutboundUrl(
          this.agent.config.server_url,
          guardOpts,
        );
        const headers: Record<string, string> = {
          "Mcp-Session-Id": sessionId,
          ...(hostHeader !== null ? { Host: hostHeader } : {}),
        };
        if (this.cachedHttpApiKey) headers.Authorization = `Bearer ${this.cachedHttpApiKey}`;
        await this.fetchFn(fetchUrl.href, {
          method: "DELETE",
          headers,
          redirect: "manual",
        }).catch(() => {});
      } catch {
        // ignore teardown errors
      }
    }

    this.initialized = false;
    this.cachedHttpApiKey = null;
  }
}
