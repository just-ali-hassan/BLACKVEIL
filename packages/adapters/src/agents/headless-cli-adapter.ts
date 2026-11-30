import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  type AgentAdapter,
  type AgentHealthCheckResult,
  type AgentInvocationResult,
  type AgentStreamEvent,
  type AgentTaskRequest,
  type AgentUsageMetrics,
  PolicyGuardError,
  type SecretRedactionFilter,
  type SecretResolver,
  StreamingRedactorBuffer,
  wrapUntrustedData,
} from "@blackveil/core";
import type { CallContext, CliAgentConfig, MergedAgentEntry } from "@blackveil/shared";
import type { RustDriverRpcClient } from "../rust-driver-rpc/client.js";
import type { JobExitedNotification, ProcOutputNotification } from "../rust-driver-rpc/types.js";

export const SAFE_ENV_ALLOWLIST = [
  "PATH",
  "PATHEXT",
  "SYSTEMROOT",
  "WINDIR",
  "COMSPEC",
  "TEMP",
  "TMP",
  "USERPROFILE",
  "HOME",
  "HOMEDRIVE",
  "HOMEPATH",
  "APPDATA",
  "LOCALAPPDATA",
  "SYSTEMDRIVE",
] as const;

const FORBIDDEN_ALLOWLIST_ENV_KEYS = new Set([
  "BLACKVEIL_AUTH_TOKEN",
  "NODE_OPTIONS",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
]);

const FORBIDDEN_SHELL_WRAPPERS = new Set([
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
  "bash",
  "bash.exe",
  "sh",
  "sh.exe",
  "wsl",
  "wsl.exe",
]);

const PRESET_SECRET_ENV_MAP: Record<string, string> = {
  "claude-code": "ANTHROPIC_API_KEY",
  "codex-cli": "OPENAI_API_KEY",
  gemini: "GEMINI_API_KEY",
};

const MAX_OUTPUT_BYTES = 512 * 1024;
const MAX_LINE_BUFFER_BYTES = 256 * 1024;
const STDIN_CHUNK_CHARS = 32 * 1024;
const LARGE_PROMPT_THRESHOLD_BYTES = 128 * 1024;

export interface HeadlessCliAdapterOptions {
  readonly agent: MergedAgentEntry & { readonly config: CliAgentConfig };
  readonly getDriverClient: () => RustDriverRpcClient | null;
  readonly secretResolver: SecretResolver;
  readonly redactor: SecretRedactionFilter;
  readonly tmpDir?: string;
  readonly getLocalOnly?: () => boolean;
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
}

export function assertDirectExecutable(command: string, args: readonly string[]): void {
  if (command.includes("\0") || args.some((a) => a.includes("\0"))) {
    throw new PolicyGuardError("VALIDATION_ERROR", "CLI command/args must not contain null bytes", {
      stage: 2,
    });
  }
  const base = path.win32.basename(command.trim()).toLowerCase();
  if (FORBIDDEN_SHELL_WRAPPERS.has(base)) {
    throw new PolicyGuardError(
      "POLICY_DENIED",
      `Direct-argv CLI adapter forbids shell wrapper '${base}'`,
      { stage: 4 },
    );
  }
}

function buildSanitizedAllowlist(extraAllowlist: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const key of [...SAFE_ENV_ALLOWLIST, ...extraAllowlist]) {
    const upper = key.trim().toUpperCase();
    if (!upper || FORBIDDEN_ALLOWLIST_ENV_KEYS.has(upper) || seen.has(upper)) {
      continue;
    }
    seen.add(upper);
    out.push(upper);
  }
  return out;
}

function resolveSecretEnvVarName(agentId: string, config: CliAgentConfig): string {
  if (config.secret_env_var) {
    return config.secret_env_var;
  }
  return PRESET_SECRET_ENV_MAP[agentId] ?? "BLACKVEIL_AGENT_SECRET";
}

function parseSemver(raw: string): [number, number, number] | null {
  const m = /(\d+)\.(\d+)\.(\d+)/.exec(raw);
  if (!m) return null;
  return [
    Number.parseInt(m[1] ?? "0", 10),
    Number.parseInt(m[2] ?? "0", 10),
    Number.parseInt(m[3] ?? "0", 10),
  ];
}

function compareSemver(a: [number, number, number], b: [number, number, number]): number {
  for (let i = 0; i < 3; i++) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function normalizeCliJsonEvent(
  parsed: Record<string, unknown>,
  redactor: SecretRedactionFilter,
): AgentStreamEvent | null {
  const type =
    typeof parsed.type === "string"
      ? parsed.type
      : typeof parsed.event === "string"
        ? parsed.event
        : "";

  if (
    type === "assistant_delta" ||
    type === "content_block_delta" ||
    type === "text_delta" ||
    type === "step_update"
  ) {
    const text =
      typeof parsed.text === "string"
        ? parsed.text
        : typeof parsed.delta === "object" &&
            parsed.delta !== null &&
            typeof (parsed.delta as Record<string, unknown>).text === "string"
          ? ((parsed.delta as Record<string, unknown>).text as string)
          : typeof parsed.content === "string"
            ? parsed.content
            : "";
    if (!text) return null;
    return { type: "assistant_delta", text: redactor.redactText(text).text };
  }

  if (type === "tool_call" || type === "tool_use") {
    const toolName =
      typeof parsed.tool_name === "string"
        ? parsed.tool_name
        : typeof parsed.name === "string"
          ? parsed.name
          : "unknown";
    const args = redactor.redactValue(parsed.args ?? parsed.input ?? {}).value;
    const callId = typeof parsed.call_id === "string" ? parsed.call_id : undefined;
    return {
      type: "tool_call",
      toolName,
      args,
      ...(callId !== undefined ? { callId } : {}),
    };
  }

  if (type === "usage") {
    const tokensIn =
      typeof parsed.tokens_in === "number"
        ? parsed.tokens_in
        : typeof parsed.input_tokens === "number"
          ? parsed.input_tokens
          : 0;
    const tokensOut =
      typeof parsed.tokens_out === "number"
        ? parsed.tokens_out
        : typeof parsed.output_tokens === "number"
          ? parsed.output_tokens
          : 0;
    const cached = typeof parsed.cached_tokens === "number" ? parsed.cached_tokens : 0;
    const usd = typeof parsed.usd_cost === "number" ? parsed.usd_cost : 0;
    return {
      type: "usage",
      usage: {
        tokensIn,
        tokensOut,
        cachedTokensIn: cached,
        totalTokens: tokensIn + tokensOut,
        usdCost: usd,
        usageEstimated: false,
      },
    };
  }

  if (type === "result" || type === "final_result") {
    const text =
      typeof parsed.result === "string"
        ? parsed.result
        : typeof parsed.text === "string"
          ? parsed.text
          : typeof parsed.content === "string"
            ? parsed.content
            : "";
    if (!text) return null;
    return { type: "final_result", text: redactor.redactText(text).text };
  }

  if (type === "error") {
    const code = typeof parsed.code === "string" ? parsed.code : "CLI_ERROR";
    const message =
      typeof parsed.message === "string"
        ? redactor.redactText(parsed.message).text
        : "CLI agent emitted error event";
    return { type: "error", code, message };
  }

  // Fallback for generic `{ message: { content } }` or `{ text }`
  if (typeof parsed.text === "string" && parsed.text.length > 0) {
    return { type: "assistant_delta", text: redactor.redactText(parsed.text).text };
  }

  return null;
}

/**
 * `HeadlessCliAdapter` (`docs/INTEGRATIONS.md` §2):
 * Executes CLI agents strictly inside `blackveil-driver` Job Objects (`pty: false`,
 * direct argv, `SAFE_ENV_ALLOWLIST`, on-demand `secret_ref` injection, idle/hard watchdogs,
 * synchronous redaction, and `<blackveil_untrusted_data>` provenance tagging).
 */
export class HeadlessCliAdapter implements AgentAdapter {
  readonly agentId: string;
  readonly adapterKind = "headless_cli" as const;

  private readonly agent: MergedAgentEntry & { readonly config: CliAgentConfig };
  private readonly getDriverClient: () => RustDriverRpcClient | null;
  private readonly secretResolver: SecretResolver;
  private readonly redactor: SecretRedactionFilter;
  private readonly tmpDir: string | undefined;
  private readonly getLocalOnly: () => boolean;
  private readonly signDelegationCallSig: HeadlessCliAdapterOptions["signDelegationCallSig"];
  private readonly activeJobs = new Map<string, string>(); // spanId -> jobId

  constructor(options: HeadlessCliAdapterOptions) {
    this.agent = options.agent;
    this.agentId = options.agent.id;
    this.getDriverClient = options.getDriverClient;
    this.secretResolver = options.secretResolver;
    this.redactor = options.redactor;
    this.tmpDir = options.tmpDir;
    this.getLocalOnly = options.getLocalOnly ?? (() => false);
    this.signDelegationCallSig = options.signDelegationCallSig;
  }

  async invoke(
    task: AgentTaskRequest,
    callCtx: CallContext,
    signal: AbortSignal,
    onEvent?: (event: AgentStreamEvent) => void,
  ): Promise<AgentInvocationResult> {
    const startedAt = performance.now();

    if (this.getLocalOnly() && !this.agent.local_only_compatible) {
      throw new PolicyGuardError(
        "LOCAL_ONLY_BLOCKED",
        `CLI agent '${this.agentId}' has network_scope='${this.agent.config.network_scope}' and is blocked in Local-Only Mode`,
        { stage: 1 },
      );
    }

    const driver = this.getDriverClient();
    if (driver?.currentStatus !== "ready") {
      throw new PolicyGuardError(
        "SAFE_MODE_ACTIVE",
        `blackveil-driver is unavailable; CLI agent '${this.agentId}' requires Job Object containment`,
        { stage: 8, retryable: true },
      );
    }

    assertDirectExecutable(this.agent.config.command, this.agent.config.args);

    const parentAgent = callCtx.agent_id;
    // Resolve secret_ref strictly on demand and register BEFORE spawning or reading output.
    const envOverrides: Record<string, string> = {
      TERM: "dumb",
      NO_COLOR: "1",
      CI: "1",
      BLACKVEIL_TRACE_ID: callCtx.trace_id,
      BLACKVEIL_SPAN_ID: callCtx.span_id,
      BLACKVEIL_DEPTH: String(callCtx.depth),
      BLACKVEIL_PARENT_AGENT: parentAgent,
      BLACKVEIL_CLIENT_ID: this.agentId,
    };

    if (this.signDelegationCallSig) {
      envOverrides.BLACKVEIL_CALL_SIG = this.signDelegationCallSig({
        traceId: callCtx.trace_id,
        spanId: callCtx.span_id,
        depth: callCtx.depth,
        parentAgent,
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

    if (this.agent.config.secret_ref) {
      const secretValue = await this.secretResolver.resolveSecretRef(this.agent.config.secret_ref);
      if (secretValue === null || secretValue.length === 0) {
        throw new PolicyGuardError(
          "UNAUTHORIZED",
          `Missing credential for '${this.agentId}' (${this.agent.config.secret_ref})`,
          { stage: 1 },
        );
      }
      this.redactor.registerSecret(secretValue, `agent:${this.agentId}`);
      const envVarName = resolveSecretEnvVarName(this.agentId, this.agent.config);
      envOverrides[envVarName] = secretValue;
    }

    const cwd = task.cwd ?? task.workspaceRoot ?? process.cwd();
    const envAllowlist = buildSanitizedAllowlist(this.agent.config.env_allowlist);

    let promptTempFile: string | null = null;
    const args = [...this.agent.config.args];
    const promptMode = this.agent.config.prompt_mode;
    const promptText = task.systemPrompt ? `${task.systemPrompt}\n\n${task.prompt}` : task.prompt;
    const promptBytes = Buffer.byteLength(promptText, "utf8");
    const usesPromptFilePlaceholder = args.some((a) => a.includes("{{prompt_file}}"));

    let stdinPayload: string | null = null;
    if (
      promptMode === "arg_prompt_file" ||
      usesPromptFilePlaceholder ||
      promptBytes > LARGE_PROMPT_THRESHOLD_BYTES
    ) {
      const tmpRoot = this.tmpDir ?? os.tmpdir();
      await fs.mkdir(tmpRoot, { recursive: true });
      const tmpDir = await fs.mkdtemp(path.join(tmpRoot, "bv-cli-prompt-"));
      promptTempFile = path.join(tmpDir, "prompt.txt");
      await fs.writeFile(promptTempFile, promptText, "utf8");
      if (usesPromptFilePlaceholder) {
        for (let i = 0; i < args.length; i++) {
          const arg = args[i];
          if (arg?.includes("{{prompt_file}}")) {
            args[i] = arg.replace(/\{\{prompt_file\}\}/g, promptTempFile);
          }
        }
      } else {
        stdinPayload = promptText;
      }
    } else if (promptMode === "stdin_json_line") {
      stdinPayload = `${JSON.stringify({ event: "user", message: { content: promptText } })}\n`;
    } else {
      stdinPayload = promptText;
    }

    const timeoutMs = this.agent.timeout_ms;
    const idleTimeoutMs = this.agent.idle_timeout_ms;
    const spanId = callCtx.span_id;

    let jobId: string | null = null;
    let settled = false;
    let hardTimer: ReturnType<typeof setTimeout> | null = null;
    let idleTimer: ReturnType<typeof setTimeout> | null = null;

    const stdoutChunks: string[] = [];
    const stderrChunks: string[] = [];
    const events: AgentStreamEvent[] = [];
    const streamedDeltas: string[] = [];
    const stdoutStreamRedactor = new StreamingRedactorBuffer(this.redactor);
    const stderrStreamRedactor = new StreamingRedactorBuffer(this.redactor);
    let finalResultFromStream: string | null = null;
    let streamUsage: AgentUsageMetrics | null = null;
    let lineBuffer = "";
    let totalOutputBytes = 0;

    const appendCappedText = (targetChunks: string[], text: string): string => {
      if (text.length === 0 || totalOutputBytes >= MAX_OUTPUT_BYTES) {
        return "";
      }
      const chunkBytes = Buffer.byteLength(text, "utf8");
      const remaining = MAX_OUTPUT_BYTES - totalOutputBytes;
      const accepted =
        chunkBytes <= remaining
          ? text
          : Buffer.from(text, "utf8").subarray(0, remaining).toString("utf8");
      totalOutputBytes += Buffer.byteLength(accepted, "utf8");
      targetChunks.push(accepted);
      return accepted;
    };

    let resolveExit!: (evt: JobExitedNotification) => void;
    let rejectExit!: (err: Error) => void;
    const exitPromise = new Promise<JobExitedNotification>((resolve, reject) => {
      resolveExit = resolve;
      rejectExit = reject;
    });
    // Prevent unhandled rejection if abort/timeout fires before `await exitPromise` is reached.
    exitPromise.catch(() => {});

    const resetIdleTimer = (): void => {
      if (idleTimer !== null) {
        clearTimeout(idleTimer);
      }
      idleTimer = setTimeout(() => {
        if (settled) return;
        settled = true;
        if (jobId !== null) {
          void driver.proc.killJob({ job_id: jobId, reason: "idle_timeout" }).catch(() => {});
        }
        rejectExit(
          new PolicyGuardError(
            "IDLE_TIMEOUT",
            `CLI agent '${this.agentId}' exceeded ${idleTimeoutMs} ms idle output watchdog`,
            { stage: 8 },
          ),
        );
      }, idleTimeoutMs);
      idleTimer.unref();
    };

    const emitEvent = (evt: AgentStreamEvent): void => {
      events.push(evt);
      onEvent?.(evt);
    };

    const processStdoutLine = (rawLine: string): void => {
      const safeLine = this.redactor.redactText(rawLine).text;
      if (this.agent.config.output_mode !== "stream_json") {
        if (safeLine.length > 0) {
          emitEvent({ type: "assistant_delta", text: `${safeLine}\n` });
        }
        return;
      }

      const trimmed = safeLine.trim();
      if (!trimmed) return;
      if (!trimmed.startsWith("{")) {
        emitEvent({ type: "stderr_diagnostic", text: trimmed });
        return;
      }

      try {
        const parsed = JSON.parse(trimmed) as Record<string, unknown>;
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return;
        }
        const normalized = normalizeCliJsonEvent(parsed, this.redactor);
        if (!normalized) return;
        if (normalized.type === "assistant_delta") {
          streamedDeltas.push(normalized.text);
        } else if (normalized.type === "final_result") {
          finalResultFromStream = normalized.text;
        } else if (normalized.type === "usage") {
          streamUsage = normalized.usage;
        }
        emitEvent(normalized);
      } catch {
        emitEvent({ type: "stderr_diagnostic", text: trimmed });
      }
    };

    const onOutput = (evt: ProcOutputNotification): void => {
      if (evt.span_id !== spanId) return;
      if (jobId !== null && evt.job_id !== jobId) return;

      resetIdleTimer();

      const rawText =
        evt.encoding === "base64" ? Buffer.from(evt.chunk, "base64").toString("utf8") : evt.chunk;

      if (evt.stream === "stderr") {
        const safeText = stderrStreamRedactor.push(rawText);
        if (safeText.length > 0) {
          const accepted = appendCappedText(stderrChunks, safeText);
          if (accepted.length > 0) {
            emitEvent({ type: "stderr_diagnostic", text: accepted });
          }
        }
        return;
      }

      const safeText = stdoutStreamRedactor.push(rawText);
      if (safeText.length > 0) {
        appendCappedText(stdoutChunks, safeText);
        lineBuffer += safeText;
        if (Buffer.byteLength(lineBuffer, "utf8") > MAX_LINE_BUFFER_BYTES) {
          lineBuffer = Buffer.from(lineBuffer, "utf8")
            .subarray(0, MAX_LINE_BUFFER_BYTES)
            .toString("utf8");
        }
        let nlIdx = lineBuffer.indexOf("\n");
        while (nlIdx !== -1) {
          const line = lineBuffer.slice(0, nlIdx);
          lineBuffer = lineBuffer.slice(nlIdx + 1);
          processStdoutLine(line);
          nlIdx = lineBuffer.indexOf("\n");
        }
      }
    };

    const onExited = (evt: JobExitedNotification): void => {
      if (evt.span_id !== spanId) return;
      if (jobId !== null && evt.job_id !== jobId) return;
      if (settled) return;
      settled = true;
      resolveExit(evt);
    };

    const onAbort = (): void => {
      if (settled) return;
      settled = true;
      if (jobId !== null) {
        void driver.proc.killJob({ job_id: jobId, reason: "aborted" }).catch(() => {});
      }
      rejectExit(
        new PolicyGuardError("IDLE_TIMEOUT", `CLI agent '${this.agentId}' aborted`, { stage: 8 }),
      );
    };

    const offOutput = driver.on("proc_output", onOutput);
    const offExited = driver.on("job_exited", onExited);
    signal.addEventListener("abort", onAbort, { once: true });

    try {
      if (signal.aborted) {
        throw new PolicyGuardError("IDLE_TIMEOUT", `CLI agent '${this.agentId}' aborted`, {
          stage: 8,
        });
      }

      hardTimer = setTimeout(() => {
        if (settled) return;
        settled = true;
        if (jobId !== null) {
          void driver.proc.killJob({ job_id: jobId, reason: "timeout" }).catch(() => {});
        }
        rejectExit(
          new PolicyGuardError(
            "IDLE_TIMEOUT",
            `CLI agent '${this.agentId}' timed out after ${timeoutMs} ms`,
            { stage: 8 },
          ),
        );
      }, timeoutMs);
      hardTimer.unref();

      resetIdleTimer();

      const spawned = await driver.proc.spawn({
        span_id: spanId,
        cmd: this.agent.config.command,
        args,
        cwd,
        env_allowlist: envAllowlist,
        env_overrides: envOverrides,
        pty: false,
      });
      if (settled || signal.aborted) {
        await driver.proc.killJob({ job_id: spawned.job_id, reason: "aborted" }).catch(() => {});
        throw new PolicyGuardError("IDLE_TIMEOUT", `CLI agent '${this.agentId}' aborted`, {
          stage: 8,
        });
      }
      jobId = spawned.job_id;
      this.activeJobs.set(spanId, jobId);

      // Deliver prompt via stdin + immediate EOF so non-TTY CLIs start immediately.
      if (stdinPayload !== null && stdinPayload.length > 0) {
        for (let offset = 0; offset < stdinPayload.length; offset += STDIN_CHUNK_CHARS) {
          const piece = stdinPayload.slice(offset, offset + STDIN_CHUNK_CHARS);
          const isLast = offset + STDIN_CHUNK_CHARS >= stdinPayload.length;
          await driver.proc
            .writeStdin({
              job_id: jobId,
              data: piece,
              encoding: "utf8",
              close_stdin: isLast,
            })
            .catch(() => {});
        }
      } else {
        await driver.proc
          .writeStdin({
            job_id: jobId,
            data: "",
            encoding: "utf8",
            close_stdin: true,
          })
          .catch(() => {});
      }

      const exitEvt = await exitPromise;

      const remOut = stdoutStreamRedactor.flush();
      if (remOut.length > 0) {
        appendCappedText(stdoutChunks, remOut);
        lineBuffer += remOut;
      }
      const remErr = stderrStreamRedactor.flush();
      if (remErr.length > 0) {
        const acceptedErr = appendCappedText(stderrChunks, remErr);
        if (acceptedErr.length > 0) {
          emitEvent({ type: "stderr_diagnostic", text: acceptedErr });
        }
      }

      if (lineBuffer.trim().length > 0) {
        processStdoutLine(lineBuffer);
        lineBuffer = "";
      }

      const rawCombinedOut =
        finalResultFromStream ??
        (streamedDeltas.length > 0 ? streamedDeltas.join("") : stdoutChunks.join(""));
      const safeOutText = this.redactor.redactText(rawCombinedOut).text;
      const safeStderrText = this.redactor.redactText(stderrChunks.join("")).text;

      if (exitEvt.exit_code !== 0) {
        const errMsg = this.redactor.redactText(
          `CLI agent '${this.agentId}' exited with code ${exitEvt.exit_code}${safeStderrText ? `: ${safeStderrText.slice(0, 512)}` : ""}`,
        ).text;
        throw new PolicyGuardError("INTERNAL_ERROR", errMsg, {
          stage: 8,
          details: { exit_code: exitEvt.exit_code, killed_by: exitEvt.killed_by },
        });
      }

      const untrustedSource = `cli:${this.agentId}`;
      const wrapped = wrapUntrustedData({
        content: safeOutText,
        source: untrustedSource,
        spanId,
      });

      const usage: AgentUsageMetrics = streamUsage ?? {
        tokensIn: Math.ceil(promptText.length / 4),
        tokensOut: Math.ceil(safeOutText.length / 4),
        cachedTokensIn: 0,
        totalTokens: Math.ceil((promptText.length + safeOutText.length) / 4),
        usdCost: 0,
        usageEstimated: true,
      };

      return {
        agentId: this.agentId,
        adapterKind: this.adapterKind,
        outputText: safeOutText,
        wrappedOutput: wrapped.wrapped,
        untrustedSource,
        nonce: wrapped.nonce,
        usage,
        durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
        exitCode: exitEvt.exit_code,
        events,
      };
    } finally {
      settled = true;
      if (hardTimer !== null) clearTimeout(hardTimer);
      if (idleTimer !== null) clearTimeout(idleTimer);
      offOutput();
      offExited();
      signal.removeEventListener("abort", onAbort);
      this.activeJobs.delete(spanId);
      if (promptTempFile) {
        await fs.rm(path.dirname(promptTempFile), { recursive: true, force: true }).catch(() => {});
      }
    }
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
        message: `Agent '${this.agentId}' is blocked in Local-Only Mode`,
      };
    }

    const driver = this.getDriverClient();
    if (driver?.currentStatus !== "ready") {
      return {
        agentId: this.agentId,
        status: "OFFLINE",
        latencyMs: Math.max(0, Math.round(performance.now() - startedAt)),
        checkedAt,
        detectedVersion: null,
        errorCode: "SAFE_MODE_ACTIVE",
        message: "blackveil-driver unavailable",
      };
    }

    try {
      assertDirectExecutable(this.agent.config.command, ["--version"]);
    } catch (err) {
      return {
        agentId: this.agentId,
        status: "OFFLINE",
        latencyMs: Math.max(0, Math.round(performance.now() - startedAt)),
        checkedAt,
        detectedVersion: null,
        errorCode: "POLICY_DENIED",
        message: err instanceof Error ? err.message : String(err),
      };
    }

    const timeoutMs = this.agent.config.health_check.timeout_ms ?? 3000;
    const spanId = `spn_hc_${Date.now()}`;
    const outChunks: string[] = [];
    let jobId: string | null = null;
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    let resolveExit!: (evt: JobExitedNotification) => void;
    let rejectExit!: (err: Error) => void;
    const exitPromise = new Promise<JobExitedNotification>((resolve, reject) => {
      resolveExit = resolve;
      rejectExit = reject;
    });
    // Prevent unhandled rejection if abort/timeout fires before `await exitPromise` is reached.
    exitPromise.catch(() => {});

    const offOut = driver.on("proc_output", (evt) => {
      if (evt.span_id !== spanId) return;
      if (jobId !== null && evt.job_id !== jobId) return;
      const text =
        evt.encoding === "base64" ? Buffer.from(evt.chunk, "base64").toString("utf8") : evt.chunk;
      outChunks.push(this.redactor.redactText(text).text);
    });

    const offExit = driver.on("job_exited", (evt) => {
      if (evt.span_id !== spanId) return;
      if (jobId !== null && evt.job_id !== jobId) return;
      if (settled) return;
      settled = true;
      resolveExit(evt);
    });

    const onAbort = (): void => {
      if (settled) return;
      settled = true;
      if (jobId !== null) {
        void driver.proc.killJob({ job_id: jobId, reason: "health_check_abort" }).catch(() => {});
      }
      rejectExit(new Error("Health check aborted"));
    };

    signal?.addEventListener("abort", onAbort, { once: true });

    try {
      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        if (jobId !== null) {
          void driver.proc
            .killJob({ job_id: jobId, reason: "health_check_timeout" })
            .catch(() => {});
        }
        rejectExit(new Error(`Version probe timed out after ${timeoutMs} ms`));
      }, timeoutMs);
      timer.unref();

      const spawned = await driver.proc.spawn({
        span_id: spanId,
        cmd: this.agent.config.command,
        args: ["--version"],
        cwd: process.cwd(),
        env_allowlist: buildSanitizedAllowlist(this.agent.config.env_allowlist),
        env_overrides: { TERM: "dumb", NO_COLOR: "1", CI: "1" },
        pty: false,
      });
      if (settled || signal?.aborted) {
        await driver.proc
          .killJob({ job_id: spawned.job_id, reason: "health_check_abort" })
          .catch(() => {});
        return {
          agentId: this.agentId,
          status: "OFFLINE",
          latencyMs: Math.max(0, Math.round(performance.now() - startedAt)),
          checkedAt,
          detectedVersion: null,
          errorCode: null,
          message: "Health check aborted",
        };
      }
      jobId = spawned.job_id;
      void driver.proc
        .writeStdin({ job_id: jobId, data: "", encoding: "utf8", close_stdin: true })
        .catch(() => {});

      const exitEvt = await exitPromise;
      const latencyMs = Math.max(0, Math.round(performance.now() - startedAt));
      const versionOutput = outChunks.join("").trim();
      const parsed = parseSemver(versionOutput);
      const detectedVersion = parsed
        ? `${parsed[0]}.${parsed[1]}.${parsed[2]}`
        : versionOutput || null;

      if (exitEvt.exit_code !== 0) {
        return {
          agentId: this.agentId,
          status: "OFFLINE",
          latencyMs,
          checkedAt,
          detectedVersion,
          errorCode: null,
          message: `Version command exited with ${exitEvt.exit_code}`,
        };
      }

      const minVersionStr = this.agent.config.health_check.min_version;
      if (minVersionStr) {
        const minVer = parseSemver(minVersionStr);
        if (!parsed || (minVer && compareSemver(parsed, minVer) < 0)) {
          return {
            agentId: this.agentId,
            status: "DEGRADED",
            latencyMs,
            checkedAt,
            detectedVersion,
            errorCode: null,
            message: `Detected version '${detectedVersion ?? "unknown"}' is below min_version '${minVersionStr}'`,
          };
        }
      }

      return {
        agentId: this.agentId,
        status: "HEALTHY",
        latencyMs,
        checkedAt,
        detectedVersion,
        errorCode: null,
        message: null,
      };
    } catch (err) {
      return {
        agentId: this.agentId,
        status: "OFFLINE",
        latencyMs: Math.max(0, Math.round(performance.now() - startedAt)),
        checkedAt,
        detectedVersion: null,
        errorCode: null,
        message: this.redactor.redactText(err instanceof Error ? err.message : String(err)).text,
      };
    } finally {
      settled = true;
      if (timer !== null) clearTimeout(timer);
      offOut();
      offExit();
      signal?.removeEventListener("abort", onAbort);
    }
  }

  async cancel(spanId: string): Promise<void> {
    const jobId = this.activeJobs.get(spanId);
    const driver = this.getDriverClient();
    if (jobId && driver?.currentStatus === "ready") {
      await driver.proc.killJob({ job_id: jobId, reason: "cancelled" }).catch(() => {});
    }
    this.activeJobs.delete(spanId);
  }

  async dispose(): Promise<void> {
    const driver = this.getDriverClient();
    if (driver?.currentStatus === "ready") {
      for (const jobId of this.activeJobs.values()) {
        await driver.proc.killJob({ job_id: jobId, reason: "adapter_dispose" }).catch(() => {});
      }
    }
    this.activeJobs.clear();
  }
}
