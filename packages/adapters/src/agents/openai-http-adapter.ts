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
import type { CallContext, MergedAgentEntry, OpenAiHttpAgentConfig } from "@blackveil/shared";
import {
  assertNoUnsafeRedirect,
  type DnsLookupFn,
  type OutboundUrlGuardOptions,
  validateOutboundUrl,
} from "./network-guard.js";

const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
const MAX_RETRY_ATTEMPTS = 2;
const RETRYABLE_HTTP_STATUSES = new Set([429, 500, 502, 503, 504]);

export interface OpenAiHttpAdapterOptions {
  readonly agent: MergedAgentEntry & { readonly config: OpenAiHttpAgentConfig };
  readonly secretResolver: SecretResolver;
  readonly redactor: SecretRedactionFilter;
  readonly getLocalOnly?: () => boolean;
  readonly getDaemonPort?: () => number;
  readonly fetchFn?: typeof fetch;
  readonly lookupFn?: DnsLookupFn;
  readonly onSecurityAudit?: (event: {
    eventType: string;
    errorCode?: string;
    status?: "blocked" | "ok";
    level?: "info" | "warn" | "error";
    summary: string;
    meta?: Record<string, unknown>;
  }) => void;
}

function joinApiPath(baseUrl: string, suffix: string): string {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  return `${cleanBase}${suffix}`;
}

function calculateUsdCost(
  pricing: OpenAiHttpAgentConfig["pricing"],
  tokensIn: number,
  tokensOut: number,
  cachedTokensIn: number,
): number {
  const uncachedIn = Math.max(0, tokensIn - cachedTokensIn);
  const cachedRate = pricing.cached_input_per_1m ?? pricing.input_per_1m;
  const cost =
    (uncachedIn / 1_000_000) * pricing.input_per_1m +
    (cachedTokensIn / 1_000_000) * cachedRate +
    (tokensOut / 1_000_000) * pricing.output_per_1m;
  return Number(cost.toFixed(8));
}

function parseRetryAfterMs(headerVal: string | null): number | null {
  if (!headerVal) return null;
  const sec = Number.parseFloat(headerVal);
  if (Number.isFinite(sec) && sec >= 0) {
    return Math.min(15_000, Math.round(sec * 1000));
  }
  return null;
}

function extractUsageFromObject(
  usageObj: Record<string, unknown> | undefined,
  pricing: OpenAiHttpAgentConfig["pricing"],
): AgentUsageMetrics | null {
  if (!usageObj) return null;
  const rawIn =
    typeof usageObj.prompt_tokens === "number"
      ? usageObj.prompt_tokens
      : typeof usageObj.input_tokens === "number"
        ? usageObj.input_tokens
        : null;
  const rawOut =
    typeof usageObj.completion_tokens === "number"
      ? usageObj.completion_tokens
      : typeof usageObj.output_tokens === "number"
        ? usageObj.output_tokens
        : null;
  if (rawIn === null && rawOut === null) return null;

  const tokensIn = Math.max(0, Math.round(rawIn ?? 0));
  const tokensOut = Math.max(0, Math.round(rawOut ?? 0));
  const details =
    typeof usageObj.prompt_tokens_details === "object" && usageObj.prompt_tokens_details !== null
      ? (usageObj.prompt_tokens_details as Record<string, unknown>)
      : typeof usageObj.input_tokens_details === "object" && usageObj.input_tokens_details !== null
        ? (usageObj.input_tokens_details as Record<string, unknown>)
        : undefined;
  const cached =
    typeof details?.cached_tokens === "number" ? Math.max(0, Math.round(details.cached_tokens)) : 0;

  return {
    tokensIn,
    tokensOut,
    cachedTokensIn: cached,
    totalTokens: tokensIn + tokensOut,
    usdCost: calculateUsdCost(pricing, tokensIn, tokensOut, cached),
    usageEstimated: false,
  };
}

/**
 * `OpenAiHttpAdapter` (`docs/INTEGRATIONS.md` §3.1):
 * Supports local (Ollama, LM Studio, llama.cpp) and cloud OpenAI-compatible HTTP endpoints
 * (`chat_completions` & `responses`) with pre-socket `LOCAL_ONLY_BLOCKED` & DNS/redirect checks,
 * on-demand `secret_ref` lookup, synchronous redaction, token/USD accounting, and untrusted provenance tagging.
 */
export class OpenAiHttpAdapter implements AgentAdapter {
  readonly agentId: string;
  readonly adapterKind = "openai_http" as const;

  private readonly agent: MergedAgentEntry & { readonly config: OpenAiHttpAgentConfig };
  private readonly secretResolver: SecretResolver;
  private readonly redactor: SecretRedactionFilter;
  private readonly getLocalOnly: () => boolean;
  private readonly getDaemonPort: () => number;
  private readonly fetchFn: typeof fetch;
  private readonly lookupFn: DnsLookupFn | undefined;
  private readonly onSecurityAudit: OpenAiHttpAdapterOptions["onSecurityAudit"];
  private readonly activeControllers = new Map<string, AbortController>();

  constructor(options: OpenAiHttpAdapterOptions) {
    this.agent = options.agent;
    this.agentId = options.agent.id;
    this.secretResolver = options.secretResolver;
    this.redactor = options.redactor;
    this.getLocalOnly = options.getLocalOnly ?? (() => false);
    this.getDaemonPort = options.getDaemonPort ?? (() => 0);
    this.fetchFn = options.fetchFn ?? fetch;
    this.lookupFn = options.lookupFn;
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

  async invoke(
    task: AgentTaskRequest,
    callCtx: CallContext,
    signal: AbortSignal,
    onEvent?: (event: AgentStreamEvent) => void,
  ): Promise<AgentInvocationResult> {
    const startedAt = performance.now();
    const guardOpts = this.getUrlGuardOptions();
    const endpointSuffix =
      this.agent.config.api_style === "responses" ? "/responses" : "/chat/completions";
    const targetUrlStr = joinApiPath(this.agent.config.base_url, endpointSuffix);

    // Pre-socket URL / Local-Only / scheme / DNS loopback guard (pins loopback non-IP hostname to resolved IP).
    const {
      url: targetUrl,
      fetchUrl,
      hostHeader,
    } = await validateOutboundUrl(targetUrlStr, guardOpts);

    // Pre-check remaining budget.
    if (callCtx.remaining_tokens <= 0 || callCtx.remaining_usd < 0) {
      throw new PolicyGuardError("BUDGET_CAP", `Trace budget exhausted before '${this.agentId}'`, {
        stage: 1,
      });
    }

    // Resolve secret_ref strictly on demand and register in SecretRedactionFilter.
    let apiKey: string | null = null;
    if (this.agent.config.secret_ref) {
      apiKey = await this.secretResolver.resolveSecretRef(this.agent.config.secret_ref);
      if (apiKey === null || apiKey.length === 0) {
        throw new PolicyGuardError(
          "UNAUTHORIZED",
          `Missing credential for '${this.agentId}' (${this.agent.config.secret_ref})`,
          { stage: 1 },
        );
      }
      this.redactor.registerSecret(apiKey, `agent:${this.agentId}`);
    }

    const requestBody =
      this.agent.config.api_style === "responses"
        ? {
            model: this.agent.config.model,
            input: task.systemPrompt ? `${task.systemPrompt}\n\n${task.prompt}` : task.prompt,
            stream: true,
            ...(task.maxTokens !== undefined ? { max_output_tokens: task.maxTokens } : {}),
          }
        : {
            model: this.agent.config.model,
            messages: [
              ...(task.systemPrompt ? [{ role: "system", content: task.systemPrompt }] : []),
              { role: "user", content: task.prompt },
            ],
            stream: true,
            ...(this.agent.config.supports_stream_usage !== false
              ? { stream_options: { include_usage: true } }
              : {}),
            ...(task.maxTokens !== undefined ? { max_tokens: task.maxTokens } : {}),
            ...(task.temperature !== undefined ? { temperature: task.temperature } : {}),
          };

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "text/event-stream, application/json",
      ...(hostHeader !== null ? { Host: hostHeader } : {}),
    };
    if (apiKey !== null) {
      headers.Authorization = `Bearer ${apiKey}`;
    }

    const spanId = callCtx.span_id;
    const spanController = new AbortController();
    this.activeControllers.set(spanId, spanController);

    let timedOutReason: "timeout" | "idle" | "abort" | null = null;
    const onParentAbort = (): void => {
      timedOutReason = "abort";
      spanController.abort(signal.reason);
    };
    if (signal.aborted) {
      this.activeControllers.delete(spanId);
      throw new PolicyGuardError("IDLE_TIMEOUT", `HTTP agent '${this.agentId}' aborted`, {
        stage: 8,
      });
    }
    signal.addEventListener("abort", onParentAbort, { once: true });

    const hardTimer = setTimeout(() => {
      timedOutReason = "timeout";
      spanController.abort();
    }, this.agent.timeout_ms);
    hardTimer.unref();

    let idleTimer: ReturnType<typeof setTimeout> | null = null;
    const resetIdleTimer = (): void => {
      if (idleTimer !== null) clearTimeout(idleTimer);
      idleTimer = setTimeout(() => {
        timedOutReason = "idle";
        spanController.abort();
      }, this.agent.idle_timeout_ms);
      idleTimer.unref();
    };

    try {
      let response: Response | null = null;
      let lastNetworkErr: unknown = null;

      // Bounded pre-first-byte retries on 429 / 5xx / transient socket errors.
      for (let attempt = 0; attempt <= MAX_RETRY_ATTEMPTS; attempt++) {
        if (spanController.signal.aborted) break;
        resetIdleTimer();
        try {
          const res = await this.fetchFn(fetchUrl.href, {
            method: "POST",
            headers,
            body: JSON.stringify(requestBody),
            redirect: "manual",
            signal: spanController.signal,
          });

          await assertNoUnsafeRedirect(res, targetUrl, guardOpts);

          if (RETRYABLE_HTTP_STATUSES.has(res.status) && attempt < MAX_RETRY_ATTEMPTS) {
            const retryAfter = parseRetryAfterMs(res.headers.get("retry-after"));
            const backoff = retryAfter ?? Math.min(5_000, 200 * 2 ** attempt);
            await res.body?.cancel().catch(() => {});
            await new Promise((r) => setTimeout(r, backoff));
            continue;
          }

          response = res;
          break;
        } catch (err) {
          if (err instanceof PolicyGuardError) {
            throw err;
          }
          if (spanController.signal.aborted) {
            break;
          }
          lastNetworkErr = err;
          if (attempt < MAX_RETRY_ATTEMPTS) {
            await new Promise((r) => setTimeout(r, 200 * 2 ** attempt));
          }
        }
      }

      if (spanController.signal.aborted) {
        const msg =
          timedOutReason === "idle"
            ? `HTTP agent '${this.agentId}' exceeded ${this.agent.idle_timeout_ms} ms idle stream timeout`
            : timedOutReason === "timeout"
              ? `HTTP agent '${this.agentId}' timed out after ${this.agent.timeout_ms} ms`
              : `HTTP agent '${this.agentId}' aborted`;
        throw new PolicyGuardError("IDLE_TIMEOUT", msg, { stage: 8 });
      }

      if (!response) {
        const rawErr =
          lastNetworkErr instanceof Error ? lastNetworkErr.message : String(lastNetworkErr);
        throw new PolicyGuardError(
          "INTERNAL_ERROR",
          `HTTP request to '${this.agentId}' failed: ${this.redactor.redactText(rawErr).text}`,
          { stage: 8, retryable: true },
        );
      }

      if (!response.ok) {
        const errBodyText = await this.readCappedText(response, MAX_RESPONSE_BYTES, resetIdleTimer);
        const safeErrBody = this.redactor.redactText(errBodyText).text;
        throw new PolicyGuardError(
          response.status === 401 || response.status === 403 ? "UNAUTHORIZED" : "INTERNAL_ERROR",
          `HTTP ${response.status} from '${this.agentId}': ${safeErrBody.slice(0, 512)}`,
          { stage: 8 },
        );
      }

      const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
      const events: AgentStreamEvent[] = [];
      let accumulatedText = "";
      let parsedUsage: AgentUsageMetrics | null = null;

      if (contentType.includes("text/event-stream")) {
        const sseResult = await this.consumeSseStream(response, resetIdleTimer, (evt) => {
          events.push(evt);
          onEvent?.(evt);
          if (evt.type === "assistant_delta") {
            accumulatedText += evt.text;
          } else if (
            evt.type === "final_result" &&
            evt.text.length > 0 &&
            accumulatedText.length === 0
          ) {
            accumulatedText = evt.text;
          } else if (evt.type === "usage") {
            parsedUsage = evt.usage;
          }
        });
        if (sseResult.usage && !parsedUsage) {
          parsedUsage = sseResult.usage;
        }
      } else {
        const bodyText = await this.readCappedText(response, MAX_RESPONSE_BYTES, resetIdleTimer);
        const json = JSON.parse(bodyText) as Record<string, unknown>;
        const extracted = this.extractFromJsonResponse(json);
        accumulatedText = this.redactor.redactText(extracted.text).text;
        parsedUsage = extracted.usage;
        if (accumulatedText.length > 0) {
          const evt: AgentStreamEvent = { type: "final_result", text: accumulatedText };
          events.push(evt);
          onEvent?.(evt);
        }
        if (parsedUsage) {
          const uEvt: AgentStreamEvent = { type: "usage", usage: parsedUsage };
          events.push(uEvt);
          onEvent?.(uEvt);
        }
      }

      const safeOutputText = this.redactor.redactText(accumulatedText).text;
      const promptChars = task.prompt.length + (task.systemPrompt ? task.systemPrompt.length : 0);
      const finalUsage: AgentUsageMetrics =
        parsedUsage ??
        (() => {
          const tokensIn = Math.ceil(promptChars / 4);
          const tokensOut = Math.ceil(safeOutputText.length / 4);
          return {
            tokensIn,
            tokensOut,
            cachedTokensIn: 0,
            totalTokens: tokensIn + tokensOut,
            usdCost: calculateUsdCost(this.agent.config.pricing, tokensIn, tokensOut, 0),
            usageEstimated: true,
          };
        })();

      if (
        finalUsage.totalTokens > callCtx.remaining_tokens ||
        finalUsage.usdCost > callCtx.remaining_usd
      ) {
        throw new PolicyGuardError(
          "BUDGET_CAP",
          `Agent '${this.agentId}' exceeded remaining trace budget (tokens=${finalUsage.totalTokens}/${callCtx.remaining_tokens}, usd=${finalUsage.usdCost}/${callCtx.remaining_usd})`,
          { stage: 10 },
        );
      }

      const untrustedSource = `http:${this.agentId}`;
      const wrapped = wrapUntrustedData({
        content: safeOutputText,
        source: untrustedSource,
        spanId,
      });

      return {
        agentId: this.agentId,
        adapterKind: this.adapterKind,
        outputText: safeOutputText,
        wrappedOutput: wrapped.wrapped,
        untrustedSource,
        nonce: wrapped.nonce,
        usage: finalUsage,
        durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
        events,
      };
    } finally {
      clearTimeout(hardTimer);
      if (idleTimer !== null) clearTimeout(idleTimer);
      signal.removeEventListener("abort", onParentAbort);
      this.activeControllers.delete(spanId);
    }
  }

  private async readCappedText(
    response: Response,
    maxBytes: number,
    onChunk: () => void,
  ): Promise<string> {
    if (!response.body) return "";
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      onChunk();
      if (value && value.byteLength > 0) {
        if (total + value.byteLength > maxBytes) {
          const allowed = value.subarray(0, Math.max(0, maxBytes - total));
          if (allowed.byteLength > 0) chunks.push(allowed);
          await reader.cancel().catch(() => {});
          break;
        }
        chunks.push(value);
        total += value.byteLength;
      }
    }

    return Buffer.concat(chunks).toString("utf8");
  }

  private async consumeSseStream(
    response: Response,
    onChunk: () => void,
    emit: (evt: AgentStreamEvent) => void,
  ): Promise<{ usage: AgentUsageMetrics | null }> {
    if (!response.body) return { usage: null };
    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf8");
    const streamRedactor = new StreamingRedactorBuffer(this.redactor);
    let buffer = "";
    let totalBytes = 0;
    let latestUsage: AgentUsageMetrics | null = null;

    const handleSseBlock = (block: string): void => {
      const lines = block.split(/\r?\n/);
      const dataLines: string[] = [];
      for (const line of lines) {
        if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trimStart());
        }
      }
      if (dataLines.length === 0) return;
      const payload = dataLines.join("\n").trim();
      if (!payload || payload === "[DONE]") return;

      try {
        const parsed = JSON.parse(payload) as Record<string, unknown>;
        const deltaText = this.extractSseDelta(parsed);
        if (deltaText.length > 0) {
          const safeChunk = streamRedactor.push(deltaText);
          if (safeChunk.length > 0) {
            emit({
              type: "assistant_delta",
              text: safeChunk,
            });
          }
        }

        const usageObj =
          (typeof parsed.usage === "object" && parsed.usage !== null
            ? (parsed.usage as Record<string, unknown>)
            : undefined) ??
          (typeof parsed.response === "object" &&
          parsed.response !== null &&
          typeof (parsed.response as Record<string, unknown>).usage === "object"
            ? ((parsed.response as Record<string, unknown>).usage as Record<string, unknown>)
            : undefined);

        const usage = extractUsageFromObject(usageObj, this.agent.config.pricing);
        if (usage) {
          latestUsage = usage;
          emit({ type: "usage", usage });
        }
      } catch {
        // Skip malformed non-JSON SSE heartbeats
      }
    };

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      onChunk();
      if (!value || value.byteLength === 0) continue;

      totalBytes += value.byteLength;
      if (totalBytes > MAX_RESPONSE_BYTES) {
        await reader.cancel().catch(() => {});
        throw new PolicyGuardError(
          "PAYLOAD_TOO_LARGE",
          `HTTP SSE stream from '${this.agentId}' exceeded ${MAX_RESPONSE_BYTES} byte cap`,
          { stage: 8 },
        );
      }

      buffer += decoder.decode(value, { stream: true });
      let sepIdx = buffer.search(/\r?\n\r?\n/);
      while (sepIdx !== -1) {
        const block = buffer.slice(0, sepIdx);
        const match = /\r?\n\r?\n/.exec(buffer.slice(sepIdx));
        buffer = buffer.slice(sepIdx + (match?.[0].length ?? 2));
        handleSseBlock(block);
        sepIdx = buffer.search(/\r?\n\r?\n/);
      }
    }

    buffer += decoder.decode();
    if (buffer.trim().length > 0) {
      handleSseBlock(buffer);
    }

    const remainingTail = streamRedactor.flush();
    if (remainingTail.length > 0) {
      emit({ type: "assistant_delta", text: remainingTail });
    }

    return { usage: latestUsage };
  }

  private extractSseDelta(parsed: Record<string, unknown>): string {
    if (this.agent.config.api_style === "responses") {
      if (parsed.type === "response.output_text.delta" && typeof parsed.delta === "string") {
        return parsed.delta;
      }
      return "";
    }

    const choices = Array.isArray(parsed.choices) ? parsed.choices : [];
    const first = choices[0] as Record<string, unknown> | undefined;
    const delta = first?.delta as Record<string, unknown> | undefined;
    if (typeof delta?.content === "string") {
      return delta.content;
    }
    return "";
  }

  private extractFromJsonResponse(json: Record<string, unknown>): {
    text: string;
    usage: AgentUsageMetrics | null;
  } {
    const usageObj =
      typeof json.usage === "object" && json.usage !== null
        ? (json.usage as Record<string, unknown>)
        : undefined;
    const usage = extractUsageFromObject(usageObj, this.agent.config.pricing);

    if (this.agent.config.api_style === "responses") {
      if (typeof json.output_text === "string") {
        return { text: json.output_text, usage };
      }
      const output = Array.isArray(json.output) ? json.output : [];
      const parts: string[] = [];
      for (const item of output) {
        if (item && typeof item === "object") {
          const content = Array.isArray((item as Record<string, unknown>).content)
            ? ((item as Record<string, unknown>).content as Array<Record<string, unknown>>)
            : [];
          for (const block of content) {
            if (typeof block.text === "string") {
              parts.push(block.text);
            }
          }
        }
      }
      return { text: parts.join(""), usage };
    }

    const choices = Array.isArray(json.choices) ? json.choices : [];
    const first = choices[0] as Record<string, unknown> | undefined;
    const message = first?.message as Record<string, unknown> | undefined;
    const text = typeof message?.content === "string" ? message.content : "";
    return { text, usage };
  }

  async healthCheck(signal?: AbortSignal): Promise<AgentHealthCheckResult> {
    const startedAt = performance.now();
    const checkedAt = Date.now();
    const guardOpts = this.getUrlGuardOptions();
    const modelsUrlStr = joinApiPath(this.agent.config.base_url, "/models");

    try {
      const {
        url: modelsUrl,
        fetchUrl,
        hostHeader,
      } = await validateOutboundUrl(modelsUrlStr, guardOpts);

      let apiKey: string | null = null;
      if (this.agent.config.secret_ref) {
        apiKey = await this.secretResolver.resolveSecretRef(this.agent.config.secret_ref);
        if (apiKey !== null && apiKey.length > 0) {
          this.redactor.registerSecret(apiKey, `agent:${this.agentId}`);
        }
      }

      const timeoutMs = this.agent.config.health_check.timeout_ms ?? 3000;
      const controller = new AbortController();
      const onParentAbort = (): void => controller.abort(signal?.reason);
      signal?.addEventListener("abort", onParentAbort, { once: true });
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      timer.unref();

      try {
        const headers: Record<string, string> = {
          ...(hostHeader !== null ? { Host: hostHeader } : {}),
          ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
        };
        const res = await this.fetchFn(fetchUrl.href, {
          method: "GET",
          headers,
          redirect: "manual",
          signal: controller.signal,
        });
        await assertNoUnsafeRedirect(res, modelsUrl, guardOpts);
        await res.body?.cancel().catch(() => {});

        const latencyMs = Math.max(0, Math.round(performance.now() - startedAt));
        if (res.ok) {
          return {
            agentId: this.agentId,
            status: "HEALTHY",
            latencyMs,
            checkedAt,
            detectedVersion: this.agent.config.model,
            errorCode: null,
            message: null,
          };
        }

        return {
          agentId: this.agentId,
          status: res.status === 401 || res.status === 403 ? "DEGRADED" : "OFFLINE",
          latencyMs,
          checkedAt,
          detectedVersion: null,
          errorCode: null,
          message: `Health check returned HTTP ${res.status}`,
        };
      } finally {
        clearTimeout(timer);
        signal?.removeEventListener("abort", onParentAbort);
      }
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

  async cancel(spanId: string): Promise<void> {
    const controller = this.activeControllers.get(spanId);
    if (controller) {
      controller.abort();
      this.activeControllers.delete(spanId);
    }
  }

  async dispose(): Promise<void> {
    for (const controller of this.activeControllers.values()) {
      controller.abort();
    }
    this.activeControllers.clear();
  }
}
