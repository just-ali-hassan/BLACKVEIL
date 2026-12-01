import { PolicyGuardError } from "../../policy/errors.js";
import {
  assertNoUnsafeRedirect,
  type DnsLookupFn,
  type OutboundUrlGuardOptions,
  validateOutboundUrl,
} from "../../policy/network-guard.js";
import type { SecretRedactionFilter } from "../../redaction/filter.js";
import type { EmbeddingProvider, EmbeddingProviderHealth } from "./types.js";

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_HEALTH_TIMEOUT_MS = 2_000;
const DEFAULT_MAX_RESPONSE_BYTES = 8 * 1024 * 1024; // 8 MiB

export interface OllamaEmbeddingProviderOptions {
  readonly baseUrl: string;
  readonly modelId: string;
  readonly redactor: SecretRedactionFilter;
  readonly dimensions?: number;
  readonly timeoutMs?: number;
  readonly healthTimeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly getLocalOnly?: () => boolean;
  readonly getDaemonPort?: () => number;
  readonly fetchFn?: typeof fetch;
  readonly lookupFn?: DnsLookupFn;
  readonly onBlocked?: OutboundUrlGuardOptions["onBlocked"];
}

function joinEndpoint(baseUrl: string, suffix: string): string {
  return `${baseUrl.replace(/\/+$/, "")}${suffix}`;
}

function combineSignals(timeoutMs: number, externalSignal?: AbortSignal): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(Math.max(1, timeoutMs));
  if (!externalSignal) {
    return timeoutSignal;
  }
  return AbortSignal.any([externalSignal, timeoutSignal]);
}

async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  const contentLengthHeader = res.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`Ollama response exceeded maxResponseBytes (${declared} > ${maxBytes})`);
    }
  }

  if (!res.body) {
    return "";
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel("response_too_large").catch(() => {});
        throw new Error(`Ollama response exceeded maxResponseBytes (${total} > ${maxBytes})`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(
    chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength)),
  ).toString("utf8");
}

function toFloat32Vector(raw: unknown, expectedDimensions: number | null): Float32Array {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error("Ollama returned an empty or non-array embedding vector");
  }
  if (expectedDimensions !== null && raw.length !== expectedDimensions) {
    throw new Error(
      `Embedding dimension mismatch: expected ${expectedDimensions}, received ${raw.length}`,
    );
  }
  const vec = new Float32Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    const val = raw[i];
    if (typeof val !== "number" || !Number.isFinite(val)) {
      throw new Error(`Embedding vector contains non-finite value at index ${i}`);
    }
    vec[i] = val;
  }
  return vec;
}

/**
 * Local-first Ollama embedding provider (`/api/embed` with `/api/embeddings` fallback).
 *
 * Enforces:
 * - Synchronous `SecretRedactionFilter` redaction BEFORE any outbound HTTP request
 * - Pre-socket `validateOutboundUrl` (loopback-only, DNS-pinning, `LOCAL_ONLY_BLOCKED`, self-port block)
 * - `redirect: "manual"` + `assertNoUnsafeRedirect` (rejects all `30x` redirects)
 * - Strict request timeouts and bounded response byte caps
 */
export class OllamaEmbeddingProvider implements EmbeddingProvider {
  readonly providerName = "ollama" as const;
  readonly modelId: string;

  private readonly baseUrl: string;
  private readonly redactor: SecretRedactionFilter;
  private readonly timeoutMs: number;
  private readonly healthTimeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly getLocalOnly: () => boolean;
  private readonly getDaemonPort: () => number;
  private readonly fetchFn: typeof fetch;
  private readonly lookupFn: DnsLookupFn | undefined;
  private readonly onBlocked: OutboundUrlGuardOptions["onBlocked"];
  private resolvedDimensions: number | null;
  private preferLegacyEndpoint = false;

  constructor(options: OllamaEmbeddingProviderOptions) {
    this.baseUrl = options.baseUrl;
    this.modelId = options.modelId;
    this.redactor = options.redactor;
    this.resolvedDimensions = options.dimensions ?? null;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.healthTimeoutMs = options.healthTimeoutMs ?? DEFAULT_HEALTH_TIMEOUT_MS;
    this.maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.getLocalOnly = options.getLocalOnly ?? (() => false);
    this.getDaemonPort = options.getDaemonPort ?? (() => 0);
    this.fetchFn = options.fetchFn ?? fetch;
    this.lookupFn = options.lookupFn;
    this.onBlocked = options.onBlocked;
  }

  get dimensions(): number | null {
    return this.resolvedDimensions;
  }

  private getGuardOptions(): OutboundUrlGuardOptions {
    return {
      agentId: "embeddings:ollama",
      networkScope: "local",
      localOnlyCompatible: true,
      localOnly: this.getLocalOnly(),
      daemonPort: this.getDaemonPort(),
      ...(this.lookupFn !== undefined ? { lookupFn: this.lookupFn } : {}),
      ...(this.onBlocked !== undefined ? { onBlocked: this.onBlocked } : {}),
    };
  }

  private async requestJson(
    suffix: string,
    init: { method: "GET" | "POST"; body?: unknown; timeoutMs: number; signal?: AbortSignal },
  ): Promise<{ status: number; bodyText: string }> {
    const guardOpts = this.getGuardOptions();
    const targetUrl = joinEndpoint(this.baseUrl, suffix);
    const validated = await validateOutboundUrl(targetUrl, guardOpts);

    const headers: Record<string, string> = {};
    if (validated.hostHeader) {
      headers.Host = validated.hostHeader;
    }
    if (init.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    const res = await this.fetchFn(validated.fetchUrl, {
      method: init.method,
      headers,
      ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
      redirect: "manual",
      signal: combineSignals(init.timeoutMs, init.signal),
    });

    try {
      await assertNoUnsafeRedirect(res, validated.url, guardOpts);
    } catch (err) {
      await res.body?.cancel().catch(() => {});
      throw err;
    }
    const bodyText = await readBoundedText(res, this.maxResponseBytes);
    return { status: res.status, bodyText };
  }

  async embedBatch(texts: string[], signal?: AbortSignal): Promise<Float32Array[]> {
    // Synchronously redact ALL texts BEFORE URL checks or leaving the process.
    const redactedTexts = texts.map((text) => this.redactor.redactText(text).text);
    if (redactedTexts.length === 0) {
      return [];
    }

    if (!this.preferLegacyEndpoint) {
      const res = await this.requestJson("/api/embed", {
        method: "POST",
        body: {
          model: this.modelId,
          input: redactedTexts,
        },
        timeoutMs: this.timeoutMs,
        ...(signal !== undefined ? { signal } : {}),
      });

      if (res.status === 404) {
        this.preferLegacyEndpoint = true;
      } else if (res.status < 200 || res.status >= 300) {
        const safeErr = this.redactor.redactText(res.bodyText.slice(0, 512)).text;
        throw new Error(`Ollama /api/embed failed (${res.status}): ${safeErr}`);
      } else {
        let parsed: unknown;
        try {
          parsed = JSON.parse(res.bodyText);
        } catch {
          throw new Error("Ollama /api/embed returned malformed JSON");
        }

        const rawEmbeddings =
          typeof parsed === "object" &&
          parsed !== null &&
          Array.isArray((parsed as { embeddings?: unknown }).embeddings)
            ? ((parsed as { embeddings: unknown[] }).embeddings ?? [])
            : null;

        if (!rawEmbeddings || rawEmbeddings.length !== redactedTexts.length) {
          throw new Error(
            `Ollama /api/embed count mismatch: expected ${redactedTexts.length}, got ${rawEmbeddings?.length ?? 0}`,
          );
        }

        const vectors: Float32Array[] = [];
        let batchDim = this.resolvedDimensions;
        for (const rawVec of rawEmbeddings) {
          const vec = toFloat32Vector(rawVec, batchDim);
          if (batchDim === null) {
            batchDim = vec.length;
          }
          vectors.push(vec);
        }
        if (this.resolvedDimensions === null && batchDim !== null) {
          this.resolvedDimensions = batchDim;
        }
        return vectors;
      }
    }

    // Legacy fallback: POST /api/embeddings ({ model, prompt }) one text at a time
    const vectors: Float32Array[] = [];
    let batchDim = this.resolvedDimensions;
    for (const prompt of redactedTexts) {
      if (signal?.aborted) {
        throw signal.reason ?? new Error("Embedding batch aborted");
      }
      const res = await this.requestJson("/api/embeddings", {
        method: "POST",
        body: {
          model: this.modelId,
          prompt,
        },
        timeoutMs: this.timeoutMs,
        ...(signal !== undefined ? { signal } : {}),
      });

      if (res.status < 200 || res.status >= 300) {
        const safeErr = this.redactor.redactText(res.bodyText.slice(0, 512)).text;
        throw new Error(`Ollama /api/embeddings failed (${res.status}): ${safeErr}`);
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(res.bodyText);
      } catch {
        throw new Error("Ollama /api/embeddings returned malformed JSON");
      }

      const rawVec =
        typeof parsed === "object" && parsed !== null
          ? (parsed as { embedding?: unknown }).embedding
          : undefined;
      const vec = toFloat32Vector(rawVec, batchDim);
      if (batchDim === null) {
        batchDim = vec.length;
      }
      vectors.push(vec);
    }

    if (this.resolvedDimensions === null && batchDim !== null) {
      this.resolvedDimensions = batchDim;
    }
    return vectors;
  }

  async healthCheck(signal?: AbortSignal): Promise<EmbeddingProviderHealth> {
    const t0 = performance.now();
    try {
      const res = await this.requestJson("/api/tags", {
        method: "GET",
        timeoutMs: this.healthTimeoutMs,
        ...(signal !== undefined ? { signal } : {}),
      });
      const latencyMs = Math.max(0, Math.round(performance.now() - t0));
      if (res.status >= 200 && res.status < 300) {
        return {
          status: "ready",
          provider: "ollama",
          modelId: this.modelId,
          dimensions: this.resolvedDimensions,
          reason: null,
          latencyMs,
        };
      }
      return {
        status: "unavailable",
        provider: "ollama",
        modelId: this.modelId,
        dimensions: this.resolvedDimensions,
        reason: this.redactor.redactText(`Ollama returned HTTP ${res.status}`).text,
        latencyMs,
      };
    } catch (err) {
      const latencyMs = Math.max(0, Math.round(performance.now() - t0));
      const msg =
        err instanceof PolicyGuardError
          ? `${err.code}: ${err.message}`
          : err instanceof Error
            ? err.message
            : String(err);
      return {
        status: "unavailable",
        provider: "ollama",
        modelId: this.modelId,
        dimensions: this.resolvedDimensions,
        reason: this.redactor.redactText(msg).text,
        latencyMs,
      };
    }
  }
}
