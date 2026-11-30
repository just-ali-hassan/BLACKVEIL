import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import {
  type ErrorCode,
  type SignedCallContextPayload,
  SignedCallContextPayloadSchema,
} from "@blackveil/shared";
import { PolicyGuardError } from "../policy/errors.js";

export const DEFAULT_CALL_SIG_TTL_MS = 15 * 60 * 1000; // 15 minutes

export class InvalidCallSigError extends PolicyGuardError {
  constructor(
    message: string,
    code: Extract<ErrorCode, "UNAUTHORIZED" | "POLICY_DENIED" | "DEPTH_CAP"> = "UNAUTHORIZED",
    details?: Record<string, unknown>,
  ) {
    super(code, message, {
      stage: 1,
      retryable: false,
      ...(details !== undefined ? { details } : {}),
    });
    this.name = "InvalidCallSigError";
  }
}

export interface SignCallContextInput {
  readonly traceId: string;
  readonly parentSpanId: string;
  readonly depth: number;
  readonly parentAgent: string;
  readonly clientId: string;
  readonly callChain: readonly string[];
  readonly remainingTokens: number;
  readonly remainingUsd: number;
  readonly untrustedSource: string | null;
  readonly workspaceId: string | null;
  readonly scopePaths?: readonly string[];
  readonly worktreePath?: string;
  readonly ttlMs?: number;
  readonly now?: number;
  readonly nonce?: string;
}

export interface SignedCallContextResult {
  readonly token: string;
  readonly nonce: string;
  readonly expMs: number;
}

export interface ActiveSpanLookupResult {
  readonly traceId: string;
  readonly spanStatus: string;
  readonly traceStatus: string;
  readonly depth: number;
  readonly agentId: string;
  readonly spanUntrustedSource: string | null;
  readonly traceUntrustedSource: string | null;
  readonly traceRemainingTokens: number;
  readonly traceRemainingUsd: number;
  readonly worktreePath: string | null;
}

export interface ClaimedDelegationHeaders {
  readonly traceId?: string;
  readonly parentSpanId?: string;
  readonly depth?: string;
  readonly parentAgent?: string;
  readonly clientId?: string;
}

export interface VerifyCallContextOptions {
  readonly now?: number;
  readonly claimedHeaders?: ClaimedDelegationHeaders;
  readonly activeSpanLookup?: (spanId: string) => ActiveSpanLookupResult | null;
  readonly isNonceRevoked?: (nonce: string) => boolean;
  readonly normalizeClientId?: (raw: string) => string;
}

export interface VerifiedCallContext {
  readonly traceId: string;
  readonly parentSpanId: string;
  readonly depth: number;
  readonly parentAgent: string;
  readonly clientId: string;
  readonly callChain: readonly string[];
  readonly remainingTokens: number;
  readonly remainingUsd: number;
  readonly untrustedSource: string | null;
  readonly workspaceId: string | null;
  readonly scopePaths?: readonly string[];
  readonly worktreePath: string | null;
  readonly expMs: number;
  readonly nonce: string;
}

/**
 * Signs a delegated call context into a self-contained `v1.<payload_b64url>.<hmac_b64url>`
 * token alongside its generated `nonce` and `expMs` metadata.
 */
export function signCallContextWithMeta(
  key: Buffer,
  input: SignCallContextInput,
): SignedCallContextResult {
  if (key.byteLength < 16) {
    throw new Error("HMAC signing key must be at least 128 bits");
  }
  const now = input.now ?? Date.now();
  const ttlMs = Math.max(1, Math.round(input.ttlMs ?? DEFAULT_CALL_SIG_TTL_MS));
  const nonce = input.nonce ?? randomBytes(16).toString("base64url");
  const expMs = now + ttlMs;

  const payload: SignedCallContextPayload = SignedCallContextPayloadSchema.parse({
    v: 1,
    trace_id: input.traceId,
    parent_span_id: input.parentSpanId,
    depth: input.depth,
    parent_agent: input.parentAgent,
    client_id: input.clientId,
    call_chain: [...input.callChain],
    remaining_tokens: Math.max(0, Math.round(input.remainingTokens)),
    remaining_usd: Math.max(0, input.remainingUsd),
    untrusted_source: input.untrustedSource,
    workspace_id: input.workspaceId,
    ...(input.scopePaths !== undefined && input.scopePaths.length > 0
      ? { scope_paths: [...input.scopePaths] }
      : {}),
    ...(input.worktreePath !== undefined && input.worktreePath.length > 0
      ? { worktree_path: input.worktreePath }
      : {}),
    exp_ms: expMs,
    nonce,
  });

  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signingInput = `v1.${payloadB64}`;
  const sigB64 = createHmac("sha256", key).update(signingInput, "utf8").digest("base64url");
  return {
    token: `${signingInput}.${sigB64}`,
    nonce,
    expMs,
  };
}

/**
 * Signs a delegated call context into a self-contained `v1.<payload_b64url>.<hmac_b64url>`
 * token using the daemon's ephemeral in-memory 256-bit CSPRNG key.
 */
export function signCallContext(key: Buffer, input: SignCallContextInput): string {
  return signCallContextWithMeta(key, input).token;
}

/**
 * Constant-time verification of `BLACKVEIL_CALL_SIG`, enforcing expiry, nonce revocation,
 * header cross-consistency, active-span state in `brain.db`, depth increment, monotonic
 * budget caps, and monotonic `untrusted_source` taint inheritance.
 */
export function verifyCallContext(
  key: Buffer,
  rawToken: string,
  options: VerifyCallContextOptions = {},
): VerifiedCallContext {
  const trimmed = rawToken.trim();
  if (trimmed.length === 0) {
    throw new InvalidCallSigError("Missing BLACKVEIL_CALL_SIG signature", "UNAUTHORIZED");
  }

  const parts = trimmed.split(".");
  if (parts.length !== 3 || parts[0] !== "v1" || !parts[1] || !parts[2]) {
    throw new InvalidCallSigError("Malformed BLACKVEIL_CALL_SIG format", "UNAUTHORIZED");
  }

  const payloadB64 = parts[1];
  const actualSigB64 = parts[2];
  const signingInput = `v1.${payloadB64}`;
  const expectedSigB64 = createHmac("sha256", key).update(signingInput, "utf8").digest("base64url");

  const actualBuf = Buffer.from(actualSigB64, "utf8");
  const expectedBuf = Buffer.from(expectedSigB64, "utf8");
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    throw new InvalidCallSigError("Invalid BLACKVEIL_CALL_SIG HMAC signature", "UNAUTHORIZED");
  }

  let rawJson: unknown;
  try {
    rawJson = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
  } catch {
    throw new InvalidCallSigError("Malformed BLACKVEIL_CALL_SIG payload JSON", "UNAUTHORIZED");
  }

  const parsed = SignedCallContextPayloadSchema.safeParse(rawJson);
  if (!parsed.success) {
    throw new InvalidCallSigError(
      `Invalid BLACKVEIL_CALL_SIG payload schema: ${parsed.error.message}`,
      "UNAUTHORIZED",
    );
  }
  const payload = parsed.data;

  const now = options.now ?? Date.now();
  if (payload.exp_ms <= now) {
    throw new InvalidCallSigError("BLACKVEIL_CALL_SIG has expired", "UNAUTHORIZED", {
      exp_ms: payload.exp_ms,
    });
  }

  if (options.isNonceRevoked?.(payload.nonce)) {
    throw new InvalidCallSigError(
      "BLACKVEIL_CALL_SIG nonce has been revoked/replayed",
      "UNAUTHORIZED",
    );
  }

  const normalizeClient = options.normalizeClientId ?? ((v: string) => v.trim().toLowerCase());
  const normalizedSignedClient = normalizeClient(payload.client_id);

  // Reject any caller-supplied X-Blackveil-* headers that contradict the signed payload.
  const claimed = options.claimedHeaders;
  if (claimed) {
    if (claimed.traceId !== undefined && claimed.traceId.trim() !== payload.trace_id) {
      throw new InvalidCallSigError(
        "X-Blackveil-Trace-Id does not match signed BLACKVEIL_CALL_SIG",
        "POLICY_DENIED",
      );
    }
    if (
      claimed.parentSpanId !== undefined &&
      claimed.parentSpanId.trim() !== payload.parent_span_id
    ) {
      throw new InvalidCallSigError(
        "X-Blackveil-Span-Id does not match signed BLACKVEIL_CALL_SIG",
        "POLICY_DENIED",
      );
    }
    if (claimed.depth !== undefined) {
      const rawDepth = claimed.depth.trim();
      if (!/^\d+$/.test(rawDepth)) {
        throw new InvalidCallSigError(
          "X-Blackveil-Depth must be a non-negative base-10 integer",
          "POLICY_DENIED",
        );
      }
      const claimedDepth = Number.parseInt(rawDepth, 10);
      if (!Number.isInteger(claimedDepth) || claimedDepth !== payload.depth) {
        throw new InvalidCallSigError(
          "X-Blackveil-Depth does not match signed BLACKVEIL_CALL_SIG",
          "POLICY_DENIED",
        );
      }
    }
    if (claimed.parentAgent !== undefined && claimed.parentAgent.trim() !== payload.parent_agent) {
      throw new InvalidCallSigError(
        "X-Blackveil-Parent-Agent does not match signed BLACKVEIL_CALL_SIG",
        "POLICY_DENIED",
      );
    }
    if (
      claimed.clientId !== undefined &&
      claimed.clientId.trim().length > 0 &&
      normalizeClient(claimed.clientId) !== normalizedSignedClient
    ) {
      throw new InvalidCallSigError(
        "X-Blackveil-Client-Id does not match signed BLACKVEIL_CALL_SIG",
        "POLICY_DENIED",
      );
    }
  }

  let authoritativeDepth = payload.depth;
  let remainingTokens = payload.remaining_tokens;
  let remainingUsd = payload.remaining_usd;
  let untrustedSource = payload.untrusted_source;
  let worktreePath: string | null = payload.worktree_path ?? null;

  if (options.activeSpanLookup) {
    const spanRow = options.activeSpanLookup(payload.parent_span_id);
    if (
      !spanRow ||
      spanRow.traceId !== payload.trace_id ||
      spanRow.spanStatus !== "running" ||
      spanRow.traceStatus !== "running" ||
      spanRow.depth !== payload.depth ||
      spanRow.agentId !== payload.parent_agent
    ) {
      throw new InvalidCallSigError(
        "BLACKVEIL_CALL_SIG parent span is inactive or mismatched",
        "POLICY_DENIED",
      );
    }

    authoritativeDepth = spanRow.depth;
    remainingTokens = Math.min(remainingTokens, Math.max(0, spanRow.traceRemainingTokens));
    remainingUsd = Math.min(remainingUsd, Math.max(0, spanRow.traceRemainingUsd));
    untrustedSource =
      spanRow.spanUntrustedSource ?? spanRow.traceUntrustedSource ?? untrustedSource ?? null;
    worktreePath = spanRow.worktreePath;
  }

  const childDepth = authoritativeDepth + 1;
  if (childDepth > 5) {
    throw new InvalidCallSigError(
      `Delegation depth ${childDepth} exceeds max kernel ceiling 5`,
      "DEPTH_CAP",
      { depth: childDepth, max_depth: 5 },
    );
  }

  return {
    traceId: payload.trace_id,
    parentSpanId: payload.parent_span_id,
    depth: childDepth,
    parentAgent: payload.parent_agent,
    clientId: normalizedSignedClient,
    callChain: [...payload.call_chain],
    remainingTokens,
    remainingUsd,
    untrustedSource,
    workspaceId: payload.workspace_id,
    ...(payload.scope_paths !== undefined ? { scopePaths: [...payload.scope_paths] } : {}),
    worktreePath,
    expMs: payload.exp_ms,
    nonce: payload.nonce,
  };
}
