import { createHash, timingSafeEqual } from "node:crypto";
import { PolicyGuardError, type SecretRedactionFilter } from "@blackveil/core";
import {
  type ApiErrorEnvelope,
  type ApiSuccessEnvelope,
  BLACKVEIL_API_VERSION,
  ERROR_CODE_HTTP_STATUS,
  type ErrorCode,
  generateId,
} from "@blackveil/shared";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { DaemonLogger } from "../logging/logger.js";
import { AclTamperedError } from "../security/acl.js";

export interface RequestMetaContext {
  requestId: string;
  startedAtMs: number;
}

declare module "fastify" {
  interface FastifyRequest {
    bvContext: RequestMetaContext;
  }
}

export class HttpApiError extends Error {
  readonly code: ErrorCode;
  readonly httpStatus: number;
  readonly retryable: boolean;
  readonly details?: Record<string, unknown>;
  readonly retryAfterSeconds?: number;

  constructor(
    code: ErrorCode,
    message: string,
    options: {
      retryable?: boolean;
      details?: Record<string, unknown>;
      retryAfterSeconds?: number;
    } = {},
  ) {
    super(message);
    this.name = "HttpApiError";
    this.code = code;
    this.httpStatus = ERROR_CODE_HTTP_STATUS[code];
    this.retryable = options.retryable ?? false;
    if (options.details !== undefined) {
      this.details = options.details;
    }
    if (options.retryAfterSeconds !== undefined) {
      this.retryAfterSeconds = options.retryAfterSeconds;
    }
  }
}

/**
 * Validates that an origin string is strictly `http://127.0.0.1:<port>` (never `localhost` or remote).
 */
export function isStrictLoopbackOrigin(rawOrigin: string): boolean {
  try {
    const parsed = new URL(rawOrigin);
    if (parsed.protocol !== "http:") return false;
    if (parsed.hostname !== "127.0.0.1") return false;
    if (!parsed.port) return false;
    const portNum = Number.parseInt(parsed.port, 10);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return false;
    return parsed.origin === rawOrigin;
  } catch {
    return false;
  }
}

/**
 * Dual-gated dev origin check (`docs/SETUP.md` §3.2):
 * Only honored when `NODE_ENV=development` and value is a strict loopback origin.
 */
export function resolveDevOrigin(env: NodeJS.ProcessEnv = process.env): string | null {
  if (env.NODE_ENV !== "development") {
    return null;
  }
  const raw = env.BLACKVEIL_DEV_ORIGIN?.trim();
  if (!raw) return null;
  if (!isStrictLoopbackOrigin(raw)) {
    throw new Error(
      `Invalid BLACKVEIL_DEV_ORIGIN='${raw}': must be an exact loopback origin such as http://127.0.0.1:5173`,
    );
  }
  return raw;
}

export function buildSuccessEnvelope<TData>(
  request: FastifyRequest,
  data: TData,
): ApiSuccessEnvelope<TData> {
  const latencyMs = Math.max(0, Date.now() - request.bvContext.startedAtMs);
  return {
    ok: true,
    data,
    meta: {
      request_id: request.bvContext.requestId,
      latency_ms: latencyMs,
    },
  };
}

export function buildErrorEnvelope(
  requestId: string,
  code: ErrorCode,
  message: string,
  redactor: SecretRedactionFilter,
  options: { retryable?: boolean; details?: Record<string, unknown> } = {},
): ApiErrorEnvelope {
  const safeMessage = redactor.redactText(message).text || code;
  const safeDetails =
    options.details !== undefined ? redactor.redactValue(options.details).value : undefined;

  return {
    ok: false,
    error: {
      code,
      message: safeMessage,
      retryable: options.retryable ?? false,
      ...(safeDetails !== undefined ? { details: safeDetails } : {}),
      request_id: requestId,
    },
  };
}

function sha256Digest(value: string | Buffer): Buffer {
  return createHash("sha256").update(value).digest();
}

function timingSafeBearerMatch(
  headerValue: string | undefined,
  expectedTokenDigest: Buffer,
): boolean {
  if (!headerValue) return false;
  const prefix = "Bearer ";
  if (!headerValue.startsWith(prefix)) return false;
  const supplied = headerValue.slice(prefix.length).trim();
  if (supplied.length === 0) return false;
  const suppliedDigest = sha256Digest(supplied);
  return timingSafeEqual(suppliedDigest, expectedTokenDigest);
}

function hasPayload(request: FastifyRequest): boolean {
  const contentLengthHeader = request.headers["content-length"];
  if (typeof contentLengthHeader === "string") {
    const len = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(len) && len > 0) return true;
  }
  if (request.headers["transfer-encoding"] !== undefined) {
    return true;
  }
  return false;
}

function isJsonContentType(raw: string | undefined): boolean {
  if (!raw) return false;
  const mediaType = raw.split(";")[0]?.trim().toLowerCase();
  return mediaType === "application/json";
}

export interface PerimeterMiddlewareOptions {
  getBoundPort: () => number;
  authToken: string;
  devOrigin: string | null;
  redactor: SecretRedactionFilter;
  logger: DaemonLogger;
}

const MUTATION_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/**
 * Registers loopback Host/Origin checks, global headers, zero-CORS stripping,
 * `Content-Type: application/json` mutation enforcement, Bearer auth, and redacted error handler.
 */
export function registerPerimeterAndAuth(
  app: FastifyInstance,
  options: PerimeterMiddlewareOptions,
): void {
  const expectedTokenDigest = sha256Digest(options.authToken);

  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const requestId = generateId("req");
    request.bvContext = {
      requestId,
      startedAtMs: Date.now(),
    };

    reply.header("Cache-Control", "no-store");
    reply.header("X-Request-Id", requestId);
    reply.header("X-Blackveil-Api-Version", BLACKVEIL_API_VERSION);

    const boundPort = options.getBoundPort();
    const expectedHost = `127.0.0.1:${boundPort}`;
    const hostHeader = request.headers.host;

    if (hostHeader !== expectedHost) {
      options.logger.auditSecurity({
        eventType: "INVALID_ORIGIN",
        actor: "http_client",
        status: "denied",
        level: "warn",
        component: "auth.perimeter",
        requestId,
        errorCode: "INVALID_ORIGIN",
        summary: `Rejected request with mismatched Host header (${request.method} ${request.url})`,
      });
      throw new HttpApiError("INVALID_ORIGIN", "Invalid Host header");
    }

    const originHeader = request.headers.origin;
    if (originHeader !== undefined) {
      const expectedOrigin = `http://127.0.0.1:${boundPort}`;
      const originAllowed =
        typeof originHeader === "string" &&
        originHeader.length > 0 &&
        (originHeader === expectedOrigin ||
          (options.devOrigin !== null && originHeader === options.devOrigin));

      if (!originAllowed) {
        options.logger.auditSecurity({
          eventType: "INVALID_ORIGIN",
          actor: "http_client",
          status: "denied",
          level: "warn",
          component: "auth.perimeter",
          requestId,
          errorCode: "INVALID_ORIGIN",
          summary: `Rejected request with disallowed Origin header (${request.method} ${request.url})`,
        });
        throw new HttpApiError("INVALID_ORIGIN", "Invalid Origin header");
      }
    }

    // Unauthenticated allowlist (strictly minimal liveness only)
    const routePath = request.url.split("?")[0] ?? request.url;
    if (request.method === "GET" && routePath === "/healthz") {
      return;
    }

    // Enforce Content-Type: application/json on mutations carrying payloads or declaring a non-JSON content-type.
    if (MUTATION_METHODS.has(request.method)) {
      const contentType = request.headers["content-type"];
      if (
        (typeof contentType === "string" && !isJsonContentType(contentType)) ||
        (hasPayload(request) && !isJsonContentType(contentType))
      ) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          "Content-Type: application/json is required for mutation payloads",
        );
      }
    }

    // Verify Bearer token via fixed-length SHA-256 + crypto.timingSafeEqual
    if (!timingSafeBearerMatch(request.headers.authorization, expectedTokenDigest)) {
      options.logger.auditSecurity({
        eventType: "AUTH_FAILED",
        actor: "http_client",
        status: "denied",
        level: "warn",
        component: "auth.perimeter",
        requestId,
        errorCode: "UNAUTHORIZED",
        summary: `Rejected unauthorized request (${request.method} ${routePath})`,
      });
      throw new HttpApiError("UNAUTHORIZED", "Missing or invalid Bearer token");
    }
  });

  app.addHook("onSend", async (_request, reply, payload) => {
    // Guarantee zero CORS headers and uniform JSON headers on every response.
    reply.removeHeader("access-control-allow-origin");
    reply.removeHeader("access-control-allow-credentials");
    reply.removeHeader("access-control-allow-headers");
    reply.removeHeader("access-control-allow-methods");
    if (!reply.getHeader("content-type")) {
      reply.header("Content-Type", "application/json; charset=utf-8");
    }
    return payload;
  });

  app.setNotFoundHandler(async (request, reply) => {
    const requestId = request.bvContext?.requestId ?? generateId("req");
    reply.header("Cache-Control", "no-store");
    reply.header("X-Request-Id", requestId);
    reply.header("X-Blackveil-Api-Version", BLACKVEIL_API_VERSION);
    reply.header("Content-Type", "application/json; charset=utf-8");
    return reply
      .code(404)
      .send(
        buildErrorEnvelope(
          requestId,
          "NOT_FOUND",
          `Route not found: ${request.method} ${request.url.split("?")[0] ?? request.url}`,
          options.redactor,
        ),
      );
  });

  app.setErrorHandler((err: unknown, request, reply) => {
    const requestId = request.bvContext?.requestId ?? generateId("req");
    reply.header("Cache-Control", "no-store");
    reply.header("X-Request-Id", requestId);
    reply.header("X-Blackveil-Api-Version", BLACKVEIL_API_VERSION);
    reply.header("Content-Type", "application/json; charset=utf-8");

    if (err instanceof HttpApiError) {
      if (err.retryAfterSeconds !== undefined) {
        reply.header("Retry-After", String(err.retryAfterSeconds));
      }
      return reply.code(err.httpStatus).send(
        buildErrorEnvelope(requestId, err.code, err.message, options.redactor, {
          retryable: err.retryable,
          ...(err.details !== undefined ? { details: err.details } : {}),
        }),
      );
    }

    if (err instanceof AclTamperedError) {
      return reply
        .code(403)
        .send(buildErrorEnvelope(requestId, "ACL_TAMPERED", err.message, options.redactor));
    }

    if (err instanceof PolicyGuardError) {
      return reply.code(err.httpStatus).send(
        buildErrorEnvelope(requestId, err.code, err.message, options.redactor, {
          retryable: err.retryable,
          ...(err.details !== undefined ? { details: err.details } : {}),
        }),
      );
    }

    const fastifyErr = err as { code?: string; statusCode?: number; message?: string };
    if (fastifyErr?.code === "FST_ERR_CTP_BODY_TOO_LARGE" || fastifyErr?.statusCode === 413) {
      return reply
        .code(413)
        .send(
          buildErrorEnvelope(
            requestId,
            "PAYLOAD_TOO_LARGE",
            "Request body exceeds 1 MB limit",
            options.redactor,
          ),
        );
    }

    if (fastifyErr?.code === "FST_ERR_CTP_INVALID_MEDIA_TYPE") {
      return reply
        .code(400)
        .send(
          buildErrorEnvelope(
            requestId,
            "VALIDATION_ERROR",
            "Unsupported media type; expected application/json",
            options.redactor,
          ),
        );
    }

    if (fastifyErr?.statusCode === 400) {
      return reply
        .code(400)
        .send(
          buildErrorEnvelope(
            requestId,
            "VALIDATION_ERROR",
            fastifyErr.message ?? "Invalid request payload",
            options.redactor,
          ),
        );
    }

    const rawMsg = err instanceof Error ? err.message : String(err);
    options.logger.error("http.error", "Unhandled HTTP route error", {
      request_id: requestId,
      error_code: "INTERNAL_ERROR",
      error_message: rawMsg,
    });

    return reply
      .code(500)
      .send(
        buildErrorEnvelope(requestId, "INTERNAL_ERROR", "Internal daemon error", options.redactor),
      );
  });
}
