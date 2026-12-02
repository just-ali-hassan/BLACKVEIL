import type { SecretRedactionFilter } from "@blackveil/core";
import { PolicyGuardError } from "@blackveil/core";
import {
  type ApiErrorEnvelope,
  type ApiSuccessEnvelope,
  BLACKVEIL_API_VERSION,
  ERROR_CODE_HTTP_STATUS,
  type ErrorCode,
  generateId,
  InvalidCursorError,
} from "@blackveil/shared";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { DaemonLogger } from "../logging/logger.js";
import { AclTamperedError } from "../security/acl.js";
import type { LoopbackAuthService, VerifiedSession } from "./session.js";

export type RequestAuthMode = "unauthenticated" | "bearer" | "session";

export interface RequestMetaContext {
  requestId: string;
  startedAtMs: number;
  authMode: RequestAuthMode;
  session?: VerifiedSession;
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
  pagination?: { hasMore: boolean; nextCursor: string | null },
): ApiSuccessEnvelope<TData> {
  const latencyMs = Math.max(0, Date.now() - request.bvContext.startedAtMs);
  return {
    ok: true,
    data,
    meta: {
      request_id: request.bvContext.requestId,
      latency_ms: latencyMs,
      ...(pagination !== undefined
        ? {
            has_more: pagination.hasMore,
            ...(pagination.hasMore && pagination.nextCursor !== null
              ? { next_cursor: pagination.nextCursor }
              : {}),
          }
        : {}),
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

function extractBearerToken(headerValue: string | undefined): string | null {
  if (!headerValue) return null;
  const prefix = "Bearer ";
  if (!headerValue.startsWith(prefix)) return null;
  const supplied = headerValue.slice(prefix.length).trim();
  return supplied.length > 0 ? supplied : null;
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
  authService: LoopbackAuthService;
  devOrigin: string | null;
  redactor: SecretRedactionFilter;
  logger: DaemonLogger;
}

const MUTATION_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export const KNOWN_SPA_ROUTES = new Set(["/", "/traces", "/memory", "/agents", "/safety"]);

const SAFE_ASSET_PATH_RE = /^\/assets\/[A-Za-z0-9._-]+$/;

function isProtectedRoutePrefix(pathName: string): boolean {
  const lower = pathName.toLowerCase();
  return (
    lower === "/api" ||
    lower.startsWith("/api/") ||
    lower === "/mcp" ||
    lower.startsWith("/mcp/") ||
    lower === "/ws" ||
    lower.startsWith("/ws/") ||
    lower === "/auth" ||
    lower.startsWith("/auth/")
  );
}

function isUnauthenticatedRoute(method: string, rawPath: string): boolean {
  if (method === "GET" && (rawPath === "/healthz" || rawPath === "/auth/callback")) {
    return true;
  }
  if (method === "POST" && rawPath === "/api/v1/auth/session") {
    return true;
  }
  if (method !== "GET" && method !== "HEAD") {
    return false;
  }

  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(rawPath);
  } catch {
    return false;
  }

  if (
    rawPath.includes("%") ||
    rawPath.includes("\0") ||
    rawPath.includes("\\") ||
    rawPath.includes("..") ||
    rawPath.includes("//") ||
    decodedPath.includes("%") ||
    decodedPath.includes("\0") ||
    decodedPath.includes("\\") ||
    decodedPath.includes("..") ||
    decodedPath.includes("//")
  ) {
    return false;
  }

  if (isProtectedRoutePrefix(decodedPath)) {
    return false;
  }

  if (
    decodedPath === "/healthz" ||
    decodedPath === "/favicon.ico" ||
    decodedPath === "/index.html" ||
    KNOWN_SPA_ROUTES.has(decodedPath) ||
    SAFE_ASSET_PATH_RE.test(decodedPath)
  ) {
    return true;
  }

  return false;
}

/**
 * Enforces strict CLI Bearer authentication (`auth.token`) on daemon-lifecycle
 * and ticket-minting endpoints (`docs/API.md` §2). Browser session cookies fail with `403`.
 */
export function requireCliBearer(request: FastifyRequest): void {
  if (request.bvContext.authMode !== "bearer") {
    throw new HttpApiError(
      "INVALID_ORIGIN",
      "Browser session cookies are not permitted on CLI Bearer endpoints",
    );
  }
}

/**
 * Registers loopback Host/Origin checks, global headers, zero-CORS stripping,
 * `Content-Type: application/json` mutation enforcement, Bearer + session/CSRF auth,
 * and redacted error handler.
 */
export function registerPerimeterAndAuth(
  app: FastifyInstance,
  options: PerimeterMiddlewareOptions,
): void {
  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const requestId = generateId("req");
    request.bvContext = {
      requestId,
      startedAtMs: Date.now(),
      authMode: "unauthenticated",
    };

    reply.header("Cache-Control", "no-store");
    reply.header("X-Request-Id", requestId);
    reply.header("X-Blackveil-Api-Version", BLACKVEIL_API_VERSION);

    const routePath = request.url.split("?")[0] ?? request.url;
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
        summary: `Rejected request with mismatched Host header (${request.method} ${routePath})`,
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
          summary: `Rejected request with disallowed Origin header (${request.method} ${routePath})`,
        });
        throw new HttpApiError("INVALID_ORIGIN", "Invalid Origin header");
      }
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

    // Unauthenticated allowlist (strictly minimal liveness & bootstrap handshake)
    if (isUnauthenticatedRoute(request.method, routePath)) {
      return;
    }

    // Mode 1: CLI / Daemon Bearer `auth.token`
    const bearerCandidate = extractBearerToken(request.headers.authorization);
    if (bearerCandidate !== null) {
      if (options.authService.verifyRawAuthToken(bearerCandidate)) {
        request.bvContext.authMode = "bearer";
        return;
      }
      options.logger.auditSecurity({
        eventType: "AUTH_FAILED",
        actor: "http_client",
        status: "denied",
        level: "warn",
        component: "auth.perimeter",
        requestId,
        errorCode: "UNAUTHORIZED",
        summary: `Rejected invalid Bearer token (${request.method} ${routePath})`,
      });
      throw new HttpApiError("UNAUTHORIZED", "Invalid Bearer token");
    }

    // Mode 2: Loopback browser `bv_session` cookie + bound `X-Blackveil-Csrf` on mutations
    const rawCookie = options.authService.extractSessionCookie(request.headers.cookie);
    if (rawCookie !== null) {
      const verifiedSession = options.authService.verifySessionCookie(rawCookie);
      if (!verifiedSession) {
        options.logger.auditSecurity({
          eventType: "AUTH_FAILED",
          actor: "browser_client",
          status: "denied",
          level: "warn",
          component: "auth.perimeter",
          requestId,
          errorCode: "UNAUTHORIZED",
          summary: `Rejected invalid or revoked session cookie (${request.method} ${routePath})`,
        });
        throw new HttpApiError("UNAUTHORIZED", "Invalid or expired browser session");
      }

      const secFetchSite = request.headers["sec-fetch-site"];
      if (
        typeof secFetchSite === "string" &&
        secFetchSite !== "same-origin" &&
        secFetchSite !== "none"
      ) {
        options.logger.auditSecurity({
          eventType: "INVALID_ORIGIN",
          actor: "browser_client",
          status: "denied",
          level: "warn",
          component: "auth.perimeter",
          requestId,
          errorCode: "INVALID_ORIGIN",
          summary: `Rejected cross-site Sec-Fetch-Site header (${request.method} ${routePath})`,
        });
        throw new HttpApiError("INVALID_ORIGIN", "Cross-site browser request rejected");
      }

      if (MUTATION_METHODS.has(request.method)) {
        const csrfHeaderRaw = request.headers["x-blackveil-csrf"];
        const suppliedCsrf = Array.isArray(csrfHeaderRaw) ? csrfHeaderRaw[0] : csrfHeaderRaw;
        if (!options.authService.verifyCsrfHeader(verifiedSession, suppliedCsrf)) {
          options.logger.auditSecurity({
            eventType: "AUTH_FAILED",
            actor: "browser_client",
            status: "denied",
            level: "warn",
            component: "auth.perimeter",
            requestId,
            errorCode: "INVALID_ORIGIN",
            summary: `Rejected session mutation with missing or invalid X-Blackveil-Csrf (${request.method} ${routePath})`,
          });
          throw new HttpApiError("INVALID_ORIGIN", "Missing or invalid X-Blackveil-Csrf header");
        }
      }

      request.bvContext.authMode = "session";
      request.bvContext.session = verifiedSession;
      return;
    }

    options.logger.auditSecurity({
      eventType: "AUTH_FAILED",
      actor: "http_client",
      status: "denied",
      level: "warn",
      component: "auth.perimeter",
      requestId,
      errorCode: "UNAUTHORIZED",
      summary: `Rejected unauthenticated request (${request.method} ${routePath})`,
    });
    throw new HttpApiError("UNAUTHORIZED", "Missing or invalid authentication credentials");
  });

  // Defense-in-depth: fail closed if Fastify matched any protected route while authMode is unauthenticated.
  app.addHook("preHandler", async (request: FastifyRequest) => {
    const matchedUrl = request.routeOptions?.url;
    if (typeof matchedUrl !== "string") return;

    const isAllowedAnonymous =
      (request.method === "POST" && matchedUrl === "/api/v1/auth/session") ||
      (request.method === "GET" && matchedUrl === "/auth/callback");

    if (
      !isAllowedAnonymous &&
      isProtectedRoutePrefix(matchedUrl) &&
      request.bvContext.authMode === "unauthenticated"
    ) {
      options.logger.auditSecurity({
        eventType: "AUTH_FAILED",
        actor: "http_client",
        status: "denied",
        level: "warn",
        component: "auth.perimeter",
        requestId: request.bvContext.requestId,
        errorCode: "UNAUTHORIZED",
        summary: `Fail-closed preHandler rejected unauthenticated matched route (${request.method} ${matchedUrl})`,
      });
      throw new HttpApiError("UNAUTHORIZED", "Missing or invalid authentication credentials");
    }
  });

  app.addHook("onSend", async (_request, reply, payload) => {
    // Guarantee zero CORS headers and uniform JSON headers on every response.
    reply.removeHeader("access-control-allow-origin");
    reply.removeHeader("access-control-allow-credentials");
    reply.removeHeader("access-control-allow-headers");
    reply.removeHeader("access-control-allow-methods");
    if (reply.statusCode !== 302 && !reply.getHeader("content-type")) {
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

    if (err instanceof InvalidCursorError) {
      return reply
        .code(400)
        .send(buildErrorEnvelope(requestId, "INVALID_CURSOR", err.message, options.redactor));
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
