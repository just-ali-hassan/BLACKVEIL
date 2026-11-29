import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { SecretRedactionFilter } from "@blackveil/core";
import { HttpApiError } from "./perimeter.js";

export const DEFAULT_TICKET_TTL_MS = 30_000;
export const DEFAULT_MAX_ACTIVE_TICKETS = 64;
export const DEFAULT_SESSION_TTL_SEC = 86_400; // 24 hours
export const SESSION_COOKIE_NAME = "bv_session";
export const CSRF_HEADER_NAME = "x-blackveil-csrf";

interface StoredTicket {
  readonly digest: Buffer;
  readonly createdAt: number;
  readonly expiresAt: number;
}

interface StoredSession {
  readonly sessionId: string;
  readonly cookieDigest: Buffer;
  readonly csrfDigest: Buffer;
  readonly csrfToken: string;
  readonly expiresAtMs: number;
}

interface SessionPayload {
  readonly instance_id: string;
  readonly session_id: string;
  readonly iat: number;
  readonly exp: number;
}

export interface MintedTicket {
  readonly ticket: string;
  readonly expiresAt: number;
  readonly ttlMs: number;
}

export interface CreatedSession {
  readonly sessionId: string;
  readonly cookieValue: string;
  readonly setCookieHeader: string;
  readonly csrfToken: string;
  readonly expiresAtMs: number;
}

export interface VerifiedSession {
  readonly sessionId: string;
  readonly csrfToken: string;
  readonly expiresAtMs: number;
}

export interface LoopbackAuthServiceOptions {
  readonly instanceId: string;
  readonly authToken: string;
  readonly redactor: SecretRedactionFilter;
  readonly ticketTtlMs?: number;
  readonly maxActiveTickets?: number;
  readonly sessionTtlSec?: number;
  readonly sessionRateLimitPerMin?: number;
  readonly callbackRateLimitPerMin?: number;
  readonly now?: () => number;
}

function sha256Digest(value: string | Buffer): Buffer {
  return createHash("sha256").update(value).digest();
}

/**
 * Parses an HTTP `Cookie` header into a plain key-value map.
 */
export function parseCookieHeader(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (typeof cookieHeader !== "string" || cookieHeader.length === 0) {
    return out;
  }
  const pairs = cookieHeader.split(";");
  for (const pair of pairs) {
    const eqIdx = pair.indexOf("=");
    if (eqIdx === -1) continue;
    const name = pair.slice(0, eqIdx).trim();
    const val = pair.slice(eqIdx + 1).trim();
    if (name.length > 0 && val.length > 0) {
      out[name] = val;
    }
  }
  return out;
}

/**
 * Loopback Browser Session & Single-Use Bootstrap Ticket Auth Service
 * (`docs/AUTHENTICATION_AND_SECURITY.md` §2.2 & `docs/API.md` §1.2, §2.1):
 *
 * - Tickets: 256-bit CSPRNG, SHA-256 hashed at rest in RAM, 30s TTL, max 64 active, single-use.
 * - Sessions: `bv_session` `HttpOnly; SameSite=Strict; Path=/` HMAC-SHA256 cookie + bound 256-bit `X-Blackveil-Csrf` token.
 * - Never exposes `auth.token` to browsers; registers all secrets with `SecretRedactionFilter`.
 */
export class LoopbackAuthService {
  readonly instanceId: string;
  readonly ticketTtlMs: number;
  readonly maxActiveTickets: number;
  readonly sessionTtlSec: number;
  readonly sessionRateLimitPerMin: number;
  readonly callbackRateLimitPerMin: number;

  private readonly authTokenDigest: Buffer;
  private readonly redactor: SecretRedactionFilter;
  private readonly now: () => number;
  private readonly hmacKey: Buffer;
  private readonly tickets = new Map<string, StoredTicket>();
  private readonly sessions = new Map<string, StoredSession>();
  private readonly revokedSessionIds = new Set<string>();
  private readonly rateBuckets = new Map<string, number[]>();

  constructor(options: LoopbackAuthServiceOptions) {
    this.instanceId = options.instanceId;
    this.authTokenDigest = sha256Digest(options.authToken);
    this.redactor = options.redactor;
    this.ticketTtlMs = options.ticketTtlMs ?? DEFAULT_TICKET_TTL_MS;
    this.maxActiveTickets = options.maxActiveTickets ?? DEFAULT_MAX_ACTIVE_TICKETS;
    this.sessionTtlSec = options.sessionTtlSec ?? DEFAULT_SESSION_TTL_SEC;
    this.sessionRateLimitPerMin = options.sessionRateLimitPerMin ?? 5;
    this.callbackRateLimitPerMin = options.callbackRateLimitPerMin ?? 20;
    this.now = options.now ?? (() => Date.now());
    this.hmacKey = randomBytes(32);

    this.redactor.registerSecret(this.hmacKey.toString("base64url"), "auth.session_hmac_key");
    this.redactor.registerSecret(this.hmacKey.toString("hex"), "auth.session_hmac_key_hex");
  }

  /**
   * Constant-time SHA-256 verification of `Authorization: Bearer <auth.token>` header.
   */
  verifyBearerToken(authorizationHeader: string | undefined): boolean {
    if (!authorizationHeader) return false;
    const prefix = "Bearer ";
    if (!authorizationHeader.startsWith(prefix)) return false;
    const supplied = authorizationHeader.slice(prefix.length).trim();
    return this.verifyRawAuthToken(supplied);
  }

  /**
   * Constant-time SHA-256 verification of a raw `auth.token` string.
   */
  verifyRawAuthToken(candidate: string): boolean {
    if (typeof candidate !== "string" || candidate.length === 0) {
      return false;
    }
    const candidateDigest = sha256Digest(candidate);
    return timingSafeEqual(candidateDigest, this.authTokenDigest);
  }

  /**
   * Mints a 256-bit CSPRNG single-use bootstrap ticket stored SHA-256 hashed in RAM.
   */
  mintTicket(ttlMsOverride?: number): MintedTicket {
    const now = this.now();
    this.purgeExpiredTickets(now);

    const ttlMs = ttlMsOverride ?? this.ticketTtlMs;
    if (!Number.isInteger(ttlMs) || ttlMs <= 0) {
      throw new HttpApiError("VALIDATION_ERROR", `Invalid ticket TTL: ${ttlMs}`);
    }

    while (this.tickets.size >= this.maxActiveTickets) {
      const oldestKey = this.tickets.keys().next().value;
      if (oldestKey === undefined) break;
      this.tickets.delete(oldestKey);
    }

    const ticket = randomBytes(32).toString("base64url");
    const digest = sha256Digest(ticket);
    const key = digest.toString("hex");

    this.redactor.registerSecret(ticket, `auth.ticket.${key.slice(0, 12)}`);
    this.tickets.set(key, {
      digest,
      createdAt: now,
      expiresAt: now + ttlMs,
    });

    return {
      ticket,
      expiresAt: now + ttlMs,
      ttlMs,
    };
  }

  /**
   * Atomically consumes a single-use bootstrap ticket. Returns false on miss, replay, or expiry.
   */
  consumeTicket(rawTicket: string): boolean {
    const now = this.now();
    this.purgeExpiredTickets(now);

    if (typeof rawTicket !== "string" || rawTicket.length === 0) {
      return false;
    }

    const candidateDigest = sha256Digest(rawTicket);
    const key = candidateDigest.toString("hex");
    const stored = this.tickets.get(key);
    if (!stored) {
      return false;
    }

    // Atomic single-use deletion before comparing timing/expiry
    this.tickets.delete(key);

    if (stored.expiresAt <= now) {
      return false;
    }
    return timingSafeEqual(candidateDigest, stored.digest);
  }

  /**
   * Creates a new loopback browser session cookie (`bv_session`) + bound `X-Blackveil-Csrf` token.
   */
  createSession(): CreatedSession {
    const now = this.now();
    this.purgeExpiredSessions(now);

    const sessionId = randomBytes(16).toString("base64url");
    const csrfToken = randomBytes(32).toString("base64url");
    const iat = Math.floor(now / 1000);
    const exp = iat + this.sessionTtlSec;
    const expiresAtMs = exp * 1000;

    const payload: SessionPayload = {
      instance_id: this.instanceId,
      session_id: sessionId,
      iat,
      exp,
    };

    const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
    const sigB64 = createHmac("sha256", this.hmacKey)
      .update(`v1.${payloadB64}`, "utf8")
      .digest("base64url");
    const cookieValue = `v1.${payloadB64}.${sigB64}`;

    const cookieDigest = sha256Digest(cookieValue);
    const csrfDigest = sha256Digest(csrfToken);

    this.redactor.registerSecret(cookieValue, `auth.cookie.${sessionId}`);
    this.redactor.registerSecret(csrfToken, `auth.csrf.${sessionId}`);
    this.redactor.registerSecret(sessionId, `auth.session_id.${sessionId}`);

    this.sessions.set(sessionId, {
      sessionId,
      cookieDigest,
      csrfDigest,
      csrfToken,
      expiresAtMs,
    });

    const setCookieHeader = `${SESSION_COOKIE_NAME}=${cookieValue}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${this.sessionTtlSec}`;

    return {
      sessionId,
      cookieValue,
      setCookieHeader,
      csrfToken,
      expiresAtMs,
    };
  }

  /**
   * Verifies `bv_session` cookie HMAC signature, `instance_id`, `exp`, logout revocation,
   * and SHA-256 session cookie digest via `crypto.timingSafeEqual`.
   */
  verifySessionCookie(rawCookieValue: string | undefined): VerifiedSession | null {
    const now = this.now();
    if (typeof rawCookieValue !== "string" || rawCookieValue.length === 0) {
      return null;
    }

    const parts = rawCookieValue.split(".");
    if (parts.length !== 3 || parts[0] !== "v1") {
      return null;
    }

    const payloadB64 = parts[1] ?? "";
    const sigB64 = parts[2] ?? "";
    if (payloadB64.length === 0 || sigB64.length === 0) {
      return null;
    }

    const expectedSig = createHmac("sha256", this.hmacKey)
      .update(`v1.${payloadB64}`, "utf8")
      .digest("base64url");

    if (!timingSafeEqual(sha256Digest(sigB64), sha256Digest(expectedSig))) {
      return null;
    }

    let payload: Partial<SessionPayload>;
    try {
      const json = Buffer.from(payloadB64, "base64url").toString("utf8");
      payload = JSON.parse(json) as Partial<SessionPayload>;
    } catch {
      return null;
    }

    if (
      payload.instance_id !== this.instanceId ||
      typeof payload.session_id !== "string" ||
      typeof payload.exp !== "number"
    ) {
      return null;
    }

    if (payload.exp * 1000 <= now) {
      return null;
    }

    if (this.revokedSessionIds.has(payload.session_id)) {
      return null;
    }

    const stored = this.sessions.get(payload.session_id);
    if (!stored || stored.expiresAtMs <= now) {
      return null;
    }

    const suppliedCookieDigest = sha256Digest(rawCookieValue);
    if (!timingSafeEqual(suppliedCookieDigest, stored.cookieDigest)) {
      return null;
    }

    return {
      sessionId: stored.sessionId,
      csrfToken: stored.csrfToken,
      expiresAtMs: stored.expiresAtMs,
    };
  }

  /**
   * Verifies `X-Blackveil-Csrf` header against the bound session CSRF token via SHA-256 `timingSafeEqual`.
   */
  verifyCsrfHeader(session: VerifiedSession, suppliedCsrf: string | string[] | undefined): boolean {
    const raw = Array.isArray(suppliedCsrf) ? suppliedCsrf[0] : suppliedCsrf;
    if (typeof raw !== "string" || raw.length === 0) {
      return false;
    }
    const stored = this.sessions.get(session.sessionId);
    if (!stored || this.revokedSessionIds.has(session.sessionId)) {
      return false;
    }
    return timingSafeEqual(sha256Digest(raw), stored.csrfDigest);
  }

  /**
   * Extracts `bv_session` from an HTTP `Cookie` header.
   */
  extractSessionCookie(cookieHeader: string | string[] | undefined): string | null {
    const rawHeader = Array.isArray(cookieHeader) ? cookieHeader.join("; ") : cookieHeader;
    if (typeof rawHeader !== "string" || rawHeader.length === 0) {
      return null;
    }
    for (const part of rawHeader.split(";")) {
      const eqIdx = part.indexOf("=");
      if (eqIdx === -1) continue;
      const name = part.slice(0, eqIdx).trim();
      if (name === SESSION_COOKIE_NAME) {
        const val = part.slice(eqIdx + 1).trim();
        return val.length > 0 ? val : null;
      }
    }
    return null;
  }

  /**
   * Immediately revokes a session ID on logout and returns an expired `Set-Cookie` header.
   */
  revokeSession(sessionId: string): string {
    this.revokedSessionIds.add(sessionId);
    this.sessions.delete(sessionId);
    return `${SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`;
  }

  /**
   * Validates `/auth/callback` `next` query parameter as an internal single-slash relative path
   * (blocking open redirects such as `//evil.com`, `https://...`, or backslash tricks).
   */
  validateRedirectNext(rawNext: string | undefined): string {
    if (rawNext === undefined || rawNext.length === 0) {
      return "/";
    }
    if (
      rawNext.includes("\0") ||
      rawNext.includes("\r") ||
      rawNext.includes("\n") ||
      rawNext.includes("\\") ||
      rawNext.includes("://") ||
      !rawNext.startsWith("/") ||
      rawNext.startsWith("//")
    ) {
      throw new HttpApiError("VALIDATION_ERROR", "Invalid internal redirect 'next' target");
    }

    try {
      const resolved = new URL(rawNext, "http://127.0.0.1");
      if (resolved.origin !== "http://127.0.0.1") {
        throw new HttpApiError("VALIDATION_ERROR", "Invalid internal redirect 'next' origin");
      }
      return `${resolved.pathname}${resolved.search}${resolved.hash}`;
    } catch (err) {
      if (err instanceof HttpApiError) throw err;
      throw new HttpApiError("VALIDATION_ERROR", "Malformed redirect 'next' target");
    }
  }

  /**
   * Enforces per-endpoint sliding-window rate limits (`5/min` on `/api/v1/auth/session`,
   * `20/min` on `/auth/callback`).
   */
  consumeRateLimit(bucket: "auth_session" | "auth_callback"): void {
    const now = this.now();
    const windowMs = 60_000;
    const limit =
      bucket === "auth_session" ? this.sessionRateLimitPerMin : this.callbackRateLimitPerMin;

    const existing = this.rateBuckets.get(bucket) ?? [];
    const recent = existing.filter((ts) => now - ts < windowMs);
    if (recent.length >= limit) {
      const oldestInWindow = recent[0] ?? now;
      const retryAfterSeconds = Math.max(1, Math.ceil((oldestInWindow + windowMs - now) / 1000));
      throw new HttpApiError(
        "RATE_LIMITED",
        "Too many authentication attempts; try again shortly",
        {
          retryable: true,
          retryAfterSeconds,
        },
      );
    }
    recent.push(now);
    this.rateBuckets.set(bucket, recent);
  }

  private purgeExpiredTickets(now: number): void {
    for (const [key, entry] of this.tickets.entries()) {
      if (entry.expiresAt <= now) {
        this.tickets.delete(key);
      }
    }
  }

  private purgeExpiredSessions(now: number): void {
    for (const [id, entry] of this.sessions.entries()) {
      if (entry.expiresAtMs <= now) {
        this.sessions.delete(id);
      }
    }
  }

  dispose(): void {
    this.tickets.clear();
    this.sessions.clear();
    this.revokedSessionIds.clear();
    this.rateBuckets.clear();
    this.hmacKey.fill(0);
  }
}
