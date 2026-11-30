import { randomBytes } from "node:crypto";
import type { ServerResponse } from "node:http";
import { generateId } from "@blackveil/shared";
import type { McpProfile } from "./tools/types.js";

export const MAX_MCP_SESSIONS = 64;
export const MCP_SESSION_IDLE_TTL_MS = 4 * 60 * 60 * 1000; // 4 hours

const CLIENT_ALIAS_MAP: Record<string, string> = {
  "claude code": "claude-code",
  "claude-code": "claude-code",
  "claude desktop": "claude-desktop",
  "claude-desktop": "claude-desktop",
  antigravity: "antigravity",
  codex: "codex-cli",
  "codex cli": "codex-cli",
  "codex-cli": "codex-cli",
  "gemini-cli": "gemini",
  gemini: "gemini",
  opencode: "opencode",
  cursor: "cursor",
  cline: "cline",
  vscode: "vscode",
  "visual studio code": "vscode",
};

/**
 * Normalizes MCP `initialize.clientInfo.name` per `docs/MCP_CONNECTION.md` §1.3.
 */
export function normalizeMcpClientId(explicitClientId?: string, clientInfoName?: string): string {
  if (explicitClientId && explicitClientId.trim().length > 0) {
    return explicitClientId
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, "-")
      .slice(0, 64);
  }

  if (clientInfoName && clientInfoName.trim().length > 0) {
    const trimmed = clientInfoName.trim();
    const mapped = CLIENT_ALIAS_MAP[trimmed.toLowerCase()];
    if (mapped) {
      return mapped;
    }
    const slug = trimmed
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 48);
    return slug.length > 0 ? `mcp:${slug}` : "mcp:unknown";
  }

  return "mcp:anonymous";
}

export interface McpSseStream {
  readonly res: ServerResponse;
  readonly keepaliveTimer: ReturnType<typeof setInterval>;
}

export type McpAuthPrincipal =
  | { readonly authMode: "bearer"; readonly authSessionId: null }
  | { readonly authMode: "session"; readonly authSessionId: string };

export interface McpSession {
  readonly sessionId: string;
  readonly instanceId: string;
  readonly clientId: string;
  readonly profile: McpProfile;
  readonly traceId: string;
  readonly authMode: "bearer" | "session";
  readonly authSessionId: string | null;
  readonly delegated: boolean;
  readonly delegatedDepth: number;
  readonly parentSpanId: string | null;
  readonly delegatedSpanId: string | null;
  readonly callChain: readonly string[];
  readonly scopePaths: readonly string[] | undefined;
  readonly worktreePath: string | null;
  workspaceId: string | null;
  untrustedSource: string | null;
  remainingTokens: number;
  remainingUsd: number;
  readonly createdAt: number;
  lastActivityAt: number;
  readonly subscriptions: Set<string>;
  readonly sseStreams: Set<McpSseStream>;
}

export class McpSessionManager {
  private readonly instanceId: string;
  private readonly maxSessions: number;
  private readonly idleTtlMs: number;
  private readonly now: () => number;
  private readonly sessions = new Map<string, McpSession>();

  constructor(options: {
    instanceId: string;
    maxSessions?: number;
    idleTtlMs?: number;
    now?: () => number;
  }) {
    this.instanceId = options.instanceId;
    this.maxSessions = options.maxSessions ?? MAX_MCP_SESSIONS;
    this.idleTtlMs = options.idleTtlMs ?? MCP_SESSION_IDLE_TTL_MS;
    this.now = options.now ?? (() => Date.now());
  }

  get activeCount(): number {
    this.evictExpired();
    return this.sessions.size;
  }

  createSession(params: {
    clientId: string;
    profile: McpProfile;
    workspaceId: string | null;
    authMode: "bearer" | "session";
    authSessionId: string | null;
    maxTokens: number;
    maxUsd: number;
    traceId?: string;
    untrustedSource?: string | null;
    delegated?: boolean;
    delegatedDepth?: number;
    parentSpanId?: string | null;
    delegatedSpanId?: string | null;
    callChain?: readonly string[];
    scopePaths?: readonly string[] | undefined;
    worktreePath?: string | null;
  }): McpSession {
    const now = this.now();
    this.evictExpired(now);

    while (this.sessions.size >= this.maxSessions) {
      const oldestKey = this.sessions.keys().next().value;
      if (oldestKey === undefined) break;
      this.deleteSession(oldestKey);
    }

    const sessionId = randomBytes(24).toString("base64url");
    const session: McpSession = {
      sessionId,
      instanceId: this.instanceId,
      clientId: params.clientId,
      profile: params.profile,
      traceId: params.traceId ?? generateId("trc"),
      authMode: params.authMode,
      authSessionId: params.authSessionId,
      delegated: params.delegated ?? false,
      delegatedDepth: params.delegatedDepth ?? 0,
      parentSpanId: params.parentSpanId ?? null,
      delegatedSpanId: params.delegatedSpanId ?? null,
      callChain: params.callChain ? [...params.callChain] : [params.clientId],
      scopePaths: params.scopePaths ? [...params.scopePaths] : undefined,
      worktreePath: params.worktreePath ?? null,
      workspaceId: params.workspaceId,
      untrustedSource: params.untrustedSource ?? null,
      remainingTokens: Math.max(0, params.maxTokens),
      remainingUsd: Math.max(0, params.maxUsd),
      createdAt: now,
      lastActivityAt: now,
      subscriptions: new Set(),
      sseStreams: new Set(),
    };
    this.sessions.set(sessionId, session);
    return session;
  }

  matchesPrincipal(
    session: McpSession,
    principal: { authMode: "bearer" | "session" | "unauthenticated"; authSessionId: string | null },
  ): boolean {
    if (principal.authMode === "unauthenticated") return false;
    if (session.authMode !== principal.authMode) return false;
    if (session.authMode === "session") {
      return session.authSessionId !== null && session.authSessionId === principal.authSessionId;
    }
    return true;
  }

  recordToolOutcome(
    session: McpSession,
    outcome: { untrustedSource: string | null; tokensUsed?: number; usdUsed?: number },
  ): void {
    // Monotonic taint: once tainted on a session, never cleared back to null.
    if (outcome.untrustedSource && session.untrustedSource === null) {
      session.untrustedSource = outcome.untrustedSource;
    }
    const tokenDelta = outcome.tokensUsed ?? 1;
    if (tokenDelta > 0) {
      session.remainingTokens = Math.max(0, session.remainingTokens - tokenDelta);
    }
    const usdDelta = outcome.usdUsed ?? 0;
    if (usdDelta > 0) {
      session.remainingUsd = Math.max(0, session.remainingUsd - usdDelta);
    }
  }

  getSession(sessionId: string): McpSession | null {
    const now = this.now();
    this.evictExpired(now);
    const session = this.sessions.get(sessionId);
    if (!session || session.instanceId !== this.instanceId) {
      return null;
    }
    session.lastActivityAt = now;
    // Refresh insertion order for LRU eviction
    this.sessions.delete(sessionId);
    this.sessions.set(sessionId, session);
    return session;
  }

  deleteSession(sessionId: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    for (const stream of session.sseStreams) {
      clearInterval(stream.keepaliveTimer);
      try {
        if (!stream.res.writableEnded) {
          stream.res.end();
        }
      } catch {
        // ignore
      }
    }
    session.sseStreams.clear();
    session.subscriptions.clear();
    return this.sessions.delete(sessionId);
  }

  attachSseStream(session: McpSession, res: ServerResponse): McpSseStream {
    const keepaliveTimer = setInterval(() => {
      try {
        if (!res.writableEnded && !res.destroyed) {
          res.write(": keepalive\n\n");
        }
      } catch {
        // ignore
      }
    }, 15_000);
    keepaliveTimer.unref();

    const handle: McpSseStream = { res, keepaliveTimer };
    session.sseStreams.add(handle);
    return handle;
  }

  detachSseStream(session: McpSession, handle: McpSseStream): void {
    clearInterval(handle.keepaliveTimer);
    session.sseStreams.delete(handle);
  }

  broadcastNotification(
    method: string,
    params: Record<string, unknown>,
    resourceUri?: string,
  ): void {
    const frame = `event: message\ndata: ${JSON.stringify({
      jsonrpc: "2.0",
      method,
      params,
    })}\n\n`;

    for (const session of this.sessions.values()) {
      if (resourceUri !== undefined && !session.subscriptions.has(resourceUri)) {
        continue;
      }
      for (const stream of session.sseStreams) {
        try {
          if (!stream.res.writableEnded && !stream.res.destroyed) {
            stream.res.write(frame);
          }
        } catch {
          // ignore broken stream; close listener detaches it
        }
      }
    }
  }

  evictExpired(now = this.now()): void {
    for (const [id, session] of this.sessions) {
      if (now - session.lastActivityAt > this.idleTtlMs) {
        this.deleteSession(id);
      }
    }
  }

  dispose(): void {
    for (const id of [...this.sessions.keys()]) {
      this.deleteSession(id);
    }
  }
}
