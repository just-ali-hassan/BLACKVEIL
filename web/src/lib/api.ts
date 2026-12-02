import type {
  ApprovalDecisionKind,
  ApprovalDto,
  AuthSessionData,
  WorkspaceDto,
} from "@blackveil/shared";

export type DaemonMode = "active" | "safe_mode" | "panic_halt";

export interface ActiveHandoffState {
  readonly handoff_id: string;
  readonly hwnd: string;
  readonly expected_pid: number;
  readonly action_type?: string;
  readonly state: string;
  readonly arming_delay_ms: number;
  readonly started_at: string;
}

export interface PanicReceiptDto {
  readonly ts: string;
  readonly source: "api" | "hotkey";
  readonly terminated_jobs: number;
  readonly revoked_approvals: number;
  readonly released_locks: number;
  readonly retained_dirty_worktrees: number;
  readonly chord?: string;
}

export interface DaemonStatusData {
  readonly daemon_mode: DaemonMode;
  readonly driver_status: string;
  readonly active_locks_count: number;
  readonly pending_approvals_count: number;
  readonly retained_dirty_worktrees_count: number;
  readonly active_handoff: ActiveHandoffState | null;
  readonly active_browsers_count: number;
  readonly session_tokens: number;
  readonly session_usd: number;
  readonly local_only: boolean;
  readonly local_only_locked: boolean;
  readonly last_panic_receipt: PanicReceiptDto | null;
}

export interface DaemonHealthData {
  readonly pid: number;
  readonly instance_id: string;
  readonly version: string;
  readonly uptime_ms: number;
  readonly driver_status: string;
  readonly db_status: string;
  readonly ws_clients: number;
  readonly memory_search_mode: "hybrid" | "fts_only";
  readonly sqlite_vec_loaded: boolean;
  readonly pending_vectors: number;
}

export interface ActiveLockItem {
  readonly canonical_path: string;
  readonly span_id: string;
  readonly workspace_id: string | null;
  readonly agent_id: string;
  readonly mode: "read" | "write";
  readonly acquired_at: string;
  readonly expires_at: string;
  readonly expires_in_ms: number;
}

export class BlackveilApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly retryable: boolean;
  readonly details?: Record<string, unknown>;
  readonly requestId?: string;

  constructor(params: {
    code: string;
    message: string;
    status: number;
    retryable?: boolean;
    details?: Record<string, unknown>;
    requestId?: string;
  }) {
    super(params.message);
    this.name = "BlackveilApiError";
    this.code = params.code;
    this.status = params.status;
    this.retryable = params.retryable ?? false;
    if (params.details !== undefined) this.details = params.details;
    if (params.requestId !== undefined) this.requestId = params.requestId;
  }
}

/**
 * Ephemeral RAM-only CSRF token (NEVER written to localStorage or sessionStorage).
 */
let ramCsrfToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;
let pendingTicketRedemption: Promise<AuthSessionData | null> | null = null;
let redeemedTicketValue: string | null = null;

export function setCsrfToken(token: string | null): void {
  ramCsrfToken = token;
}

export function getCsrfToken(): string | null {
  return ramCsrfToken;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

export function resetAuthClientStateForTests(): void {
  ramCsrfToken = null;
  unauthorizedHandler = null;
  pendingTicketRedemption = null;
  redeemedTicketValue = null;
}

const MUTATION_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

interface EnvelopeSuccess<T> {
  ok: true;
  data: T;
  meta?: { request_id?: string; latency_ms?: number; has_more?: boolean; next_cursor?: string };
}

interface EnvelopeError {
  ok: false;
  error: {
    code: string;
    message: string;
    retryable?: boolean;
    details?: Record<string, unknown>;
    request_id?: string;
  };
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
    body?: unknown;
    skipUnauthorizedHandler?: boolean;
  } = {},
): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {};

  if (MUTATION_METHODS.has(method)) {
    headers["Content-Type"] = "application/json";
    if (ramCsrfToken) {
      headers["X-Blackveil-Csrf"] = ramCsrfToken;
    }
  }

  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers,
    ...(MUTATION_METHODS.has(method) ? { body: JSON.stringify(options.body ?? {}) } : {}),
  });

  let parsed: EnvelopeSuccess<T> | EnvelopeError | null = null;
  try {
    parsed = (await res.json()) as EnvelopeSuccess<T> | EnvelopeError;
  } catch {
    parsed = null;
  }

  if (res.status === 401 && !options.skipUnauthorizedHandler) {
    ramCsrfToken = null;
    unauthorizedHandler?.();
  }

  if (!res.ok || !parsed || parsed.ok === false) {
    const errPayload = parsed && parsed.ok === false ? parsed.error : null;
    throw new BlackveilApiError({
      code: errPayload?.code ?? "INTERNAL_ERROR",
      message: errPayload?.message ?? `Request failed (${res.status})`,
      status: res.status,
      ...(errPayload?.retryable !== undefined ? { retryable: errPayload.retryable } : {}),
      ...(errPayload?.details !== undefined ? { details: errPayload.details } : {}),
      ...(errPayload?.request_id !== undefined ? { requestId: errPayload.request_id } : {}),
    });
  }

  return parsed.data;
}

/**
 * Extracts and immediately scrubs `?ticket=` from the URL bar using `window.history.replaceState`,
 * then exchanges the single-use ticket via `POST /api/v1/auth/session`.
 * Safe against React 19 StrictMode double-effects via single-flight RAM deduplication.
 */
export async function bootstrapSessionFromLocation(): Promise<AuthSessionData | null> {
  const url = new URL(window.location.href);
  const ticket = url.searchParams.get("ticket");

  if (ticket && ticket.length > 0) {
    url.searchParams.delete("ticket");
    const cleaned = `${url.pathname}${url.search}${url.hash}` || "/";
    window.history.replaceState(null, "", cleaned);

    if (redeemedTicketValue === ticket && pendingTicketRedemption !== null) {
      return pendingTicketRedemption;
    }

    redeemedTicketValue = ticket;
    pendingTicketRedemption = apiRequest<AuthSessionData>("/api/v1/auth/session", {
      method: "POST",
      body: { ticket },
      skipUnauthorizedHandler: true,
    })
      .then((session) => {
        setCsrfToken(session.csrf_token ?? null);
        return session;
      })
      .catch((err) => {
        pendingTicketRedemption = null;
        throw err;
      });

    return pendingTicketRedemption;
  }

  if (pendingTicketRedemption !== null) {
    return pendingTicketRedemption;
  }

  try {
    const session = await apiRequest<AuthSessionData>("/api/v1/auth/session", {
      method: "GET",
      skipUnauthorizedHandler: true,
    });
    setCsrfToken(session.csrf_token ?? null);
    return session;
  } catch (err) {
    if (err instanceof BlackveilApiError && err.status === 401) {
      setCsrfToken(null);
      return null;
    }
    throw err;
  }
}

export async function exchangeTicketOrToken(
  input: { ticket: string } | { token: string },
): Promise<AuthSessionData> {
  const session = await apiRequest<AuthSessionData>("/api/v1/auth/session", {
    method: "POST",
    body: input,
    skipUnauthorizedHandler: true,
  });
  setCsrfToken(session.csrf_token ?? null);
  return session;
}

export async function logoutSession(): Promise<void> {
  try {
    await apiRequest<{ logged_out: boolean }>("/api/v1/auth/logout", {
      method: "POST",
      body: {},
      skipUnauthorizedHandler: true,
    });
  } finally {
    setCsrfToken(null);
    pendingTicketRedemption = null;
    redeemedTicketValue = null;
  }
}

export function fetchStatus(): Promise<DaemonStatusData> {
  return apiRequest<DaemonStatusData>("/api/v1/status");
}

export function fetchHealth(): Promise<DaemonHealthData> {
  return apiRequest<DaemonHealthData>("/api/v1/health");
}

export function fetchPendingApprovals(): Promise<{ approvals: ApprovalDto[]; count: number }> {
  return apiRequest<{ approvals: ApprovalDto[]; count: number }>(
    "/api/v1/approvals?status=pending&limit=100",
  );
}

export function decideApproval(
  approvalId: string,
  decision: ApprovalDecisionKind,
  note?: string,
): Promise<ApprovalDto> {
  return apiRequest<ApprovalDto>(`/api/v1/approvals/${encodeURIComponent(approvalId)}/decide`, {
    method: "POST",
    body: {
      decision,
      ...(note && note.trim().length > 0 ? { note: note.trim() } : {}),
    },
  });
}

export function fetchActiveLocks(): Promise<{ locks: ActiveLockItem[]; count: number }> {
  return apiRequest<{ locks: ActiveLockItem[]; count: number }>("/api/v1/locks");
}

export function fetchWorkspaces(): Promise<{ workspaces: WorkspaceDto[]; count: number }> {
  return apiRequest<{ workspaces: WorkspaceDto[]; count: number }>("/api/v1/workspaces");
}

export function triggerPanicKill(): Promise<PanicReceiptDto & { daemon_mode: DaemonMode }> {
  return apiRequest<PanicReceiptDto & { daemon_mode: DaemonMode }>("/api/v1/panic/kill", {
    method: "POST",
    body: {},
  });
}

export function resumePanic(): Promise<{
  daemon_mode: DaemonMode;
  resumed: boolean;
  resumed_at?: string;
}> {
  return apiRequest<{ daemon_mode: DaemonMode; resumed: boolean; resumed_at?: string }>(
    "/api/v1/panic/resume",
    {
      method: "POST",
      body: {},
    },
  );
}

export function abortHandoff(
  handoffId?: string,
  reason = "web_ui_abort",
): Promise<{ aborted: boolean; handoff_id: string | null; released_keys: string[] }> {
  return apiRequest<{ aborted: boolean; handoff_id: string | null; released_keys: string[] }>(
    "/api/v1/handoff/abort",
    {
      method: "POST",
      body: {
        ...(handoffId !== undefined ? { handoff_id: handoffId } : {}),
        reason,
      },
    },
  );
}
