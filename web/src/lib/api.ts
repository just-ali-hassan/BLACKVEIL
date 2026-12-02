import type {
  AgentHealthResultDto,
  AgentSummaryDto,
  AgentsListData,
  ApprovalDecisionKind,
  ApprovalDto,
  AuditDecision,
  AuditLogDto,
  AuthSessionData,
  LocalOnlyPatchData,
  McpAgentPinsData,
  MemoryCreateBody,
  MemoryDto,
  MemoryPatchBody,
  MemoryScopeDto,
  MemorySearchData,
  MemoryStatusDto,
  MemoryTypeDto,
  PolicyInfoDto,
  SecretsListData,
  SnapshotDto,
  SnapshotRollbackData,
  SnapshotsListData,
  SpanDetailDto,
  TraceCancelData,
  TraceDetailData,
  TraceStatus,
  TraceSummaryDto,
  WorkspaceDto,
  WorkspaceSyncPreviewDto,
  WorkspaceSyncResultDto,
  WorktreeDto,
  WorktreeStatus,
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

interface ApiResponseMeta {
  request_id?: string;
  latency_ms?: number;
  has_more?: boolean;
  next_cursor?: string;
}

interface EnvelopeSuccess<T> {
  ok: true;
  data: T;
  meta?: ApiResponseMeta;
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

export interface PaginatedResult<T> {
  readonly data: T;
  readonly hasMore: boolean;
  readonly nextCursor: string | null;
}

export function isAbortError(err: unknown): boolean {
  if (err instanceof DOMException && err.name === "AbortError") {
    return true;
  }
  return err instanceof Error && err.name === "AbortError";
}

async function apiRequestInternal<T>(
  path: string,
  options: {
    method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
    body?: unknown;
    signal?: AbortSignal;
    skipUnauthorizedHandler?: boolean;
  } = {},
): Promise<{ data: T; meta?: ApiResponseMeta }> {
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
    ...(options.signal ? { signal: options.signal } : {}),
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

  return parsed.meta !== undefined
    ? { data: parsed.data, meta: parsed.meta }
    : { data: parsed.data };
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
    body?: unknown;
    signal?: AbortSignal;
    skipUnauthorizedHandler?: boolean;
  } = {},
): Promise<T> {
  const res = await apiRequestInternal<T>(path, options);
  return res.data;
}

export async function apiRequestPaginated<T>(
  path: string,
  options: {
    method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
    body?: unknown;
    signal?: AbortSignal;
    skipUnauthorizedHandler?: boolean;
  } = {},
): Promise<PaginatedResult<T>> {
  const res = await apiRequestInternal<T>(path, options);
  return {
    data: res.data,
    hasMore: res.meta?.has_more === true,
    nextCursor: typeof res.meta?.next_cursor === "string" ? res.meta.next_cursor : null,
  };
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

function buildQuery(params: Record<string, string | number | boolean | undefined>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === "") continue;
    qs.set(k, String(v));
  }
  const encoded = qs.toString();
  return encoded.length > 0 ? `?${encoded}` : "";
}

// --- View 2: Traces & Worktrees ---

export interface TracesListResult {
  readonly traces: TraceSummaryDto[];
  readonly count: number;
  readonly hasMore: boolean;
  readonly nextCursor: string | null;
}

export async function fetchTraces(
  params: {
    cursor?: string;
    limit?: number;
    workspace_id?: string;
    status?: TraceStatus;
    since?: number;
    until?: number;
  } = {},
  signal?: AbortSignal,
): Promise<TracesListResult> {
  const query = buildQuery({
    cursor: params.cursor,
    limit: params.limit,
    workspace_id: params.workspace_id,
    status: params.status,
    since: params.since,
    until: params.until,
  });
  const res = await apiRequestPaginated<{ traces: TraceSummaryDto[]; count: number }>(
    `/api/v1/traces${query}`,
    signal ? { signal } : {},
  );
  return {
    traces: res.data.traces,
    count: res.data.count,
    hasMore: res.hasMore,
    nextCursor: res.nextCursor,
  };
}

export function fetchTraceDetail(traceId: string, signal?: AbortSignal): Promise<TraceDetailData> {
  return apiRequest<TraceDetailData>(
    `/api/v1/traces/${encodeURIComponent(traceId)}`,
    signal ? { signal } : {},
  );
}

export function fetchSpanDetail(spanId: string, signal?: AbortSignal): Promise<SpanDetailDto> {
  return apiRequest<SpanDetailDto>(
    `/api/v1/spans/${encodeURIComponent(spanId)}`,
    signal ? { signal } : {},
  );
}

export function cancelTrace(traceId: string): Promise<TraceCancelData> {
  return apiRequest<TraceCancelData>(`/api/v1/traces/${encodeURIComponent(traceId)}/cancel`, {
    method: "POST",
    body: {},
  });
}

export interface WorktreeDiffData {
  readonly worktree_id: string;
  readonly branch_name: string;
  readonly base_head: string;
  readonly is_dirty: boolean;
  readonly commits_ahead: number;
  readonly changed_files: string[];
  readonly status_porcelain: string;
  readonly diff_text: string;
  readonly truncated: boolean;
}

export function fetchWorktrees(
  params: { workspace_id?: string; status?: WorktreeStatus } = {},
  signal?: AbortSignal,
): Promise<{ worktrees: WorktreeDto[]; count: number }> {
  const query = buildQuery({
    workspace_id: params.workspace_id,
    status: params.status,
  });
  return apiRequest<{ worktrees: WorktreeDto[]; count: number }>(
    `/api/v1/worktrees${query}`,
    signal ? { signal } : {},
  );
}

export function fetchWorktreeDiff(
  worktreeId: string,
  signal?: AbortSignal,
): Promise<WorktreeDiffData> {
  return apiRequest<WorktreeDiffData>(
    `/api/v1/worktrees/${encodeURIComponent(worktreeId)}/diff`,
    signal ? { signal } : {},
  );
}

export function discardWorktree(worktreeId: string): Promise<WorktreeDto> {
  return apiRequest<WorktreeDto>(`/api/v1/worktrees/${encodeURIComponent(worktreeId)}/discard`, {
    method: "POST",
    body: {},
  });
}

// --- View 3: Memory & Context Sync ---

export interface MemoriesListResult {
  readonly items: MemoryDto[];
  readonly count: number;
  readonly hasMore: boolean;
  readonly nextCursor: string | null;
}

export async function fetchMemories(
  params: {
    cursor?: string;
    limit?: number;
    scope?: MemoryScopeDto;
    workspace_id?: string;
    type?: MemoryTypeDto;
    pinned?: boolean;
    source_agent?: string;
  } = {},
  signal?: AbortSignal,
): Promise<MemoriesListResult> {
  const query = buildQuery({
    cursor: params.cursor,
    limit: params.limit,
    scope: params.scope,
    workspace_id: params.workspace_id,
    type: params.type,
    pinned: params.pinned,
    source_agent: params.source_agent,
  });
  const res = await apiRequestPaginated<{ items: MemoryDto[]; count: number }>(
    `/api/v1/memories${query}`,
    signal ? { signal } : {},
  );
  return {
    items: res.data.items,
    count: res.data.count,
    hasMore: res.hasMore,
    nextCursor: res.nextCursor,
  };
}

export type MemorySearchResult = MemorySearchData & {
  readonly hasMore: boolean;
  readonly nextCursor: string | null;
};

export async function searchMemories(
  params: {
    q: string;
    cursor?: string;
    limit?: number;
    scope?: MemoryScopeDto;
    workspace_id?: string;
    type?: MemoryTypeDto;
    pinned?: boolean;
    source_agent?: string;
  },
  signal?: AbortSignal,
): Promise<MemorySearchResult> {
  const query = buildQuery({
    q: params.q,
    cursor: params.cursor,
    limit: params.limit,
    scope: params.scope,
    workspace_id: params.workspace_id,
    type: params.type,
    pinned: params.pinned,
    source_agent: params.source_agent,
  });
  const res = await apiRequestPaginated<MemorySearchData>(
    `/api/v1/memories/search${query}`,
    signal ? { signal } : {},
  );
  return {
    ...res.data,
    hasMore: res.hasMore,
    nextCursor: res.nextCursor,
  };
}

export function fetchMemoryStatus(signal?: AbortSignal): Promise<MemoryStatusDto> {
  return apiRequest<MemoryStatusDto>("/api/v1/memories/status", signal ? { signal } : {});
}

export function fetchMemoryById(
  memoryId: string,
  signal?: AbortSignal,
): Promise<{ memory: MemoryDto }> {
  return apiRequest<{ memory: MemoryDto }>(
    `/api/v1/memories/${encodeURIComponent(memoryId)}`,
    signal ? { signal } : {},
  );
}

export function createMemory(body: MemoryCreateBody): Promise<{ memory: MemoryDto }> {
  return apiRequest<{ memory: MemoryDto }>("/api/v1/memories", {
    method: "POST",
    body,
  });
}

export function updateMemory(
  memoryId: string,
  body: MemoryPatchBody,
): Promise<{ memory: MemoryDto }> {
  return apiRequest<{ memory: MemoryDto }>(`/api/v1/memories/${encodeURIComponent(memoryId)}`, {
    method: "PATCH",
    body,
  });
}

export function deleteMemory(memoryId: string): Promise<{ deleted: boolean; id: string }> {
  return apiRequest<{ deleted: boolean; id: string }>(
    `/api/v1/memories/${encodeURIComponent(memoryId)}`,
    {
      method: "DELETE",
      body: {},
    },
  );
}

export function fetchWorkspaceSyncPreview(
  workspaceId: string,
  signal?: AbortSignal,
): Promise<WorkspaceSyncPreviewDto> {
  return apiRequest<WorkspaceSyncPreviewDto>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/sync-preview`,
    signal ? { signal } : {},
  );
}

export function triggerWorkspaceSync(workspaceId: string): Promise<WorkspaceSyncResultDto> {
  return apiRequest<WorkspaceSyncResultDto>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/sync`,
    {
      method: "POST",
      body: {},
    },
  );
}

// --- View 4: Connected Agents & MCP Schema Pinning ---

export interface RedactedAgentConfigEntry {
  readonly agent_id: string;
  readonly name: string;
  readonly is_preset: boolean;
  readonly tier: string;
  readonly role: string;
  readonly adapter: string;
  readonly transport: string;
  readonly enabled: boolean;
  readonly network_scope: "local" | "cloud";
  readonly local_only_compatible: boolean;
  readonly secret_ref: string | null;
  readonly secret_status: string;
  readonly model: string | null;
  readonly capabilities: string[];
  readonly timeout_ms: number;
  readonly idle_timeout_ms: number;
}

export interface RedactedAgentConfigView {
  readonly version: 1;
  readonly defaults: Record<string, unknown>;
  readonly agents: RedactedAgentConfigEntry[];
}

export function fetchAgents(): Promise<AgentsListData> {
  return apiRequest<AgentsListData>("/api/v1/agents");
}

export function fetchAgentsConfig(): Promise<RedactedAgentConfigView> {
  return apiRequest<RedactedAgentConfigView>("/api/v1/agents/config");
}

export function toggleAgentEnabled(agentId: string, enabled: boolean): Promise<AgentSummaryDto> {
  return apiRequest<AgentSummaryDto>(`/api/v1/agents/${encodeURIComponent(agentId)}`, {
    method: "PATCH",
    body: { enabled },
  });
}

export function checkAgentHealth(agentId: string): Promise<AgentHealthResultDto> {
  return apiRequest<AgentHealthResultDto>(`/api/v1/agents/${encodeURIComponent(agentId)}/health`, {
    method: "POST",
    body: {},
  });
}

export function checkAllAgentsHealth(): Promise<{
  results: AgentHealthResultDto[];
  count: number;
}> {
  return apiRequest<{ results: AgentHealthResultDto[]; count: number }>("/api/v1/agents/health", {
    method: "POST",
    body: {},
  });
}

export function fetchAgentPins(agentId: string): Promise<McpAgentPinsData> {
  return apiRequest<McpAgentPinsData>(`/api/v1/agents/${encodeURIComponent(agentId)}/pins`);
}

export function repinAgentTools(agentId: string, toolNames?: string[]): Promise<McpAgentPinsData> {
  return apiRequest<McpAgentPinsData>(`/api/v1/agents/${encodeURIComponent(agentId)}/pins/repin`, {
    method: "POST",
    body: toolNames !== undefined ? { tool_names: toolNames } : {},
  });
}

// --- View 5: Safety, Snapshots, Audit Logs & Vault Metadata ---

export function fetchPolicy(signal?: AbortSignal): Promise<PolicyInfoDto> {
  return apiRequest<PolicyInfoDto>("/api/v1/policy", signal ? { signal } : {});
}

export function toggleLocalOnly(localOnly: boolean): Promise<LocalOnlyPatchData> {
  return apiRequest<LocalOnlyPatchData>("/api/v1/policy/local-only", {
    method: "PATCH",
    body: { local_only: localOnly },
  });
}

export type SnapshotsListResult = SnapshotsListData & {
  readonly hasMore: boolean;
  readonly nextCursor: string | null;
};

export async function fetchSnapshots(
  params: {
    cursor?: string;
    limit?: number;
    workspace_id?: string;
    trace_id?: string;
    span_id?: string;
    pinned?: boolean;
  } = {},
  signal?: AbortSignal,
): Promise<SnapshotsListResult> {
  const query = buildQuery({
    cursor: params.cursor,
    limit: params.limit,
    workspace_id: params.workspace_id,
    trace_id: params.trace_id,
    span_id: params.span_id,
    pinned: params.pinned,
  });
  const res = await apiRequestPaginated<SnapshotsListData>(
    `/api/v1/snapshots${query}`,
    signal ? { signal } : {},
  );
  return {
    ...res.data,
    hasMore: res.hasMore,
    nextCursor: res.nextCursor,
  };
}

export function pinSnapshot(snapshotId: string, pinned: boolean): Promise<SnapshotDto> {
  return apiRequest<SnapshotDto>(`/api/v1/snapshots/${encodeURIComponent(snapshotId)}`, {
    method: "PATCH",
    body: { pinned },
  });
}

export function rollbackSnapshot(
  snapshotId: string,
  options: { create_pre_restore_snapshot?: boolean; force_on_drift?: boolean } = {},
): Promise<SnapshotRollbackData> {
  return apiRequest<SnapshotRollbackData>(
    `/api/v1/snapshots/${encodeURIComponent(snapshotId)}/rollback`,
    {
      method: "POST",
      body: {
        create_pre_restore_snapshot: options.create_pre_restore_snapshot ?? true,
        force_on_drift: options.force_on_drift ?? true,
      },
    },
  );
}

export interface AuditLogsListResult {
  readonly logs: AuditLogDto[];
  readonly count: number;
  readonly hasMore: boolean;
  readonly nextCursor: string | null;
}

export async function fetchAuditLogs(
  params: {
    cursor?: string;
    limit?: number;
    workspace_id?: string;
    trace_id?: string;
    span_id?: string;
    event_type?: string;
    risk_tier?: 1 | 2 | 3;
    status?: string;
    q?: string;
  } = {},
  signal?: AbortSignal,
): Promise<AuditLogsListResult> {
  const query = buildQuery({
    cursor: params.cursor,
    limit: params.limit,
    workspace_id: params.workspace_id,
    trace_id: params.trace_id,
    span_id: params.span_id,
    event_type: params.event_type,
    risk_tier: params.risk_tier,
    status: params.status,
    q: params.q,
  });
  const res = await apiRequestPaginated<{ logs: AuditLogDto[]; count: number }>(
    `/api/v1/audit${query}`,
    signal ? { signal } : {},
  );
  return {
    logs: res.data.logs,
    count: res.data.count,
    hasMore: res.hasMore,
    nextCursor: res.nextCursor,
  };
}

export function fetchVaultSecretKeys(signal?: AbortSignal): Promise<SecretsListData> {
  return apiRequest<SecretsListData>("/api/v1/secrets", signal ? { signal } : {});
}

export type { AuditDecision, AuditLogDto };
