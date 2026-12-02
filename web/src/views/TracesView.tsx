import type {
  SpanDetailDto,
  SpanStatus,
  SpanSummaryDto,
  TraceStatus,
  TraceSummaryDto,
  WorkspaceDto,
  WorktreeDto,
} from "@blackveil/shared";
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  FolderGit2,
  GitBranch,
  RefreshCw,
  Square,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  cancelTrace,
  discardWorktree,
  fetchSpanDetail,
  fetchTraceDetail,
  fetchTraces,
  fetchWorktreeDiff,
  fetchWorktrees,
  isAbortError,
  type WorktreeDiffData,
} from "../lib/api.js";
import type { TraceUpdatedWsPayload } from "../lib/ws.js";

export interface TracesViewProps {
  readonly workspaces?: readonly WorkspaceDto[];
  readonly traceVersion?: number;
  readonly lastTraceUpdate?: TraceUpdatedWsPayload | null;
}

const TRACE_STATUS_OPTIONS: ReadonlyArray<{ value: "" | TraceStatus; label: string }> = [
  { value: "", label: "All statuses" },
  { value: "running", label: "running" },
  { value: "completed", label: "completed" },
  { value: "failed", label: "failed" },
  { value: "cancelled", label: "cancelled" },
  { value: "halted_kill", label: "halted_kill" },
  { value: "aborted_crash", label: "aborted_crash" },
];

function statusToneClass(status: TraceStatus | SpanStatus): string {
  switch (status) {
    case "completed":
      return "border-safe/35 bg-safe/10 text-safe";
    case "running":
      return "border-info/35 bg-info/10 text-info";
    case "waiting_approval":
      return "border-warn/35 bg-warn/10 text-warn";
    case "denied":
    case "blocked":
    case "failed":
    case "halted_kill":
    case "aborted_crash":
      return "border-danger/35 bg-danger/10 text-danger";
    case "cancelled":
    case "timeout":
      return "border-warn/35 bg-warn/10 text-warn";
  }
}

interface OrderedSpanNode {
  readonly span: SpanSummaryDto;
  readonly indentLevel: number;
  readonly hasChildren: boolean;
}

function buildOrderedSpanTree(
  spans: readonly SpanSummaryDto[],
  collapsedIds: ReadonlySet<string>,
): OrderedSpanNode[] {
  const byId = new Map<string, SpanSummaryDto>();
  const childrenMap = new Map<string | null, SpanSummaryDto[]>();

  for (const span of spans) {
    byId.set(span.span_id, span);
  }

  for (const span of spans) {
    const parentKey =
      span.parent_span_id !== null && byId.has(span.parent_span_id) ? span.parent_span_id : null;
    const list = childrenMap.get(parentKey) ?? [];
    list.push(span);
    childrenMap.set(parentKey, list);
  }

  for (const list of childrenMap.values()) {
    list.sort((a, b) => a.started_at.localeCompare(b.started_at));
  }

  const ordered: OrderedSpanNode[] = [];
  const visited = new Set<string>();

  const visit = (span: SpanSummaryDto, indentLevel: number) => {
    if (visited.has(span.span_id)) return;
    visited.add(span.span_id);
    const children = childrenMap.get(span.span_id) ?? [];
    ordered.push({
      span,
      indentLevel,
      hasChildren: children.length > 0,
    });
    if (!collapsedIds.has(span.span_id)) {
      for (const child of children) {
        visit(child, indentLevel + 1);
      }
    }
  };

  for (const root of childrenMap.get(null) ?? []) {
    visit(root, 0);
  }

  return ordered;
}

function formatRatioPercent(used: number, cap: number): number {
  if (cap <= 0) return 0;
  return Math.min(100, Math.round((used / cap) * 100));
}

function BudgetBar({
  label,
  usedText,
  capText,
  percent,
}: {
  readonly label: string;
  readonly usedText: string;
  readonly capText: string;
  readonly percent: number;
}) {
  const barColor = percent >= 100 ? "bg-danger" : percent >= 80 ? "bg-warn" : "bg-info";
  return (
    <div className="rounded-[4px] border border-border-subtle bg-surface-canvas px-2.5 py-2">
      <div className="flex items-center justify-between font-mono text-[11px] tabular-nums">
        <span className="uppercase tracking-[0.06em] text-text-muted">{label}</span>
        <span className="text-text-primary">
          {usedText} / {capText} ({percent}%)
        </span>
      </div>
      <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-[2px] bg-surface-elevated">
        <div className={`h-full ${barColor}`} style={{ width: `${percent}%` }} />
      </div>
    </div>
  );
}

export function TracesView({
  workspaces = [],
  traceVersion = 0,
  lastTraceUpdate = null,
}: TracesViewProps) {
  const [statusFilter, setStatusFilter] = useState<"" | TraceStatus>("");
  const [workspaceFilter, setWorkspaceFilter] = useState<string>("");

  const [traces, setTraces] = useState<TraceSummaryDto[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loadingList, setLoadingList] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [listError, setListError] = useState<string | null>(null);

  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(null);
  const [traceDetail, setTraceDetail] = useState<TraceSummaryDto | null>(null);
  const [spans, setSpans] = useState<SpanSummaryDto[]>([]);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);

  const [collapsedSpanIds, setCollapsedSpanIds] = useState<Set<string>>(() => new Set());
  const [selectedSpanId, setSelectedSpanId] = useState<string | null>(null);
  const [spanDetail, setSpanDetail] = useState<SpanDetailDto | null>(null);
  const [loadingSpanDetail, setLoadingSpanDetail] = useState(false);

  const [worktrees, setWorktrees] = useState<WorktreeDto[]>([]);
  const [selectedDiff, setSelectedDiff] = useState<WorktreeDiffData | null>(null);
  const [loadingDiffId, setLoadingDiffId] = useState<string | null>(null);
  const [confirmDiscardWorktree, setConfirmDiscardWorktree] = useState<WorktreeDto | null>(null);
  const [discardingWorktreeId, setDiscardingWorktreeId] = useState<string | null>(null);
  const [pendingTracesRefresh, setPendingTracesRefresh] = useState(false);

  const listAbortRef = useRef<AbortController | null>(null);
  const listSeqRef = useRef(0);
  const detailAbortRef = useRef<AbortController | null>(null);
  const detailSeqRef = useRef(0);
  const spanAbortRef = useRef<AbortController | null>(null);
  const spanSeqRef = useRef(0);
  const hasExtraPagesRef = useRef(false);

  useEffect(() => {
    return () => {
      listAbortRef.current?.abort();
      detailAbortRef.current?.abort();
      spanAbortRef.current?.abort();
    };
  }, []);

  const loadTracesList = useCallback(
    async (opts: { cursor?: string; append?: boolean } = {}) => {
      const append = opts.append === true;
      listAbortRef.current?.abort();
      const controller = new AbortController();
      listAbortRef.current = controller;
      const seq = ++listSeqRef.current;

      if (append) {
        setLoadingMore(true);
      } else {
        hasExtraPagesRef.current = false;
        setPendingTracesRefresh(false);
        setLoadingList(true);
      }
      setListError(null);
      try {
        const res = await fetchTraces(
          {
            limit: 25,
            ...(statusFilter ? { status: statusFilter } : {}),
            ...(workspaceFilter ? { workspace_id: workspaceFilter } : {}),
            ...(opts.cursor ? { cursor: opts.cursor } : {}),
          },
          controller.signal,
        );
        if (seq !== listSeqRef.current) return;
        if (append) {
          hasExtraPagesRef.current = true;
        }
        setTraces((prev) => (append ? [...prev, ...res.traces] : res.traces));
        setHasMore(res.hasMore);
        setNextCursor(res.nextCursor);
        if (!append) {
          setSelectedTraceId((prev) => {
            if (prev && res.traces.some((t) => t.trace_id === prev)) return prev;
            return res.traces[0]?.trace_id ?? null;
          });
        }
      } catch (err) {
        if (isAbortError(err) || seq !== listSeqRef.current) return;
        setListError(err instanceof Error ? err.message : "Failed to load traces");
      } finally {
        if (seq === listSeqRef.current) {
          setLoadingList(false);
          setLoadingMore(false);
        }
      }
    },
    [statusFilter, workspaceFilter],
  );

  const loadTraceDetail = useCallback(async (traceId: string) => {
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    const seq = ++detailSeqRef.current;

    setLoadingDetail(true);
    setDetailError(null);
    try {
      const detail = await fetchTraceDetail(traceId, controller.signal);
      if (seq !== detailSeqRef.current) return;
      setTraceDetail(detail.trace);
      setSpans(detail.spans);
      setSelectedSpanId((prev) =>
        prev && detail.spans.some((s) => s.span_id === prev) ? prev : null,
      );

      const wtRes = await fetchWorktrees(
        { workspace_id: detail.trace.workspace_id },
        controller.signal,
      ).catch((err) => {
        if (isAbortError(err)) throw err;
        return { worktrees: [], count: 0 };
      });
      if (seq !== detailSeqRef.current) return;
      const spanIdSet = new Set(detail.spans.map((s) => s.span_id));
      const matchingWorktrees = wtRes.worktrees.filter(
        (w) => w.span_id !== null && spanIdSet.has(w.span_id),
      );
      setWorktrees(matchingWorktrees);
    } catch (err) {
      if (isAbortError(err) || seq !== detailSeqRef.current) return;
      setDetailError(err instanceof Error ? err.message : "Failed to load trace details");
    } finally {
      if (seq === detailSeqRef.current) {
        setLoadingDetail(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadTracesList();
  }, [loadTracesList]);

  useEffect(() => {
    setConfirmDiscardWorktree(null);
    if (!selectedTraceId) {
      detailAbortRef.current?.abort();
      setTraceDetail(null);
      setSpans([]);
      setSpanDetail(null);
      setWorktrees([]);
      setSelectedDiff(null);
      return;
    }
    setSelectedDiff(null);
    void loadTraceDetail(selectedTraceId);
  }, [selectedTraceId, loadTraceDetail]);

  // Live WebSocket reconciliation on trace.updated / panic / replay_gap (200ms coalesced debounce)
  useEffect(() => {
    if (traceVersion === 0) return;

    if (lastTraceUpdate) {
      setTraces((prev) => {
        let matched = false;
        const next = prev.map((t) => {
          if (t.trace_id !== lastTraceUpdate.trace_id) return t;
          matched = true;
          return {
            ...t,
            status: lastTraceUpdate.status as TraceStatus,
            ...(lastTraceUpdate.tokens_used !== undefined
              ? { tokens_used: lastTraceUpdate.tokens_used }
              : {}),
            ...(lastTraceUpdate.usd_used !== undefined
              ? { usd_used: lastTraceUpdate.usd_used }
              : {}),
            ...(lastTraceUpdate.span_count !== undefined
              ? { span_count: lastTraceUpdate.span_count }
              : {}),
            ...(lastTraceUpdate.ended_at !== undefined
              ? { ended_at: lastTraceUpdate.ended_at }
              : {}),
          };
        });
        return matched ? next : prev;
      });
    }

    const timer = setTimeout(() => {
      if (lastTraceUpdate) {
        if (selectedTraceId === lastTraceUpdate.trace_id) {
          void loadTraceDetail(selectedTraceId);
        } else if (!hasExtraPagesRef.current) {
          void loadTracesList();
        } else {
          setPendingTracesRefresh(true);
        }
        return;
      }
      if (hasExtraPagesRef.current) {
        setPendingTracesRefresh(true);
      } else {
        void loadTracesList();
      }
      if (selectedTraceId) {
        void loadTraceDetail(selectedTraceId);
      }
    }, 200);

    return () => clearTimeout(timer);
  }, [traceVersion, lastTraceUpdate, selectedTraceId, loadTracesList, loadTraceDetail]);

  const handleSelectSpan = async (spanId: string) => {
    spanAbortRef.current?.abort();
    const controller = new AbortController();
    spanAbortRef.current = controller;
    const seq = ++spanSeqRef.current;

    setSelectedSpanId(spanId);
    setLoadingSpanDetail(true);
    try {
      const detail = await fetchSpanDetail(spanId, controller.signal);
      if (seq !== spanSeqRef.current) return;
      setSpanDetail(detail);
    } catch (err) {
      if (isAbortError(err) || seq !== spanSeqRef.current) return;
      setSpanDetail(null);
    } finally {
      if (seq === spanSeqRef.current) {
        setLoadingSpanDetail(false);
      }
    }
  };

  const handleCancelTrace = async (traceId: string) => {
    setCancelling(true);
    setDetailError(null);
    try {
      const res = await cancelTrace(traceId);
      setTraceDetail(res.trace);
      setTraces((prev) => prev.map((t) => (t.trace_id === res.trace.trace_id ? res.trace : t)));
      await loadTraceDetail(traceId);
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : "Failed to cancel trace");
    } finally {
      setCancelling(false);
    }
  };

  const handleLoadDiff = async (worktreeId: string) => {
    setLoadingDiffId(worktreeId);
    try {
      const diff = await fetchWorktreeDiff(worktreeId);
      setSelectedDiff(diff);
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : "Failed to load worktree diff");
    } finally {
      setLoadingDiffId(null);
    }
  };

  const handleDiscardWorktree = async (worktreeId: string) => {
    setDiscardingWorktreeId(worktreeId);
    try {
      const updated = await discardWorktree(worktreeId);
      setWorktrees((prev) =>
        prev.map((w) => (w.worktree_id === updated.worktree_id ? updated : w)),
      );
      if (selectedDiff?.worktree_id === worktreeId) {
        setSelectedDiff(null);
      }
      setConfirmDiscardWorktree(null);
    } catch (err) {
      setDetailError(err instanceof Error ? err.message : "Failed to discard worktree");
      setConfirmDiscardWorktree(null);
    } finally {
      setDiscardingWorktreeId(null);
    }
  };

  const toggleCollapseSpan = (spanId: string) => {
    setCollapsedSpanIds((prev) => {
      const next = new Set(prev);
      if (next.has(spanId)) {
        next.delete(spanId);
      } else {
        next.add(spanId);
      }
      return next;
    });
  };

  const orderedSpans = useMemo(
    () => buildOrderedSpanTree(spans, collapsedSpanIds),
    [spans, collapsedSpanIds],
  );

  const activeUntrustedSource =
    spanDetail?.untrusted_source ?? traceDetail?.untrusted_source ?? null;

  return (
    <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
      {/* Left Pane: Keyset-Paginated Root Traces List */}
      <section
        aria-label="Root traces list"
        className="flex min-h-0 w-full shrink-0 flex-col border-b border-border-subtle bg-surface-base lg:w-[320px] lg:border-r lg:border-b-0"
      >
        <div className="space-y-2 border-b border-border-subtle p-3">
          <div className="flex items-center justify-between">
            <span className="font-mono text-[11px] font-semibold uppercase tracking-[0.06em] text-text-muted">
              Root Traces ({traces.length})
            </span>
            <button
              type="button"
              onClick={() => void loadTracesList()}
              disabled={loadingList}
              aria-label="Refresh traces"
              className="inline-flex h-7 cursor-pointer items-center gap-1 rounded-[4px] border border-border-subtle bg-surface-canvas px-2 font-mono text-[11px] text-text-secondary hover:bg-surface-hover hover:text-text-primary disabled:opacity-50"
            >
              <RefreshCw className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
              <span>Refresh</span>
            </button>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <select
              aria-label="Filter traces by status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as "" | TraceStatus)}
              className="h-8 rounded-[4px] border border-border-strong bg-surface-canvas px-2 font-mono text-[11px] text-text-primary"
            >
              {TRACE_STATUS_OPTIONS.map((opt) => (
                <option key={opt.value || "all"} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter traces by workspace"
              value={workspaceFilter}
              onChange={(e) => setWorkspaceFilter(e.target.value)}
              className="h-8 rounded-[4px] border border-border-strong bg-surface-canvas px-2 font-mono text-[11px] text-text-primary"
            >
              <option value="">All workspaces</option>
              {workspaces.map((ws) => (
                <option key={ws.id} value={ws.id}>
                  {ws.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        {listError && (
          <div
            role="alert"
            className="m-2 rounded-[4px] border border-danger/40 bg-danger/10 px-2.5 py-2 font-mono text-[11px] text-danger"
          >
            {listError}
          </div>
        )}

        {pendingTracesRefresh && (
          <div className="mx-2 mt-2 flex items-center justify-between gap-2 rounded-[4px] border border-info/40 bg-info/10 px-2.5 py-1.5 font-mono text-[11px] text-info">
            <span>New updates available</span>
            <button
              type="button"
              onClick={() => void loadTracesList()}
              className="cursor-pointer rounded-[4px] border border-info/40 bg-surface-base px-2 py-0.5 text-text-primary hover:bg-surface-hover"
            >
              Refresh
            </button>
          </div>
        )}

        <div className="min-h-0 flex-1 overflow-y-auto p-2">
          {loadingList && traces.length === 0 ? (
            <div className="p-3 font-mono text-[12px] text-text-muted">Loading traces...</div>
          ) : traces.length === 0 ? (
            <div className="rounded-[4px] border border-border-subtle bg-surface-canvas p-3 font-mono text-[12px] text-text-muted">
              No delegation traces match current filters.
            </div>
          ) : (
            <div className="space-y-1.5">
              {traces.map((trace) => {
                const isSelected = trace.trace_id === selectedTraceId;
                return (
                  <button
                    key={trace.trace_id}
                    type="button"
                    onClick={() => setSelectedTraceId(trace.trace_id)}
                    className={`w-full cursor-pointer rounded-[4px] border p-2.5 text-left transition-colors duration-[var(--duration-fast)] ${
                      isSelected
                        ? "border-info bg-surface-elevated"
                        : "border-border-subtle bg-surface-canvas hover:bg-surface-hover"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-[12px] font-medium text-text-primary">
                        {trace.root_agent}
                      </span>
                      <span
                        className={`rounded-[4px] border px-1.5 py-0.5 font-mono text-[10px] ${statusToneClass(
                          trace.status,
                        )}`}
                      >
                        {trace.status}
                      </span>
                    </div>

                    <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[11px] text-text-muted tabular-nums">
                      <span>{trace.short_id}</span>
                      <span>
                        {trace.span_count} spans · ${trace.usd_used.toFixed(3)}
                      </span>
                    </div>

                    {trace.untrusted_source !== null && (
                      <div className="mt-1.5 inline-flex items-center gap-1 rounded-[4px] border border-dashed border-untrusted bg-untrusted/10 px-1.5 py-0.5 font-mono text-[10px] text-untrusted">
                        <span>UNTRUSTED</span>
                        <span className="truncate">{trace.untrusted_source}</span>
                      </div>
                    )}
                  </button>
                );
              })}
            </div>
          )}

          {hasMore && nextCursor && (
            <div className="mt-2 pt-1">
              <button
                type="button"
                disabled={loadingMore}
                onClick={() => void loadTracesList({ cursor: nextCursor, append: true })}
                className="inline-flex h-8 w-full cursor-pointer items-center justify-center rounded-[4px] border border-border-strong bg-surface-elevated font-mono text-[11px] text-text-primary hover:bg-surface-hover disabled:opacity-50"
              >
                {loadingMore ? "Loading..." : "Load More"}
              </button>
            </div>
          )}
        </div>
      </section>

      {/* Center/Right Pane: Trace Detail Inspector & Call-Tree */}
      <section aria-label="Trace detail inspector" className="min-h-0 flex-1 overflow-y-auto p-4">
        {detailError && (
          <div
            role="alert"
            className="mb-3 rounded-[4px] border border-danger/40 bg-danger/10 px-3 py-2 font-mono text-[12px] text-danger"
          >
            {detailError}
          </div>
        )}

        {!traceDetail ? (
          <div className="rounded-[6px] border border-border-subtle bg-surface-base p-4 font-mono text-[12px] text-text-muted">
            {loadingDetail ? "Loading trace detail..." : "Select a trace to inspect its Call-Tree."}
          </div>
        ) : (
          <div className="space-y-4">
            {/* Trace Header & Controls */}
            <div className="rounded-[6px] border border-border-subtle bg-surface-base p-3.5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <GitBranch className="h-4 w-4 text-info" strokeWidth={1.5} aria-hidden="true" />
                    <span className="font-mono text-[13px] font-semibold text-text-primary">
                      {traceDetail.trace_id}
                    </span>
                    <span
                      className={`rounded-[4px] border px-1.5 py-0.5 font-mono text-[11px] ${statusToneClass(
                        traceDetail.status,
                      )}`}
                    >
                      {traceDetail.status}
                    </span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-text-secondary tabular-nums">
                    root_agent={traceDetail.root_agent} · ws={traceDetail.workspace_id} · started=
                    {traceDetail.started_at}
                  </div>
                </div>

                {traceDetail.status === "running" && (
                  <button
                    type="button"
                    disabled={cancelling}
                    onClick={() => void handleCancelTrace(traceDetail.trace_id)}
                    className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[4px] border border-danger/40 bg-danger/15 px-3 font-mono text-[11px] font-medium text-danger hover:bg-danger/25 disabled:opacity-50"
                  >
                    <Square className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                    <span>{cancelling ? "Cancelling..." : "Cancel Trace"}</span>
                  </button>
                )}
              </div>

              {activeUntrustedSource && (
                <div
                  role="alert"
                  className="mt-3 flex items-start gap-2 rounded-[4px] border border-dashed border-untrusted bg-untrusted/10 px-3 py-2 font-mono text-[11px] text-untrusted"
                >
                  <AlertTriangle
                    className="mt-0.5 h-3.5 w-3.5 shrink-0"
                    strokeWidth={1.5}
                    aria-hidden="true"
                  />
                  <span>UNTRUSTED / TAINTED PROVENANCE — source: {activeUntrustedSource}</span>
                </div>
              )}

              <div className="mt-3 grid grid-cols-1 gap-2 md:grid-cols-2">
                <BudgetBar
                  label="Token Budget"
                  usedText={traceDetail.tokens_used.toLocaleString()}
                  capText={traceDetail.token_cap.toLocaleString()}
                  percent={formatRatioPercent(traceDetail.tokens_used, traceDetail.token_cap)}
                />
                <BudgetBar
                  label="USD Budget"
                  usedText={`$${traceDetail.usd_used.toFixed(4)}`}
                  capText={`$${traceDetail.usd_cap.toFixed(2)}`}
                  percent={formatRatioPercent(traceDetail.usd_used, traceDetail.usd_cap)}
                />
              </div>
            </div>

            {/* Hierarchical Span Tree */}
            <div className="rounded-[6px] border border-border-subtle bg-surface-base p-3.5">
              <div className="mb-2 flex items-center justify-between">
                <h2 className="font-mono text-[11px] font-semibold uppercase tracking-[0.06em] text-text-muted">
                  Call-Tree Spans ({spans.length})
                </h2>
                <span className="font-mono text-[11px] text-text-muted">
                  Select any span for redacted I/O & errors
                </span>
              </div>

              {orderedSpans.length === 0 ? (
                <div className="rounded-[4px] border border-border-subtle bg-surface-canvas p-3 font-mono text-[12px] text-text-muted">
                  No spans recorded for this trace.
                </div>
              ) : (
                <div className="space-y-1">
                  {orderedSpans.map(({ span, indentLevel, hasChildren }) => {
                    const isSelected = span.span_id === selectedSpanId;
                    const isCollapsed = collapsedSpanIds.has(span.span_id);
                    return (
                      <div
                        key={span.span_id}
                        style={{ paddingLeft: `${indentLevel * 18}px` }}
                        className="flex items-center gap-1"
                      >
                        {hasChildren ? (
                          <button
                            type="button"
                            aria-label={isCollapsed ? "Expand child spans" : "Collapse child spans"}
                            onClick={() => toggleCollapseSpan(span.span_id)}
                            className="flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-[4px] text-text-muted hover:bg-surface-hover hover:text-text-primary"
                          >
                            {isCollapsed ? (
                              <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.5} />
                            ) : (
                              <ChevronDown className="h-3.5 w-3.5" strokeWidth={1.5} />
                            )}
                          </button>
                        ) : (
                          <span className="inline-block w-6 shrink-0" aria-hidden="true" />
                        )}

                        <button
                          type="button"
                          onClick={() => void handleSelectSpan(span.span_id)}
                          className={`flex min-w-0 flex-1 cursor-pointer flex-wrap items-center justify-between gap-2 rounded-[4px] border px-2.5 py-1.5 text-left font-mono text-[11px] ${
                            isSelected
                              ? "border-info bg-surface-elevated"
                              : "border-border-subtle bg-surface-canvas hover:bg-surface-hover"
                          }`}
                        >
                          <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                            <span className="rounded-[3px] border border-border-subtle bg-surface-base px-1 py-0.5 text-[10px] text-text-muted tabular-nums">
                              d{span.depth}
                            </span>
                            <span className="font-semibold text-text-primary">{span.agent_id}</span>
                            <span className="text-text-secondary">{span.tool_name}</span>
                            <span className="rounded-[3px] border border-border-subtle px-1 py-0.5 text-[10px] text-text-muted">
                              TIER {span.risk_tier}
                            </span>
                            {span.guard_code && (
                              <span className="rounded-[3px] border border-danger/35 bg-danger/10 px-1 py-0.5 text-[10px] text-danger">
                                {span.guard_code}
                              </span>
                            )}
                            {span.untrusted_source && (
                              <span className="rounded-[3px] border border-dashed border-untrusted bg-untrusted/10 px-1 py-0.5 text-[10px] text-untrusted">
                                UNTRUSTED
                              </span>
                            )}
                          </div>

                          <div className="flex items-center gap-2 text-[11px] text-text-muted tabular-nums">
                            <span>{span.duration_ms}ms</span>
                            <span>{span.tokens_in + span.tokens_out} tok</span>
                            <span
                              className={`rounded-[4px] border px-1.5 py-0.5 text-[10px] ${statusToneClass(
                                span.status,
                              )}`}
                            >
                              {span.status}
                            </span>
                          </div>
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Lazy-Loaded Redacted Span Detail */}
            {selectedSpanId && (
              <div className="rounded-[6px] border border-border-strong bg-surface-elevated p-3.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[11px] font-semibold uppercase tracking-[0.06em] text-text-muted">
                    Span Inspector · {selectedSpanId}
                  </span>
                  {spanDetail && (
                    <span className="font-mono text-[11px] text-text-secondary tabular-nums">
                      lock_wait={spanDetail.lock_wait_ms}ms · usd=${spanDetail.usd_cost.toFixed(4)}
                    </span>
                  )}
                </div>

                {loadingSpanDetail ? (
                  <p className="mt-2 font-mono text-[12px] text-text-muted">
                    Loading span payload...
                  </p>
                ) : spanDetail ? (
                  <div className="mt-2.5 space-y-2.5 font-mono text-[11px]">
                    {spanDetail.worktree_path && (
                      <div className="rounded-[4px] border border-border-subtle bg-surface-canvas px-2.5 py-1.5 text-text-secondary">
                        worktree_path: {spanDetail.worktree_path}
                      </div>
                    )}
                    {spanDetail.input_json && (
                      <div>
                        <div className="mb-1 text-text-muted">Redacted Input</div>
                        <pre className="max-h-40 overflow-auto rounded-[4px] border border-border-subtle bg-surface-canvas p-2 text-text-primary whitespace-pre-wrap break-all">
                          {spanDetail.input_json}
                        </pre>
                      </div>
                    )}
                    {spanDetail.output_json && (
                      <div>
                        <div className="mb-1 text-text-muted">Redacted Output</div>
                        <pre className="max-h-40 overflow-auto rounded-[4px] border border-border-subtle bg-surface-canvas p-2 text-text-primary whitespace-pre-wrap break-all">
                          {spanDetail.output_json}
                        </pre>
                      </div>
                    )}
                    {spanDetail.error_json && (
                      <div>
                        <div className="mb-1 text-danger">Redacted Error</div>
                        <pre className="max-h-40 overflow-auto rounded-[4px] border border-danger/35 bg-danger/10 p-2 text-danger whitespace-pre-wrap break-all">
                          {spanDetail.error_json}
                        </pre>
                      </div>
                    )}
                  </div>
                ) : null}
              </div>
            )}

            {/* Worktree Diffs & Retained Dirty Cleanup */}
            {worktrees.length > 0 && (
              <div className="rounded-[6px] border border-border-subtle bg-surface-base p-3.5">
                <div className="mb-2 flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-[0.06em] text-text-muted">
                  <FolderGit2 className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                  <span>Scoped Git Worktrees ({worktrees.length})</span>
                </div>

                <div className="space-y-2">
                  {worktrees.map((wt) => (
                    <div
                      key={wt.worktree_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-[4px] border border-border-subtle bg-surface-canvas px-2.5 py-2 font-mono text-[11px]"
                    >
                      <div className="min-w-0">
                        <div className="text-text-primary">{wt.branch_name}</div>
                        <div className="truncate text-text-muted">
                          {wt.worktree_id} · status={wt.status} · {wt.worktree_path}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={loadingDiffId === wt.worktree_id}
                          onClick={() => void handleLoadDiff(wt.worktree_id)}
                          className="inline-flex h-7 cursor-pointer items-center rounded-[4px] border border-border-strong bg-surface-elevated px-2 text-text-primary hover:bg-surface-hover disabled:opacity-50"
                        >
                          {loadingDiffId === wt.worktree_id ? "Loading..." : "Inspect Diff"}
                        </button>
                        {wt.status === "retained_dirty" && (
                          <button
                            type="button"
                            disabled={discardingWorktreeId === wt.worktree_id}
                            onClick={() => setConfirmDiscardWorktree(wt)}
                            className="inline-flex h-7 cursor-pointer items-center gap-1 rounded-[4px] border border-danger/40 bg-danger/15 px-2 text-danger hover:bg-danger/25 disabled:opacity-50"
                          >
                            <Trash2 className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                            <span>Discard</span>
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>

                {confirmDiscardWorktree && (
                  <div
                    role="alertdialog"
                    aria-label="Confirm worktree discard"
                    className="mt-3 rounded-[4px] border border-danger bg-danger/10 p-3 font-mono text-[11px]"
                  >
                    <div className="font-semibold text-danger">
                      Confirm Worktree Discard: {confirmDiscardWorktree.worktree_id}
                    </div>
                    <div className="mt-1 text-text-secondary">
                      Permanently deletes retained dirty worktree and branch{" "}
                      <span className="text-text-primary">
                        {confirmDiscardWorktree.branch_name}
                      </span>
                      .
                    </div>
                    <div className="mt-2 flex items-center justify-end gap-2">
                      <button
                        type="button"
                        onClick={() => setConfirmDiscardWorktree(null)}
                        className="inline-flex h-7 cursor-pointer items-center rounded-[4px] border border-border-subtle bg-surface-canvas px-2.5 text-text-secondary hover:bg-surface-hover"
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        disabled={discardingWorktreeId === confirmDiscardWorktree.worktree_id}
                        onClick={() =>
                          void handleDiscardWorktree(confirmDiscardWorktree.worktree_id)
                        }
                        className="inline-flex h-7 cursor-pointer items-center rounded-[4px] bg-kill px-3 font-semibold text-text-primary hover:opacity-90 disabled:opacity-50"
                      >
                        {discardingWorktreeId === confirmDiscardWorktree.worktree_id
                          ? "Discarding..."
                          : "Confirm Discard"}
                      </button>
                    </div>
                  </div>
                )}

                {selectedDiff && (
                  <div className="mt-3 rounded-[4px] border border-border-strong bg-surface-canvas p-2.5 font-mono text-[11px]">
                    <div className="mb-1.5 flex items-center justify-between text-text-secondary">
                      <span>
                        {selectedDiff.branch_name} · changed={selectedDiff.changed_files.length}
                      </span>
                      {selectedDiff.truncated && (
                        <span className="text-warn">Diff truncated at cap</span>
                      )}
                    </div>
                    <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all text-text-primary">
                      {selectedDiff.diff_text || selectedDiff.status_porcelain || "(clean)"}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}

export default TracesView;
