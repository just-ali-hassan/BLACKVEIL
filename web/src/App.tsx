import type {
  ApprovalDecisionKind,
  ApprovalDto,
  AuthSessionData,
  WorkspaceDto,
  WsSequencedEvent,
} from "@blackveil/shared";
import {
  Bot,
  Database,
  GitBranch,
  KeyRound,
  LayoutDashboard,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { MotionConfig, motion } from "motion/react";
import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import {
  type ActiveHandoffState,
  type ActiveLockItem,
  abortHandoff,
  bootstrapSessionFromLocation,
  type DaemonHealthData,
  type DaemonStatusData,
  decideApproval,
  exchangeTicketOrToken,
  fetchActiveLocks,
  fetchHealth,
  fetchPendingApprovals,
  fetchStatus,
  fetchWorkspaces,
  logoutSession,
  type PanicReceiptDto,
  resumePanic,
  setUnauthorizedHandler,
  triggerPanicKill,
} from "./lib/api.js";
import {
  INITIAL_LIVE_VIEW_SIGNALS,
  type LiveViewSignals,
  reduceReplayGapToSignals,
  reduceWsEventToSignals,
  useLiveEvents,
} from "./lib/ws.js";

const CommandDeckView = lazy(() =>
  import("./views/CommandDeck.js").then((mod) => ({ default: mod.CommandDeck })),
);
const TracesView = lazy(() => import("./views/TracesView.js"));
const MemoryView = lazy(() => import("./views/MemoryView.js"));
const AgentsView = lazy(() => import("./views/AgentsView.js"));
const SafetyView = lazy(() => import("./views/SafetyView.js"));

export type RouteId = "command-deck" | "traces" | "memory" | "agents" | "safety";

interface NavRoute {
  readonly id: RouteId;
  readonly label: string;
  readonly path: string;
  readonly shortcut: string;
  readonly icon: typeof LayoutDashboard;
}

const NAV_ROUTES: readonly NavRoute[] = [
  { id: "command-deck", label: "Command Deck", path: "/", shortcut: "1", icon: LayoutDashboard },
  { id: "traces", label: "Traces", path: "/traces", shortcut: "2", icon: GitBranch },
  { id: "memory", label: "Memory", path: "/memory", shortcut: "3", icon: Database },
  { id: "agents", label: "Agents", path: "/agents", shortcut: "4", icon: Bot },
  { id: "safety", label: "Safety", path: "/safety", shortcut: "5", icon: ShieldAlert },
];

const MAX_LIVE_EVENTS = 512;

function resolveRouteFromPathname(pathname: string): RouteId {
  const clean = pathname === "/" ? "/" : pathname.replace(/\/+$/, "");
  const match = NAV_ROUTES.find((r) => r.path === clean);
  return match ? match.id : "command-deck";
}

function readApprovalQueryParam(): string | null {
  try {
    const params = new URLSearchParams(window.location.search);
    const id = params.get("approval");
    return id && id.length > 0 ? id : null;
  } catch {
    return null;
  }
}

export function App() {
  const [authPhase, setAuthPhase] = useState<"checking" | "locked" | "authenticated">("checking");
  const [sessionInfo, setSessionInfo] = useState<AuthSessionData | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [ticketInput, setTicketInput] = useState("");
  const [unlockBusy, setUnlockBusy] = useState(false);

  const [activeRoute, setActiveRoute] = useState<RouteId>(() =>
    typeof window !== "undefined"
      ? resolveRouteFromPathname(window.location.pathname)
      : "command-deck",
  );
  const [railCollapsed, setRailCollapsed] = useState(false);
  const [highlightedApprovalId, setHighlightedApprovalId] = useState<string | null>(() =>
    typeof window !== "undefined" ? readApprovalQueryParam() : null,
  );

  const [status, setStatus] = useState<DaemonStatusData | null>(null);
  const [health, setHealth] = useState<DaemonHealthData | null>(null);
  const [approvals, setApprovals] = useState<ApprovalDto[]>([]);
  const [locks, setLocks] = useState<ActiveLockItem[]>([]);
  const [workspaces, setWorkspaces] = useState<WorkspaceDto[]>([]);
  const [events, setEvents] = useState<WsSequencedEvent[]>([]);
  const [liveSignals, setLiveSignals] = useState<LiveViewSignals>(INITIAL_LIVE_VIEW_SIGNALS);
  const [bannerBusy, setBannerBusy] = useState(false);

  const hydrateControlCenter = useCallback(async () => {
    const [statusRes, healthRes, approvalsRes, locksRes, workspacesRes] = await Promise.all([
      fetchStatus(),
      fetchHealth(),
      fetchPendingApprovals(),
      fetchActiveLocks(),
      fetchWorkspaces(),
    ]);
    setStatus(statusRes);
    setHealth(healthRes);
    setApprovals(approvalsRes.approvals);
    setLocks(locksRes.locks);
    setWorkspaces(workspacesRes.workspaces);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setSessionInfo(null);
      setAuthPhase("locked");
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    let active = true;
    bootstrapSessionFromLocation()
      .then((session) => {
        if (!active) return;
        if (session) {
          setSessionInfo(session);
          setAuthPhase("authenticated");
          setAuthError(null);
        } else {
          setSessionInfo(null);
          setAuthPhase("locked");
        }
      })
      .catch((err) => {
        if (!active) return;
        setSessionInfo(null);
        setAuthPhase("locked");
        setAuthError(err instanceof Error ? err.message : "Authentication failed");
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (authPhase !== "authenticated") return;
    void hydrateControlCenter().catch(() => {});
  }, [authPhase, hydrateControlCenter]);

  useEffect(() => {
    const onPopState = () => {
      setActiveRoute(resolveRouteFromPathname(window.location.pathname));
      setHighlightedApprovalId(readApprovalQueryParam());
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const navigateTo = useCallback((routeId: RouteId) => {
    setActiveRoute(routeId);
    const target = NAV_ROUTES.find((r) => r.id === routeId);
    if (target && typeof window !== "undefined" && window.location.pathname !== target.path) {
      window.history.pushState(null, "", target.path);
    }
  }, []);

  useEffect(() => {
    if (authPhase !== "authenticated") return;
    const onKeyDown = (evt: KeyboardEvent) => {
      const target = evt.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)
      ) {
        return;
      }
      if (evt.ctrlKey || evt.metaKey || evt.altKey) return;

      if (evt.key === "[") {
        evt.preventDefault();
        setRailCollapsed((prev) => !prev);
        return;
      }
      const routeByShortcut = NAV_ROUTES.find((r) => r.shortcut === evt.key);
      if (routeByShortcut) {
        evt.preventDefault();
        navigateTo(routeByShortcut.id);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [authPhase, navigateTo]);

  const handleWsEvent = useCallback((evt: WsSequencedEvent) => {
    setEvents((prev) => [evt, ...prev].slice(0, MAX_LIVE_EVENTS));
    setLiveSignals((prev) => reduceWsEventToSignals(prev, evt));

    const p = evt.payload;
    switch (evt.type) {
      case "daemon.status":
      case "driver.status": {
        const nextLocalOnly = typeof p.local_only === "boolean" ? p.local_only : null;
        const nextDriver = typeof p.driver_status === "string" ? p.driver_status : null;
        const nextMode =
          p.daemon_mode === "panic_halt" ||
          p.daemon_mode === "safe_mode" ||
          p.daemon_mode === "active"
            ? p.daemon_mode
            : null;
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                ...(nextLocalOnly !== null ? { local_only: nextLocalOnly } : {}),
                ...(nextDriver ? { driver_status: nextDriver } : {}),
                ...(nextMode ? { daemon_mode: nextMode } : {}),
              }
            : prev,
        );
        break;
      }
      case "approval.created": {
        const dto = p as unknown as ApprovalDto;
        if (typeof dto.approval_id === "string") {
          setApprovals((prev) => {
            const next = prev.filter((a) => a.approval_id !== dto.approval_id);
            return dto.status === "pending" ? [dto, ...next] : next;
          });
          setStatus((prev) =>
            prev ? { ...prev, pending_approvals_count: prev.pending_approvals_count + 1 } : prev,
          );
        }
        break;
      }
      case "approval.resolved": {
        const approvalId = typeof p.approval_id === "string" ? p.approval_id : null;
        if (approvalId) {
          setApprovals((prev) => prev.filter((a) => a.approval_id !== approvalId));
          setStatus((prev) =>
            prev
              ? {
                  ...prev,
                  pending_approvals_count: Math.max(0, prev.pending_approvals_count - 1),
                }
              : prev,
          );
        }
        break;
      }
      case "panic.triggered": {
        const receipt = p as unknown as PanicReceiptDto;
        setApprovals([]);
        setLocks([]);
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                daemon_mode: "panic_halt",
                active_handoff: null,
                pending_approvals_count: 0,
                active_locks_count: 0,
                last_panic_receipt: receipt,
              }
            : prev,
        );
        break;
      }
      case "panic.resumed": {
        const nextMode =
          p.daemon_mode === "safe_mode" ? ("safe_mode" as const) : ("active" as const);
        setStatus((prev) => (prev ? { ...prev, daemon_mode: nextMode } : prev));
        break;
      }
      case "driver.input_arming": {
        const handoff: ActiveHandoffState = {
          handoff_id: String(p.handoff_id ?? ""),
          hwnd: String(p.hwnd ?? ""),
          expected_pid: Number(p.expected_pid ?? 0),
          state: "arming",
          arming_delay_ms: Number(p.arming_delay_ms ?? 500),
          started_at: evt.ts,
        };
        setStatus((prev) => (prev ? { ...prev, active_handoff: handoff } : prev));
        break;
      }
      case "handoff.state": {
        const state = typeof p.state === "string" ? p.state : "";
        if (state === "completed" || state === "user_aborted") {
          setStatus((prev) => (prev ? { ...prev, active_handoff: null } : prev));
        } else if (typeof p.handoff_id === "string") {
          const handoff: ActiveHandoffState = {
            handoff_id: p.handoff_id,
            hwnd: String(p.hwnd ?? ""),
            expected_pid: Number(p.expected_pid ?? 0),
            ...(typeof p.action_type === "string" ? { action_type: p.action_type } : {}),
            state,
            arming_delay_ms: Number(p.arming_ms ?? 500),
            started_at: String(p.started_at ?? evt.ts),
          };
          setStatus((prev) => (prev ? { ...prev, active_handoff: handoff } : prev));
        }
        break;
      }
      case "lock.updated": {
        const action = typeof p.action === "string" ? p.action : "";
        const canonicalPath = typeof p.canonical_path === "string" ? p.canonical_path : "";
        const spanId = typeof p.span_id === "string" ? p.span_id : "";
        if (!canonicalPath || !spanId) break;
        if (action === "acquired") {
          const item: ActiveLockItem = {
            canonical_path: canonicalPath,
            span_id: spanId,
            workspace_id: typeof p.workspace_id === "string" ? p.workspace_id : null,
            agent_id: String(p.agent_id ?? "unknown"),
            mode: p.mode === "write" ? "write" : "read",
            acquired_at: String(p.acquired_at ?? evt.ts),
            expires_at: String(p.expires_at ?? evt.ts),
            expires_in_ms: 30_000,
          };
          setLocks((prev) => [
            item,
            ...prev.filter((l) => !(l.span_id === spanId && l.canonical_path === canonicalPath)),
          ]);
        } else if (action === "released" || action === "expired") {
          setLocks((prev) =>
            prev.filter((l) => !(l.span_id === spanId && l.canonical_path === canonicalPath)),
          );
        }
        break;
      }
      default:
        break;
    }
  }, []);

  const handleReplayGap = useCallback(() => {
    setLiveSignals((prev) => reduceReplayGapToSignals(prev));
    void hydrateControlCenter().catch(() => {});
  }, [hydrateControlCenter]);

  const handleSessionInvalidated = useCallback(() => {
    setSessionInfo(null);
    setAuthPhase("locked");
  }, []);

  const wsState = useLiveEvents({
    enabled: authPhase === "authenticated",
    onEvent: handleWsEvent,
    onReplayGap: handleReplayGap,
    onSessionInvalidated: handleSessionInvalidated,
  });

  const handleUnlockSubmit = async (evt: React.FormEvent) => {
    evt.preventDefault();
    const candidate = ticketInput.trim();
    if (!candidate) return;
    setUnlockBusy(true);
    setAuthError(null);
    try {
      const session = await exchangeTicketOrToken({ ticket: candidate });
      setTicketInput("");
      setSessionInfo(session);
      setAuthPhase("authenticated");
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Failed to redeem ticket");
    } finally {
      setUnlockBusy(false);
    }
  };

  const handlePanicKill = async () => {
    setBannerBusy(true);
    try {
      const receipt = await triggerPanicKill();
      setApprovals([]);
      setLocks([]);
      setStatus((prev) =>
        prev
          ? {
              ...prev,
              daemon_mode: receipt.daemon_mode,
              active_handoff: null,
              pending_approvals_count: 0,
              active_locks_count: 0,
              last_panic_receipt: receipt,
            }
          : prev,
      );
    } finally {
      setBannerBusy(false);
    }
  };

  const handlePanicResume = async () => {
    setBannerBusy(true);
    try {
      const res = await resumePanic();
      setStatus((prev) => (prev ? { ...prev, daemon_mode: res.daemon_mode } : prev));
    } finally {
      setBannerBusy(false);
    }
  };

  const handleAbortHandoff = async () => {
    setBannerBusy(true);
    try {
      await abortHandoff(status?.active_handoff?.handoff_id);
      setStatus((prev) => (prev ? { ...prev, active_handoff: null } : prev));
    } finally {
      setBannerBusy(false);
    }
  };

  const handleDecideApproval = async (
    approvalId: string,
    decision: ApprovalDecisionKind,
    note?: string,
  ) => {
    const resolved = await decideApproval(approvalId, decision, note);
    setApprovals((prev) => prev.filter((a) => a.approval_id !== resolved.approval_id));
    setStatus((prev) =>
      prev
        ? {
            ...prev,
            pending_approvals_count: Math.max(0, prev.pending_approvals_count - 1),
          }
        : prev,
    );
  };

  const handleLogout = async () => {
    await logoutSession();
    setSessionInfo(null);
    setStatus(null);
    setHealth(null);
    setApprovals([]);
    setLocks([]);
    setWorkspaces([]);
    setEvents([]);
    setLiveSignals(INITIAL_LIVE_VIEW_SIGNALS);
    setAuthPhase("locked");
  };

  if (authPhase !== "authenticated") {
    return (
      <MotionConfig reducedMotion="user">
        <div className="bv-app-root flex h-screen items-center justify-center bg-surface-canvas p-4 text-text-primary">
          <div className="w-full max-w-md rounded-[6px] border border-border-strong bg-surface-base p-5">
            <div className="flex items-center gap-2 font-mono text-[13px] font-semibold tracking-[0.06em] text-text-primary">
              <KeyRound className="h-4 w-4 text-info" strokeWidth={1.5} aria-hidden="true" />
              <span>BLACKVEIL · SESSION LOCKED</span>
            </div>

            <p className="mt-2 text-[13px] text-text-secondary">
              {authPhase === "checking"
                ? "Verifying local loopback session..."
                : "No active Control Center session. Launch from your terminal or paste a fresh 30-second single-use ticket."}
            </p>

            <div className="mt-3 rounded-[4px] border border-border-subtle bg-surface-canvas px-3 py-2 font-mono text-[12px] text-text-primary">
              <div className="flex items-center gap-2 text-text-muted">
                <Terminal className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                <span>Recommended launch command</span>
              </div>
              <div className="mt-1 select-all text-safe">blackveil ui</div>
            </div>

            {authError && (
              <div
                role="alert"
                className="mt-3 rounded-[4px] border border-danger/40 bg-danger/10 px-3 py-2 font-mono text-[11px] text-danger"
              >
                {authError}
              </div>
            )}

            {authPhase === "locked" && (
              <form onSubmit={handleUnlockSubmit} className="mt-4 space-y-2.5">
                <label className="block font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted">
                  30s Bootstrap Ticket
                  <input
                    type="password"
                    autoComplete="off"
                    value={ticketInput}
                    onChange={(e) => setTicketInput(e.target.value)}
                    placeholder="Paste ticket from blackveil ui --no-open"
                    className="mt-1.5 h-9 w-full rounded-[4px] border border-border-strong bg-surface-canvas px-2.5 font-mono text-[12px] text-text-primary placeholder:text-text-muted"
                  />
                </label>
                <button
                  type="submit"
                  disabled={unlockBusy || ticketInput.trim().length === 0}
                  className="inline-flex h-9 w-full cursor-pointer items-center justify-center rounded-[4px] border border-info/40 bg-info/15 font-mono text-[12px] font-medium text-text-primary hover:bg-info/25 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {unlockBusy ? "Redeeming Ticket..." : "Unlock Control Center"}
                </button>
              </form>
            )}
          </div>
        </div>
      </MotionConfig>
    );
  }

  const currentRoute = NAV_ROUTES.find((route) => route.id === activeRoute) ?? NAV_ROUTES[0];
  const daemonMode = status?.daemon_mode ?? "active";
  const driverStatus = status?.driver_status ?? "ready";
  const isPanicHalted = daemonMode === "panic_halt";
  const activeHandoff = status?.active_handoff ?? null;
  const pendingCount = approvals.length;

  return (
    <MotionConfig reducedMotion="user">
      <div className="bv-app-root flex h-screen flex-col overflow-hidden bg-surface-canvas text-text-primary">
        {/* 44px Sticky Top Status & Panic Bar */}
        <header className="flex h-11 shrink-0 items-center justify-between border-b border-border-subtle bg-surface-canvas px-3">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex items-center gap-2 font-mono text-[13px] font-semibold tracking-[0.06em] text-text-primary">
              <span
                aria-hidden="true"
                className={`inline-block h-2 w-2 rounded-full ${
                  isPanicHalted ? "bg-danger" : daemonMode === "safe_mode" ? "bg-warn" : "bg-safe"
                }`}
              />
              <span>BLACKVEIL</span>
            </div>

            <span
              className={`rounded-[4px] border px-1.5 py-0.5 font-mono text-[11px] font-medium ${
                isPanicHalted
                  ? "border-danger/40 bg-danger/15 text-danger"
                  : daemonMode === "safe_mode"
                    ? "border-warn/40 bg-warn/15 text-warn"
                    : "border-safe/30 bg-safe/10 text-safe"
              }`}
            >
              {isPanicHalted ? "PANIC HALT" : daemonMode === "safe_mode" ? "SAFE MODE" : "ACTIVE"}
            </span>

            <span className="hidden rounded-[4px] border border-border-subtle bg-surface-base px-1.5 py-0.5 font-mono text-[11px] text-text-secondary sm:inline">
              driver:{driverStatus}
            </span>

            {status?.local_only && (
              <span className="rounded-[4px] border border-info/35 bg-info/10 px-1.5 py-0.5 font-mono text-[11px] text-info">
                LOCAL ONLY
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <span
              className={`hidden rounded-[4px] border px-2 py-0.5 font-mono text-[11px] tabular-nums md:inline-flex ${
                pendingCount > 0
                  ? "border-danger/35 bg-danger/10 text-danger"
                  : "border-border-subtle bg-surface-base text-text-muted"
              }`}
            >
              {pendingCount} pending
            </span>

            <span className="hidden rounded-[4px] border border-border-subtle bg-surface-base px-2 py-0.5 font-mono text-[11px] text-text-secondary tabular-nums md:inline-flex">
              {locks.length} locks
            </span>

            <button
              type="button"
              onClick={() => void handleLogout()}
              title="Lock session & clear cookie"
              aria-label="Logout"
              className="inline-flex h-8 cursor-pointer items-center gap-1 rounded-[4px] border border-border-subtle bg-surface-base px-2 font-mono text-[11px] text-text-secondary hover:bg-surface-hover hover:text-text-primary"
            >
              <LogOut className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
              <span className="hidden sm:inline">Logout</span>
            </button>

            <button
              type="button"
              disabled={bannerBusy}
              onClick={() => void handlePanicKill()}
              className="inline-flex h-8 min-w-[44px] cursor-pointer items-center gap-2 rounded-[4px] bg-kill px-3 font-mono text-[12px] font-semibold tracking-[0.04em] text-text-primary transition-opacity duration-[var(--duration-fast)] hover:opacity-90 disabled:opacity-60"
            >
              <ShieldAlert className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
              <span>KILL</span>
              <kbd className="hidden rounded-[3px] border border-text-primary/25 px-1 py-0.5 text-[10px] font-normal text-text-primary/90 md:inline">
                Ctrl+Alt+Esc
              </kbd>
            </button>
          </div>
        </header>

        {/* Deterministic Banner Priority Stack */}
        {isPanicHalted && (
          <div
            role="alert"
            className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-danger bg-panic-banner px-3 py-1.5 font-mono text-[12px] text-text-primary"
          >
            <span>
              PANIC HALT ACTIVE
              {status?.last_panic_receipt
                ? ` · jobs=${status.last_panic_receipt.terminated_jobs} · revoked=${status.last_panic_receipt.revoked_approvals} · locks=${status.last_panic_receipt.released_locks}`
                : ""}
            </span>
            <button
              type="button"
              disabled={bannerBusy}
              onClick={() => void handlePanicResume()}
              className="cursor-pointer rounded-[4px] border border-border-strong bg-surface-elevated px-2.5 py-0.5 text-[11px] text-text-primary hover:bg-surface-hover disabled:opacity-50"
            >
              Resume Operations
            </button>
          </div>
        )}

        {wsState.status === "reconnecting" && (
          <div
            role="status"
            aria-live="polite"
            className="flex shrink-0 items-center justify-between border-b border-warn/40 bg-warn/10 px-3 py-1 font-mono text-[11px] text-warn"
          >
            <span>WEBSOCKET RECONNECTING — Read-only fallback active until stream resumes.</span>
          </div>
        )}

        {activeHandoff !== null && (
          <div
            role="alert"
            className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-info/40 border-l-[3px] border-l-info bg-surface-elevated px-3 py-1.5 font-mono text-[12px] text-text-primary"
          >
            <span>
              CURSOR_HANDOFF {activeHandoff.state.toUpperCase()} · {activeHandoff.handoff_id} ·{" "}
              {activeHandoff.hwnd} (pid={activeHandoff.expected_pid})
            </span>
            <button
              type="button"
              disabled={bannerBusy}
              onClick={() => void handleAbortHandoff()}
              className="cursor-pointer rounded-[4px] border border-danger/40 bg-danger/15 px-2.5 py-0.5 text-[11px] text-danger hover:bg-danger/25 disabled:opacity-50"
            >
              Abort Handoff
            </button>
          </div>
        )}

        <div className="flex min-h-0 flex-1">
          {/* Collapsible Left Navigation Rail: 200px expanded / 52px collapsed */}
          <aside
            aria-label="Primary navigation"
            className={`flex shrink-0 flex-col justify-between border-r border-border-subtle bg-surface-base transition-[width] duration-[var(--duration-normal)] ${
              railCollapsed ? "w-[52px]" : "w-[200px]"
            }`}
          >
            <nav className="flex flex-col gap-0.5 p-1.5">
              {NAV_ROUTES.map((route) => {
                const Icon = route.icon;
                const isActive = route.id === activeRoute;

                return (
                  <button
                    key={route.id}
                    type="button"
                    aria-current={isActive ? "page" : undefined}
                    onClick={() => navigateTo(route.id)}
                    title={railCollapsed ? `${route.label} (${route.shortcut})` : undefined}
                    className={`relative flex h-9 cursor-pointer items-center rounded-[4px] px-2 text-left text-[13px] transition-colors duration-[var(--duration-fast)] ${
                      isActive
                        ? "bg-surface-elevated text-text-primary"
                        : "text-text-secondary hover:bg-surface-hover hover:text-text-primary"
                    }`}
                  >
                    {isActive && (
                      <motion.span
                        layoutId="nav-active-indicator"
                        transition={{ duration: 0.16, ease: [0.2, 0, 0, 1] }}
                        className="absolute top-1.5 bottom-1.5 left-0 w-0.5 bg-info"
                        aria-hidden="true"
                      />
                    )}
                    <Icon
                      className="h-4 w-4 shrink-0 text-current"
                      strokeWidth={1.5}
                      aria-hidden="true"
                    />
                    {!railCollapsed && (
                      <>
                        <span className="ml-2.5 flex-1 truncate">{route.label}</span>
                        <span className="font-mono text-[11px] text-text-muted tabular-nums">
                          {route.shortcut}
                        </span>
                      </>
                    )}
                  </button>
                );
              })}
            </nav>

            <div className="flex items-center justify-between border-t border-border-subtle p-1.5">
              {!railCollapsed && (
                <span className="flex items-center gap-1.5 px-1.5 font-mono text-[11px] text-text-muted tabular-nums">
                  <span
                    aria-hidden="true"
                    className={`inline-block h-1.5 w-1.5 rounded-full ${
                      wsState.status === "connected"
                        ? "bg-safe"
                        : wsState.status === "reconnecting" || wsState.status === "connecting"
                          ? "bg-warn"
                          : "bg-danger"
                    }`}
                  />
                  <span>
                    WS ·{" "}
                    {wsState.status === "connected"
                      ? `seq ${wsState.lastSeq ?? 0}`
                      : wsState.status}
                  </span>
                </span>
              )}
              <button
                type="button"
                aria-expanded={!railCollapsed}
                aria-label={railCollapsed ? "Expand navigation rail" : "Collapse navigation rail"}
                onClick={() => setRailCollapsed((prev) => !prev)}
                className="flex h-8 w-8 cursor-pointer items-center justify-center rounded-[4px] text-text-secondary hover:bg-surface-hover hover:text-text-primary"
              >
                {railCollapsed ? (
                  <PanelLeftOpen className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
                ) : (
                  <PanelLeftClose className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
                )}
              </button>
            </div>
          </aside>

          {/* Main Content Workspace */}
          <main className="flex min-w-0 flex-1 flex-col overflow-hidden bg-surface-canvas">
            <div className="flex h-10 shrink-0 items-center justify-between border-b border-border-subtle bg-surface-base px-4">
              <div className="flex items-center gap-2">
                <h1 className="text-[15px] font-medium text-text-primary">{currentRoute?.label}</h1>
                <span className="font-mono text-[11px] text-text-muted">{currentRoute?.path}</span>
              </div>
              <span className="font-mono text-[11px] text-text-muted tabular-nums">
                {sessionInfo?.instance_id ?? health?.instance_id ?? "loopback"}
              </span>
            </div>

            <Suspense
              fallback={
                <div className="p-4 font-mono text-[12px] text-text-muted">
                  Loading {currentRoute?.label}...
                </div>
              }
            >
              {activeRoute === "command-deck" && (
                <CommandDeckView
                  approvals={approvals}
                  locks={locks}
                  workspaces={workspaces}
                  status={status}
                  health={health}
                  activeHandoff={activeHandoff}
                  events={events}
                  highlightedApprovalId={highlightedApprovalId}
                  onDecideApproval={handleDecideApproval}
                  onAbortHandoff={handleAbortHandoff}
                />
              )}
              {activeRoute === "traces" && (
                <TracesView
                  workspaces={workspaces}
                  traceVersion={liveSignals.traceVersion}
                  lastTraceUpdate={liveSignals.lastTraceUpdate}
                />
              )}
              {activeRoute === "memory" && (
                <MemoryView workspaces={workspaces} memoryVersion={liveSignals.memoryVersion} />
              )}
              {activeRoute === "agents" && <AgentsView localOnly={status?.local_only ?? false} />}
              {activeRoute === "safety" && (
                <SafetyView
                  workspaces={workspaces}
                  safetyVersion={liveSignals.safetyVersion}
                  onLocalOnlyChanged={(nextLocalOnly) => {
                    setStatus((prev) => (prev ? { ...prev, local_only: nextLocalOnly } : prev));
                  }}
                />
              )}
            </Suspense>
          </main>
        </div>
      </div>
    </MotionConfig>
  );
}
