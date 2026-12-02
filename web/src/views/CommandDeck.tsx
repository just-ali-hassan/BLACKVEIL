import type {
  ApprovalDecisionKind,
  ApprovalDto,
  WorkspaceDto,
  WsSequencedEvent,
} from "@blackveil/shared";
import {
  Activity,
  AlertTriangle,
  Check,
  FolderGit2,
  Hand,
  Lock,
  Pause,
  Play,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import {
  type KeyboardEvent as ReactKeyboardEvent,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type {
  ActiveHandoffState,
  ActiveLockItem,
  DaemonHealthData,
  DaemonStatusData,
} from "../lib/api.js";

const CHORD_ARMING_DELAY_MS = 350;

const SINGLE_USE_ONLY_TRIGGERS = new Set([
  "CURSOR_HANDOFF",
  "LIVE_BROWSER_ATTACH",
  "CLOUD_VLM_UPLOAD",
]);

export interface CommandDeckProps {
  readonly approvals: readonly ApprovalDto[];
  readonly locks: readonly ActiveLockItem[];
  readonly workspaces: readonly WorkspaceDto[];
  readonly status: DaemonStatusData | null;
  readonly health: DaemonHealthData | null;
  readonly activeHandoff: ActiveHandoffState | null;
  readonly events: readonly WsSequencedEvent[];
  readonly highlightedApprovalId: string | null;
  readonly onDecideApproval: (
    approvalId: string,
    decision: ApprovalDecisionKind,
    note?: string,
  ) => Promise<void>;
  readonly onAbortHandoff: () => Promise<void>;
}

function isApprovalTainted(approval: ApprovalDto): boolean {
  if (approval.untrusted_source !== null && approval.untrusted_source.length > 0) {
    return true;
  }
  return approval.payload_preview.tainted === true;
}

export function isApproveForTraceDisabled(approval: ApprovalDto): boolean {
  if (!approval.allow_approve_for_trace) return true;
  if (isApprovalTainted(approval)) return true;
  if (approval.reversibility === "irreversible") return true;
  if (SINGLE_USE_ONLY_TRIGGERS.has(approval.risk_trigger)) return true;
  return false;
}

function formatRemainingCountdown(
  expiresAtIso: string,
  nowMs: number,
): {
  label: string;
  urgent: boolean;
  expired: boolean;
} {
  const expiresMs = Date.parse(expiresAtIso);
  if (!Number.isFinite(expiresMs)) {
    return { label: "--:--", urgent: false, expired: false };
  }
  const diffMs = Math.max(0, expiresMs - nowMs);
  const totalSec = Math.floor(diffMs / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return {
    label: `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`,
    urgent: diffMs > 0 && diffMs <= 30_000,
    expired: diffMs === 0,
  };
}

function summarizeEventPayload(payload: Record<string, unknown>): string {
  try {
    const json = JSON.stringify(payload);
    return json.length > 180 ? `${json.slice(0, 177)}...` : json;
  } catch {
    return "[unserializable]";
  }
}

function stringListFromPreview(val: unknown): string[] {
  if (!Array.isArray(val)) return [];
  return val.filter((item): item is string => typeof item === "string" && item.length > 0);
}

interface ApprovalCardProps {
  readonly approval: ApprovalDto;
  readonly nowMs: number;
  readonly highlighted: boolean;
  readonly busy: boolean;
  readonly onDecide: (
    approvalId: string,
    decision: ApprovalDecisionKind,
    note?: string,
  ) => Promise<void>;
}

function ApprovalCard({ approval, nowMs, highlighted, busy, onDecide }: ApprovalCardProps) {
  const mountedAtRef = useRef<number>(Date.now());
  const [noteOpen, setNoteOpen] = useState(false);
  const [noteText, setNoteText] = useState("");
  const [chordArmed, setChordArmed] = useState(false);

  useEffect(() => {
    mountedAtRef.current = Date.now();
    setChordArmed(false);
    const timer = setTimeout(() => {
      setChordArmed(true);
    }, CHORD_ARMING_DELAY_MS);
    return () => clearTimeout(timer);
  }, []);

  const tainted = isApprovalTainted(approval);
  const traceGrantDisabled = isApproveForTraceDisabled(approval);
  const countdown = formatRemainingCountdown(approval.expires_at, nowMs);

  const toolName =
    typeof approval.payload_preview.tool_name === "string"
      ? approval.payload_preview.tool_name
      : "unknown_tool";
  const workspaceId =
    typeof approval.payload_preview.workspace_id === "string"
      ? approval.payload_preview.workspace_id
      : null;
  const reason =
    typeof approval.payload_preview.reason === "string" ? approval.payload_preview.reason : null;
  const shellCommand =
    typeof approval.payload_preview.shell_command === "string"
      ? approval.payload_preview.shell_command
      : null;
  const canonicalPaths = stringListFromPreview(approval.payload_preview.canonical_paths);
  const canonicalUrls = stringListFromPreview(approval.payload_preview.canonical_urls);

  const leftRailClass =
    tainted || approval.reversibility === "irreversible" ? "border-l-danger" : "border-l-warn";

  const handleCardKeyDown = (evt: ReactKeyboardEvent<HTMLElement>) => {
    if (busy) return;
    const target = evt.target as HTMLElement | null;
    if (
      target &&
      (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)
    ) {
      return;
    }

    if (evt.ctrlKey && evt.shiftKey && evt.key === "Enter") {
      evt.preventDefault();
      if (Date.now() - mountedAtRef.current >= CHORD_ARMING_DELAY_MS) {
        void onDecide(approval.approval_id, "approve_once");
      }
      return;
    }

    if (!evt.ctrlKey && !evt.metaKey && !evt.altKey && (evt.key === "d" || evt.key === "D")) {
      if (evt.shiftKey) {
        evt.preventDefault();
        setNoteOpen(true);
      } else {
        evt.preventDefault();
        void onDecide(approval.approval_id, "deny");
      }
    }
  };

  return (
    <motion.article
      layout
      initial={{ opacity: 0, y: -4 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -4 }}
      transition={{ duration: 0.16, ease: [0.2, 0, 0, 1] }}
      tabIndex={0}
      onKeyDown={handleCardKeyDown}
      data-approval-id={approval.approval_id}
      className={`rounded-[6px] border border-l-[3px] bg-surface-elevated p-3 ${leftRailClass} ${
        highlighted ? "border-info" : "border-border-strong"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="rounded-[4px] border border-danger/30 bg-danger/10 px-1.5 py-0.5 font-mono text-[11px] font-medium text-danger">
            TIER 3
          </span>
          <span className="rounded-[4px] border border-border-subtle bg-surface-base px-1.5 py-0.5 font-mono text-[11px] text-text-primary">
            {approval.agent_id}
          </span>
          <span className="rounded-[4px] border border-border-subtle bg-surface-canvas px-1.5 py-0.5 font-mono text-[11px] text-text-secondary">
            {approval.risk_trigger}
          </span>
          <span
            className={`rounded-[4px] border px-1.5 py-0.5 font-mono text-[11px] ${
              approval.reversibility === "irreversible"
                ? "border-danger/30 bg-danger/10 text-danger"
                : "border-warn/30 bg-warn/10 text-warn"
            }`}
          >
            {approval.reversibility === "irreversible" ? "Irreversible" : "Reversible (Snapshot)"}
          </span>
        </div>

        <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums">
          <span className="text-text-muted" title={approval.action_hash}>
            hash:{approval.action_hash.slice(0, 12)}
          </span>
          <span
            className={`rounded-[4px] border px-1.5 py-0.5 font-semibold ${
              countdown.urgent || countdown.expired
                ? "border-danger/40 bg-danger/12 text-danger"
                : "border-border-subtle bg-surface-base text-text-primary"
            }`}
          >
            {countdown.expired ? "EXPIRED" : countdown.label}
          </span>
        </div>
      </div>

      {tainted && (
        <div
          role="alert"
          className="mt-2 flex items-start gap-2 rounded-[4px] border border-dashed border-untrusted bg-untrusted/10 px-2.5 py-1.5 font-mono text-[11px] text-untrusted"
        >
          <AlertTriangle
            className="mt-0.5 h-3.5 w-3.5 shrink-0"
            strokeWidth={1.5}
            aria-hidden="true"
          />
          <span>
            UNTRUSTED INPUT CONTEXT — {approval.untrusted_source ?? "tainted context"}. Verify
            arguments before approving.
          </span>
        </div>
      )}

      <div className="mt-2 rounded-[4px] border border-border-subtle bg-surface-canvas p-2.5 font-mono text-[12px]">
        <div className="flex flex-wrap items-center justify-between gap-2 text-text-primary">
          <span className="font-semibold">{toolName}</span>
          <span className="text-[11px] text-text-muted">
            {workspaceId ? `ws:${workspaceId}` : "global"} · {approval.trace_id.slice(0, 14)}
          </span>
        </div>

        {reason && <p className="mt-1 text-[11px] text-text-secondary">{reason}</p>}

        {shellCommand && (
          <div className="mt-1.5 break-all rounded-[4px] border border-border-subtle bg-surface-base px-2 py-1 text-text-primary">
            $ {shellCommand}
          </div>
        )}

        {canonicalPaths.length > 0 && (
          <div className="mt-1.5 space-y-0.5">
            {canonicalPaths.map((p) => (
              <div key={p} className="break-all text-[11px] text-text-secondary">
                path: {p}
              </div>
            ))}
          </div>
        )}

        {canonicalUrls.length > 0 && (
          <div className="mt-1.5 space-y-0.5">
            {canonicalUrls.map((u) => (
              <div key={u} className="break-all text-[11px] text-info">
                url: {u}
              </div>
            ))}
          </div>
        )}
      </div>

      {noteOpen && (
        <div className="mt-2 flex items-center gap-2">
          <input
            type="text"
            value={noteText}
            onChange={(e) => setNoteText(e.target.value)}
            placeholder="Optional feedback note for agent..."
            aria-label="Deny feedback note"
            className="h-8 flex-1 rounded-[4px] border border-border-strong bg-surface-canvas px-2 font-mono text-[12px] text-text-primary placeholder:text-text-muted"
          />
          <button
            type="button"
            disabled={busy}
            onClick={() => void onDecide(approval.approval_id, "deny", noteText)}
            className="inline-flex h-8 cursor-pointer items-center gap-1 rounded-[4px] border border-danger/40 bg-danger/15 px-2.5 font-mono text-[11px] text-danger hover:bg-danger/25 disabled:opacity-50"
          >
            Confirm Deny
          </button>
        </div>
      )}

      <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={busy}
            onClick={() => void onDecide(approval.approval_id, "deny")}
            className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[4px] border border-border-strong bg-surface-base px-2.5 font-mono text-[11px] text-text-primary hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-50"
          >
            <X className="h-3.5 w-3.5 text-danger" strokeWidth={1.5} aria-hidden="true" />
            <span>Deny</span>
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => setNoteOpen((v) => !v)}
            className="inline-flex h-8 cursor-pointer items-center rounded-[4px] border border-border-subtle bg-surface-base px-2 font-mono text-[11px] text-text-secondary hover:bg-surface-hover hover:text-text-primary disabled:opacity-50"
          >
            Deny with note
          </button>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={busy}
            onClick={() => void onDecide(approval.approval_id, "approve_once")}
            className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[4px] border border-safe/35 bg-safe/15 px-2.5 font-mono text-[11px] font-medium text-safe hover:bg-safe/25 disabled:cursor-not-allowed disabled:opacity-50"
            title={chordArmed ? "Ctrl+Shift+Enter armed" : "Arming 350ms chord guard"}
          >
            <Check className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
            <span>Approve Once</span>
          </button>

          <button
            type="button"
            disabled={busy || traceGrantDisabled}
            onClick={() => void onDecide(approval.approval_id, "approve_for_trace")}
            title={
              traceGrantDisabled
                ? "Approve for Trace is disabled for tainted, irreversible, or high-risk handoff/browser/VLM actions"
                : "Approve identical actions for this trace"
            }
            className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[4px] border border-border-strong bg-surface-base px-2.5 font-mono text-[11px] text-text-primary hover:bg-surface-hover disabled:cursor-not-allowed disabled:border-border-subtle disabled:text-text-disabled disabled:opacity-60"
          >
            <span>Approve for Trace</span>
          </button>
        </div>
      </div>
    </motion.article>
  );
}

type EventFilterCategory = "all" | "approvals" | "locks" | "panic" | "driver" | "traces_memory";

function matchesEventCategory(type: string, category: EventFilterCategory): boolean {
  if (category === "all") return true;
  if (category === "approvals") return type.startsWith("approval.");
  if (category === "locks") return type.startsWith("lock.");
  if (category === "panic") return type.startsWith("panic.");
  if (category === "driver") return type.startsWith("driver.") || type.startsWith("handoff.");
  if (category === "traces_memory") return type.startsWith("trace.") || type.startsWith("memory.");
  return true;
}

export function CommandDeck({
  approvals,
  locks,
  workspaces,
  status,
  health,
  activeHandoff,
  events,
  highlightedApprovalId,
  onDecideApproval,
  onAbortHandoff,
}: CommandDeckProps) {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [busyApprovalId, setBusyApprovalId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [eventCategory, setEventCategory] = useState<EventFilterCategory>("all");
  const [eventSearch, setEventSearch] = useState("");
  const [streamPaused, setStreamPaused] = useState(false);
  const [frozenEvents, setFrozenEvents] = useState<readonly WsSequencedEvent[]>([]);

  useEffect(() => {
    const timer = setInterval(() => {
      setNowMs(Date.now());
    }, 1_000);
    return () => clearInterval(timer);
  }, []);

  const sortedApprovals = useMemo(() => {
    return [...approvals]
      .filter((a) => a.status === "pending")
      .sort((a, b) => Date.parse(a.expires_at) - Date.parse(b.expires_at));
  }, [approvals]);

  const handleDecide = async (
    approvalId: string,
    decision: ApprovalDecisionKind,
    note?: string,
  ) => {
    setBusyApprovalId(approvalId);
    setActionError(null);
    try {
      await onDecideApproval(approvalId, decision, note);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyApprovalId(null);
    }
  };

  const toggleStreamPause = () => {
    if (!streamPaused) {
      setFrozenEvents(events);
      setStreamPaused(true);
    } else {
      setStreamPaused(false);
    }
  };

  const sourceEvents = streamPaused ? frozenEvents : events;

  const filteredEvents = useMemo(() => {
    const query = eventSearch.trim().toLowerCase();
    return sourceEvents.filter((evt) => {
      if (!matchesEventCategory(evt.type, eventCategory)) return false;
      if (!query) return true;
      const hay =
        `${evt.type} ${evt.workspace_id ?? ""} ${summarizeEventPayload(evt.payload)}`.toLowerCase();
      return hay.includes(query);
    });
  }, [sourceEvents, eventCategory, eventSearch]);

  return (
    <div className="grid min-h-0 flex-1 grid-cols-1 overflow-hidden lg:grid-cols-[44%_56%]">
      {/* Left Pane: Tier-3 Approvals Inbox + Kernel Telemetry */}
      <section className="flex min-h-0 flex-col gap-3 overflow-y-auto border-b border-border-subtle p-4 lg:border-r lg:border-b-0">
        {/* Live Approvals Inbox */}
        <div className="flex flex-col gap-2">
          <div className="flex items-center justify-between rounded-[6px] border border-border-subtle bg-surface-base px-3 py-2">
            <div className="flex items-center gap-2">
              {sortedApprovals.length > 0 ? (
                <ShieldAlert className="h-4 w-4 text-danger" strokeWidth={1.5} aria-hidden="true" />
              ) : (
                <ShieldCheck className="h-4 w-4 text-safe" strokeWidth={1.5} aria-hidden="true" />
              )}
              <h2 className="text-[13px] font-medium text-text-primary">Tier-3 Approval Inbox</h2>
            </div>
            <span
              className={`rounded-[4px] border px-2 py-0.5 font-mono text-[11px] tabular-nums ${
                sortedApprovals.length > 0
                  ? "border-danger/30 bg-danger/10 text-danger"
                  : "border-safe/25 bg-safe/10 text-safe"
              }`}
            >
              {sortedApprovals.length > 0 ? `${sortedApprovals.length} PENDING` : "ARMED"}
            </span>
          </div>

          {actionError && (
            <div
              role="alert"
              className="rounded-[4px] border border-danger/40 bg-danger/10 px-3 py-1.5 font-mono text-[11px] text-danger"
            >
              {actionError}
            </div>
          )}

          {sortedApprovals.length === 0 ? (
            <div className="rounded-[6px] border border-border-subtle bg-surface-base px-3 py-2.5 font-mono text-[12px] text-text-secondary">
              0 pending approvals · Fail-closed gate armed.
            </div>
          ) : (
            <div className="flex flex-col gap-2.5" aria-live="assertive">
              <AnimatePresence initial={false}>
                {sortedApprovals.map((approval) => (
                  <ApprovalCard
                    key={approval.approval_id}
                    approval={approval}
                    nowMs={nowMs}
                    highlighted={highlightedApprovalId === approval.approval_id}
                    busy={busyApprovalId === approval.approval_id}
                    onDecide={handleDecide}
                  />
                ))}
              </AnimatePresence>
            </div>
          )}
        </div>

        {/* Active Kernel Telemetry Cards */}
        <div className="grid grid-cols-1 gap-3">
          {/* Cursor Handoff Card */}
          <div className="rounded-[6px] border border-border-subtle bg-surface-base p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Hand className="h-3.5 w-3.5 text-info" strokeWidth={1.5} aria-hidden="true" />
                <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted">
                  Cursor Handoff Lock
                </span>
              </div>
              {activeHandoff ? (
                <button
                  type="button"
                  onClick={() => void onAbortHandoff()}
                  className="cursor-pointer rounded-[4px] border border-danger/40 bg-danger/15 px-2 py-0.5 font-mono text-[11px] text-danger hover:bg-danger/25"
                >
                  Abort Handoff
                </button>
              ) : (
                <span className="font-mono text-[11px] text-text-muted">IDLE</span>
              )}
            </div>
            {activeHandoff ? (
              <div className="mt-2 space-y-1 font-mono text-[12px]">
                <div className="text-text-primary">
                  {activeHandoff.state.toUpperCase()} · {activeHandoff.handoff_id}
                </div>
                <div className="text-[11px] text-text-secondary tabular-nums">
                  hwnd={activeHandoff.hwnd} · pid={activeHandoff.expected_pid} · arming=
                  {activeHandoff.arming_delay_ms}ms
                </div>
              </div>
            ) : (
              <p className="mt-1.5 font-mono text-[11px] text-text-secondary">
                Foreground SendInput disengaged. Background UIA active.
              </p>
            )}
          </div>

          {/* Active File Locks Card */}
          <div className="rounded-[6px] border border-border-subtle bg-surface-base p-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Lock className="h-3.5 w-3.5 text-info" strokeWidth={1.5} aria-hidden="true" />
                <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted">
                  Active File Locks
                </span>
              </div>
              <span className="font-mono text-[11px] text-text-secondary tabular-nums">
                {locks.length}
              </span>
            </div>

            {locks.length === 0 ? (
              <p className="mt-2 font-mono text-[11px] text-text-secondary">
                No active read/write lease locks held.
              </p>
            ) : (
              <ul className="mt-2 space-y-1.5">
                {locks.map((lock) => (
                  <li
                    key={`${lock.span_id}:${lock.canonical_path}`}
                    className="flex items-center justify-between gap-2 rounded-[4px] border border-border-subtle bg-surface-canvas px-2 py-1 font-mono text-[11px]"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-text-primary">{lock.canonical_path}</div>
                      <div className="truncate text-text-muted">
                        {lock.agent_id} · {lock.span_id.slice(0, 14)}
                      </div>
                    </div>
                    <span
                      className={`shrink-0 rounded-[3px] border px-1.5 py-0.5 uppercase ${
                        lock.mode === "write"
                          ? "border-warn/30 bg-warn/10 text-warn"
                          : "border-info/30 bg-info/10 text-info"
                      }`}
                    >
                      {lock.mode}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {/* Active Workspaces & Sessions Card */}
          <div className="rounded-[6px] border border-border-subtle bg-surface-base p-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <FolderGit2
                  className="h-3.5 w-3.5 text-text-secondary"
                  strokeWidth={1.5}
                  aria-hidden="true"
                />
                <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted">
                  Workspaces & Sessions
                </span>
              </div>
              <span className="font-mono text-[11px] text-text-secondary tabular-nums">
                {workspaces.length} ws · {status?.active_browsers_count ?? 0} cdp ·{" "}
                {health?.ws_clients ?? 0} ws-clients
              </span>
            </div>

            {workspaces.length === 0 ? (
              <p className="mt-2 font-mono text-[11px] text-text-secondary">
                No workspaces registered yet.
              </p>
            ) : (
              <ul className="mt-2 space-y-1.5">
                {workspaces.map((ws) => (
                  <li
                    key={ws.id}
                    className="flex items-center justify-between gap-2 rounded-[4px] border border-border-subtle bg-surface-canvas px-2 py-1 font-mono text-[11px]"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-text-primary">
                        {ws.name} ({ws.id})
                      </div>
                      <div className="truncate text-text-muted">{ws.root_path}</div>
                    </div>
                    <span className="shrink-0 rounded-[3px] border border-border-subtle bg-surface-base px-1.5 py-0.5 text-text-secondary">
                      {ws.trust_preset}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </section>

      {/* Right Pane: Live Redacted Event Stream Table */}
      <section className="flex min-h-0 flex-col p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-subtle pb-2.5">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-info" strokeWidth={1.5} aria-hidden="true" />
            <h2 className="text-[13px] font-medium text-text-primary">Live Kernel Event Stream</h2>
            <span className="font-mono text-[11px] text-text-muted tabular-nums">
              ({filteredEvents.length})
            </span>
          </div>

          <div className="flex items-center gap-2">
            <input
              type="search"
              value={eventSearch}
              onChange={(e) => setEventSearch(e.target.value)}
              placeholder="Filter events..."
              aria-label="Filter live events"
              className="h-7 w-40 rounded-[4px] border border-border-strong bg-surface-base px-2 font-mono text-[11px] text-text-primary placeholder:text-text-muted"
            />
            <button
              type="button"
              onClick={toggleStreamPause}
              className="inline-flex h-7 cursor-pointer items-center gap-1 rounded-[4px] border border-border-strong bg-surface-base px-2 font-mono text-[11px] text-text-secondary hover:bg-surface-hover hover:text-text-primary"
            >
              {streamPaused ? (
                <>
                  <Play className="h-3 w-3 text-safe" strokeWidth={1.5} aria-hidden="true" />
                  <span>Resume</span>
                </>
              ) : (
                <>
                  <Pause className="h-3 w-3 text-warn" strokeWidth={1.5} aria-hidden="true" />
                  <span>Pause</span>
                </>
              )}
            </button>
          </div>
        </div>

        <div className="mt-2 flex flex-wrap gap-1">
          {(
            [
              ["all", "All"],
              ["approvals", "Approvals"],
              ["locks", "Locks"],
              ["panic", "Panic"],
              ["driver", "Driver/Handoff"],
              ["traces_memory", "Traces/Memory"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setEventCategory(id)}
              className={`h-6 cursor-pointer rounded-[4px] border px-2 font-mono text-[11px] transition-colors ${
                eventCategory === id
                  ? "border-info/40 bg-info/15 text-text-primary"
                  : "border-border-subtle bg-surface-base text-text-secondary hover:bg-surface-hover"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="mt-2.5 min-h-0 flex-1 overflow-auto rounded-[6px] border border-border-subtle bg-surface-base">
          {filteredEvents.length === 0 ? (
            <div className="p-4 font-mono text-[12px] text-text-muted">
              No kernel events recorded yet in this stream window.
            </div>
          ) : (
            <table className="w-full border-collapse text-left font-mono text-[11px]">
              <thead className="sticky top-0 border-b border-border-subtle bg-surface-elevated text-text-muted">
                <tr>
                  <th className="w-16 px-2.5 py-1.5 font-medium">SEQ</th>
                  <th className="w-24 px-2.5 py-1.5 font-medium">TIME</th>
                  <th className="w-36 px-2.5 py-1.5 font-medium">TYPE</th>
                  <th className="px-2.5 py-1.5 font-medium">PAYLOAD (REDACTED)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {filteredEvents.map((evt) => (
                  <tr key={evt.seq} className="hover:bg-surface-hover">
                    <td className="px-2.5 py-1.5 text-text-muted tabular-nums">#{evt.seq}</td>
                    <td className="px-2.5 py-1.5 text-text-secondary tabular-nums">
                      {evt.ts.slice(11, 19)}
                    </td>
                    <td className="px-2.5 py-1.5 text-info">{evt.type}</td>
                    <td className="max-w-0 truncate px-2.5 py-1.5 text-text-primary">
                      {summarizeEventPayload(evt.payload)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </div>
  );
}
