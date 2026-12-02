import type {
  AuditDecision,
  AuditLogDto,
  PolicyInfoDto,
  SecretsListData,
  SnapshotDto,
  WorkspaceDto,
} from "@blackveil/shared";
import {
  ArchiveRestore,
  KeyRound,
  Lock,
  Pin,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  fetchAuditLogs,
  fetchPolicy,
  fetchSnapshots,
  fetchVaultSecretKeys,
  isAbortError,
  pinSnapshot,
  rollbackSnapshot,
  toggleLocalOnly,
} from "../lib/api.js";

export interface SafetyViewProps {
  readonly workspaces?: readonly WorkspaceDto[];
  readonly safetyVersion?: number;
  readonly onLocalOnlyChanged?: (localOnly: boolean) => void;
}

function decisionBadgeClass(decision: AuditDecision): string {
  switch (decision) {
    case "ALLOW":
      return "border-safe/35 bg-safe/10 text-safe";
    case "APPROVE":
      return "border-info/35 bg-info/10 text-info";
    case "DENY":
      return "border-warn/40 bg-warn/10 text-warn";
    case "PANIC":
      return "border-danger/45 bg-danger/15 text-danger";
    case "INFO":
      return "border-border-subtle bg-surface-canvas text-text-secondary";
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function SafetyView({
  workspaces = [],
  safetyVersion = 0,
  onLocalOnlyChanged,
}: SafetyViewProps) {
  const [policy, setPolicy] = useState<PolicyInfoDto | null>(null);
  const [togglingLocalOnly, setTogglingLocalOnly] = useState(false);

  const [snapshots, setSnapshots] = useState<SnapshotDto[]>([]);
  const [snapshotsHasMore, setSnapshotsHasMore] = useState(false);
  const [snapshotsCursor, setSnapshotsCursor] = useState<string | null>(null);
  const [storageUsedBytes, setStorageUsedBytes] = useState(0);
  const [storageCapBytes, setStorageCapBytes] = useState(2 * 1024 * 1024 * 1024);
  const [loadingSnapshots, setLoadingSnapshots] = useState(false);
  const [loadingMoreSnapshots, setLoadingMoreSnapshots] = useState(false);
  const [pinBusyId, setPinBusyId] = useState<string | null>(null);
  const [confirmRollbackSnap, setConfirmRollbackSnap] = useState<SnapshotDto | null>(null);
  const [preRestoreSnapshot, setPreRestoreSnapshot] = useState(true);
  const [rollingBackId, setRollingBackId] = useState<string | null>(null);
  const [rollbackReceipt, setRollbackReceipt] = useState<string | null>(null);

  const [auditLogs, setAuditLogs] = useState<AuditLogDto[]>([]);
  const [auditHasMore, setAuditHasMore] = useState(false);
  const [auditCursor, setAuditCursor] = useState<string | null>(null);
  const [auditQuery, setAuditQuery] = useState("");
  const [auditTier, setAuditTier] = useState<"" | "1" | "2" | "3">("");
  const [loadingAudit, setLoadingAudit] = useState(false);
  const [loadingMoreAudit, setLoadingMoreAudit] = useState(false);

  const [secretsData, setSecretsData] = useState<SecretsListData | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [pendingSnapshotsRefresh, setPendingSnapshotsRefresh] = useState(false);
  const [pendingAuditRefresh, setPendingAuditRefresh] = useState(false);

  const policyAbortRef = useRef<AbortController | null>(null);
  const policySeqRef = useRef(0);
  const snapshotsAbortRef = useRef<AbortController | null>(null);
  const snapshotsSeqRef = useRef(0);
  const snapshotsHasExtraPagesRef = useRef(false);
  const auditAbortRef = useRef<AbortController | null>(null);
  const auditSeqRef = useRef(0);
  const auditHasExtraPagesRef = useRef(false);

  useEffect(() => {
    return () => {
      policyAbortRef.current?.abort();
      snapshotsAbortRef.current?.abort();
      auditAbortRef.current?.abort();
    };
  }, []);

  const workspaceNameById = new Map(workspaces.map((w) => [w.id, w.name]));

  const loadPolicyAndSecrets = useCallback(async () => {
    policyAbortRef.current?.abort();
    const controller = new AbortController();
    policyAbortRef.current = controller;
    const seq = ++policySeqRef.current;

    try {
      const [pol, sec] = await Promise.all([
        fetchPolicy(controller.signal),
        fetchVaultSecretKeys(controller.signal),
      ]);
      if (seq !== policySeqRef.current) return;
      setPolicy(pol);
      setSecretsData(sec);
    } catch (err) {
      if (isAbortError(err) || seq !== policySeqRef.current) return;
      setErrorMsg(err instanceof Error ? err.message : "Failed to load safety policy");
    }
  }, []);

  const loadSnapshots = useCallback(async (opts: { cursor?: string; append?: boolean } = {}) => {
    const append = opts.append === true;
    snapshotsAbortRef.current?.abort();
    const controller = new AbortController();
    snapshotsAbortRef.current = controller;
    const seq = ++snapshotsSeqRef.current;

    if (append) {
      setLoadingMoreSnapshots(true);
    } else {
      snapshotsHasExtraPagesRef.current = false;
      setPendingSnapshotsRefresh(false);
      setLoadingSnapshots(true);
    }
    try {
      const res = await fetchSnapshots(
        {
          limit: 20,
          ...(opts.cursor ? { cursor: opts.cursor } : {}),
        },
        controller.signal,
      );
      if (seq !== snapshotsSeqRef.current) return;
      if (append) {
        snapshotsHasExtraPagesRef.current = true;
      }
      setSnapshots((prev) => (append ? [...prev, ...res.snapshots] : res.snapshots));
      setSnapshotsHasMore(res.hasMore);
      setSnapshotsCursor(res.nextCursor);
      setStorageUsedBytes(res.storage_used_bytes);
      setStorageCapBytes(res.storage_cap_bytes);
    } catch (err) {
      if (isAbortError(err) || seq !== snapshotsSeqRef.current) return;
      setErrorMsg(err instanceof Error ? err.message : "Failed to load snapshots");
    } finally {
      if (seq === snapshotsSeqRef.current) {
        setLoadingSnapshots(false);
        setLoadingMoreSnapshots(false);
      }
    }
  }, []);

  const loadAudit = useCallback(
    async (opts: { cursor?: string; append?: boolean } = {}) => {
      const append = opts.append === true;
      auditAbortRef.current?.abort();
      const controller = new AbortController();
      auditAbortRef.current = controller;
      const seq = ++auditSeqRef.current;

      if (append) {
        setLoadingMoreAudit(true);
      } else {
        auditHasExtraPagesRef.current = false;
        setPendingAuditRefresh(false);
        setLoadingAudit(true);
      }
      try {
        const res = await fetchAuditLogs(
          {
            limit: 25,
            ...(auditTier ? { risk_tier: Number(auditTier) as 1 | 2 | 3 } : {}),
            ...(auditQuery.trim() ? { q: auditQuery.trim() } : {}),
            ...(opts.cursor ? { cursor: opts.cursor } : {}),
          },
          controller.signal,
        );
        if (seq !== auditSeqRef.current) return;
        if (append) {
          auditHasExtraPagesRef.current = true;
        }
        setAuditLogs((prev) => (append ? [...prev, ...res.logs] : res.logs));
        setAuditHasMore(res.hasMore);
        setAuditCursor(res.nextCursor);
      } catch (err) {
        if (isAbortError(err) || seq !== auditSeqRef.current) return;
        setErrorMsg(err instanceof Error ? err.message : "Failed to load audit logs");
      } finally {
        if (seq === auditSeqRef.current) {
          setLoadingAudit(false);
          setLoadingMoreAudit(false);
        }
      }
    },
    [auditQuery, auditTier],
  );

  useEffect(() => {
    void loadPolicyAndSecrets();
    void loadSnapshots();
  }, [loadPolicyAndSecrets, loadSnapshots]);

  useEffect(() => {
    void loadAudit();
  }, [loadAudit]);

  useEffect(() => {
    if (safetyVersion === 0) return;
    const timer = setTimeout(() => {
      void loadPolicyAndSecrets();
      if (snapshotsHasExtraPagesRef.current) {
        setPendingSnapshotsRefresh(true);
      } else {
        void loadSnapshots();
      }
      if (auditHasExtraPagesRef.current) {
        setPendingAuditRefresh(true);
      } else {
        void loadAudit();
      }
    }, 200);
    return () => clearTimeout(timer);
  }, [safetyVersion, loadPolicyAndSecrets, loadSnapshots, loadAudit]);

  const handleToggleLocalOnly = async () => {
    if (!policy || policy.local_only_locked) return;
    setTogglingLocalOnly(true);
    setErrorMsg(null);
    try {
      const res = await toggleLocalOnly(!policy.local_only);
      setPolicy((prev) =>
        prev
          ? {
              ...prev,
              local_only: res.local_only,
              local_only_locked: res.local_only_locked,
            }
          : prev,
      );
      onLocalOnlyChanged?.(res.local_only);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to update Local-Only mode");
    } finally {
      setTogglingLocalOnly(false);
    }
  };

  const handlePinToggle = async (snap: SnapshotDto) => {
    setPinBusyId(snap.snapshot_id);
    setErrorMsg(null);
    try {
      const updated = await pinSnapshot(snap.snapshot_id, !snap.pinned);
      setSnapshots((prev) =>
        prev.map((s) => (s.snapshot_id === updated.snapshot_id ? updated : s)),
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to update snapshot pin");
    } finally {
      setPinBusyId(null);
    }
  };

  const handleConfirmRollback = async () => {
    if (!confirmRollbackSnap) return;
    setRollingBackId(confirmRollbackSnap.snapshot_id);
    setErrorMsg(null);
    setRollbackReceipt(null);
    try {
      const res = await rollbackSnapshot(confirmRollbackSnap.snapshot_id, {
        create_pre_restore_snapshot: preRestoreSnapshot,
        force_on_drift: true,
      });
      setRollbackReceipt(
        `Restored ${res.snapshot_id}: ${res.restored_files} restored, ${res.unlinked_files} unlinked` +
          (res.pre_restore_snapshot_id
            ? ` (pre-restore safety: ${res.pre_restore_snapshot_id})`
            : ""),
      );
      setConfirmRollbackSnap(null);
      await loadSnapshots();
      await loadAudit();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Snapshot rollback failed");
    } finally {
      setRollingBackId(null);
    }
  };

  return (
    <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4">
      {errorMsg && (
        <div
          role="alert"
          className="rounded-[4px] border border-danger/40 bg-danger/10 px-3 py-2 font-mono text-[12px] text-danger"
        >
          {errorMsg}
        </div>
      )}

      {rollbackReceipt && (
        <div
          role="status"
          aria-live="polite"
          className="rounded-[4px] border border-safe/35 bg-safe/10 px-3 py-2 font-mono text-[12px] text-safe"
        >
          {rollbackReceipt}
        </div>
      )}

      {/* Panel 1: Policy & Perimeter + Vault Secret Keys (Metadata Only) */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <section
          aria-label="Policy and perimeter controls"
          className="rounded-[6px] border border-border-subtle bg-surface-base p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-subtle pb-2.5">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-safe" strokeWidth={1.5} aria-hidden="true" />
              <h2 className="text-[14px] font-medium text-text-primary">Policy & Perimeter</h2>
            </div>

            {policy && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  role="switch"
                  aria-checked={policy.local_only}
                  aria-label="Local-Only Mode"
                  disabled={policy.local_only_locked || togglingLocalOnly}
                  onClick={() => void handleToggleLocalOnly()}
                  className={`inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[4px] border px-3 font-mono text-[11px] font-medium disabled:cursor-not-allowed disabled:opacity-60 ${
                    policy.local_only
                      ? "border-info/45 bg-info/15 text-info"
                      : "border-border-strong bg-surface-canvas text-text-secondary hover:bg-surface-hover"
                  }`}
                >
                  {policy.local_only_locked && (
                    <Lock className="h-3 w-3 text-warn" strokeWidth={1.5} aria-hidden="true" />
                  )}
                  <span>Local-Only: {policy.local_only ? "ON" : "OFF"}</span>
                </button>
              </div>
            )}
          </div>

          {policy ? (
            <div className="mt-3 space-y-2.5 font-mono text-[11px]">
              {policy.local_only_locked && (
                <div className="rounded-[4px] border border-warn/40 bg-warn/10 px-2.5 py-1.5 text-warn">
                  BLACKVEIL_LOCAL_ONLY=1 environment lock is active — Local-Only Mode cannot be
                  disabled at runtime.
                </div>
              )}

              <div className="grid grid-cols-3 gap-2">
                <div className="rounded-[4px] border border-border-subtle bg-surface-canvas p-2">
                  <div className="text-[10px] text-text-muted">PRESET</div>
                  <div className="mt-0.5 font-semibold text-text-primary">
                    {policy.default_trust_preset}
                  </div>
                </div>
                <div className="rounded-[4px] border border-border-subtle bg-surface-canvas p-2">
                  <div className="text-[10px] text-text-muted">RULE INVARIANT</div>
                  <div className="mt-0.5 text-safe">Monotonic-Only</div>
                </div>
                <div className="rounded-[4px] border border-border-subtle bg-surface-canvas p-2 tabular-nums">
                  <div className="text-[10px] text-text-muted">TIER-3 TTL</div>
                  <div className="mt-0.5 text-text-primary">
                    {Math.round(policy.approval_ttl_ms / 1000)}s
                  </div>
                </div>
              </div>

              <div className="rounded-[4px] border border-border-subtle bg-surface-canvas p-2.5 text-text-secondary">
                <div className="text-[10px] uppercase tracking-[0.06em] text-text-muted">
                  Kernel Hard Blacklists (Immutable)
                </div>
                <div className="mt-1 tabular-nums text-text-primary">
                  paths={policy.kernel_immutable_summary.sensitive_paths_count} · windows=
                  {policy.kernel_immutable_summary.sensitive_windows_count} · domains=
                  {policy.kernel_immutable_summary.sensitive_domains_count}
                </div>
                <div className="mt-1.5 text-[10px] text-text-muted">
                  custom paths ({policy.custom_blacklists.paths.length}):{" "}
                  {policy.custom_blacklists.paths.join(", ") || "none"} · custom windows (
                  {policy.custom_blacklists.windows.length}):{" "}
                  {policy.custom_blacklists.windows.join(", ") || "none"} · custom domains (
                  {policy.custom_blacklists.domains.length}):{" "}
                  {policy.custom_blacklists.domains.join(", ") || "none"}
                </div>
              </div>
            </div>
          ) : (
            <p className="mt-3 font-mono text-[12px] text-text-muted">Loading policy...</p>
          )}
        </section>

        {/* Panel 4: Vault Secret Keys (Metadata Only) */}
        <section
          aria-label="Vault secret keys metadata"
          className="rounded-[6px] border border-border-subtle bg-surface-base p-4"
        >
          <div className="flex items-center justify-between border-b border-border-subtle pb-2.5">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-info" strokeWidth={1.5} aria-hidden="true" />
              <h2 className="text-[14px] font-medium text-text-primary">
                Vault Secret Keys (Metadata Only)
              </h2>
            </div>
            <span className="rounded-[4px] border border-border-subtle bg-surface-canvas px-2 py-0.5 font-mono text-[10px] text-text-muted">
              zero values exposed
            </span>
          </div>

          <p className="mt-2.5 rounded-[4px] border border-border-subtle bg-surface-canvas px-2.5 py-2 font-mono text-[11px] text-text-secondary">
            Secret values remain isolated inside Windows Credential Manager. Manage keys via{" "}
            <span className="text-safe">blackveil secret set &lt;key_name&gt;</span> and{" "}
            <span className="text-safe">blackveil secret delete &lt;key_name&gt;</span>.
          </p>

          {secretsData ? (
            <div className="mt-3 space-y-2 font-mono text-[11px]">
              <div className="text-text-muted">
                store_source={secretsData.source} · driver={secretsData.driver_status} ·
                stored_keys=
                {secretsData.keys.length}
              </div>

              {secretsData.keys.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {secretsData.keys.map((keyName) => (
                    <span
                      key={keyName}
                      className="rounded-[4px] border border-safe/30 bg-safe/10 px-2 py-0.5 text-safe"
                    >
                      {keyName}
                    </span>
                  ))}
                </div>
              ) : (
                <div className="text-text-muted">
                  No stored keys reported by Credential Manager.
                </div>
              )}

              {secretsData.referenced_keys.length > 0 && (
                <div className="pt-1">
                  <div className="mb-1 text-[10px] uppercase tracking-[0.06em] text-text-muted">
                    Agent Key References
                  </div>
                  <div className="space-y-1">
                    {secretsData.referenced_keys.map((ref) => (
                      <div
                        key={`${ref.agent_id}:${ref.key_name}`}
                        className="flex items-center justify-between rounded-[4px] border border-border-subtle bg-surface-canvas px-2 py-1"
                      >
                        <span className="text-text-primary">{ref.key_name}</span>
                        <span className="text-text-muted">
                          {ref.agent_id} · {ref.secret_status}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <p className="mt-3 font-mono text-[12px] text-text-muted">
              Loading secret key metadata...
            </p>
          )}
        </section>
      </div>

      {/* Panel 2: Tier-2 Shadow Snapshots & Atomic Rollback */}
      <section
        aria-label="Tier-2 shadow snapshots"
        className="rounded-[6px] border border-border-subtle bg-surface-base p-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-subtle pb-2.5">
          <div className="flex items-center gap-2">
            <ArchiveRestore className="h-4 w-4 text-warn" strokeWidth={1.5} aria-hidden="true" />
            <h2 className="text-[14px] font-medium text-text-primary">
              Tier-2 Shadow Snapshots & Rollback ({snapshots.length})
            </h2>
          </div>

          <div className="flex items-center gap-2 font-mono text-[11px] text-text-muted tabular-nums">
            <span>
              {formatBytes(storageUsedBytes)} / {formatBytes(storageCapBytes)}
            </span>
            {pendingSnapshotsRefresh && (
              <button
                type="button"
                onClick={() => void loadSnapshots()}
                className="inline-flex h-7 cursor-pointer items-center rounded-[4px] border border-info/40 bg-info/15 px-2 text-info hover:bg-info/25"
              >
                New updates available — Refresh
              </button>
            )}
            <button
              type="button"
              onClick={() => void loadSnapshots()}
              disabled={loadingSnapshots}
              className="inline-flex h-7 cursor-pointer items-center gap-1 rounded-[4px] border border-border-subtle bg-surface-canvas px-2 text-text-secondary hover:bg-surface-hover"
            >
              <RefreshCw className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {/* Explicit Rollback Confirmation Bar */}
        {confirmRollbackSnap && (
          <div
            role="alertdialog"
            aria-label="Confirm snapshot rollback"
            className="mt-3 rounded-[4px] border border-warn bg-warn/10 p-3 font-mono text-[11px]"
          >
            <div className="font-semibold text-warn">
              Confirm Atomic Rollback: {confirmRollbackSnap.snapshot_id}
            </div>
            <div className="mt-1 text-text-secondary">
              Target: {confirmRollbackSnap.manifest_path} ({confirmRollbackSnap.file_count} files)
            </div>
            <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-2 text-text-primary">
                <input
                  type="checkbox"
                  checked={preRestoreSnapshot}
                  onChange={(e) => setPreRestoreSnapshot(e.target.checked)}
                />
                <span>Capture pre-restore safety snapshot before overwriting</span>
              </label>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmRollbackSnap(null)}
                  className="inline-flex h-7 cursor-pointer items-center rounded-[4px] border border-border-subtle bg-surface-canvas px-2.5 text-text-secondary"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={rollingBackId === confirmRollbackSnap.snapshot_id}
                  onClick={() => void handleConfirmRollback()}
                  className="inline-flex h-7 cursor-pointer items-center rounded-[4px] border border-danger/40 bg-danger/20 px-3 font-semibold text-danger hover:bg-danger/30 disabled:opacity-50"
                >
                  {rollingBackId === confirmRollbackSnap.snapshot_id
                    ? "Rolling Back..."
                    : "Confirm Rollback"}
                </button>
              </div>
            </div>
          </div>
        )}

        <div className="mt-3 overflow-x-auto">
          <table className="w-full border-collapse text-left font-mono text-[11px]">
            <thead>
              <tr className="border-b border-border-subtle text-[10px] uppercase tracking-[0.06em] text-text-muted">
                <th className="px-2 py-1.5">Snapshot & Workspace</th>
                <th className="px-2 py-1.5">Redacted Target / Manifest</th>
                <th className="px-2 py-1.5">Timestamp</th>
                <th className="px-2 py-1.5">State</th>
                <th className="px-2 py-1.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {loadingSnapshots && snapshots.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-2 py-3 text-text-muted">
                    Loading snapshots...
                  </td>
                </tr>
              ) : snapshots.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-2 py-3 text-text-muted">
                    No Tier-2 snapshots recorded yet.
                  </td>
                </tr>
              ) : (
                snapshots.map((snap) => (
                  <tr key={snap.snapshot_id} className="hover:bg-surface-hover">
                    <td className="px-2 py-2 align-top">
                      <div className="font-semibold text-text-primary">{snap.snapshot_id}</div>
                      <div className="text-text-muted">
                        ws={workspaceNameById.get(snap.workspace_id) ?? snap.workspace_id} ·{" "}
                        {snap.agent_id}
                      </div>
                    </td>
                    <td className="max-w-[340px] truncate px-2 py-2 align-top text-text-secondary">
                      {snap.manifest_path} ({snap.file_count} files · {formatBytes(snap.size_bytes)}
                      )
                    </td>
                    <td className="px-2 py-2 align-top text-text-muted tabular-nums">
                      <div>{snap.created_at}</div>
                      {snap.restored_at && (
                        <div className="text-safe">restored:{snap.restored_at}</div>
                      )}
                    </td>
                    <td className="px-2 py-2 align-top">
                      {snap.pinned ? (
                        <span className="inline-flex items-center gap-1 rounded-[4px] border border-warn/35 bg-warn/10 px-1.5 py-0.5 text-[10px] text-warn">
                          <Pin className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                          <span>PINNED</span>
                        </span>
                      ) : (
                        <span className="text-text-muted">unpinned</span>
                      )}
                    </td>
                    <td className="px-2 py-2 text-right align-top">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={pinBusyId === snap.snapshot_id}
                          onClick={() => void handlePinToggle(snap)}
                          className="inline-flex h-7 cursor-pointer items-center rounded-[4px] border border-border-strong bg-surface-canvas px-2 text-text-primary hover:bg-surface-elevated disabled:opacity-50"
                        >
                          {snap.pinned ? "Unpin" : "Pin"}
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmRollbackSnap(snap)}
                          className="inline-flex h-7 cursor-pointer items-center rounded-[4px] border border-warn/40 bg-warn/15 px-2 text-warn hover:bg-warn/25"
                        >
                          Rollback
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {snapshotsHasMore && snapshotsCursor && (
          <div className="mt-3">
            <button
              type="button"
              disabled={loadingMoreSnapshots}
              onClick={() => void loadSnapshots({ cursor: snapshotsCursor, append: true })}
              className="inline-flex h-8 w-full cursor-pointer items-center justify-center rounded-[4px] border border-border-strong bg-surface-elevated font-mono text-[11px] text-text-primary hover:bg-surface-hover disabled:opacity-50"
            >
              {loadingMoreSnapshots ? "Loading..." : "Load More Snapshots"}
            </button>
          </div>
        )}
      </section>

      {/* Panel 3: Redacted Audit Log Stream (action_logs) */}
      <section
        aria-label="Redacted audit log stream"
        className="rounded-[6px] border border-border-subtle bg-surface-base p-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-subtle pb-2.5">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-info" strokeWidth={1.5} aria-hidden="true" />
            <h2 className="text-[14px] font-medium text-text-primary">
              Redacted Audit Log Stream ({auditLogs.length})
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {pendingAuditRefresh && (
              <button
                type="button"
                onClick={() => void loadAudit()}
                className="inline-flex h-7 cursor-pointer items-center rounded-[4px] border border-info/40 bg-info/15 px-2 font-mono text-[11px] text-info hover:bg-info/25"
              >
                New updates available — Refresh
              </button>
            )}
            <input
              type="search"
              value={auditQuery}
              onChange={(e) => setAuditQuery(e.target.value)}
              placeholder="Filter event, actor, summary..."
              aria-label="Filter audit logs"
              className="h-7 rounded-[4px] border border-border-strong bg-surface-canvas px-2 font-mono text-[11px] text-text-primary placeholder:text-text-muted"
            />
            <select
              aria-label="Filter audit logs by risk tier"
              value={auditTier}
              onChange={(e) => setAuditTier(e.target.value as "" | "1" | "2" | "3")}
              className="h-7 rounded-[4px] border border-border-strong bg-surface-canvas px-2 font-mono text-[11px] text-text-primary"
            >
              <option value="">All tiers</option>
              <option value="1">Tier 1</option>
              <option value="2">Tier 2</option>
              <option value="3">Tier 3</option>
            </select>
          </div>
        </div>

        <div className="mt-3 overflow-x-auto">
          <table className="w-full border-collapse text-left font-mono text-[11px]">
            <thead>
              <tr className="border-b border-border-subtle text-[10px] uppercase tracking-[0.06em] text-text-muted">
                <th className="px-2 py-1.5">Timestamp</th>
                <th className="px-2 py-1.5">Tool / Event</th>
                <th className="px-2 py-1.5">Tier</th>
                <th className="px-2 py-1.5">Decision</th>
                <th className="px-2 py-1.5">Trace / Span</th>
                <th className="px-2 py-1.5">Redacted Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {loadingAudit && auditLogs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-2 py-3 text-text-muted">
                    Loading audit logs...
                  </td>
                </tr>
              ) : auditLogs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-2 py-3 text-text-muted">
                    No audit records found.
                  </td>
                </tr>
              ) : (
                auditLogs.map((row) => (
                  <tr key={row.log_id} className="hover:bg-surface-hover">
                    <td className="whitespace-nowrap px-2 py-1.5 align-top text-text-muted tabular-nums">
                      {row.created_at}
                    </td>
                    <td className="px-2 py-1.5 align-top">
                      <div className="text-text-primary">{row.tool_name ?? row.event_type}</div>
                      <div className="text-[10px] text-text-muted">{row.actor}</div>
                    </td>
                    <td className="whitespace-nowrap px-2 py-1.5 align-top text-text-secondary">
                      {row.risk_tier !== null ? `TIER ${row.risk_tier}` : "—"}
                    </td>
                    <td className="whitespace-nowrap px-2 py-1.5 align-top">
                      <span
                        className={`inline-block rounded-[4px] border px-1.5 py-0.5 text-[10px] font-medium ${decisionBadgeClass(
                          row.decision,
                        )}`}
                      >
                        {row.decision}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-2 py-1.5 align-top text-text-muted">
                      <div>{row.trace_id ?? "—"}</div>
                      {row.span_id && <div className="text-[10px]">{row.span_id}</div>}
                    </td>
                    <td className="max-w-[420px] break-all px-2 py-1.5 align-top text-text-secondary">
                      {row.summary}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {auditHasMore && auditCursor && (
          <div className="mt-3">
            <button
              type="button"
              disabled={loadingMoreAudit}
              onClick={() => void loadAudit({ cursor: auditCursor, append: true })}
              className="inline-flex h-8 w-full cursor-pointer items-center justify-center rounded-[4px] border border-border-strong bg-surface-elevated font-mono text-[11px] text-text-primary hover:bg-surface-hover disabled:opacity-50"
            >
              {loadingMoreAudit ? "Loading..." : "Load More Audit Logs"}
            </button>
          </div>
        )}
      </section>
    </div>
  );
}

export default SafetyView;
