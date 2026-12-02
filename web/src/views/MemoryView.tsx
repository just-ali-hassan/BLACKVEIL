import type {
  MemoryDto,
  MemoryScopeDto,
  MemoryStatusDto,
  MemoryTypeDto,
  WorkspaceDto,
  WorkspaceSyncPreviewDto,
} from "@blackveil/shared";
import { Database, Pin, Plus, RefreshCw, Search, Trash2, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  createMemory,
  deleteMemory,
  fetchMemories,
  fetchMemoryStatus,
  fetchWorkspaceSyncPreview,
  isAbortError,
  searchMemories,
  triggerWorkspaceSync,
  updateMemory,
} from "../lib/api.js";

export interface MemoryViewProps {
  readonly workspaces?: readonly WorkspaceDto[];
  readonly memoryVersion?: number;
}

const MEMORY_TYPES: readonly MemoryTypeDto[] = ["ADR", "task", "summary", "preference"];

function parseTagsInput(raw: string): string[] {
  return raw
    .split(",")
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
}

export function MemoryView({ workspaces = [], memoryVersion = 0 }: MemoryViewProps) {
  const [searchInput, setSearchInput] = useState("");
  const [activeQuery, setActiveQuery] = useState("");
  const [scopeFilter, setScopeFilter] = useState<"" | MemoryScopeDto>("");
  const [typeFilter, setTypeFilter] = useState<"" | MemoryTypeDto>("");
  const [workspaceFilter, setWorkspaceFilter] = useState<string>("");

  const [items, setItems] = useState<MemoryDto[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [memoryStatus, setMemoryStatus] = useState<MemoryStatusDto | null>(null);
  const [lastSearchMeta, setLastSearchMeta] = useState<{
    search_mode: "hybrid" | "fts_only";
    fallback_reason: string | null;
    latency_ms: number;
    pending_vectors: number;
  } | null>(null);

  const [selectedMemory, setSelectedMemory] = useState<MemoryDto | null>(null);
  const [drawerMode, setDrawerMode] = useState<"closed" | "view" | "create" | "edit">("closed");
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  // Create / Edit form state
  const [formScope, setFormScope] = useState<MemoryScopeDto>("workspace");
  const [formWorkspaceId, setFormWorkspaceId] = useState<string>(workspaces[0]?.id ?? "");
  const [formType, setFormType] = useState<MemoryTypeDto>("summary");
  const [formTitle, setFormTitle] = useState("");
  const [formContent, setFormContent] = useState("");
  const [formTags, setFormTags] = useState("");
  const [formPinned, setFormPinned] = useState(false);
  const [formTtlSeconds, setFormTtlSeconds] = useState("");

  // Workspace Context Sync Preview
  const [syncWorkspaceId, setSyncWorkspaceId] = useState<string>(workspaces[0]?.id ?? "");
  const [syncPreview, setSyncPreview] = useState<WorkspaceSyncPreviewDto | null>(null);
  const [syncNotice, setSyncNotice] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [pendingMemoriesRefresh, setPendingMemoriesRefresh] = useState(false);

  const listAbortRef = useRef<AbortController | null>(null);
  const listSeqRef = useRef(0);
  const statusAbortRef = useRef<AbortController | null>(null);
  const statusSeqRef = useRef(0);
  const syncAbortRef = useRef<AbortController | null>(null);
  const syncSeqRef = useRef(0);
  const hasExtraPagesRef = useRef(false);

  useEffect(() => {
    return () => {
      listAbortRef.current?.abort();
      statusAbortRef.current?.abort();
      syncAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!formWorkspaceId && workspaces[0]?.id) {
      setFormWorkspaceId(workspaces[0].id);
    }
    if (!syncWorkspaceId && workspaces[0]?.id) {
      setSyncWorkspaceId(workspaces[0].id);
    }
  }, [workspaces, formWorkspaceId, syncWorkspaceId]);

  const loadStatus = useCallback(async () => {
    statusAbortRef.current?.abort();
    const controller = new AbortController();
    statusAbortRef.current = controller;
    const seq = ++statusSeqRef.current;

    try {
      const status = await fetchMemoryStatus(controller.signal);
      if (seq !== statusSeqRef.current) return;
      setMemoryStatus(status);
    } catch (err) {
      if (isAbortError(err)) return;
      // ignore non-fatal status errors
    }
  }, []);

  const loadMemoriesPage = useCallback(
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
        setPendingMemoriesRefresh(false);
        setLoading(true);
      }
      setErrorMsg(null);

      try {
        const trimmedQ = activeQuery.trim();
        if (trimmedQ.length > 0) {
          const res = await searchMemories(
            {
              q: trimmedQ,
              limit: 25,
              ...(scopeFilter ? { scope: scopeFilter } : {}),
              ...(typeFilter ? { type: typeFilter } : {}),
              ...(workspaceFilter ? { workspace_id: workspaceFilter } : {}),
              ...(opts.cursor ? { cursor: opts.cursor } : {}),
            },
            controller.signal,
          );
          if (seq !== listSeqRef.current) return;
          if (append) {
            hasExtraPagesRef.current = true;
          }
          setItems((prev) => (append ? [...prev, ...res.items] : res.items));
          setHasMore(res.hasMore);
          setNextCursor(res.nextCursor);
          setLastSearchMeta({
            search_mode: res.search_mode,
            fallback_reason: res.fallback_reason,
            latency_ms: res.latency_ms,
            pending_vectors: res.pending_vectors,
          });
        } else {
          const res = await fetchMemories(
            {
              limit: 25,
              ...(scopeFilter ? { scope: scopeFilter } : {}),
              ...(typeFilter ? { type: typeFilter } : {}),
              ...(workspaceFilter ? { workspace_id: workspaceFilter } : {}),
              ...(opts.cursor ? { cursor: opts.cursor } : {}),
            },
            controller.signal,
          );
          if (seq !== listSeqRef.current) return;
          if (append) {
            hasExtraPagesRef.current = true;
          }
          setItems((prev) => (append ? [...prev, ...res.items] : res.items));
          setHasMore(res.hasMore);
          setNextCursor(res.nextCursor);
          setLastSearchMeta(null);
        }
      } catch (err) {
        if (isAbortError(err) || seq !== listSeqRef.current) return;
        setErrorMsg(err instanceof Error ? err.message : "Failed to load memories");
      } finally {
        if (seq === listSeqRef.current) {
          setLoading(false);
          setLoadingMore(false);
        }
      }
    },
    [activeQuery, scopeFilter, typeFilter, workspaceFilter],
  );

  const loadSyncPreview = useCallback(async (wsId: string) => {
    syncAbortRef.current?.abort();
    if (!wsId) {
      setSyncPreview(null);
      return;
    }
    const controller = new AbortController();
    syncAbortRef.current = controller;
    const seq = ++syncSeqRef.current;

    try {
      const preview = await fetchWorkspaceSyncPreview(wsId, controller.signal);
      if (seq !== syncSeqRef.current) return;
      setSyncPreview(preview);
    } catch (err) {
      if (isAbortError(err) || seq !== syncSeqRef.current) return;
      setSyncPreview(null);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
    void loadMemoriesPage();
  }, [loadStatus, loadMemoriesPage]);

  useEffect(() => {
    if (syncWorkspaceId) {
      void loadSyncPreview(syncWorkspaceId);
    }
  }, [syncWorkspaceId, loadSyncPreview]);

  useEffect(() => {
    if (memoryVersion === 0) return;
    const timer = setTimeout(() => {
      void loadStatus();
      if (hasExtraPagesRef.current) {
        setPendingMemoriesRefresh(true);
      } else {
        void loadMemoriesPage();
      }
      if (syncWorkspaceId) {
        void loadSyncPreview(syncWorkspaceId);
      }
    }, 200);
    return () => clearTimeout(timer);
  }, [memoryVersion, loadStatus, loadMemoriesPage, syncWorkspaceId, loadSyncPreview]);

  const handleSearchSubmit = (evt: React.FormEvent) => {
    evt.preventDefault();
    setActiveQuery(searchInput.trim());
  };

  const openCreateDrawer = () => {
    setSelectedMemory(null);
    setConfirmDelete(false);
    setFormScope(workspaces.length > 0 ? "workspace" : "global");
    setFormWorkspaceId(workspaceFilter || workspaces[0]?.id || "");
    setFormType("summary");
    setFormTitle("");
    setFormContent("");
    setFormTags("");
    setFormPinned(false);
    setFormTtlSeconds("");
    setDrawerMode("create");
  };

  const openViewDrawer = (mem: MemoryDto) => {
    setSelectedMemory(mem);
    setConfirmDelete(false);
    setDrawerMode("view");
  };

  const openEditDrawer = (mem: MemoryDto) => {
    setSelectedMemory(mem);
    setConfirmDelete(false);
    setFormType(mem.type);
    setFormTitle(mem.title);
    setFormContent(mem.content);
    setFormTags(mem.tags.join(", "));
    setFormPinned(mem.pinned);
    setFormTtlSeconds("");
    setDrawerMode("edit");
  };

  const handleSaveMemory = async (evt: React.FormEvent) => {
    evt.preventDefault();
    setSaving(true);
    setErrorMsg(null);
    try {
      const tags = parseTagsInput(formTags);
      const parsedTtlSec = Number.parseInt(formTtlSeconds.trim(), 10);
      const ttlMs =
        Number.isFinite(parsedTtlSec) && parsedTtlSec > 0 ? parsedTtlSec * 1000 : undefined;

      if (drawerMode === "create") {
        const res = await createMemory({
          scope: formScope,
          ...(formScope === "workspace" && formWorkspaceId
            ? { workspace_id: formWorkspaceId }
            : {}),
          type: formType,
          title: formTitle.trim(),
          content: formContent,
          tags,
          source_agent: "user:web",
          pinned: formPinned,
          ...(ttlMs !== undefined ? { ttl_ms: ttlMs } : {}),
        });
        setSelectedMemory(res.memory);
        setDrawerMode("view");
      } else if (drawerMode === "edit" && selectedMemory) {
        const res = await updateMemory(selectedMemory.id, {
          type: formType,
          title: formTitle.trim(),
          content: formContent,
          tags,
          pinned: formPinned,
          ...(ttlMs !== undefined ? { ttl_ms: ttlMs } : {}),
        });
        setSelectedMemory(res.memory);
        setDrawerMode("view");
      }

      await loadMemoriesPage();
      await loadStatus();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to save memory");
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteMemory = async (memoryId: string) => {
    setDeleting(true);
    setErrorMsg(null);
    try {
      await deleteMemory(memoryId);
      setDrawerMode("closed");
      setSelectedMemory(null);
      setConfirmDelete(false);
      await loadMemoriesPage();
      await loadStatus();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to delete memory");
    } finally {
      setDeleting(false);
    }
  };

  const handleTriggerSync = async () => {
    if (!syncWorkspaceId) return;
    setSyncing(true);
    setSyncNotice(null);
    setErrorMsg(null);
    try {
      const res = await triggerWorkspaceSync(syncWorkspaceId);
      setSyncNotice(
        `Sync ${res.status} · ${res.byte_count} bytes · sha:${res.sha256.slice(0, 12)}`,
      );
      await loadSyncPreview(syncWorkspaceId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Context sync failed");
    } finally {
      setSyncing(false);
    }
  };

  const effectiveSearchMode =
    lastSearchMeta?.search_mode ?? memoryStatus?.search_mode ?? "fts_only";
  const effectiveFallbackReason =
    lastSearchMeta?.fallback_reason ?? memoryStatus?.fallback_reason ?? null;

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Control & Hybrid Search Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-subtle bg-surface-base p-3">
        <form
          onSubmit={handleSearchSubmit}
          className="flex min-w-[260px] flex-1 items-center gap-2"
        >
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-text-muted"
              strokeWidth={1.5}
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search brain.db (FTS5 + sqlite-vec RRF)..."
              aria-label="Search memories"
              className="h-8 w-full rounded-[4px] border border-border-strong bg-surface-canvas pr-2.5 pl-8 font-mono text-[12px] text-text-primary placeholder:text-text-muted"
            />
          </div>
          <button
            type="submit"
            className="inline-flex h-8 cursor-pointer items-center rounded-[4px] border border-info/40 bg-info/15 px-3 font-mono text-[11px] font-medium text-text-primary hover:bg-info/25"
          >
            Search
          </button>
          {activeQuery && (
            <button
              type="button"
              onClick={() => {
                setSearchInput("");
                setActiveQuery("");
              }}
              className="inline-flex h-8 cursor-pointer items-center rounded-[4px] border border-border-subtle bg-surface-canvas px-2 font-mono text-[11px] text-text-secondary hover:bg-surface-hover"
            >
              Clear
            </button>
          )}
        </form>

        <div className="flex flex-wrap items-center gap-2">
          <span
            data-testid="memory-search-mode-badge"
            title={effectiveFallbackReason ?? "Hybrid RRF search mode"}
            className={`rounded-[4px] border px-2 py-0.5 font-mono text-[11px] tabular-nums ${
              effectiveSearchMode === "hybrid"
                ? "border-safe/35 bg-safe/10 text-safe"
                : "border-warn/35 bg-warn/10 text-warn"
            }`}
          >
            mode:{effectiveSearchMode}
            {lastSearchMeta ? ` · ${lastSearchMeta.latency_ms}ms` : ""}
          </span>

          {memoryStatus && (
            <span className="rounded-[4px] border border-border-subtle bg-surface-canvas px-2 py-0.5 font-mono text-[11px] text-text-muted tabular-nums">
              vectors:{memoryStatus.indexed_vectors}/{memoryStatus.total_memories} (pending:
              {memoryStatus.pending_vectors})
            </span>
          )}

          <select
            aria-label="Filter memories by scope"
            value={scopeFilter}
            onChange={(e) => setScopeFilter(e.target.value as "" | MemoryScopeDto)}
            className="h-8 rounded-[4px] border border-border-strong bg-surface-canvas px-2 font-mono text-[11px] text-text-primary"
          >
            <option value="">All scopes</option>
            <option value="workspace">workspace</option>
            <option value="global">global</option>
          </select>

          <select
            aria-label="Filter memories by category"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value as "" | MemoryTypeDto)}
            className="h-8 rounded-[4px] border border-border-strong bg-surface-canvas px-2 font-mono text-[11px] text-text-primary"
          >
            <option value="">All categories</option>
            {MEMORY_TYPES.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter memories by workspace"
            value={workspaceFilter}
            onChange={(e) => {
              setWorkspaceFilter(e.target.value);
              if (e.target.value) setSyncWorkspaceId(e.target.value);
            }}
            className="h-8 rounded-[4px] border border-border-strong bg-surface-canvas px-2 font-mono text-[11px] text-text-primary"
          >
            <option value="">All workspaces</option>
            {workspaces.map((ws) => (
              <option key={ws.id} value={ws.id}>
                {ws.name}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={openCreateDrawer}
            className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[4px] border border-safe/35 bg-safe/15 px-3 font-mono text-[11px] font-medium text-safe hover:bg-safe/25"
          >
            <Plus className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
            <span>New Memory</span>
          </button>
        </div>
      </div>

      {effectiveSearchMode === "fts_only" && effectiveFallbackReason && (
        <div className="border-b border-border-subtle bg-surface-canvas px-3 py-1 font-mono text-[11px] text-warn">
          Hybrid vector fallback active (fts_only): {effectiveFallbackReason}
        </div>
      )}

      {errorMsg && (
        <div
          role="alert"
          className="border-b border-danger/40 bg-danger/10 px-3 py-1.5 font-mono text-[12px] text-danger"
        >
          {errorMsg}
        </div>
      )}

      {pendingMemoriesRefresh && (
        <div className="flex items-center justify-between gap-2 border-b border-info/40 bg-info/10 px-3 py-1.5 font-mono text-[11px] text-info">
          <span>New updates available</span>
          <button
            type="button"
            onClick={() => void loadMemoriesPage()}
            className="cursor-pointer rounded-[4px] border border-info/40 bg-surface-base px-2.5 py-0.5 text-text-primary hover:bg-surface-hover"
          >
            Refresh
          </button>
        </div>
      )}

      {/* Split Workspace: Memories List + Sync Preview / Detail Drawer */}
      <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
        {/* Memory Results List */}
        <section aria-label="Shared memory records" className="min-h-0 flex-1 overflow-y-auto p-3">
          {loading && items.length === 0 ? (
            <div className="p-3 font-mono text-[12px] text-text-muted">Loading memories...</div>
          ) : items.length === 0 ? (
            <div className="rounded-[6px] border border-border-subtle bg-surface-base p-4 font-mono text-[12px] text-text-muted">
              No durable memories found.
            </div>
          ) : (
            <div className="space-y-1.5">
              {items.map((mem) => {
                const isSelected = selectedMemory?.id === mem.id && drawerMode !== "closed";
                return (
                  <button
                    key={mem.id}
                    type="button"
                    onClick={() => openViewDrawer(mem)}
                    className={`w-full cursor-pointer rounded-[6px] border p-3 text-left transition-colors duration-[var(--duration-fast)] ${
                      isSelected
                        ? "border-info bg-surface-elevated"
                        : "border-border-subtle bg-surface-base hover:bg-surface-hover"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        {mem.pinned && (
                          <Pin
                            className="h-3.5 w-3.5 shrink-0 text-warn"
                            strokeWidth={1.5}
                            aria-label="Pinned"
                          />
                        )}
                        <span className="rounded-[4px] border border-border-subtle bg-surface-canvas px-1.5 py-0.5 font-mono text-[10px] text-info">
                          {mem.type}
                        </span>
                        <span className="truncate font-mono text-[12px] font-semibold text-text-primary">
                          {mem.title}
                        </span>
                      </div>

                      <div className="flex items-center gap-2 font-mono text-[11px] text-text-muted tabular-nums">
                        <span>{mem.scope}</span>
                        <span>{mem.source_agent}</span>
                        <span>{mem.updated_at}</span>
                      </div>
                    </div>

                    <p className="mt-1.5 line-clamp-2 font-mono text-[11px] text-text-secondary break-all">
                      {mem.content}
                    </p>

                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5 font-mono text-[10px] text-text-muted">
                      {mem.tags.map((tag) => (
                        <span
                          key={tag}
                          className="rounded-[3px] border border-border-subtle bg-surface-canvas px-1.5 py-0.5"
                        >
                          #{tag}
                        </span>
                      ))}
                      {mem.ttl_expires_at && (
                        <span className="text-warn">ttl:{mem.ttl_expires_at}</span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          )}

          {hasMore && nextCursor && (
            <div className="mt-3">
              <button
                type="button"
                disabled={loadingMore}
                onClick={() => void loadMemoriesPage({ cursor: nextCursor, append: true })}
                className="inline-flex h-8 w-full cursor-pointer items-center justify-center rounded-[4px] border border-border-strong bg-surface-elevated font-mono text-[11px] text-text-primary hover:bg-surface-hover disabled:opacity-50"
              >
                {loadingMore ? "Loading..." : "Load More"}
              </button>
            </div>
          )}
        </section>

        {/* Right Pane: Create/Edit/Inspect Drawer OR Context Sync Preview */}
        <aside
          aria-label="Memory inspector and context sync"
          className="flex min-h-0 w-full shrink-0 flex-col border-t border-border-subtle bg-surface-base lg:w-[440px] lg:border-t-0 lg:border-l"
        >
          {drawerMode === "create" || drawerMode === "edit" ? (
            <form onSubmit={handleSaveMemory} className="flex min-h-0 flex-1 flex-col p-4">
              <div className="flex items-center justify-between border-b border-border-subtle pb-2.5">
                <h2 className="font-mono text-[12px] font-semibold uppercase tracking-[0.06em] text-text-primary">
                  {drawerMode === "create" ? "New Durable Memory" : `Edit ${selectedMemory?.id}`}
                </h2>
                <button
                  type="button"
                  aria-label="Close memory drawer"
                  onClick={() => setDrawerMode("closed")}
                  className="cursor-pointer rounded-[4px] p-1 text-text-muted hover:bg-surface-hover hover:text-text-primary"
                >
                  <X className="h-4 w-4" strokeWidth={1.5} />
                </button>
              </div>

              <div className="mt-3 min-h-0 flex-1 space-y-3 overflow-y-auto pr-1">
                {drawerMode === "create" && (
                  <div className="grid grid-cols-2 gap-2">
                    <label className="block font-mono text-[11px] text-text-muted">
                      Scope
                      <select
                        value={formScope}
                        onChange={(e) => setFormScope(e.target.value as MemoryScopeDto)}
                        className="mt-1 h-8 w-full rounded-[4px] border border-border-strong bg-surface-canvas px-2 text-text-primary"
                      >
                        <option value="workspace">workspace</option>
                        <option value="global">global</option>
                      </select>
                    </label>
                    {formScope === "workspace" && (
                      <label className="block font-mono text-[11px] text-text-muted">
                        Workspace
                        <select
                          value={formWorkspaceId}
                          onChange={(e) => setFormWorkspaceId(e.target.value)}
                          className="mt-1 h-8 w-full rounded-[4px] border border-border-strong bg-surface-canvas px-2 text-text-primary"
                        >
                          {workspaces.map((ws) => (
                            <option key={ws.id} value={ws.id}>
                              {ws.name}
                            </option>
                          ))}
                        </select>
                      </label>
                    )}
                  </div>
                )}

                <div className="grid grid-cols-2 gap-2">
                  <label className="block font-mono text-[11px] text-text-muted">
                    Category
                    <select
                      value={formType}
                      onChange={(e) => setFormType(e.target.value as MemoryTypeDto)}
                      className="mt-1 h-8 w-full rounded-[4px] border border-border-strong bg-surface-canvas px-2 text-text-primary"
                    >
                      {MEMORY_TYPES.map((t) => (
                        <option key={t} value={t}>
                          {t}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="block font-mono text-[11px] text-text-muted">
                    TTL (seconds, optional)
                    <input
                      type="number"
                      min={1}
                      value={formTtlSeconds}
                      onChange={(e) => setFormTtlSeconds(e.target.value)}
                      placeholder="none"
                      className="mt-1 h-8 w-full rounded-[4px] border border-border-strong bg-surface-canvas px-2 text-text-primary"
                    />
                  </label>
                </div>

                <label className="block font-mono text-[11px] text-text-muted">
                  Title
                  <input
                    type="text"
                    required
                    maxLength={256}
                    value={formTitle}
                    onChange={(e) => setFormTitle(e.target.value)}
                    placeholder="Concise memory title"
                    className="mt-1 h-8 w-full rounded-[4px] border border-border-strong bg-surface-canvas px-2 text-text-primary"
                  />
                </label>

                <label className="block font-mono text-[11px] text-text-muted">
                  Content
                  <textarea
                    required
                    rows={6}
                    value={formContent}
                    onChange={(e) => setFormContent(e.target.value)}
                    placeholder="Memory body (secrets are redacted automatically pre-write)"
                    className="mt-1 w-full rounded-[4px] border border-border-strong bg-surface-canvas p-2 font-mono text-[12px] text-text-primary"
                  />
                </label>

                <label className="block font-mono text-[11px] text-text-muted">
                  Tags (comma-separated)
                  <input
                    type="text"
                    value={formTags}
                    onChange={(e) => setFormTags(e.target.value)}
                    placeholder="auth, sqlite, phase5"
                    className="mt-1 h-8 w-full rounded-[4px] border border-border-strong bg-surface-canvas px-2 text-text-primary"
                  />
                </label>

                <label className="flex items-center gap-2 font-mono text-[11px] text-text-secondary">
                  <input
                    type="checkbox"
                    checked={formPinned}
                    onChange={(e) => setFormPinned(e.target.checked)}
                  />
                  <span>Pin in BLACKVEIL.md context sync</span>
                </label>
              </div>

              <div className="mt-3 flex items-center justify-end gap-2 border-t border-border-subtle pt-3">
                <button
                  type="button"
                  onClick={() => setDrawerMode(selectedMemory ? "view" : "closed")}
                  className="inline-flex h-8 cursor-pointer items-center rounded-[4px] border border-border-subtle bg-surface-canvas px-3 font-mono text-[11px] text-text-secondary hover:bg-surface-hover"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="inline-flex h-8 cursor-pointer items-center rounded-[4px] border border-safe/35 bg-safe/15 px-3 font-mono text-[11px] font-medium text-safe hover:bg-safe/25 disabled:opacity-50"
                >
                  {saving ? "Saving..." : "Save Memory"}
                </button>
              </div>
            </form>
          ) : drawerMode === "view" && selectedMemory ? (
            <div className="flex min-h-0 flex-1 flex-col p-4">
              <div className="flex items-center justify-between border-b border-border-subtle pb-2.5">
                <div className="min-w-0">
                  <span className="font-mono text-[10px] uppercase tracking-[0.06em] text-text-muted">
                    {selectedMemory.id}
                  </span>
                  <h2 className="truncate font-mono text-[13px] font-semibold text-text-primary">
                    {selectedMemory.title}
                  </h2>
                </div>
                <button
                  type="button"
                  aria-label="Close memory detail"
                  onClick={() => setDrawerMode("closed")}
                  className="cursor-pointer rounded-[4px] p-1 text-text-muted hover:bg-surface-hover hover:text-text-primary"
                >
                  <X className="h-4 w-4" strokeWidth={1.5} />
                </button>
              </div>

              <div className="mt-3 min-h-0 flex-1 space-y-3 overflow-y-auto font-mono text-[11px]">
                <div className="grid grid-cols-2 gap-2 rounded-[4px] border border-border-subtle bg-surface-canvas p-2.5 text-text-secondary">
                  <div>type: {selectedMemory.type}</div>
                  <div>scope: {selectedMemory.scope}</div>
                  <div>provenance: {selectedMemory.source_agent}</div>
                  <div>pinned: {selectedMemory.pinned ? "yes" : "no"}</div>
                  <div className="col-span-2">updated: {selectedMemory.updated_at}</div>
                  <div className="col-span-2">
                    ttl_expires_at: {selectedMemory.ttl_expires_at ?? "none"}
                  </div>
                </div>

                {selectedMemory.tags.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {selectedMemory.tags.map((tag) => (
                      <span
                        key={tag}
                        className="rounded-[3px] border border-border-subtle bg-surface-canvas px-1.5 py-0.5 text-text-secondary"
                      >
                        #{tag}
                      </span>
                    ))}
                  </div>
                )}

                <pre className="max-h-72 overflow-auto rounded-[4px] border border-border-subtle bg-surface-canvas p-3 text-[12px] text-text-primary whitespace-pre-wrap break-all">
                  {selectedMemory.content}
                </pre>
              </div>

              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-border-subtle pt-3">
                {!confirmDelete ? (
                  <button
                    type="button"
                    onClick={() => setConfirmDelete(true)}
                    className="inline-flex h-8 cursor-pointer items-center gap-1 rounded-[4px] border border-danger/40 bg-danger/15 px-2.5 font-mono text-[11px] text-danger hover:bg-danger/25"
                  >
                    <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                    <span>Delete Memory</span>
                  </button>
                ) : (
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      disabled={deleting}
                      onClick={() => void handleDeleteMemory(selectedMemory.id)}
                      className="inline-flex h-8 cursor-pointer items-center rounded-[4px] bg-kill px-2.5 font-mono text-[11px] font-semibold text-text-primary hover:opacity-90 disabled:opacity-50"
                    >
                      {deleting ? "Deleting..." : "Confirm Hard Delete"}
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmDelete(false)}
                      className="inline-flex h-8 cursor-pointer items-center rounded-[4px] border border-border-subtle bg-surface-canvas px-2 font-mono text-[11px] text-text-secondary"
                    >
                      Cancel
                    </button>
                  </div>
                )}

                <button
                  type="button"
                  onClick={() => openEditDrawer(selectedMemory)}
                  className="inline-flex h-8 cursor-pointer items-center rounded-[4px] border border-border-strong bg-surface-elevated px-3 font-mono text-[11px] text-text-primary hover:bg-surface-hover"
                >
                  Edit
                </button>
              </div>
            </div>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col p-4">
              <div className="flex items-center justify-between border-b border-border-subtle pb-2.5">
                <div className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-[0.06em] text-text-muted">
                  <Database className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                  <span>Context Sync Preview</span>
                </div>
                {syncWorkspaceId && (
                  <button
                    type="button"
                    disabled={syncing}
                    onClick={() => void handleTriggerSync()}
                    className="inline-flex h-7 cursor-pointer items-center gap-1 rounded-[4px] border border-info/40 bg-info/15 px-2.5 font-mono text-[11px] text-text-primary hover:bg-info/25 disabled:opacity-50"
                  >
                    <RefreshCw className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                    <span>{syncing ? "Syncing..." : "Sync Context Now"}</span>
                  </button>
                )}
              </div>

              {workspaces.length > 0 && (
                <div className="mt-2.5">
                  <select
                    aria-label="Workspace for context sync preview"
                    value={syncWorkspaceId}
                    onChange={(e) => setSyncWorkspaceId(e.target.value)}
                    className="h-8 w-full rounded-[4px] border border-border-strong bg-surface-canvas px-2 font-mono text-[11px] text-text-primary"
                  >
                    {workspaces.map((ws) => (
                      <option key={ws.id} value={ws.id}>
                        {ws.name} ({ws.ws_hash_10})
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {syncNotice && (
                <div
                  role="status"
                  aria-live="polite"
                  className="mt-2 rounded-[4px] border border-safe/35 bg-safe/10 px-2.5 py-1.5 font-mono text-[11px] text-safe"
                >
                  {syncNotice}
                </div>
              )}

              {syncPreview ? (
                <div className="mt-3 min-h-0 flex-1 space-y-2 overflow-y-auto font-mono text-[11px]">
                  <div className="flex items-center justify-between text-text-secondary tabular-nums">
                    <span>
                      BLACKVEIL.md: {syncPreview.byte_count} / {syncPreview.byte_budget} B
                    </span>
                    <span>AGENTS.md: {syncPreview.marker_status}</span>
                  </div>
                  <pre className="max-h-64 overflow-auto rounded-[4px] border border-border-subtle bg-surface-canvas p-2.5 text-text-primary whitespace-pre-wrap break-all">
                    {syncPreview.blackveil_md}
                  </pre>
                </div>
              ) : (
                <p className="mt-3 font-mono text-[11px] text-text-muted">
                  Select a workspace to preview BLACKVEIL.md and trigger atomic context sync.
                </p>
              )}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}

export default MemoryView;
