import { createHash } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { atomicWriteFile } from "../internal/atomic-fs.js";
import type { DatabaseAdapter } from "../memory/database.js";
import { WorkspaceNotFoundError } from "../memory/errors.js";
import type { MemoryRecord, MemoryType } from "../memory/repositories/memory-repository.js";
import type { WorkspaceRepository } from "../memory/repositories/workspace-repository.js";
import {
  type AgentsMarkerStatus,
  BLACKVEIL_MD_BYTE_BUDGET,
  patchAgentsMarkdown,
  renderAgentsManagedBlock,
  renderBlackveilMarkdown,
  type WorkspaceSyncSnapshot,
} from "./renderer.js";

const DEFAULT_DEBOUNCE_MS = 750;
const DEFAULT_MAX_WAIT_MS = 3000;

export interface ContextSyncerOptions {
  debounceMs?: number;
  maxWaitMs?: number;
  byteBudget?: number;
  now?: () => number;
  writeAtomicFn?: typeof atomicWriteFile;
}

export interface SyncResult {
  workspaceId: string;
  status: "synced" | "skipped_unchanged" | "skipped_marker_error";
  blackveilMdStatus: "written" | "unchanged";
  agentsMdStatus: "written" | "unchanged" | "skipped_marker_error" | "skipped_missing_file";
  sha256: string;
  byteCount: number;
}

export interface SyncPreview {
  workspaceId: string;
  blackveilMd: string;
  byteCount: number;
  byteBudget: number;
  sha256: string;
  lastSyncAt: number | null;
  agentsManagedBlock: string;
  markerStatus: AgentsMarkerStatus;
}

interface MemoryRowRaw {
  seq: number;
  id: string;
  scope: "global" | "workspace";
  workspace_id: string | null;
  type: MemoryType;
  title: string;
  content: string;
  content_hash: string;
  tags_json: string;
  tags_text: string;
  source_agent: string;
  pinned: number;
  ttl_expires_at: number | null;
  created_at: number;
  updated_at: number;
}

interface LockRowRaw {
  canonical_path: string;
  span_id: string;
  agent_id: string;
  mode: "read" | "write";
  expires_at: number;
}

interface WorkspaceScheduleState {
  timer: ReturnType<typeof setTimeout> | null;
  firstScheduledAt: number | null;
  inFlight: Promise<SyncResult> | null;
  pendingRerun: boolean;
  waiters: Array<{
    resolve: (res: SyncResult) => void;
    reject: (err: unknown) => void;
  }>;
}

function mapMemory(row: MemoryRowRaw): MemoryRecord {
  let tags: string[] = [];
  try {
    const parsed = JSON.parse(row.tags_json) as unknown;
    if (Array.isArray(parsed)) {
      tags = parsed.filter((x): x is string => typeof x === "string");
    }
  } catch {
    tags = [];
  }
  return {
    seq: row.seq,
    id: row.id,
    scope: row.scope,
    workspaceId: row.workspace_id,
    type: row.type,
    title: row.title,
    content: row.content,
    contentHash: row.content_hash,
    tags,
    tagsText: row.tags_text,
    sourceAgent: row.source_agent,
    pinned: row.pinned === 1,
    ttlExpiresAt: row.ttl_expires_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Debounced Windows-safe atomic context syncer (`docs/ARCHITECTURE.md` §8.3).
 *
 * - Per-workspace `750 ms` debounce with `3,000 ms` `maxWait`
 * - Per-workspace single-flight lock + immediate `syncNow(workspaceId)` bypass
 * - Deterministic SHA-256 content hash no-op check
 * - `8192`-byte UTF-8 `BLACKVEIL.md` cap + secret redaction
 * - Live `AGENTS.md` marker-only patch preserving `CRLF`/`LF` and skipping safely on malformed markers
 */
export class ContextSyncer {
  private readonly db: DatabaseAdapter;
  private readonly workspaceRepo: WorkspaceRepository;
  private readonly debounceMs: number;
  private readonly maxWaitMs: number;
  private readonly byteBudget: number;
  private readonly now: () => number;
  private readonly writeAtomicFn: typeof atomicWriteFile;
  private readonly states = new Map<string, WorkspaceScheduleState>();
  private disposed = false;

  constructor(
    db: DatabaseAdapter,
    workspaceRepo: WorkspaceRepository,
    options: ContextSyncerOptions = {},
  ) {
    this.db = db;
    this.workspaceRepo = workspaceRepo;
    this.debounceMs = options.debounceMs ?? DEFAULT_DEBOUNCE_MS;
    this.maxWaitMs = options.maxWaitMs ?? DEFAULT_MAX_WAIT_MS;
    this.byteBudget = options.byteBudget ?? BLACKVEIL_MD_BYTE_BUDGET;
    this.now = options.now ?? (() => Date.now());
    this.writeAtomicFn = options.writeAtomicFn ?? atomicWriteFile;
  }

  /**
   * Schedules a debounced context sync for `workspaceId` (750 ms debounce, 3,000 ms maxWait).
   */
  scheduleSync(workspaceId: string): void {
    if (this.disposed) return;

    const state = this.getOrCreateState(workspaceId);
    const ts = this.now();

    if (state.firstScheduledAt === null) {
      state.firstScheduledAt = ts;
    }
    if (state.timer !== null) {
      clearTimeout(state.timer);
      state.timer = null;
    }

    const elapsed = Math.max(0, ts - state.firstScheduledAt);
    const remainingMax = Math.max(0, this.maxWaitMs - elapsed);
    const delay = Math.min(this.debounceMs, remainingMax);

    state.timer = setTimeout(() => {
      state.timer = null;
      state.firstScheduledAt = null;
      void this.triggerSingleFlight(workspaceId).catch(() => {});
    }, delay);
    state.timer.unref();
  }

  /**
   * Immediately executes (or coalesces into) a single-flight sync for `workspaceId`,
   * bypassing any pending debounce timer.
   */
  async syncNow(workspaceId: string): Promise<SyncResult> {
    if (this.disposed) {
      throw new Error("ContextSyncer is disposed");
    }

    const state = this.getOrCreateState(workspaceId);
    if (state.timer !== null) {
      clearTimeout(state.timer);
      state.timer = null;
      state.firstScheduledAt = null;
    }

    return this.triggerSingleFlight(workspaceId);
  }

  /**
   * Computes a read-only preview of `BLACKVEIL.md` and `AGENTS.md` marker state.
   */
  async preview(workspaceId: string): Promise<SyncPreview> {
    const snapshot = this.loadSnapshot(workspaceId);
    const blackveilMd = renderBlackveilMarkdown(snapshot, this.db.redactor, this.byteBudget);
    const agentsManagedBlock = renderAgentsManagedBlock(snapshot, this.db.redactor);
    const sha256 = computeSyncHash(blackveilMd, agentsManagedBlock);
    const byteCount = Buffer.byteLength(blackveilMd, "utf8");

    const agentsPath = path.join(snapshot.workspace.rootPath, "AGENTS.md");
    let markerStatus: AgentsMarkerStatus = "missing_file";
    if (fsSync.existsSync(agentsPath)) {
      const live = await fs.readFile(agentsPath, "utf8");
      markerStatus = patchAgentsMarkdown(live, agentsManagedBlock).markerStatus;
    }

    return {
      workspaceId,
      blackveilMd,
      byteCount,
      byteBudget: this.byteBudget,
      sha256,
      lastSyncAt: snapshot.workspace.lastSyncAt,
      agentsManagedBlock,
      markerStatus,
    };
  }

  /**
   * Cancels pending debounce timers and waits for all in-flight syncs to settle.
   */
  async dispose(): Promise<void> {
    this.disposed = true;
    const inflight: Array<Promise<unknown>> = [];
    for (const state of this.states.values()) {
      if (state.timer !== null) {
        clearTimeout(state.timer);
        state.timer = null;
      }
      state.firstScheduledAt = null;
      state.pendingRerun = false;
      if (state.inFlight !== null) {
        inflight.push(state.inFlight.catch(() => {}));
      }
    }
    await Promise.all(inflight);
  }

  private getOrCreateState(workspaceId: string): WorkspaceScheduleState {
    let state = this.states.get(workspaceId);
    if (!state) {
      state = {
        timer: null,
        firstScheduledAt: null,
        inFlight: null,
        pendingRerun: false,
        waiters: [],
      };
      this.states.set(workspaceId, state);
    }
    return state;
  }

  private triggerSingleFlight(workspaceId: string): Promise<SyncResult> {
    const state = this.getOrCreateState(workspaceId);

    if (state.inFlight !== null) {
      state.pendingRerun = true;
      return new Promise<SyncResult>((resolve, reject) => {
        state.waiters.push({ resolve, reject });
      });
    }

    const runLoop = async (): Promise<SyncResult> => {
      try {
        let lastResult = await this.executeSync(workspaceId);
        while (state.pendingRerun && !this.disposed) {
          state.pendingRerun = false;
          lastResult = await this.executeSync(workspaceId);
        }
        const waiters = state.waiters.splice(0);
        for (const w of waiters) {
          w.resolve(lastResult);
        }
        return lastResult;
      } catch (err) {
        state.pendingRerun = false;
        const waiters = state.waiters.splice(0);
        for (const w of waiters) {
          w.reject(err);
        }
        throw err;
      } finally {
        state.inFlight = null;
      }
    };

    const promise = runLoop();
    state.inFlight = promise;
    return promise;
  }

  private loadSnapshot(workspaceId: string): WorkspaceSyncSnapshot {
    const workspace = this.workspaceRepo.getById(workspaceId);
    if (!workspace) {
      throw new WorkspaceNotFoundError(workspaceId);
    }

    const ts = this.now();
    const queryByType = (type: MemoryType, pinnedOnly: boolean, limit: number): MemoryRecord[] => {
      const pinnedSql = pinnedOnly ? "AND pinned = 1" : "";
      const rows = this.db
        .prepare<[string, MemoryType, number, number], MemoryRowRaw>(
          `SELECT * FROM memories
           WHERE workspace_id = ? AND scope = 'workspace' AND type = ? ${pinnedSql}
             AND (ttl_expires_at IS NULL OR ttl_expires_at > ?)
           ORDER BY pinned DESC, updated_at DESC
           LIMIT ?`,
        )
        .all(workspaceId, type, ts, limit);
      return rows.map(mapMemory);
    };

    const lockRows = this.db
      .prepare<[string, number], LockRowRaw>(
        `SELECT canonical_path, span_id, agent_id, mode, expires_at
         FROM file_locks
         WHERE workspace_id = ? AND expires_at > ?
         ORDER BY expires_at ASC`,
      )
      .all(workspaceId, ts);

    return {
      workspace,
      activeTasks: queryByType("task", false, 10),
      activeLocks: lockRows.map((l) => ({
        canonicalPath: l.canonical_path,
        spanId: l.span_id,
        agentId: l.agent_id,
        mode: l.mode,
        expiresAt: l.expires_at,
      })),
      pinnedAdrs: queryByType("ADR", true, 20),
      recentSummaries: queryByType("summary", false, 15),
    };
  }

  private async executeSync(workspaceId: string): Promise<SyncResult> {
    const snapshot = this.loadSnapshot(workspaceId);
    const blackveilMd = renderBlackveilMarkdown(snapshot, this.db.redactor, this.byteBudget);
    const agentsBlockBody = renderAgentsManagedBlock(snapshot, this.db.redactor);
    const sha256 = computeSyncHash(blackveilMd, agentsBlockBody);
    const byteCount = Buffer.byteLength(blackveilMd, "utf8");

    const blackveilPath = path.join(snapshot.workspace.rootPath, "BLACKVEIL.md");
    const agentsPath = path.join(snapshot.workspace.rootPath, "AGENTS.md");

    const blackveilExists = fsSync.existsSync(blackveilPath);
    if (snapshot.workspace.lastSyncHash === sha256 && blackveilExists) {
      return {
        workspaceId,
        status: "skipped_unchanged",
        blackveilMdStatus: "unchanged",
        agentsMdStatus: "unchanged",
        sha256,
        byteCount,
      };
    }

    let blackveilMdStatus: "written" | "unchanged" = "written";
    if (blackveilExists) {
      const currentDisk = await fs.readFile(blackveilPath, "utf8").catch(() => null);
      if (currentDisk === blackveilMd) {
        blackveilMdStatus = "unchanged";
      }
    }

    if (blackveilMdStatus === "written") {
      await this.writeAtomicFn(blackveilPath, blackveilMd);
    }

    let agentsMdStatus: SyncResult["agentsMdStatus"] = "skipped_missing_file";
    if (fsSync.existsSync(agentsPath)) {
      const liveAgents = await fs.readFile(agentsPath, "utf8");
      const patched = patchAgentsMarkdown(liveAgents, agentsBlockBody);
      if (patched.status === "skipped_marker_error") {
        agentsMdStatus = "skipped_marker_error";
      } else if (patched.status === "written") {
        await this.writeAtomicFn(agentsPath, patched.content);
        agentsMdStatus = "written";
      } else {
        agentsMdStatus = "unchanged";
      }
    }

    this.workspaceRepo.updateSyncState(workspaceId, sha256, this.now());

    const status: SyncResult["status"] =
      agentsMdStatus === "skipped_marker_error" ? "skipped_marker_error" : "synced";

    return {
      workspaceId,
      status,
      blackveilMdStatus,
      agentsMdStatus,
      sha256,
      byteCount,
    };
  }
}

function computeSyncHash(blackveilMd: string, agentsBlockBody: string): string {
  return createHash("sha256").update(`${blackveilMd}\0${agentsBlockBody}`, "utf8").digest("hex");
}
