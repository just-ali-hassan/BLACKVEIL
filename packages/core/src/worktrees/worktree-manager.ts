import { execFile } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import {
  deriveShortId,
  generateId,
  type WorktreeDto,
  type WorktreeStatus,
} from "@blackveil/shared";
import type { DatabaseAdapter } from "../memory/database.js";
import type { ActionLogRepository } from "../memory/repositories/action-log-repository.js";
import type { WorkspaceRepository } from "../memory/repositories/workspace-repository.js";
import { canonicalizeTargetPath, isPathWithinRoot } from "../policy/canonicalizer.js";
import { PolicyGuardError } from "../policy/errors.js";

const execFileAsync = promisify(execFile);

const MAX_DIFF_SUMMARY_BYTES = 64 * 1024;
const MAX_GIT_LOCK_RETRIES = 4;

const SCRUBBED_GIT_ENV_KEYS = [
  "PATH",
  "Path",
  "PATHEXT",
  "SYSTEMROOT",
  "SystemRoot",
  "WINDIR",
  "windir",
  "COMSPEC",
  "ComSpec",
  "TEMP",
  "TMP",
  "USERPROFILE",
  "HOME",
  "SYSTEMDRIVE",
  "SystemDrive",
] as const;

export interface GitCommandResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number;
}

export type GitCommandRunner = (params: {
  readonly executable: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly env: Record<string, string>;
  readonly timeoutMs?: number;
}) => Promise<GitCommandResult>;

export interface WorktreeRecord {
  readonly worktreeId: string;
  readonly workspaceId: string;
  readonly spanId: string | null;
  readonly branchName: string;
  readonly worktreePath: string;
  readonly baseHead: string;
  readonly status: WorktreeStatus;
  readonly createdAt: number;
  readonly updatedAt: number;
}

interface WorktreeRow {
  worktree_id: string;
  workspace_id: string;
  span_id: string | null;
  branch_name: string;
  worktree_path: string;
  base_head: string;
  status: WorktreeStatus;
  created_at: number;
  updated_at: number;
}

export interface WorktreeDiffSummary {
  readonly worktreeId: string;
  readonly branchName: string;
  readonly baseHead: string;
  readonly isDirty: boolean;
  readonly commitsAhead: number;
  readonly changedFiles: readonly string[];
  readonly statusPorcelain: string;
  readonly diffText: string;
  readonly truncated: boolean;
}

export interface CreateWorktreeResult {
  readonly record: WorktreeRecord;
  readonly mainRepoDirty: boolean;
  readonly repoRoot: string;
}

export interface FinalizeWorktreeResult {
  readonly record: WorktreeRecord;
  readonly diff: WorktreeDiffSummary;
}

export interface WorktreeManagerOptions {
  readonly worktreesDir: string;
  readonly workspaceRepo: WorkspaceRepository;
  readonly actionLogRepo?: ActionLogRepository;
  readonly gitRunner?: GitCommandRunner;
  readonly gitExecutable?: string;
  readonly now?: () => number;
}

function mapWorktreeRow(row: WorktreeRow): WorktreeRecord {
  return {
    worktreeId: row.worktree_id,
    workspaceId: row.workspace_id,
    spanId: row.span_id,
    branchName: row.branch_name,
    worktreePath: row.worktree_path,
    baseHead: row.base_head,
    status: row.status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function toWorktreeDto(rec: WorktreeRecord): WorktreeDto {
  return {
    worktree_id: rec.worktreeId,
    workspace_id: rec.workspaceId,
    span_id: rec.spanId,
    branch_name: rec.branchName,
    worktree_path: rec.worktreePath,
    base_head: rec.baseHead,
    status: rec.status,
    created_at: new Date(rec.createdAt).toISOString(),
    updated_at: new Date(rec.updatedAt).toISOString(),
  };
}

export function resolveGitExecutable(override?: string): string {
  if (override && override.trim().length > 0) {
    return override.trim();
  }
  const pathEnv = process.env.PATH ?? process.env.Path ?? "";
  const dirs = pathEnv.split(path.delimiter).filter((d) => d.length > 0);
  const candidates = process.platform === "win32" ? ["git.exe", "git"] : ["git"];
  for (const dir of dirs) {
    for (const exe of candidates) {
      const full = path.join(dir, exe);
      if (fsSync.existsSync(full)) {
        return full;
      }
    }
  }
  return process.platform === "win32" ? "git.exe" : "git";
}

const GIT_NULL_PATH = process.platform === "win32" ? "NUL" : "/dev/null";
const GIT_SAFE_WORKTREE_FLAGS = [
  "-c",
  `core.hooksPath=${GIT_NULL_PATH}`,
  "-c",
  "protocol.file.allow=never",
] as const;

function buildScrubbedGitEnv(): Record<string, string> {
  const env: Record<string, string> = {
    GIT_TERMINAL_PROMPT: "0",
    GCM_INTERACTIVE: "never",
    GIT_ASKPASS: "",
    LC_ALL: "C",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: GIT_NULL_PATH,
  };
  for (const key of SCRUBBED_GIT_ENV_KEYS) {
    const val = process.env[key];
    if (val !== undefined && val.length > 0) {
      env[key.toUpperCase() === "PATH" ? "PATH" : key] = val;
    }
  }
  return env;
}

const defaultGitRunner: GitCommandRunner = async (params) => {
  try {
    const { stdout, stderr } = await execFileAsync(params.executable, [...params.args], {
      cwd: params.cwd,
      env: params.env,
      shell: false,
      windowsHide: true,
      timeout: params.timeoutMs ?? 30_000,
      maxBuffer: 4 * 1024 * 1024,
    });
    return {
      stdout: String(stdout ?? ""),
      stderr: String(stderr ?? ""),
      exitCode: 0,
    };
  } catch (err) {
    const execErr = err as {
      stdout?: string | Buffer;
      stderr?: string | Buffer;
      code?: number | string;
      message?: string;
    };
    return {
      stdout: execErr.stdout !== undefined ? String(execErr.stdout) : "",
      stderr: execErr.stderr !== undefined ? String(execErr.stderr) : (execErr.message ?? ""),
      exitCode: typeof execErr.code === "number" ? execErr.code : 1,
    };
  }
};

function isGitLockContention(stderr: string): boolean {
  const lower = stderr.toLowerCase();
  return (
    lower.includes("index.lock") ||
    lower.includes("head.lock") ||
    lower.includes("another git process seems to be running") ||
    (lower.includes("unable to create") && lower.includes(".lock"))
  );
}

/**
 * Manages scoped per-span Git worktrees strictly under
 * `BLACKVEIL_HOME/worktrees/<ws_hash_10>/<span_short_id>/` using direct-argv `git`
 * (`shell: false`, scrubbed env), per-repo `GitMutex` serialization, redacted diff capture,
 * and startup/panic orphan sweeping.
 */
export class WorktreeManager {
  private readonly db: DatabaseAdapter;
  private readonly worktreesDir: string;
  private readonly workspaceRepo: WorkspaceRepository;
  private readonly actionLogRepo: ActionLogRepository | undefined;
  private readonly gitRunner: GitCommandRunner;
  private readonly gitExecutable: string;
  private readonly now: () => number;
  private readonly repoMutexes = new Map<string, Promise<void>>();

  constructor(db: DatabaseAdapter, options: WorktreeManagerOptions) {
    this.db = db;
    this.worktreesDir = path.resolve(options.worktreesDir);
    this.workspaceRepo = options.workspaceRepo;
    this.actionLogRepo = options.actionLogRepo;
    this.gitRunner = options.gitRunner ?? defaultGitRunner;
    this.gitExecutable = resolveGitExecutable(options.gitExecutable);
    this.now = options.now ?? (() => Date.now());
  }

  private async runGit(
    args: readonly string[],
    cwd: string,
    timeoutMs = 30_000,
  ): Promise<GitCommandResult> {
    return this.gitRunner({
      executable: this.gitExecutable,
      args,
      cwd,
      env: buildScrubbedGitEnv(),
      timeoutMs,
    });
  }

  private async withGitMutex<T>(repoKey: string, fn: () => Promise<T>): Promise<T> {
    const normalizedKey = process.platform === "win32" ? repoKey.toLowerCase() : repoKey;
    const prev = this.repoMutexes.get(normalizedKey) ?? Promise.resolve();

    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const chained = prev.then(() => gate);
    this.repoMutexes.set(normalizedKey, chained);

    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.repoMutexes.get(normalizedKey) === chained) {
        this.repoMutexes.delete(normalizedKey);
      }
    }
  }

  private async runGitWithLockRetry(
    args: readonly string[],
    cwd: string,
    timeoutMs = 30_000,
  ): Promise<GitCommandResult> {
    let lastRes: GitCommandResult = { stdout: "", stderr: "", exitCode: 1 };
    for (let attempt = 0; attempt <= MAX_GIT_LOCK_RETRIES; attempt++) {
      lastRes = await this.runGit(args, cwd, timeoutMs);
      if (lastRes.exitCode === 0 || !isGitLockContention(lastRes.stderr)) {
        return lastRes;
      }
      const jitter = Math.floor(Math.random() * 40);
      const backoffMs = Math.min(300, 40 * 2 ** attempt + jitter);
      await new Promise((r) => setTimeout(r, backoffMs));
    }
    return lastRes;
  }

  private async resolveGitRepoMetadata(workspaceRoot: string): Promise<{
    repoRoot: string;
    gitCommonDir: string;
    baseHead: string;
    mainRepoDirty: boolean;
  }> {
    const canonicalWs = canonicalizeTargetPath(workspaceRoot);
    if (!fsSync.existsSync(canonicalWs.canonicalPath)) {
      throw new PolicyGuardError("NOT_FOUND", `Workspace directory not found: ${workspaceRoot}`, {
        stage: 3,
      });
    }

    const topRes = await this.runGit(["rev-parse", "--show-toplevel"], canonicalWs.canonicalPath);
    if (topRes.exitCode !== 0 || topRes.stdout.trim().length === 0) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `Workspace '${canonicalWs.canonicalPath}' is not a git repository`,
        { stage: 4 },
      );
    }

    const commonRes = await this.runGit(
      ["rev-parse", "--git-common-dir"],
      canonicalWs.canonicalPath,
    );
    if (commonRes.exitCode !== 0 || commonRes.stdout.trim().length === 0) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `Failed to resolve git common dir for '${canonicalWs.canonicalPath}'`,
        { stage: 4 },
      );
    }

    const repoRoot = canonicalizeTargetPath(topRes.stdout.trim()).canonicalPath;
    const rawCommon = commonRes.stdout.trim();
    const gitCommonDir = canonicalizeTargetPath(
      path.isAbsolute(rawCommon) ? rawCommon : path.resolve(canonicalWs.canonicalPath, rawCommon),
    ).canonicalPath;

    const headRes = await this.runGit(["rev-parse", "--verify", "HEAD"], repoRoot);
    if (headRes.exitCode !== 0 || headRes.stdout.trim().length === 0) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `Git repository '${repoRoot}' has no HEAD commit; commit at least once before worktree isolation`,
        { stage: 4 },
      );
    }

    const statusRes = await this.runGit(["status", "--porcelain", "--"], repoRoot);
    const mainRepoDirty = statusRes.exitCode === 0 && statusRes.stdout.trim().length > 0;

    return {
      repoRoot,
      gitCommonDir,
      baseHead: headRes.stdout.trim(),
      mainRepoDirty,
    };
  }

  async createWorktree(params: {
    readonly workspaceId: string;
    readonly spanId: string;
  }): Promise<CreateWorktreeResult> {
    const workspace = this.workspaceRepo.getById(params.workspaceId);
    if (!workspace) {
      throw new PolicyGuardError("NOT_FOUND", `Workspace not found: ${params.workspaceId}`, {
        stage: 3,
      });
    }

    const spanShortId = deriveShortId(params.spanId);
    const wsHash10 = workspace.wsHash10.toLowerCase();
    const targetParent = path.join(this.worktreesDir, wsHash10);
    const worktreePath = path.join(targetParent, spanShortId);

    const canonicalWorktreesRoot = canonicalizeTargetPath(this.worktreesDir);
    const canonicalTarget = canonicalizeTargetPath(worktreePath);
    if (
      canonicalTarget.hadSymlinkOrJunction ||
      !isPathWithinRoot(canonicalTarget, canonicalWorktreesRoot)
    ) {
      throw new PolicyGuardError(
        "BLACKLIST_DENIED",
        `Worktree path '${worktreePath}' escaped BLACKVEIL_HOME/worktrees/`,
        { stage: 4 },
      );
    }

    const repoMeta = await this.resolveGitRepoMetadata(workspace.rootPath);
    const branchName = `bv/span-${spanShortId}`;
    const worktreeId = generateId("wt");
    const createdAt = this.now();

    await fs.mkdir(targetParent, { recursive: true });

    await this.withGitMutex(repoMeta.gitCommonDir, async () => {
      // Prune stale git worktree records before creating new branch/worktree.
      await this.runGitWithLockRetry(
        [...GIT_SAFE_WORKTREE_FLAGS, "worktree", "prune"],
        repoMeta.repoRoot,
      );
      const addRes = await this.runGitWithLockRetry(
        [
          ...GIT_SAFE_WORKTREE_FLAGS,
          "worktree",
          "add",
          "-b",
          branchName,
          "--",
          canonicalTarget.canonicalPath,
          repoMeta.baseHead,
        ],
        repoMeta.repoRoot,
      );
      if (addRes.exitCode !== 0) {
        const safeErr = this.db.redactor.redactText(addRes.stderr || addRes.stdout).text;
        throw new PolicyGuardError(
          "INTERNAL_ERROR",
          `Failed to create isolated git worktree '${branchName}': ${safeErr}`,
          { stage: 8 },
        );
      }
    });

    const record: WorktreeRecord = {
      worktreeId,
      workspaceId: workspace.id,
      spanId: params.spanId,
      branchName,
      worktreePath: canonicalTarget.canonicalPath,
      baseHead: repoMeta.baseHead,
      status: "active",
      createdAt,
      updatedAt: createdAt,
    };

    this.db.transaction(() => {
      const hasSpanRow =
        this.db
          .prepare<[string], { span_id: string }>(
            "SELECT span_id FROM spans WHERE span_id = ? LIMIT 1",
          )
          .get(params.spanId) !== undefined;
      this.db
        .prepare(
          `INSERT INTO worktrees (
            worktree_id, workspace_id, span_id, branch_name, worktree_path,
            base_head, status, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
        )
        .run(
          record.worktreeId,
          record.workspaceId,
          hasSpanRow ? record.spanId : null,
          record.branchName,
          record.worktreePath,
          record.baseHead,
          record.createdAt,
          record.updatedAt,
        );
    });

    return {
      record,
      mainRepoDirty: repoMeta.mainRepoDirty,
      repoRoot: repoMeta.repoRoot,
    };
  }

  async captureDiffSummary(worktreeId: string): Promise<WorktreeDiffSummary> {
    const rec = this.getWorktree(worktreeId);
    if (!rec) {
      throw new PolicyGuardError("NOT_FOUND", `Worktree not found: ${worktreeId}`, { stage: 4 });
    }

    if (!fsSync.existsSync(rec.worktreePath)) {
      return {
        worktreeId: rec.worktreeId,
        branchName: rec.branchName,
        baseHead: rec.baseHead,
        isDirty: false,
        commitsAhead: 0,
        changedFiles: [],
        statusPorcelain: "",
        diffText: "",
        truncated: false,
      };
    }

    const commonRes = await this.runGit(["rev-parse", "--git-common-dir"], rec.worktreePath);
    const mutexKey =
      commonRes.exitCode === 0 && commonRes.stdout.trim().length > 0
        ? commonRes.stdout.trim()
        : rec.worktreePath;

    return this.withGitMutex(mutexKey, async () => {
      const statusRes = await this.runGit(["status", "--porcelain", "--"], rec.worktreePath);
      const diffRes = await this.runGit(
        ["diff", "--no-ext-diff", rec.baseHead, "--"],
        rec.worktreePath,
      );
      const aheadRes = await this.runGit(
        ["rev-list", "--count", `${rec.baseHead}..HEAD`, "--"],
        rec.worktreePath,
      );

      const commitsAhead =
        aheadRes.exitCode === 0 ? Math.max(0, Number.parseInt(aheadRes.stdout.trim(), 10) || 0) : 0;
      const rawStatus = statusRes.exitCode === 0 ? statusRes.stdout.trimEnd() : "";
      const rawDiff = diffRes.exitCode === 0 ? diffRes.stdout : "";

      const redactedStatus = this.db.redactor.redactText(rawStatus).text;
      const redactedDiff = this.db.redactor.redactText(rawDiff).text;

      let diffText = redactedDiff;
      let truncated = false;
      if (Buffer.byteLength(diffText, "utf8") > MAX_DIFF_SUMMARY_BYTES) {
        diffText = `${Buffer.from(diffText, "utf8")
          .subarray(0, MAX_DIFF_SUMMARY_BYTES)
          .toString("utf8")}\n[TRUNCATED:64KB_CAP]`;
        truncated = true;
      }

      const changedFilesSet = new Set<string>();
      for (const line of redactedStatus.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const filePart = line.slice(3).trim();
        if (filePart) changedFilesSet.add(filePart);
      }

      const nameOnlyRes = await this.runGit(
        ["diff", "--no-ext-diff", "--name-only", rec.baseHead, "--"],
        rec.worktreePath,
      );
      if (nameOnlyRes.exitCode === 0) {
        for (const line of nameOnlyRes.stdout.split(/\r?\n/)) {
          const f = line.trim();
          if (f) changedFilesSet.add(this.db.redactor.redactText(f).text);
        }
      }

      const isDirty =
        redactedStatus.trim().length > 0 || diffText.trim().length > 0 || commitsAhead > 0;

      return {
        worktreeId: rec.worktreeId,
        branchName: rec.branchName,
        baseHead: rec.baseHead,
        isDirty,
        commitsAhead,
        changedFiles: [...changedFilesSet],
        statusPorcelain: redactedStatus,
        diffText,
        truncated,
      };
    });
  }

  async finalizeWorktree(
    worktreeId: string,
    options: { readonly retain?: boolean; readonly interrupted?: boolean } = {},
  ): Promise<FinalizeWorktreeResult> {
    const rec = this.getWorktree(worktreeId);
    if (!rec) {
      throw new PolicyGuardError("NOT_FOUND", `Worktree not found: ${worktreeId}`, { stage: 8 });
    }

    const diff = await this.captureDiffSummary(worktreeId);
    const shouldRetain = options.retain === true || (options.interrupted === true && diff.isDirty);

    if (shouldRetain) {
      const updated = this.updateWorktreeStatus(worktreeId, "retained_dirty");
      return { record: updated, diff };
    }

    await this.removeWorktreeFromDiskAndGit(rec);
    const updated = this.updateWorktreeStatus(worktreeId, "pruned");
    return { record: updated, diff };
  }

  async discardWorktree(worktreeId: string, actor = "user"): Promise<WorktreeRecord> {
    const rec = this.getWorktree(worktreeId);
    if (!rec) {
      throw new PolicyGuardError("NOT_FOUND", `Worktree not found: ${worktreeId}`, { stage: 4 });
    }

    await this.removeWorktreeFromDiskAndGit(rec);
    const updated = this.updateWorktreeStatus(worktreeId, "pruned");

    this.actionLogRepo?.append({
      spanId: rec.spanId,
      workspaceId: rec.workspaceId,
      eventType: "WORKTREE_DISCARDED",
      actor,
      status: "pruned",
      summary: `Discarded worktree ${rec.worktreeId} (${rec.branchName})`,
      meta: {
        worktree_id: rec.worktreeId,
        branch_name: rec.branchName,
        worktree_path: rec.worktreePath,
      },
      createdAt: this.now(),
    });

    return updated;
  }

  /**
   * Reconciles all `active` worktrees during panic halt or trace cancellation:
   * clean worktrees are pruned immediately; dirty worktrees are marked `retained_dirty`.
   */
  async reconcileActiveWorktrees(traceId?: string): Promise<{
    retainedDirty: number;
    pruned: number;
  }> {
    const rows = traceId
      ? (this.db
          .prepare<[string], WorktreeRow>(
            `SELECT w.* FROM worktrees w
             JOIN spans s ON s.span_id = w.span_id
             WHERE w.status = 'active' AND s.trace_id = ?`,
          )
          .all(traceId) as WorktreeRow[])
      : (this.db
          .prepare<[], WorktreeRow>("SELECT * FROM worktrees WHERE status = 'active'")
          .all() as WorktreeRow[]);

    let retainedDirty = 0;
    let pruned = 0;

    for (const row of rows) {
      const rec = mapWorktreeRow(row);
      try {
        const res = await this.finalizeWorktree(rec.worktreeId, { interrupted: true });
        if (res.record.status === "retained_dirty") {
          retainedDirty += 1;
        } else {
          pruned += 1;
        }
      } catch {
        // Fallback: mark retained_dirty so user can inspect/discard manually.
        this.updateWorktreeStatus(rec.worktreeId, "retained_dirty");
        retainedDirty += 1;
      }
    }

    return { retainedDirty, pruned };
  }

  /**
   * Sweeps stale `active` worktrees from previous daemon runs and removes orphaned
   * directories under `BLACKVEIL_HOME/worktrees/` that are not `retained_dirty` or `active`.
   */
  async sweepOrphanedWorktrees(): Promise<{
    reconciledActive: number;
    removedOrphanDirs: number;
  }> {
    const activeRes = await this.reconcileActiveWorktrees();
    let removedOrphanDirs = 0;

    if (!fsSync.existsSync(this.worktreesDir)) {
      return {
        reconciledActive: activeRes.pruned + activeRes.retainedDirty,
        removedOrphanDirs: 0,
      };
    }

    const keepRows = this.db
      .prepare<[], { worktree_path: string }>(
        "SELECT worktree_path FROM worktrees WHERE status IN ('active', 'retained_dirty')",
      )
      .all();
    const keepSet = new Set(
      keepRows.map((r) => canonicalizeTargetPath(r.worktree_path).posixLower),
    );

    const wsDirs = await fs.readdir(this.worktreesDir, { withFileTypes: true }).catch(() => []);
    for (const wsEntry of wsDirs) {
      if (!wsEntry.isDirectory()) continue;
      const wsSubDir = path.join(this.worktreesDir, wsEntry.name);
      const spanDirs = await fs.readdir(wsSubDir, { withFileTypes: true }).catch(() => []);
      for (const spanEntry of spanDirs) {
        const candidatePath = path.join(wsSubDir, spanEntry.name);
        const canonicalCandidate = canonicalizeTargetPath(candidatePath).posixLower;
        if (keepSet.has(canonicalCandidate)) continue;

        await fs.rm(candidatePath, { recursive: true, force: true }).catch(() => {});
        removedOrphanDirs += 1;
      }

      // Clean empty wsHash directory.
      const remaining = await fs.readdir(wsSubDir).catch(() => []);
      if (remaining.length === 0) {
        await fs.rmdir(wsSubDir).catch(() => {});
      }
    }

    // Best-effort `git worktree prune` across registered workspaces.
    for (const ws of this.workspaceRepo.list()) {
      if (!fsSync.existsSync(ws.rootPath)) continue;
      const topRes = await this.runGit(["rev-parse", "--show-toplevel"], ws.rootPath);
      if (topRes.exitCode !== 0) continue;
      const commonRes = await this.runGit(["rev-parse", "--git-common-dir"], ws.rootPath);
      const commonKey =
        commonRes.exitCode === 0 && commonRes.stdout.trim().length > 0
          ? path.resolve(ws.rootPath, commonRes.stdout.trim())
          : ws.rootPath;
      await this.withGitMutex(commonKey, async () => {
        await this.runGitWithLockRetry(
          [...GIT_SAFE_WORKTREE_FLAGS, "worktree", "prune"],
          topRes.stdout.trim(),
        );
      }).catch(() => {});
    }

    return {
      reconciledActive: activeRes.pruned + activeRes.retainedDirty,
      removedOrphanDirs,
    };
  }

  getWorktree(worktreeId: string): WorktreeRecord | null {
    const row = this.db
      .prepare<[string], WorktreeRow>("SELECT * FROM worktrees WHERE worktree_id = ? LIMIT 1")
      .get(worktreeId);
    return row ? mapWorktreeRow(row) : null;
  }

  getWorktreeBySpan(spanId: string): WorktreeRecord | null {
    const row = this.db
      .prepare<[string], WorktreeRow>(
        "SELECT * FROM worktrees WHERE span_id = ? ORDER BY created_at DESC LIMIT 1",
      )
      .get(spanId);
    return row ? mapWorktreeRow(row) : null;
  }

  listWorktrees(filters: { workspaceId?: string; status?: WorktreeStatus } = {}): WorktreeRecord[] {
    const conditions: string[] = [];
    const params: unknown[] = [];

    if (filters.workspaceId !== undefined) {
      conditions.push("workspace_id = ?");
      params.push(filters.workspaceId);
    }
    if (filters.status !== undefined) {
      conditions.push("status = ?");
      params.push(filters.status);
    }

    const where = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    const rows = this.db
      .prepare<unknown[], WorktreeRow>(
        `SELECT * FROM worktrees ${where} ORDER BY created_at DESC LIMIT 200`,
      )
      .all(...params);
    return rows.map(mapWorktreeRow);
  }

  private updateWorktreeStatus(worktreeId: string, status: WorktreeStatus): WorktreeRecord {
    const now = this.now();
    this.db.transaction(() => {
      this.db
        .prepare("UPDATE worktrees SET status = ?, updated_at = ? WHERE worktree_id = ?")
        .run(status, now, worktreeId);
    });
    const updated = this.getWorktree(worktreeId);
    if (!updated) {
      throw new PolicyGuardError("NOT_FOUND", `Worktree disappeared: ${worktreeId}`);
    }
    return updated;
  }

  private async removeWorktreeFromDiskAndGit(rec: WorktreeRecord): Promise<void> {
    const ws = this.workspaceRepo.getById(rec.workspaceId);
    const repoCwd = ws?.rootPath && fsSync.existsSync(ws.rootPath) ? ws.rootPath : null;

    if (repoCwd !== null) {
      const commonRes = await this.runGit(["rev-parse", "--git-common-dir"], repoCwd);
      const commonKey =
        commonRes.exitCode === 0 && commonRes.stdout.trim().length > 0
          ? path.resolve(repoCwd, commonRes.stdout.trim())
          : repoCwd;

      await this.withGitMutex(commonKey, async () => {
        if (fsSync.existsSync(rec.worktreePath)) {
          const rmRes = await this.runGitWithLockRetry(
            [...GIT_SAFE_WORKTREE_FLAGS, "worktree", "remove", "--force", "--", rec.worktreePath],
            repoCwd,
          );
          if (rmRes.exitCode !== 0) {
            await fs.rm(rec.worktreePath, { recursive: true, force: true }).catch(() => {});
          }
        }
        await this.runGitWithLockRetry([...GIT_SAFE_WORKTREE_FLAGS, "worktree", "prune"], repoCwd);
        await this.runGitWithLockRetry(["branch", "-D", rec.branchName], repoCwd);
      });
    }

    if (fsSync.existsSync(rec.worktreePath)) {
      await fs.rm(rec.worktreePath, { recursive: true, force: true }).catch(() => {});
    }

    const parentDir = path.dirname(rec.worktreePath);
    const remaining = await fs.readdir(parentDir).catch(() => null);
    if (remaining !== null && remaining.length === 0) {
      await fs.rmdir(parentDir).catch(() => {});
    }
  }
}
