import { createHash } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import {
  decodeCursor,
  encodeCursor,
  generateId,
  InvalidCursorError,
  type SnapshotKind,
} from "@blackveil/shared";
import { atomicWriteFile } from "../internal/atomic-fs.js";
import type { DatabaseAdapter } from "../memory/database.js";
import { ActionLogRepository } from "../memory/repositories/action-log-repository.js";
import { WorkspaceRepository } from "../memory/repositories/workspace-repository.js";
import {
  checkPathBlacklist,
  type EffectivePolicy,
  type PathOperation,
  validateAndCompilePolicy,
} from "../policy/blacklists.js";
import {
  type CanonicalPathResult,
  canonicalizeTargetPath,
  isPathWithinRoot,
} from "../policy/canonicalizer.js";
import { PolicyGuardError } from "../policy/errors.js";

export const DEFAULT_SNAPSHOT_CAP_BYTES = 2 * 1024 * 1024 * 1024;

export interface SnapshotRecord {
  snapshotId: string;
  traceId: string | null;
  spanId: string | null;
  workspaceId: string;
  agentId: string;
  kind: SnapshotKind;
  manifestPath: string;
  gitHead: string | null;
  fileCount: number;
  sizeBytes: number;
  pinned: boolean;
  restoredAt: number | null;
  createdAt: number;
}

interface SnapshotRow {
  snapshot_id: string;
  trace_id: string | null;
  span_id: string | null;
  workspace_id: string;
  agent_id: string;
  kind: SnapshotKind;
  manifest_path: string;
  git_head: string | null;
  file_count: number;
  size_bytes: number;
  pinned: number;
  restored_at: number | null;
  created_at: number;
}

export interface SnapshotManifestEntry {
  canonicalPath: string;
  relativePath: string;
  existed: boolean;
  sha256: string | null;
  sizeBytes: number;
  blobRelPath: string | null;
  expectedPostSha256?: string | null;
}

export interface SnapshotManifest {
  version: 1;
  snapshotId: string;
  workspaceId: string;
  workspaceRoot: string;
  traceId: string | null;
  spanId: string | null;
  agentId: string;
  kind: SnapshotKind;
  createdAt: number;
  entries: SnapshotManifestEntry[];
}

export interface CaptureSnapshotInput {
  workspaceId: string;
  traceId?: string | null;
  spanId?: string | null;
  agentId: string;
  kind?: SnapshotKind;
  targetPaths: readonly string[];
  gitHead?: string | null;
  now?: number;
}

export interface RollbackSnapshotOptions {
  createPreRestoreSnapshot?: boolean;
  forceOnDrift?: boolean;
  actor?: string;
}

export interface RollbackSnapshotResult {
  snapshotId: string;
  workspaceId: string;
  restoredAt: number;
  restoredFiles: number;
  unlinkedFiles: number;
  preRestoreSnapshotId: string | null;
}

export interface ListSnapshotsOptions {
  workspaceId?: string;
  traceId?: string;
  spanId?: string;
  pinned?: boolean;
  cursor?: string;
  limit?: number;
}

export interface ListSnapshotsResult {
  items: SnapshotRecord[];
  hasMore: boolean;
  nextCursor: string | null;
  storageUsedBytes: number;
  storageCapBytes: number;
}

export interface SnapshotManagerOptions {
  snapshotsDir: string;
  getEffectivePolicy?: () => EffectivePolicy;
  getBlackveilHome?: () => string | undefined;
  actionLogRepo?: ActionLogRepository;
  workspaceRepo?: WorkspaceRepository;
  storageCapBytes?: number;
  now?: () => number;
}

function mapSnapshotRow(row: SnapshotRow): SnapshotRecord {
  return {
    snapshotId: row.snapshot_id,
    traceId: row.trace_id,
    spanId: row.span_id,
    workspaceId: row.workspace_id,
    agentId: row.agent_id,
    kind: row.kind,
    manifestPath: row.manifest_path,
    gitHead: row.git_head,
    fileCount: row.file_count,
    sizeBytes: row.size_bytes,
    pinned: row.pinned === 1,
    restoredAt: row.restored_at,
    createdAt: row.created_at,
  };
}

function sha256Buffer(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

function pathsEqualForHost(a: string, b: string): boolean {
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

function hasRelativeEscapeTraversal(rawPath: string): boolean {
  let depth = 0;
  for (const seg of rawPath.split(/[\\/]+/)) {
    if (seg.length === 0 || seg === ".") {
      continue;
    }
    if (seg === "..") {
      depth -= 1;
      if (depth < 0) {
        return true;
      }
    } else {
      depth += 1;
    }
  }
  return false;
}

function assertNoRelativeSymlinkOrJunction(rawPath: string, canonicalWsRoot: string): void {
  const isAbs = path.isAbsolute(rawPath);
  if (!isAbs && hasRelativeEscapeTraversal(rawPath)) {
    throw new PolicyGuardError(
      "POLICY_DENIED",
      `Snapshot target path '${rawPath}' escapes workspace root`,
      { stage: 7, details: { path: rawPath } },
    );
  }

  const resolvedTarget = isAbs ? path.resolve(rawPath) : path.resolve(canonicalWsRoot, rawPath);
  if (!isAbs) {
    const rel = path.relative(canonicalWsRoot, resolvedTarget);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new PolicyGuardError(
        "POLICY_DENIED",
        `Snapshot target path '${rawPath}' escapes workspace root`,
        { stage: 7, details: { path: rawPath } },
      );
    }
  }

  const parsed = path.parse(resolvedTarget);
  const remainder = resolvedTarget.slice(parsed.root.length);
  const allSegments = remainder.split(/[\\/]+/).filter((s) => s.length > 0);

  // Walk prefixes from shallowest to deepest and stop at the FIRST prefix whose native
  // realpath matches `canonicalWsRoot`. This expands Windows 8.3 short prefixes (e.g.
  // `RUNNER~1`) and differing case without traversing symlinks/junctions inside the root.
  let trailingSegments: string[] | null = null;
  let prefix = parsed.root;
  for (let i = 0; i <= allSegments.length; i += 1) {
    if (i > 0) {
      const seg = allSegments[i - 1];
      if (seg === undefined) break;
      prefix = path.join(prefix, seg);
    }

    let realPrefix: string;
    try {
      realPrefix = fsSync.realpathSync.native(prefix);
    } catch {
      break;
    }

    if (pathsEqualForHost(realPrefix, canonicalWsRoot)) {
      trailingSegments = allSegments.slice(i);
      break;
    }
  }

  if (trailingSegments === null) {
    throw new PolicyGuardError(
      "POLICY_DENIED",
      `Snapshot target path '${rawPath}' escapes workspace root`,
      { stage: 7, details: { path: rawPath } },
    );
  }

  let cursor = canonicalWsRoot;
  for (const seg of trailingSegments) {
    cursor = path.join(cursor, seg);
    try {
      const stat = fsSync.lstatSync(cursor);
      if (stat.isSymbolicLink()) {
        throw new PolicyGuardError(
          "BLACKLIST_DENIED",
          `Symlink or NTFS junction rejected during snapshot validation: '${cursor}'`,
          { stage: 7, details: { path: cursor } },
        );
      }
    } catch (err) {
      if (err instanceof PolicyGuardError) {
        throw err;
      }
      // Segment does not exist yet on disk.
      break;
    }
  }
}

function validateManifestEntryStructure(raw: unknown): SnapshotManifest {
  if (raw === null || typeof raw !== "object") {
    throw new PolicyGuardError("VALIDATION_ERROR", "Corrupt snapshot manifest", { stage: 7 });
  }
  const obj = raw as Record<string, unknown>;
  if (obj.version !== 1 || !Array.isArray(obj.entries)) {
    throw new PolicyGuardError("VALIDATION_ERROR", "Unsupported snapshot manifest version", {
      stage: 7,
    });
  }
  return raw as SnapshotManifest;
}

/**
 * Tier-2 Shadow Snapshot & Atomic Rollback Manager (`docs/ARCHITECTURE.md` §6 Stage 7, `docs/DATABASE.md` §4).
 */
export class SnapshotManager {
  readonly snapshotsDir: string;
  private readonly db: DatabaseAdapter;
  private readonly getEffectivePolicy: () => EffectivePolicy;
  private readonly getBlackveilHome: () => string | undefined;
  private readonly actionLogRepo: ActionLogRepository;
  private readonly workspaceRepo: WorkspaceRepository;
  private readonly storageCapBytes: number;
  private readonly now: () => number;
  private readonly workspaceLocks = new Map<string, Promise<void>>();

  constructor(db: DatabaseAdapter, options: SnapshotManagerOptions) {
    this.db = db;
    this.snapshotsDir = path.resolve(options.snapshotsDir);
    this.getEffectivePolicy =
      options.getEffectivePolicy ?? (() => validateAndCompilePolicy({ version: 1 }));
    this.getBlackveilHome = options.getBlackveilHome ?? (() => undefined);
    this.actionLogRepo = options.actionLogRepo ?? new ActionLogRepository(db);
    this.workspaceRepo = options.workspaceRepo ?? new WorkspaceRepository(db);
    this.storageCapBytes = options.storageCapBytes ?? DEFAULT_SNAPSHOT_CAP_BYTES;
    this.now = options.now ?? (() => Date.now());
  }

  private async withWorkspaceMutex<T>(workspaceId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.workspaceLocks.get(workspaceId) ?? Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => gate);
    this.workspaceLocks.set(workspaceId, tail);

    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.workspaceLocks.get(workspaceId) === tail) {
        this.workspaceLocks.delete(workspaceId);
      }
    }
  }

  private validateTargetPath(
    rawPath: string,
    canonicalWsRoot: CanonicalPathResult,
    operation: PathOperation,
    spanId?: string | null,
  ): CanonicalPathResult {
    assertNoRelativeSymlinkOrJunction(rawPath, canonicalWsRoot.canonicalPath);

    const canonical = canonicalizeTargetPath(rawPath, {
      workspaceRoot: canonicalWsRoot.canonicalPath,
    });

    if (!canonicalWsRoot.hadSymlinkOrJunction && canonical.hadSymlinkOrJunction) {
      throw new PolicyGuardError(
        "BLACKLIST_DENIED",
        `Symlink or NTFS junction rejected during snapshot validation: '${rawPath}'`,
        { stage: 7, details: { path: canonical.canonicalPath } },
      );
    }

    if (!isPathWithinRoot(canonical, canonicalWsRoot)) {
      throw new PolicyGuardError(
        "POLICY_DENIED",
        `Target path '${canonical.canonicalPath}' is outside workspace root`,
        { stage: 7, details: { canonical_path: canonical.canonicalPath } },
      );
    }

    const effectivePolicy = this.getEffectivePolicy();
    const blackveilHome = this.getBlackveilHome();
    const hit = checkPathBlacklist(canonical, effectivePolicy, {
      operation,
      ...(blackveilHome !== undefined ? { blackveilHome } : {}),
      ...(spanId !== undefined && spanId !== null ? { spanId } : {}),
    });
    if (hit.blocked) {
      throw new PolicyGuardError("BLACKLIST_DENIED", hit.reason ?? "Path blacklisted", {
        stage: 7,
        details: {
          rule: hit.rule,
          canonical_path: canonical.canonicalPath,
        },
      });
    }

    return canonical;
  }

  /**
   * Captures a pre-mutation shadow snapshot for `input.targetPaths` under `BLACKVEIL_HOME/snapshots/<snapshot_id>/`.
   */
  async capture(input: CaptureSnapshotInput): Promise<SnapshotRecord> {
    const workspace = this.workspaceRepo.getById(input.workspaceId);
    if (!workspace) {
      throw new PolicyGuardError("NOT_FOUND", `Workspace not found: ${input.workspaceId}`, {
        stage: 7,
      });
    }

    const canonicalWsRoot = canonicalizeTargetPath(workspace.rootPath);
    const snapshotId = generateId("snp");
    const createdAt = input.now ?? this.now();
    const kind: SnapshotKind = input.kind ?? "tier2_pre_mutation";
    const snapshotDir = path.join(this.snapshotsDir, snapshotId);
    const blobsDir = path.join(snapshotDir, "blobs");
    const manifestPath = path.join(snapshotDir, "manifest.json");

    // Deduplicate canonical target paths before reading bytes
    const seen = new Set<string>();
    const validatedTargets: CanonicalPathResult[] = [];
    for (const raw of input.targetPaths) {
      const canonical = this.validateTargetPath(raw, canonicalWsRoot, "write", input.spanId);
      if (!seen.has(canonical.normalizedLower)) {
        seen.add(canonical.normalizedLower);
        validatedTargets.push(canonical);
      }
    }

    await fs.mkdir(snapshotDir, { recursive: true });

    const entries: SnapshotManifestEntry[] = [];
    let totalBytes = 0;

    try {
      for (let i = 0; i < validatedTargets.length; i++) {
        const target = validatedTargets[i];
        if (!target) continue;

        const relPath = path.relative(canonicalWsRoot.canonicalPath, target.canonicalPath);
        let stat: fsSync.Stats | null = null;
        try {
          stat = fsSync.lstatSync(target.canonicalPath);
        } catch {
          stat = null;
        }

        if (stat === null) {
          entries.push({
            canonicalPath: target.canonicalPath,
            relativePath: relPath.replace(/\\/g, "/"),
            existed: false,
            sha256: null,
            sizeBytes: 0,
            blobRelPath: null,
          });
          continue;
        }

        if (stat.isSymbolicLink()) {
          throw new PolicyGuardError(
            "BLACKLIST_DENIED",
            `Refusing to snapshot symlink/junction target '${target.canonicalPath}'`,
            { stage: 7 },
          );
        }

        if (!stat.isFile()) {
          throw new PolicyGuardError(
            "VALIDATION_ERROR",
            `Snapshot target '${target.canonicalPath}' is not a regular file`,
            { stage: 7 },
          );
        }

        const bytes = await fs.readFile(target.canonicalPath);
        const digest = sha256Buffer(bytes);
        const blobRelPath = `blobs/${i}.bin`;
        const blobAbsPath = path.join(snapshotDir, blobRelPath);

        await fs.mkdir(blobsDir, { recursive: true });
        await atomicWriteFile(blobAbsPath, bytes);
        totalBytes += bytes.byteLength;

        entries.push({
          canonicalPath: target.canonicalPath,
          relativePath: relPath.replace(/\\/g, "/"),
          existed: true,
          sha256: digest,
          sizeBytes: bytes.byteLength,
          blobRelPath,
        });
      }

      const manifest: SnapshotManifest = {
        version: 1,
        snapshotId,
        workspaceId: workspace.id,
        workspaceRoot: canonicalWsRoot.canonicalPath,
        traceId: input.traceId ?? null,
        spanId: input.spanId ?? null,
        agentId: input.agentId,
        kind,
        createdAt,
        entries,
      };

      const manifestJson = JSON.stringify(manifest, null, 2);
      await atomicWriteFile(manifestPath, manifestJson);

      const redactedAgent = this.db.redactor.redactText(input.agentId).text;

      this.db.transaction(() => {
        this.db.raw
          .prepare(
            `INSERT INTO snapshots (
              snapshot_id, trace_id, span_id, workspace_id, agent_id, kind,
              manifest_path, git_head, file_count, size_bytes, pinned, restored_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)`,
          )
          .run(
            snapshotId,
            input.traceId ?? null,
            input.spanId ?? null,
            workspace.id,
            redactedAgent,
            kind,
            manifestPath,
            input.gitHead ?? null,
            entries.length,
            totalBytes,
            createdAt,
          );
      });

      return {
        snapshotId,
        traceId: input.traceId ?? null,
        spanId: input.spanId ?? null,
        workspaceId: workspace.id,
        agentId: redactedAgent,
        kind,
        manifestPath,
        gitHead: input.gitHead ?? null,
        fileCount: entries.length,
        sizeBytes: totalBytes,
        pinned: false,
        restoredAt: null,
        createdAt,
      };
    } catch (err) {
      await fs.rm(snapshotDir, { recursive: true, force: true }).catch(() => {});
      throw err;
    }
  }

  /**
   * Atomically rolls back all targets recorded in `snapshotId` after re-validating
   * every path against Slice 2A canonicalizer, symlink/junction guards, workspace root, and blacklists.
   */
  async rollback(
    snapshotId: string,
    options: RollbackSnapshotOptions = {},
  ): Promise<RollbackSnapshotResult> {
    const existing = this.getById(snapshotId);
    if (!existing) {
      throw new PolicyGuardError("NOT_FOUND", `Snapshot not found: ${snapshotId}`, { stage: 7 });
    }

    return this.withWorkspaceMutex(existing.workspaceId, async () => {
      const snapshot = this.getById(snapshotId);
      if (!snapshot) {
        throw new PolicyGuardError("NOT_FOUND", `Snapshot not found: ${snapshotId}`, { stage: 7 });
      }

      const workspace = this.workspaceRepo.getById(snapshot.workspaceId);
      if (!workspace) {
        throw new PolicyGuardError("NOT_FOUND", `Workspace not found: ${snapshot.workspaceId}`, {
          stage: 7,
        });
      }

      const canonicalSnapshotsDir = canonicalizeTargetPath(this.snapshotsDir);
      const canonicalManifestPath = canonicalizeTargetPath(snapshot.manifestPath);
      if (
        !isPathWithinRoot(canonicalManifestPath, canonicalSnapshotsDir) ||
        (!canonicalSnapshotsDir.hadSymlinkOrJunction && canonicalManifestPath.hadSymlinkOrJunction)
      ) {
        throw new PolicyGuardError(
          "BLACKLIST_DENIED",
          `Invalid snapshot manifest path: ${snapshot.manifestPath}`,
          { stage: 7 },
        );
      }

      const rawManifestText = await fs.readFile(canonicalManifestPath.canonicalPath, "utf8");
      const manifest = validateManifestEntryStructure(JSON.parse(rawManifestText));
      const canonicalWsRoot = canonicalizeTargetPath(workspace.rootPath);
      const snapshotDir = path.dirname(canonicalManifestPath.canonicalPath);

      interface PreparedRestore {
        targetPath: string;
        existed: boolean;
        bytes: Buffer | null;
      }

      const prepared: PreparedRestore[] = [];

      // Pre-flight validation across ALL entries before touching disk (fail closed).
      for (const entry of manifest.entries) {
        const operation: PathOperation = entry.existed ? "write" : "delete";
        const validated = this.validateTargetPath(
          entry.canonicalPath,
          canonicalWsRoot,
          operation,
          snapshot.spanId,
        );

        // Also validate relativePath matches workspace-relative location (prevents manifest tampering)
        const expectedFromRel = canonicalizeTargetPath(entry.relativePath, {
          workspaceRoot: canonicalWsRoot.canonicalPath,
        });
        if (expectedFromRel.normalizedLower !== validated.normalizedLower) {
          throw new PolicyGuardError(
            "POLICY_DENIED",
            `Snapshot manifest path mismatch for '${entry.relativePath}'`,
            { stage: 7 },
          );
        }

        if (entry.existed) {
          if (!entry.blobRelPath || !entry.sha256) {
            throw new PolicyGuardError("VALIDATION_ERROR", "Snapshot entry missing blob metadata", {
              stage: 7,
            });
          }
          const blobCanonical = canonicalizeTargetPath(
            path.resolve(snapshotDir, entry.blobRelPath),
          );
          if (
            !isPathWithinRoot(blobCanonical, canonicalizeTargetPath(snapshotDir)) ||
            (!canonicalSnapshotsDir.hadSymlinkOrJunction && blobCanonical.hadSymlinkOrJunction)
          ) {
            throw new PolicyGuardError("BLACKLIST_DENIED", "Invalid snapshot blob path", {
              stage: 7,
            });
          }
          const bytes = await fs.readFile(blobCanonical.canonicalPath);
          const actualSha = sha256Buffer(bytes);
          if (actualSha !== entry.sha256) {
            throw new PolicyGuardError(
              "CONFLICT",
              `Snapshot blob checksum mismatch for '${entry.relativePath}'`,
              { stage: 7 },
            );
          }

          if (
            options.forceOnDrift === false &&
            entry.expectedPostSha256 !== undefined &&
            entry.expectedPostSha256 !== null
          ) {
            let currentHash: string | null = null;
            try {
              const currentBytes = await fs.readFile(validated.canonicalPath);
              currentHash = sha256Buffer(currentBytes);
            } catch {
              currentHash = null;
            }
            if (currentHash !== entry.expectedPostSha256) {
              throw new PolicyGuardError(
                "SNAPSHOT_DRIFT",
                `Target '${entry.relativePath}' was modified since snapshot`,
                { stage: 7, details: { path: entry.relativePath } },
              );
            }
          }

          prepared.push({
            targetPath: validated.canonicalPath,
            existed: true,
            bytes,
          });
        } else {
          prepared.push({
            targetPath: validated.canonicalPath,
            existed: false,
            bytes: null,
          });
        }
      }

      let preRestoreSnapshotId: string | null = null;
      if (options.createPreRestoreSnapshot === true && prepared.length > 0) {
        const preSnap = await this.capture({
          workspaceId: workspace.id,
          traceId: snapshot.traceId,
          spanId: snapshot.spanId,
          agentId: options.actor ?? "user:rollback",
          kind: "pre_restore_safety",
          targetPaths: prepared.map((p) => p.targetPath),
        });
        preRestoreSnapshotId = preSnap.snapshotId;
      }

      let restoredFiles = 0;
      let unlinkedFiles = 0;

      for (const item of prepared) {
        // SECURITY: Re-validate target just before each write/unlink to close the
        // TOCTOU window where an external process could swap an ancestor directory
        // for an NTFS junction between pre-flight validation and actual I/O.
        this.validateTargetPath(
          item.targetPath,
          canonicalWsRoot,
          item.existed ? "write" : "delete",
          snapshot.spanId,
        );

        if (item.existed) {
          if (item.bytes === null) {
            throw new PolicyGuardError("INTERNAL_ERROR", "Missing prepared snapshot bytes", {
              stage: 7,
            });
          }
          await atomicWriteFile(item.targetPath, item.bytes);
          restoredFiles += 1;
        } else {
          let stat: fsSync.Stats | null = null;
          try {
            stat = fsSync.lstatSync(item.targetPath);
          } catch {
            stat = null;
          }
          if (stat !== null) {
            if (stat.isSymbolicLink()) {
              throw new PolicyGuardError(
                "BLACKLIST_DENIED",
                `Refusing to unlink symlink/junction '${item.targetPath}'`,
                { stage: 7 },
              );
            }
            if (stat.isFile()) {
              await fs.unlink(item.targetPath);
              unlinkedFiles += 1;
            }
          }
        }
      }

      const restoredAt = this.now();
      this.db.transaction(() => {
        this.db.raw
          .prepare("UPDATE snapshots SET restored_at = ? WHERE snapshot_id = ?")
          .run(restoredAt, snapshotId);
      });

      this.actionLogRepo.append({
        traceId: snapshot.traceId,
        spanId: snapshot.spanId,
        workspaceId: snapshot.workspaceId,
        eventType: "SNAPSHOT_RESTORED",
        actor: options.actor ?? "user:rollback",
        riskTier: 2,
        status: "completed",
        summary: `Restored snapshot ${snapshotId} (restored=${restoredFiles}, unlinked=${unlinkedFiles})`,
        meta: {
          snapshot_id: snapshotId,
          restored_files: restoredFiles,
          unlinked_files: unlinkedFiles,
          pre_restore_snapshot_id: preRestoreSnapshotId,
        },
        createdAt: restoredAt,
      });

      return {
        snapshotId,
        workspaceId: snapshot.workspaceId,
        restoredAt,
        restoredFiles,
        unlinkedFiles,
        preRestoreSnapshotId,
      };
    });
  }

  /**
   * Pins or unpins a snapshot so the chunked pruner never evicts pinned snapshots.
   */
  setPinned(snapshotId: string, pinned: boolean): SnapshotRecord {
    return this.db.transaction(() => {
      const existing = this.getById(snapshotId);
      if (!existing) {
        throw new PolicyGuardError("NOT_FOUND", `Snapshot not found: ${snapshotId}`, { stage: 7 });
      }
      this.db.raw
        .prepare("UPDATE snapshots SET pinned = ? WHERE snapshot_id = ?")
        .run(pinned ? 1 : 0, snapshotId);

      return {
        ...existing,
        pinned,
      };
    });
  }

  getById(snapshotId: string): SnapshotRecord | null {
    const row = this.db
      .prepare<[string], SnapshotRow>("SELECT * FROM snapshots WHERE snapshot_id = ? LIMIT 1")
      .get(snapshotId);
    return row ? mapSnapshotRow(row) : null;
  }

  /**
   * Keyset-paginated listing over `snapshots` (zero `OFFSET`), ordered by `(created_at DESC, snapshot_id DESC)`.
   */
  list(options: ListSnapshotsOptions = {}): ListSnapshotsResult {
    const limit = Math.min(200, Math.max(1, options.limit ?? 50));
    const conditions: string[] = [];
    const params: unknown[] = [];

    if (options.workspaceId !== undefined) {
      conditions.push("workspace_id = ?");
      params.push(options.workspaceId);
    }
    if (options.traceId !== undefined) {
      conditions.push("trace_id = ?");
      params.push(options.traceId);
    }
    if (options.spanId !== undefined) {
      conditions.push("span_id = ?");
      params.push(options.spanId);
    }
    if (options.pinned !== undefined) {
      conditions.push("pinned = ?");
      params.push(options.pinned ? 1 : 0);
    }

    if (options.cursor !== undefined) {
      const decoded = decodeCursor(options.cursor);
      const [cursorCreatedAt, cursorSnapshotId] = decoded.k;
      if (
        decoded.k.length !== 2 ||
        typeof cursorCreatedAt !== "number" ||
        typeof cursorSnapshotId !== "string"
      ) {
        throw new InvalidCursorError("Expected [createdAt, snapshotId] keyset cursor");
      }
      conditions.push("(created_at, snapshot_id) < (?, ?)");
      params.push(cursorCreatedAt, cursorSnapshotId);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    const sql = `SELECT * FROM snapshots ${whereClause} ORDER BY created_at DESC, snapshot_id DESC LIMIT ?`;
    params.push(limit + 1);

    const rows = this.db.prepare<unknown[], SnapshotRow>(sql).all(...params);
    const hasMore = rows.length > limit;
    const pageRows = hasMore ? rows.slice(0, limit) : rows;
    const items = pageRows.map(mapSnapshotRow);

    const last = items[items.length - 1];
    const nextCursor =
      hasMore && last !== undefined ? encodeCursor([last.createdAt, last.snapshotId]) : null;

    const usageRow =
      options.workspaceId !== undefined
        ? this.db
            .prepare<[string], { total: number }>(
              "SELECT COALESCE(SUM(size_bytes), 0) AS total FROM snapshots WHERE workspace_id = ?",
            )
            .get(options.workspaceId)
        : this.db
            .prepare<[], { total: number }>(
              "SELECT COALESCE(SUM(size_bytes), 0) AS total FROM snapshots",
            )
            .get();

    return {
      items,
      hasMore,
      nextCursor,
      storageUsedBytes: usageRow?.total ?? 0,
      storageCapBytes: this.storageCapBytes,
    };
  }

  /**
   * Removes snapshot directories on disk for unpinned rows deleted by `PruningScheduler`.
   */
  cleanupPrunedArtifacts(
    pruned: ReadonlyArray<{ snapshotId: string; manifestPath: string }>,
  ): void {
    const canonicalRoot = canonicalizeTargetPath(this.snapshotsDir);
    for (const item of pruned) {
      const targetDir = path.join(this.snapshotsDir, item.snapshotId);
      try {
        const canonicalDir = canonicalizeTargetPath(targetDir);
        if (
          isPathWithinRoot(canonicalDir, canonicalRoot) &&
          canonicalDir.normalizedLower !== canonicalRoot.normalizedLower
        ) {
          fsSync.rmSync(canonicalDir.canonicalPath, { recursive: true, force: true });
        }
      } catch {
        // Best-effort artifact cleanup
      }
    }
  }
}
