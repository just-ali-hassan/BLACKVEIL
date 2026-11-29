import { createHash } from "node:crypto";
import fsSync from "node:fs";
import path from "node:path";
import { generateId } from "@blackveil/shared";
import type { DatabaseAdapter } from "../database.js";
import { WorkspaceConflictError, WorkspaceNotFoundError } from "../errors.js";

export type TrustPreset = "strict" | "balanced" | "dev_fast";

export interface WorkspaceRecord {
  id: string;
  rootPath: string;
  wsHash10: string;
  name: string;
  trustPreset: TrustPreset;
  lastSyncHash: string | null;
  lastSyncAt: number | null;
  createdAt: number;
  updatedAt: number;
}

interface WorkspaceRow {
  id: string;
  root_path: string;
  ws_hash_10: string;
  name: string;
  trust_preset: TrustPreset;
  last_sync_hash: string | null;
  last_sync_at: number | null;
  created_at: number;
  updated_at: number;
}

export interface RegisterWorkspaceInput {
  rootPath: string;
  name?: string;
  trustPreset?: TrustPreset;
}

export interface UpdateWorkspaceInput {
  name?: string;
  trustPreset?: TrustPreset;
}

/**
 * Canonicalizes a Windows/POSIX workspace root path (resolving symlinks/junctions
 * and canonical casing when the path exists on disk).
 */
export function canonicalizeWorkspacePath(rawPath: string): string {
  const resolved = path.resolve(rawPath);
  let canonical = resolved;
  if (fsSync.existsSync(resolved)) {
    try {
      canonical = fsSync.realpathSync.native(resolved);
    } catch {
      canonical = resolved;
    }
  }
  const parsed = path.parse(canonical);
  if (
    canonical.length > parsed.root.length &&
    (canonical.endsWith("\\") || canonical.endsWith("/"))
  ) {
    canonical = canonical.slice(0, -1);
  }
  return canonical;
}

/**
 * Computes the 10-character lowercase hex workspace hash (`ws_hash_10`)
 * from the case-folded canonical path.
 */
export function computeWorkspaceHash10(canonicalPath: string): string {
  return createHash("sha256")
    .update(canonicalPath.toLowerCase(), "utf8")
    .digest("hex")
    .slice(0, 10);
}

function mapWorkspaceRow(row: WorkspaceRow): WorkspaceRecord {
  return {
    id: row.id,
    rootPath: row.root_path,
    wsHash10: row.ws_hash_10,
    name: row.name,
    trustPreset: row.trust_preset,
    lastSyncHash: row.last_sync_hash,
    lastSyncAt: row.last_sync_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class WorkspaceRepository {
  private readonly db: DatabaseAdapter;

  constructor(db: DatabaseAdapter) {
    this.db = db;
  }

  register(input: RegisterWorkspaceInput): WorkspaceRecord {
    const canonicalPath = canonicalizeWorkspacePath(input.rootPath);
    const wsHash10 = computeWorkspaceHash10(canonicalPath);
    const rawName = input.name?.trim() || path.basename(canonicalPath) || canonicalPath;
    const redactedName = this.db.redactor.redactText(rawName).text;
    const trustPreset = input.trustPreset ?? "balanced";
    const now = Date.now();
    const id = generateId("ws");

    return this.db.transaction(() => {
      const existing = this.db
        .prepare<[string], WorkspaceRow>("SELECT * FROM workspaces WHERE root_path = ? LIMIT 1")
        .get(canonicalPath);

      if (existing) {
        throw new WorkspaceConflictError(canonicalPath);
      }

      this.db
        .prepare(
          `INSERT INTO workspaces (
            id, root_path, ws_hash_10, name, trust_preset,
            last_sync_hash, last_sync_at, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, ?)`,
        )
        .run(id, canonicalPath, wsHash10, redactedName, trustPreset, now, now);

      return {
        id,
        rootPath: canonicalPath,
        wsHash10,
        name: redactedName,
        trustPreset,
        lastSyncHash: null,
        lastSyncAt: null,
        createdAt: now,
        updatedAt: now,
      };
    });
  }

  getById(id: string): WorkspaceRecord | null {
    const row = this.db
      .prepare<[string], WorkspaceRow>("SELECT * FROM workspaces WHERE id = ? LIMIT 1")
      .get(id);
    return row ? mapWorkspaceRow(row) : null;
  }

  findByRootPath(rootPath: string): WorkspaceRecord | null {
    const canonicalPath = canonicalizeWorkspacePath(rootPath);
    const row = this.db
      .prepare<[string], WorkspaceRow>("SELECT * FROM workspaces WHERE root_path = ? LIMIT 1")
      .get(canonicalPath);
    return row ? mapWorkspaceRow(row) : null;
  }

  list(): WorkspaceRecord[] {
    const rows = this.db
      .prepare<[], WorkspaceRow>("SELECT * FROM workspaces ORDER BY created_at ASC, id ASC")
      .all();
    return rows.map(mapWorkspaceRow);
  }

  update(id: string, patch: UpdateWorkspaceInput): WorkspaceRecord {
    return this.db.transaction(() => {
      const existing = this.getById(id);
      if (!existing) {
        throw new WorkspaceNotFoundError(id);
      }

      const nextName =
        patch.name !== undefined
          ? this.db.redactor.redactText(patch.name.trim() || existing.name).text
          : existing.name;
      const nextPreset = patch.trustPreset ?? existing.trustPreset;
      const now = Date.now();

      this.db
        .prepare("UPDATE workspaces SET name = ?, trust_preset = ?, updated_at = ? WHERE id = ?")
        .run(nextName, nextPreset, now, id);

      return {
        ...existing,
        name: nextName,
        trustPreset: nextPreset,
        updatedAt: now,
      };
    });
  }

  updateSyncState(id: string, lastSyncHash: string, lastSyncAt: number): void {
    this.db.transaction(() => {
      const res = this.db
        .prepare(
          "UPDATE workspaces SET last_sync_hash = ?, last_sync_at = ?, updated_at = ? WHERE id = ?",
        )
        .run(lastSyncHash, lastSyncAt, lastSyncAt, id);
      if (res.changes === 0) {
        throw new WorkspaceNotFoundError(id);
      }
    });
  }

  delete(id: string): boolean {
    return this.db.transaction(() => {
      const res = this.db.prepare("DELETE FROM workspaces WHERE id = ?").run(id);
      return res.changes > 0;
    });
  }
}
