import { createHash } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type BetterSqlite3 from "better-sqlite3";
import { renameWithRetry } from "../internal/atomic-fs.js";
import {
  MigrationChecksumError,
  MigrationDowngradeError,
  MigrationMismatchError,
} from "./errors.js";

export interface MigrationDefinition {
  version: number;
  name: string;
  filename: string;
  sql: string;
  checksumSha256: string;
  disableFk: boolean;
}

export interface MigrationRunResult {
  previousVersion: number;
  currentVersion: number;
  appliedVersions: number[];
  backupPath: string | null;
}

const MIGRATION_FILE_REGEX = /^(\d{4})_([a-z0-9_]+)\.sql$/i;
const BACKUP_FILE_REGEX = /^brain\.db\.v\d+\.\d+\.bak$/;
const MAX_PRE_MIGRATION_BACKUPS = 3;

export function resolveDefaultMigrationsDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, "migrations"),
    path.resolve(here, "memory", "migrations"),
    path.resolve(here, "..", "migrations"),
    path.resolve(here, "..", "src", "memory", "migrations"),
  ];

  for (const candidate of candidates) {
    if (fsSync.existsSync(path.join(candidate, "0001_initial.sql"))) {
      return candidate;
    }
  }

  throw new MigrationMismatchError(
    `Unable to locate SQL migrations directory. Checked: ${candidates.join(", ")}`,
  );
}

function normalizeSqlForChecksum(sql: string): string {
  return sql.replace(/\r\n/g, "\n");
}

export function computeMigrationChecksum(sql: string): string {
  return createHash("sha256").update(normalizeSqlForChecksum(sql), "utf8").digest("hex");
}

export function loadMigrations(
  migrationsDir = resolveDefaultMigrationsDir(),
): MigrationDefinition[] {
  if (!fsSync.existsSync(migrationsDir)) {
    throw new MigrationMismatchError(`Migrations directory does not exist: ${migrationsDir}`);
  }

  const entries = fsSync.readdirSync(migrationsDir, { withFileTypes: true });
  const migrations: MigrationDefinition[] = [];
  const seenVersions = new Set<number>();

  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const match = MIGRATION_FILE_REGEX.exec(entry.name);
    if (!match) continue;

    const version = Number.parseInt(match[1] ?? "", 10);
    const name = match[2] ?? "";
    if (!Number.isInteger(version) || version <= 0) continue;
    if (seenVersions.has(version)) {
      throw new MigrationMismatchError(`Duplicate migration version detected: ${version}`);
    }
    seenVersions.add(version);

    const filePath = path.join(migrationsDir, entry.name);
    const sql = fsSync.readFileSync(filePath, "utf8");
    const checksumSha256 = computeMigrationChecksum(sql);
    const disableFk = sql.includes("-- pragma:disable_fk");

    migrations.push({
      version,
      name,
      filename: entry.name,
      sql,
      checksumSha256,
      disableFk,
    });
  }

  migrations.sort((a, b) => a.version - b.version);

  if (migrations.length === 0) {
    throw new MigrationMismatchError(`No SQL migrations found in: ${migrationsDir}`);
  }

  return migrations;
}

async function createPreMigrationBackup(
  db: BetterSqlite3.Database,
  backupsDir: string,
  previousVersion: number,
): Promise<string> {
  await fs.mkdir(backupsDir, { recursive: true });
  const ts = Date.now();
  const finalName = `brain.db.v${previousVersion}.${ts}.bak`;
  const finalPath = path.join(backupsDir, finalName);
  const tmpPath = `${finalPath}.tmp`;

  try {
    await db.backup(tmpPath);
    await renameWithRetry(tmpPath, finalPath);
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => {});
    throw err;
  }

  // Retain only the last 3 pre-migration backups
  const existing = await fs.readdir(backupsDir, { withFileTypes: true });
  const matching = existing
    .filter((e) => e.isFile() && BACKUP_FILE_REGEX.test(e.name))
    .map((e) => e.name)
    .sort();

  const excess = matching.length - MAX_PRE_MIGRATION_BACKUPS;
  for (let i = 0; i < excess; i++) {
    const oldFile = matching[i];
    if (oldFile) {
      await fs.unlink(path.join(backupsDir, oldFile)).catch(() => {});
    }
  }

  return finalPath;
}

export interface RunMigrationsOptions {
  backupsDir: string;
  migrationsDir?: string;
  migrations?: readonly MigrationDefinition[];
}

/**
 * Runs forward-only SQL migrations inside `BEGIN IMMEDIATE` transactions with:
 * - Downgrade guard (`PRAGMA user_version` > max known version)
 * - SHA-256 checksum verification of already-applied migrations
 * - Automatic online pre-migration `db.backup()` retaining last 3 backups
 */
export async function runMigrations(
  db: BetterSqlite3.Database,
  options: RunMigrationsOptions,
): Promise<MigrationRunResult> {
  const migrations = options.migrations
    ? [...options.migrations].sort((a, b) => a.version - b.version)
    : loadMigrations(options.migrationsDir);

  if (migrations.length === 0) {
    throw new MigrationMismatchError("Migration list cannot be empty");
  }

  const maxKnownVersion = migrations[migrations.length - 1]?.version ?? 0;
  const currentUserVersion = db.pragma("user_version", { simple: true }) as number;

  if (currentUserVersion > maxKnownVersion) {
    throw new MigrationDowngradeError(currentUserVersion, maxKnownVersion);
  }

  const hasSchemaMigrationsTable =
    db
      .prepare(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations' LIMIT 1",
      )
      .get() !== undefined;

  if (currentUserVersion > 0 && !hasSchemaMigrationsTable) {
    throw new MigrationMismatchError(
      `Database reports user_version=${currentUserVersion} but schema_migrations table is missing`,
    );
  }

  const migrationMap = new Map<number, MigrationDefinition>(migrations.map((m) => [m.version, m]));

  const appliedVersionsSet = new Set<number>();

  if (hasSchemaMigrationsTable) {
    const appliedRows = db
      .prepare("SELECT version, name, checksum_sha256 FROM schema_migrations ORDER BY version ASC")
      .all() as Array<{ version: number; name: string; checksum_sha256: string }>;

    for (const row of appliedRows) {
      const known = migrationMap.get(row.version);
      if (!known) {
        if (row.version > maxKnownVersion) {
          throw new MigrationDowngradeError(row.version, maxKnownVersion);
        }
        throw new MigrationMismatchError(
          `Applied migration version ${row.version} (${row.name}) is missing from disk`,
        );
      }
      if (known.checksumSha256 !== row.checksum_sha256) {
        throw new MigrationChecksumError(row.version, row.checksum_sha256, known.checksumSha256);
      }
      appliedVersionsSet.add(row.version);
    }
  }

  const pending = migrations.filter(
    (m) => m.version > currentUserVersion && !appliedVersionsSet.has(m.version),
  );

  if (pending.length === 0) {
    return {
      previousVersion: currentUserVersion,
      currentVersion: currentUserVersion,
      appliedVersions: [],
      backupPath: null,
    };
  }

  let backupPath: string | null = null;
  if (currentUserVersion > 0) {
    backupPath = await createPreMigrationBackup(db, options.backupsDir, currentUserVersion);
  }

  const appliedNow: number[] = [];

  for (const migration of pending) {
    if (migration.disableFk) {
      db.pragma("foreign_keys = OFF");
    }

    try {
      const applyTx = db.transaction(() => {
        const now = Date.now();
        db.exec(migration.sql);

        db.prepare(
          "INSERT INTO schema_migrations (version, name, checksum_sha256, applied_at) VALUES (?, ?, ?, ?)",
        ).run(migration.version, migration.name, migration.checksumSha256, now);

        db.prepare(
          `INSERT INTO brain_meta (key, value, updated_at)
           VALUES ('schema_version', ?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
        ).run(String(migration.version), now);

        db.pragma(`user_version = ${migration.version}`);

        if (migration.disableFk) {
          const fkViolations = db.pragma("foreign_key_check") as unknown[];
          if (fkViolations.length > 0) {
            throw new MigrationMismatchError(
              `Foreign key violation after migration ${migration.version}: ${JSON.stringify(fkViolations[0])}`,
            );
          }
        }
      });

      applyTx.immediate();
      appliedNow.push(migration.version);
    } finally {
      if (migration.disableFk) {
        db.pragma("foreign_keys = ON");
      }
    }
  }

  const finalVersion = db.pragma("user_version", { simple: true }) as number;
  return {
    previousVersion: currentUserVersion,
    currentVersion: finalVersion,
    appliedVersions: appliedNow,
    backupPath,
  };
}
