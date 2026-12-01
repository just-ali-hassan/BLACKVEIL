import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import BetterSqlite3 from "better-sqlite3";
import { renameWithRetry } from "../internal/atomic-fs.js";
import { SecretRedactionFilter } from "../redaction/filter.js";
import { type CrashRecoverySummary, runStartupCrashRecovery } from "./crash-recovery.js";
import { DatabaseCorruptionError } from "./errors.js";
import { type MigrationDefinition, type MigrationRunResult, runMigrations } from "./migrations.js";
import { type SqliteVecLoader, VectorIndexManager } from "./vector-index.js";

export interface DatabaseOpenOptions {
  dbPath: string;
  backupsDir?: string;
  synchronous?: "NORMAL" | "FULL";
  redactor?: SecretRedactionFilter;
  migrationsDir?: string;
  migrations?: readonly MigrationDefinition[];
  runMigrations?: boolean;
  runCrashRecovery?: boolean;
  enableVectorExtension?: boolean;
  sqliteVecLoader?: SqliteVecLoader;
  onVectorWarning?: (message: string, meta?: Record<string, unknown>) => void;
}

const DB_SIDECAR_SUFFIXES = ["", "-wal", "-shm"] as const;
const SQLITE_HEADER_MAGIC = "SQLite format 3\0";

async function hasValidSqliteHeader(dbPath: string): Promise<boolean> {
  let handle: fs.FileHandle | undefined;
  try {
    handle = await fs.open(dbPath, "r");
    const buf = Buffer.alloc(16);
    const { bytesRead } = await handle.read(buf, 0, 16, 0);
    if (bytesRead < 16) return false;
    return buf.toString("ascii") === SQLITE_HEADER_MAGIC;
  } catch {
    return false;
  } finally {
    await handle?.close().catch(() => {});
  }
}

async function quarantineCorruptDatabase(dbPath: string, backupsDir: string): Promise<string> {
  const quarantineDir = path.join(backupsDir, `corrupt.${Date.now()}`);
  await fs.mkdir(quarantineDir, { recursive: true });

  for (const suffix of DB_SIDECAR_SUFFIXES) {
    const src = `${dbPath}${suffix}`;
    if (!fsSync.existsSync(src)) continue;
    const dest = path.join(quarantineDir, path.basename(src));
    try {
      await renameWithRetry(src, dest);
    } catch {
      await fs.copyFile(src, dest);
      await fs.unlink(src).catch(() => {});
    }
  }

  return quarantineDir;
}

function applyMandatoryPragmas(
  db: BetterSqlite3.Database,
  synchronous: "NORMAL" | "FULL",
  isFreshDb: boolean,
): void {
  if (isFreshDb) {
    db.pragma("auto_vacuum = INCREMENTAL");
  }
  db.pragma("journal_mode = WAL");
  db.pragma(`synchronous = ${synchronous}`);
  db.pragma("busy_timeout = 5000");
  db.pragma("foreign_keys = ON");
  db.pragma("auto_vacuum = INCREMENTAL");
  db.pragma("cache_size = -16000");
  db.pragma("journal_size_limit = 67108864");
  db.pragma("temp_store = MEMORY");
}

function verifyQuickCheck(db: BetterSqlite3.Database): void {
  const rows = db.pragma("quick_check") as Array<{ quick_check?: string }>;
  if (rows.length !== 1 || rows[0]?.quick_check !== "ok") {
    const summary = rows.map((r) => r.quick_check ?? "unknown").join("; ");
    throw new Error(`quick_check returned: ${summary || "empty"}`);
  }
}

/**
 * Single-writer SQLite `brain.db` adapter over synchronous `better-sqlite3`
 * (`docs/DATABASE.md` §1, §6.2, §7).
 */
export class DatabaseAdapter {
  readonly dbPath: string;
  readonly backupsDir: string;
  readonly redactor: SecretRedactionFilter;
  readonly migrationResult: MigrationRunResult | null;
  readonly crashRecovery: CrashRecoverySummary | null;
  readonly vectorIndex: VectorIndexManager;

  private readonly db: BetterSqlite3.Database;
  private readonly stmtCache = new Map<string, BetterSqlite3.Statement>();
  private closed = false;

  private constructor(
    db: BetterSqlite3.Database,
    dbPath: string,
    backupsDir: string,
    redactor: SecretRedactionFilter,
    migrationResult: MigrationRunResult | null,
    crashRecovery: CrashRecoverySummary | null,
    vectorOptions: {
      loader?: SqliteVecLoader;
      onWarning?: (message: string, meta?: Record<string, unknown>) => void;
    },
  ) {
    this.db = db;
    this.dbPath = dbPath;
    this.backupsDir = backupsDir;
    this.redactor = redactor;
    this.migrationResult = migrationResult;
    this.crashRecovery = crashRecovery;
    this.vectorIndex = new VectorIndexManager(this, vectorOptions);
  }

  /**
   * Opens `brain.db` with fail-closed `PRAGMA quick_check` corruption quarantine,
   * mandatory startup pragmas, forward-only migrations, and crash recovery.
   */
  static async open(options: DatabaseOpenOptions): Promise<DatabaseAdapter> {
    const dbPath = path.resolve(options.dbPath);
    const backupsDir = path.resolve(
      options.backupsDir ?? path.join(path.dirname(dbPath), "backups"),
    );
    const synchronous = options.synchronous ?? "NORMAL";
    const redactor = options.redactor ?? new SecretRedactionFilter();
    const shouldMigrate = options.runMigrations ?? true;
    const shouldRecover = options.runCrashRecovery ?? true;

    await fs.mkdir(path.dirname(dbPath), { recursive: true });

    const existedBeforeOpen = fsSync.existsSync(dbPath) && fsSync.statSync(dbPath).size > 0;
    let db: BetterSqlite3.Database | undefined;

    try {
      if (existedBeforeOpen && !(await hasValidSqliteHeader(dbPath))) {
        throw new Error("Invalid SQLite database file header");
      }

      db = new BetterSqlite3(dbPath);
      db.pragma("busy_timeout = 5000");

      if (existedBeforeOpen) {
        verifyQuickCheck(db);
      }

      applyMandatoryPragmas(db, synchronous, !existedBeforeOpen);

      if (!existedBeforeOpen) {
        verifyQuickCheck(db);
      }
    } catch (err) {
      if (db) {
        try {
          db.close();
        } catch {
          // ignore close failure on corrupt db
        }
      }
      if (existedBeforeOpen) {
        const quarantineDir = await quarantineCorruptDatabase(dbPath, backupsDir);
        const reason = err instanceof Error ? err.message : String(err);
        throw new DatabaseCorruptionError(dbPath, quarantineDir, reason);
      }
      throw err;
    }

    let migrationResult: MigrationRunResult | null = null;
    let crashRecovery: CrashRecoverySummary | null = null;

    try {
      if (shouldMigrate) {
        const migOpts = {
          backupsDir,
          ...(options.migrationsDir !== undefined ? { migrationsDir: options.migrationsDir } : {}),
          ...(options.migrations !== undefined ? { migrations: options.migrations } : {}),
        };
        migrationResult = await runMigrations(db, migOpts);
      }

      if (shouldRecover && shouldMigrate) {
        crashRecovery = runStartupCrashRecovery(db);
      }

      db.pragma("optimize(0x10002)");
    } catch (err) {
      try {
        db.close();
      } catch {
        // ignore close failure after migration/recovery error
      }
      throw err;
    }

    const adapter = new DatabaseAdapter(
      db,
      dbPath,
      backupsDir,
      redactor,
      migrationResult,
      crashRecovery,
      {
        ...(options.sqliteVecLoader !== undefined ? { loader: options.sqliteVecLoader } : {}),
        ...(options.onVectorWarning !== undefined ? { onWarning: options.onVectorWarning } : {}),
      },
    );
    await adapter.vectorIndex.initialize(Boolean(options.enableVectorExtension));
    return adapter;
  }

  get isClosed(): boolean {
    return this.closed;
  }

  /**
   * Returns the underlying `better-sqlite3` handle for internal repositories/tests.
   */
  get raw(): BetterSqlite3.Database {
    this.assertOpen();
    return this.db;
  }

  /**
   * Compiles and caches a `better-sqlite3` prepared `Statement` for reuse.
   */
  prepare<BindParameters extends unknown[] | Record<string, unknown> = unknown[], Result = unknown>(
    sql: string,
  ): BetterSqlite3.Statement<BindParameters, Result> {
    this.assertOpen();
    let stmt = this.stmtCache.get(sql);
    if (!stmt) {
      stmt = this.db.prepare(sql);
      this.stmtCache.set(sql, stmt);
    }
    return stmt as BetterSqlite3.Statement<BindParameters, Result>;
  }

  /**
   * Executes `fn` inside a `BEGIN IMMEDIATE` transaction (preventing SQLITE_BUSY lock upgrades).
   */
  transaction<T>(fn: () => T): T {
    this.assertOpen();
    const tx = this.db.transaction(fn);
    return tx.immediate();
  }

  /**
   * Executes `EXPLAIN QUERY PLAN` for automated index/query-plan verification.
   */
  explainQueryPlan(
    sql: string,
    ...params: unknown[]
  ): Array<{ id: number; parent: number; notused: number; detail: string }> {
    this.assertOpen();
    return this.db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...params) as Array<{
      id: number;
      parent: number;
      notused: number;
      detail: string;
    }>;
  }

  /**
   * Returns current SQLite database file size in bytes (`page_count * page_size`).
   */
  getDatabaseByteSize(): number {
    this.assertOpen();
    const pageCount = this.db.pragma("page_count", { simple: true }) as number;
    const pageSize = this.db.pragma("page_size", { simple: true }) as number;
    return pageCount * pageSize;
  }

  /**
   * Runs `PRAGMA optimize`, blocking `PRAGMA wal_checkpoint(TRUNCATE)`, and closes `brain.db`.
   */
  close(): void {
    if (this.closed) return;
    this.stmtCache.clear();
    try {
      this.db.pragma("optimize");
      this.db.pragma("wal_checkpoint(TRUNCATE)");
    } finally {
      this.db.close();
      this.closed = true;
    }
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new Error("DatabaseAdapter is already closed");
    }
  }
}
