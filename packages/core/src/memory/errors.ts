export class DatabaseCorruptionError extends Error {
  readonly code = "DB_CORRUPT" as const;
  readonly dbPath: string;
  readonly quarantineDir: string;

  constructor(dbPath: string, quarantineDir: string, reason: string) {
    super(
      `brain.db failed PRAGMA quick_check (${reason}). Quarantined database files to "${quarantineDir}". ` +
        `Recover with: blackveil db restore <latest_backup> (or inspect with sqlite3 .recover).`,
    );
    this.name = "DatabaseCorruptionError";
    this.dbPath = dbPath;
    this.quarantineDir = quarantineDir;
  }
}

export class MigrationDowngradeError extends Error {
  readonly code = "MIGRATION_DOWNGRADE" as const;
  readonly dbVersion: number;
  readonly maxSupportedVersion: number;

  constructor(dbVersion: number, maxSupportedVersion: number) {
    super(
      `Database schema user_version (${dbVersion}) is newer than this binary's highest known migration (${maxSupportedVersion}). Refusing downgrade.`,
    );
    this.name = "MigrationDowngradeError";
    this.dbVersion = dbVersion;
    this.maxSupportedVersion = maxSupportedVersion;
  }
}

export class MigrationChecksumError extends Error {
  readonly code = "MIGRATION_CHECKSUM_MISMATCH" as const;
  readonly version: number;

  constructor(version: number, expected: string, actual: string) {
    super(
      `Applied migration ${version} checksum mismatch (expected ${expected}, got ${actual}). Refusing to start against modified migration history.`,
    );
    this.name = "MigrationChecksumError";
    this.version = version;
  }
}

export class MigrationMismatchError extends Error {
  readonly code = "MIGRATION_MISSING" as const;

  constructor(message: string) {
    super(message);
    this.name = "MigrationMismatchError";
  }
}

export class WorkspaceConflictError extends Error {
  readonly code = "CONFLICT" as const;

  constructor(rootPath: string) {
    super(`Workspace is already registered at canonical path: ${rootPath}`);
    this.name = "WorkspaceConflictError";
  }
}

export class WorkspaceNotFoundError extends Error {
  readonly code = "NOT_FOUND" as const;

  constructor(workspaceId: string) {
    super(`Workspace not found: ${workspaceId}`);
    this.name = "WorkspaceNotFoundError";
  }
}

export class MemoryNotFoundError extends Error {
  readonly code = "NOT_FOUND" as const;

  constructor(memoryId: string) {
    super(`Memory not found: ${memoryId}`);
    this.name = "MemoryNotFoundError";
  }
}
