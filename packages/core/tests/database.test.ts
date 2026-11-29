import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { generateId } from "@blackveil/shared";
import BetterSqlite3 from "better-sqlite3";
import { afterEach, describe, expect, it } from "vitest";
import {
  ActionLogRepository,
  computeMigrationChecksum,
  DatabaseAdapter,
  DatabaseCorruptionError,
  loadMigrations,
  MemoryRepository,
  MigrationChecksumError,
  MigrationDowngradeError,
  PruningScheduler,
  SecretRedactionFilter,
  WorkspaceConflictError,
  WorkspaceRepository,
} from "../src/index.js";

const tempDirs: string[] = [];
const openDbs: DatabaseAdapter[] = [];

async function createTempHome(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "blackveil-core-db-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (openDbs.length > 0) {
    const db = openDbs.pop();
    if (db && !db.isClosed) {
      db.close();
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      await fs.rm(dir, { recursive: true, force: true });
    }
  }
});

describe("SQLite brain.db Engine & Repositories", () => {
  it("applies mandatory startup pragmas, 0001_initial.sql schema, and checkpoints WAL on close", async () => {
    const home = await createTempHome();
    const dbPath = path.join(home, "brain.db");
    const db = await DatabaseAdapter.open({ dbPath });
    openDbs.push(db);

    expect(db.raw.pragma("journal_mode", { simple: true })).toBe("wal");
    expect(db.raw.pragma("foreign_keys", { simple: true })).toBe(1);
    expect(db.raw.pragma("auto_vacuum", { simple: true })).toBe(2); // INCREMENTAL
    expect(db.raw.pragma("cache_size", { simple: true })).toBe(-16000);
    expect(db.raw.pragma("journal_size_limit", { simple: true })).toBe(67108864);
    expect(db.raw.pragma("temp_store", { simple: true })).toBe(2); // MEMORY
    expect(db.raw.pragma("busy_timeout", { simple: true })).toBe(5000);
    expect(db.raw.pragma("user_version", { simple: true })).toBe(1);

    const tables = db.raw
      .prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'memories_fts%' ORDER BY name",
      )
      .all() as Array<{ name: string }>;

    expect(tables.map((t) => t.name)).toEqual([
      "action_logs",
      "approvals",
      "brain_meta",
      "embedding_jobs",
      "file_locks",
      "memories",
      "schema_migrations",
      "snapshots",
      "spans",
      "traces",
      "workspaces",
      "worktrees",
    ]);

    const ftsRow = db.raw
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'memories_fts'")
      .get();
    expect(ftsRow).toBeDefined();

    db.close();
    expect(db.isClosed).toBe(true);
    // WAL checkpoint(TRUNCATE) + close removes/truncates sidecar files cleanly
    expect(fsSync.existsSync(`${dbPath}-wal`)).toBe(false);
  });

  it("loads bundled 0001_initial.sql from packaged tsdown dist output", async () => {
    const distMemoryPath = path.resolve(import.meta.dirname, "../dist/memory.js");
    if (!fsSync.existsSync(distMemoryPath)) {
      throw new Error(`Expected built bundle at ${distMemoryPath}; run pnpm build first`);
    }
    const distMemory = (await import(
      "../dist/memory.js"
    )) as typeof import("../src/memory/index.js");
    const home = await createTempHome();
    const dbPath = path.join(home, "dist-brain.db");
    const db = await distMemory.DatabaseAdapter.open({ dbPath });
    expect(db.migrationResult?.currentVersion).toBe(1);
    db.close();
  });

  it("fails closed on migration checksum mismatch and schema downgrade attempts", async () => {
    const home = await createTempHome();
    const dbPath = path.join(home, "brain.db");
    const db = await DatabaseAdapter.open({ dbPath });
    db.close();

    // Tamper with applied migration checksum in schema_migrations
    const rawDb = new BetterSqlite3(dbPath);
    rawDb
      .prepare("UPDATE schema_migrations SET checksum_sha256 = ? WHERE version = 1")
      .run("0".repeat(64));
    rawDb.close();

    await expect(DatabaseAdapter.open({ dbPath })).rejects.toThrow(MigrationChecksumError);

    // Fix checksum, then bump user_version to simulate downgrade
    const rawDb2 = new BetterSqlite3(dbPath);
    const realChecksum = loadMigrations()[0]?.checksumSha256 ?? "";
    rawDb2
      .prepare("UPDATE schema_migrations SET checksum_sha256 = ? WHERE version = 1")
      .run(realChecksum);
    rawDb2.pragma("user_version = 99");
    rawDb2.close();

    await expect(DatabaseAdapter.open({ dbPath })).rejects.toThrow(MigrationDowngradeError);
  });

  it("creates pre-migration online backup and retains only the last 3 backups", async () => {
    const home = await createTempHome();
    const dbPath = path.join(home, "brain.db");
    const backupsDir = path.join(home, "backups");
    const baseMigrations = loadMigrations();

    // Open at v1
    const db1 = await DatabaseAdapter.open({ dbPath, backupsDir, migrations: baseMigrations });
    db1.close();

    // Apply v2, v3, v4, v5 incrementally to trigger 4 pre-migration backups
    const extraSql = (v: number) => `CREATE TABLE test_v${v} (id INTEGER PRIMARY KEY) STRICT;`;
    let current = [...baseMigrations];
    for (const v of [2, 3, 4, 5]) {
      const sql = extraSql(v);
      current = [
        ...current,
        {
          version: v,
          name: `add_v${v}`,
          filename: `000${v}_add_v${v}.sql`,
          sql,
          checksumSha256: computeMigrationChecksum(sql),
          disableFk: false,
        },
      ];
      // Small delay so timestamps differ monotonically
      await new Promise((r) => setTimeout(r, 15));
      const db = await DatabaseAdapter.open({ dbPath, backupsDir, migrations: current });
      expect(db.migrationResult?.backupPath).toBeTruthy();
      expect(db.migrationResult?.currentVersion).toBe(v);
      db.close();
    }

    const backups = (await fs.readdir(backupsDir)).filter((f) =>
      /^brain\.db\.v\d+\.\d+\.bak$/.test(f),
    );
    expect(backups).toHaveLength(3);
  });

  it("quarantines corrupt brain.db + -wal + -shm into backups/corrupt.<ts>/ and fails closed", async () => {
    const home = await createTempHome();
    const dbPath = path.join(home, "brain.db");
    const backupsDir = path.join(home, "backups");

    await fs.writeFile(dbPath, "NOT A VALID SQLITE DATABASE HEADER CORRUPTION");
    await fs.writeFile(`${dbPath}-wal`, "corrupt-wal-bytes");
    await fs.writeFile(`${dbPath}-shm`, "corrupt-shm-bytes");

    let caught: unknown;
    try {
      await DatabaseAdapter.open({ dbPath, backupsDir });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(DatabaseCorruptionError);
    const err = caught as DatabaseCorruptionError;
    expect(fsSync.existsSync(dbPath)).toBe(false);
    expect(fsSync.existsSync(`${dbPath}-wal`)).toBe(false);
    expect(fsSync.existsSync(`${dbPath}-shm`)).toBe(false);

    expect(fsSync.existsSync(path.join(err.quarantineDir, "brain.db"))).toBe(true);
    expect(fsSync.existsSync(path.join(err.quarantineDir, "brain.db-wal"))).toBe(true);
    expect(fsSync.existsSync(path.join(err.quarantineDir, "brain.db-shm"))).toBe(true);
  });

  it("reconciles running traces/spans, pending approvals, and stale file_locks on startup crash recovery", async () => {
    const home = await createTempHome();
    const dbPath = path.join(home, "brain.db");

    const db1 = await DatabaseAdapter.open({ dbPath });
    const wsRepo = new WorkspaceRepository(db1);
    const ws = wsRepo.register({ rootPath: home });

    const trcId = generateId("trc");
    const spnId = generateId("spn");
    const aprId = generateId("apr");
    const now = Date.now();

    db1.transaction(() => {
      db1.raw
        .prepare(
          `INSERT INTO traces (trace_id, short_id, workspace_id, root_agent, status, token_cap, usd_cap, started_at)
           VALUES (?, ?, ?, 'claude', 'running', 10000, 1.0, ?)`,
        )
        .run(trcId, trcId.slice(4, 16).toLowerCase(), ws.id, now);

      db1.raw
        .prepare(
          `INSERT INTO spans (span_id, short_id, trace_id, parent_span_id, depth, agent_id, tool_name, risk_tier, status, started_at)
           VALUES (?, ?, ?, NULL, 0, 'claude', 'shell', 2, 'running', ?)`,
        )
        .run(spnId, spnId.slice(4, 16).toLowerCase(), trcId, now);

      db1.raw
        .prepare(
          `INSERT INTO approvals (approval_id, trace_id, span_id, agent_id, risk_trigger, reversibility, payload_preview_json, status, expires_at, created_at)
           VALUES (?, ?, ?, 'claude', 'SHELL_CHAINED', 'irreversible', '{}', 'pending', ?, ?)`,
        )
        .run(aprId, trcId, spnId, now + 60_000, now);

      db1.raw
        .prepare(
          `INSERT INTO file_locks (canonical_path, span_id, workspace_id, agent_id, mode, acquired_at, expires_at)
           VALUES (?, ?, ?, 'claude', 'write', ?, ?)`,
        )
        .run(path.join(home, "file.ts"), spnId, ws.id, now, now + 30_000);
    });
    db1.close();

    const db2 = await DatabaseAdapter.open({ dbPath });
    openDbs.push(db2);

    expect(db2.crashRecovery).toEqual({
      abortedTraces: 1,
      abortedSpans: 1,
      expiredApprovals: 1,
      clearedLocks: 1,
    });

    const traceStatus = db2.raw
      .prepare("SELECT status FROM traces WHERE trace_id = ?")
      .get(trcId) as { status: string };
    const spanStatus = db2.raw.prepare("SELECT status FROM spans WHERE span_id = ?").get(spnId) as {
      status: string;
    };
    const approvalStatus = db2.raw
      .prepare("SELECT status FROM approvals WHERE approval_id = ?")
      .get(aprId) as { status: string };
    const locksCount = db2.raw.prepare("SELECT COUNT(*) as c FROM file_locks").get() as {
      c: number;
    };

    expect(traceStatus.status).toBe("aborted_crash");
    expect(spanStatus.status).toBe("aborted_crash");
    expect(approvalStatus.status).toBe("expired");
    expect(locksCount.c).toBe(0);
  });

  it("redacts secrets on memory write, logs SECRET_REDACTED, hard-deletes with metadata-only MEMORY_DELETED, and supports FTS5 fuzz & keyset pagination", async () => {
    const home = await createTempHome();
    const dbPath = path.join(home, "brain.db");
    const redactor = new SecretRedactionFilter();
    redactor.registerSecret("super_vault_secret_42");

    const db = await DatabaseAdapter.open({ dbPath, redactor });
    openDbs.push(db);

    const wsRepo = new WorkspaceRepository(db);
    const memRepo = new MemoryRepository(db);
    const logRepo = new ActionLogRepository(db);

    const ws = wsRepo.register({ rootPath: home, name: "test-ws", trustPreset: "strict" });
    expect(() => wsRepo.register({ rootPath: home.toUpperCase() })).toThrow(WorkspaceConflictError);

    const secretMem = memRepo.create({
      scope: "workspace",
      workspaceId: ws.id,
      type: "ADR",
      title: "Auth Token ADR for blackveil-driver",
      content:
        "Never commit sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456 or super_vault_secret_42",
      tags: ["Security", "Driver"],
      sourceAgent: "codex",
      pinned: true,
    });

    expect(secretMem.content).not.toContain("sk-ant-");
    expect(secretMem.content).not.toContain("super_vault_secret_42");
    expect(secretMem.content).toContain("[REDACTED:ANTHROPIC_KEY]");
    expect(secretMem.content).toContain("[REDACTED:VAULT_SECRET]");

    const secretLogs = logRepo.list({ workspaceId: ws.id, eventType: "SECRET_REDACTED" });
    expect(secretLogs.items).toHaveLength(1);
    expect(secretLogs.items[0]?.meta).toMatchObject({
      target: "memory",
      memory_id: secretMem.id,
      count: 2,
    });

    // FTS5 search + fuzz resilience
    const hit = memRepo.search({ query: '"blackveil-driver"', workspaceId: ws.id });
    expect(hit.mode).toBe("fts5_only");
    expect(hit.items).toHaveLength(1);
    expect(hit.items[0]?.id).toBe(secretMem.id);

    const fuzzInputs = [
      "",
      "---",
      ":::",
      "OR NOT AND NEAR *",
      '"unbalanced quote blackveil',
      'foo -bar :baz OR NOT * "unclosed',
      "driver* ^policy (test) [1] {2}",
    ];
    for (const fuzz of fuzzInputs) {
      const res = memRepo.search({ query: fuzz, workspaceId: ws.id });
      expect(res.mode).toBe("fts5_only");
    }

    // Hard delete cleans memories, memories_fts, embedding_jobs, and writes metadata-only MEMORY_DELETED
    expect(memRepo.delete(secretMem.id, "user:captain", "user")).toBe(true);
    expect(memRepo.getById(secretMem.id)).toBeNull();
    expect(memRepo.search({ query: "blackveil-driver", workspaceId: ws.id }).items).toHaveLength(0);

    const embJob = db.raw
      .prepare("SELECT * FROM embedding_jobs WHERE memory_id = ?")
      .get(secretMem.id);
    expect(embJob).toBeUndefined();

    const deletedLogs = logRepo.list({ workspaceId: ws.id, eventType: "MEMORY_DELETED" });
    expect(deletedLogs.items).toHaveLength(1);
    expect(deletedLogs.items[0]?.meta).toEqual({
      memory_id: secretMem.id,
      scope: "workspace",
      workspace_id: ws.id,
      type: "ADR",
      reason: "user",
      actor: "user:captain",
    });
    expect(JSON.stringify(deletedLogs.items[0])).not.toContain("Auth Token ADR");

    // Keyset pagination test (zero OFFSET)
    for (let i = 0; i < 7; i++) {
      memRepo.create({
        scope: "workspace",
        workspaceId: ws.id,
        type: "summary",
        title: `Summary ${i}`,
        content: `Content body ${i}`,
        sourceAgent: "claude",
      });
    }

    const page1 = memRepo.list({ scope: "workspace", workspaceId: ws.id, limit: 3 });
    expect(page1.items).toHaveLength(3);
    expect(page1.hasMore).toBe(true);
    expect(page1.nextCursor).toBeTruthy();

    const page2 = memRepo.list({
      scope: "workspace",
      workspaceId: ws.id,
      limit: 3,
      cursor: page1.nextCursor ?? undefined,
    });
    expect(page2.items).toHaveLength(3);
    expect(page2.hasMore).toBe(true);

    const page3 = memRepo.list({
      scope: "workspace",
      workspaceId: ws.id,
      limit: 3,
      cursor: page2.nextCursor ?? undefined,
    });
    expect(page3.items).toHaveLength(1);
    expect(page3.hasMore).toBe(false);

    const allIds = [...page1.items, ...page2.items, ...page3.items].map((m) => m.id);
    expect(new Set(allIds).size).toBe(7);
  });

  it("prunes expired TTL memories, aged logs/traces, and unpinned snapshots in chunked batches", async () => {
    const home = await createTempHome();
    const dbPath = path.join(home, "brain.db");
    const db = await DatabaseAdapter.open({ dbPath });
    openDbs.push(db);

    const wsRepo = new WorkspaceRepository(db);
    const memRepo = new MemoryRepository(db);
    const logRepo = new ActionLogRepository(db);
    const ws = wsRepo.register({ rootPath: home });

    const now = 1_764_500_000_000;
    // 12 expired memories -> will take 3 batches of 5
    for (let i = 0; i < 12; i++) {
      memRepo.create({
        scope: "workspace",
        workspaceId: ws.id,
        type: "summary",
        title: `TTL ${i}`,
        content: `Ephemeral ${i}`,
        sourceAgent: "codex",
        ttlExpiresAt: now - 1000 - i,
      });
    }
    const activeMem = memRepo.create({
      scope: "workspace",
      workspaceId: ws.id,
      type: "summary",
      title: "Active Memory",
      content: "Not expired",
      sourceAgent: "codex",
      ttlExpiresAt: now + 60_000,
    });

    // Aged vs recent action logs
    for (let i = 0; i < 7; i++) {
      logRepo.append({
        workspaceId: ws.id,
        eventType: "TEST_OLD",
        actor: "codex",
        status: "completed",
        summary: `Old ${i}`,
        createdAt: now - 31 * 86_400_000 - i,
      });
    }

    // Pinned vs unpinned snapshots
    const oldSnapId = generateId("snp");
    const pinnedSnapId = generateId("snp");
    db.transaction(() => {
      db.raw
        .prepare(
          `INSERT INTO snapshots (snapshot_id, workspace_id, agent_id, kind, manifest_path, file_count, size_bytes, pinned, created_at)
           VALUES (?, ?, 'claude', 'tier2_pre_mutation', '/tmp/old', 1, 1000, 0, ?)`,
        )
        .run(oldSnapId, ws.id, now - 8 * 86_400_000);
      db.raw
        .prepare(
          `INSERT INTO snapshots (snapshot_id, workspace_id, agent_id, kind, manifest_path, file_count, size_bytes, pinned, created_at)
           VALUES (?, ?, 'claude', 'tier2_pre_mutation', '/tmp/pinned', 1, 1000, 1, ?)`,
        )
        .run(pinnedSnapId, ws.id, now - 30 * 86_400_000);
    });

    const pruner = new PruningScheduler(db, memRepo, {
      batchSize: 5,
      now: () => now,
    });
    const report = await pruner.runOnce();

    expect(report.expiredMemoriesDeleted).toBe(12);
    expect(report.agedLogsDeleted).toBe(7);
    expect(report.agedSnapshotsDeleted).toBe(1);
    expect(report.batchesExecuted).toBeGreaterThanOrEqual(4);

    expect(memRepo.getById(activeMem.id)).not.toBeNull();
    const pinnedSnap = db.raw
      .prepare("SELECT snapshot_id FROM snapshots WHERE snapshot_id = ?")
      .get(pinnedSnapId);
    expect(pinnedSnap).toBeDefined();
    const deletedReceipts = logRepo.list({ workspaceId: ws.id, eventType: "MEMORY_DELETED" });
    expect(deletedReceipts.items).toHaveLength(12);
  });

  it("verifies EXPLAIN QUERY PLAN uses indexes with zero unintended full-table SCAN on hot queries", async () => {
    const home = await createTempHome();
    const dbPath = path.join(home, "brain.db");
    const db = await DatabaseAdapter.open({ dbPath });
    openDbs.push(db);

    const wsRepo = new WorkspaceRepository(db);
    const memRepo = new MemoryRepository(db);
    const logRepo = new ActionLogRepository(db);
    const ws = wsRepo.register({ rootPath: home });

    for (let i = 0; i < 50; i++) {
      memRepo.create({
        scope: "workspace",
        workspaceId: ws.id,
        type: i % 2 === 0 ? "ADR" : "summary",
        title: `Plan Test Memory ${i}`,
        content: `Indexed search payload ${i}`,
        sourceAgent: "codex",
      });
      logRepo.append({
        workspaceId: ws.id,
        eventType: "PLAN_EVENT",
        actor: "codex",
        status: "completed",
        summary: `Event ${i}`,
      });
    }

    const assertIndexedPlan = (sql: string, params: unknown[]) => {
      const plan = db.explainQueryPlan(sql, ...params);
      const details = plan.map((p) => p.detail).join(" | ");
      expect(details).not.toMatch(/\bSCAN memories\b/i);
      expect(details).not.toMatch(/\bSCAN action_logs\b/i);
      expect(details).not.toMatch(/\bSCAN snapshots\b/i);
      expect(details).not.toMatch(/USE TEMP B-TREE FOR ORDER BY/i);
    };

    assertIndexedPlan(
      `SELECT * FROM memories
       WHERE workspace_id = ? AND scope = 'workspace' AND (ttl_expires_at IS NULL OR ttl_expires_at > ?)
       ORDER BY pinned DESC, updated_at DESC, seq DESC LIMIT ?`,
      [ws.id, Date.now(), 20],
    );

    assertIndexedPlan(
      `SELECT * FROM memories
       WHERE workspace_id = ? AND scope = 'workspace' AND (pinned, updated_at, seq) < (?, ?, ?)
       ORDER BY pinned DESC, updated_at DESC, seq DESC LIMIT ?`,
      [ws.id, 0, Date.now(), 50, 20],
    );

    assertIndexedPlan(
      `SELECT * FROM action_logs
       WHERE workspace_id = ? AND (created_at, log_id) < (?, ?)
       ORDER BY created_at DESC, log_id DESC LIMIT ?`,
      [ws.id, Date.now(), 50, 20],
    );

    assertIndexedPlan(
      `SELECT * FROM action_logs
       WHERE (created_at, log_id) < (?, ?)
       ORDER BY created_at DESC, log_id DESC LIMIT ?`,
      [Date.now(), 50, 20],
    );

    assertIndexedPlan(
      `SELECT id FROM memories
       WHERE ttl_expires_at IS NOT NULL AND ttl_expires_at <= ?
       ORDER BY ttl_expires_at ASC LIMIT ?`,
      [Date.now(), 500],
    );

    assertIndexedPlan(
      `SELECT snapshot_id FROM snapshots
       WHERE pinned = 0 AND created_at < ?
       ORDER BY created_at ASC LIMIT ?`,
      [Date.now(), 500],
    );

    const ftsPlan = db.explainQueryPlan(
      `SELECT m.*, bm25(memories_fts, 3.0, 1.0, 2.0) AS bm25_score
       FROM memories_fts
       JOIN memories m ON m.seq = memories_fts.rowid
       WHERE memories_fts MATCH ?
       ORDER BY bm25(memories_fts, 3.0, 1.0, 2.0) ASC
       LIMIT ?`,
      ['"indexed"', 20],
    );
    const ftsDetails = ftsPlan.map((p) => p.detail).join(" | ");
    expect(ftsDetails).toContain("memories_fts VIRTUAL TABLE INDEX");
  });
});
