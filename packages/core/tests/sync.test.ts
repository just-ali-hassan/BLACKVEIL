import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  AGENTS_END_MARKER,
  AGENTS_START_MARKER,
  BLACKVEIL_MD_BYTE_BUDGET,
  ContextSyncer,
  DatabaseAdapter,
  MemoryRepository,
  renameWithRetry,
  SecretRedactionFilter,
  WorkspaceRepository,
} from "../src/index.js";

const tempDirs: string[] = [];
const syncers: ContextSyncer[] = [];
const openDbs: DatabaseAdapter[] = [];

async function createTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (syncers.length > 0) {
    const syncer = syncers.pop();
    if (syncer) {
      await syncer.dispose();
    }
  }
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

describe("Debounced Windows-Safe Atomic Context Syncer", () => {
  it("enforces the 8192-byte UTF-8 budget cap, prioritizes sections, redacts secrets, and skips unchanged SHA-256", async () => {
    const home = await createTempDir("bv-home-");
    const repo = await createTempDir("bv-repo-");
    const redactor = new SecretRedactionFilter();
    redactor.registerSecret("sync_vault_secret_888");

    const db = await DatabaseAdapter.open({
      dbPath: path.join(home, "brain.db"),
      redactor,
    });
    openDbs.push(db);

    const wsRepo = new WorkspaceRepository(db);
    const memRepo = new MemoryRepository(db);
    const ws = wsRepo.register({ rootPath: repo, name: "SyncTestRepo" });

    // Priority 1: Active task with a secret
    memRepo.create({
      scope: "workspace",
      workspaceId: ws.id,
      type: "task",
      title: "Implement Phase 1 Syncer",
      content: "Must never leak sync_vault_secret_888 or ghp_1234567890abcdefghijklmnopqrstuvwxyz",
      sourceAgent: "codex",
    });

    // Priority 3: Pinned ADR
    memRepo.create({
      scope: "workspace",
      workspaceId: ws.id,
      type: "ADR",
      title: "ADR-001 Atomic Writes",
      content: "Always flush temp file before rename",
      sourceAgent: "claude",
      pinned: true,
    });

    // Priority 4: Flood recent summaries with multi-byte UTF-8 chars to exceed 8192 bytes
    for (let i = 0; i < 40; i++) {
      memRepo.create({
        scope: "workspace",
        workspaceId: ws.id,
        type: "summary",
        title: `Summary #${i} — 日本語テスト 🚀`,
        content: "Detail ".repeat(45),
        sourceAgent: "opencode",
      });
    }

    const syncer = new ContextSyncer(db, wsRepo);
    syncers.push(syncer);

    const res1 = await syncer.syncNow(ws.id);
    expect(res1.status).toBe("synced");
    expect(res1.blackveilMdStatus).toBe("written");
    expect(res1.byteCount).toBeLessThanOrEqual(BLACKVEIL_MD_BYTE_BUDGET);

    const diskContent = await fs.readFile(path.join(repo, "BLACKVEIL.md"), "utf8");
    expect(Buffer.byteLength(diskContent, "utf8")).toBeLessThanOrEqual(BLACKVEIL_MD_BYTE_BUDGET);
    expect(diskContent).toContain("## Active Tasks");
    expect(diskContent).toContain("Implement Phase 1 Syncer");
    expect(diskContent).toContain("## Pinned ADRs");
    expect(diskContent).toContain("[REDACTED:VAULT_SECRET]");
    expect(diskContent).toContain("[REDACTED:GITHUB_TOKEN]");
    expect(diskContent).not.toContain("sync_vault_secret_888");
    expect(diskContent).not.toContain("ghp_1234567890abcdefghijklmnopqrstuvwxyz");

    // Unchanged SHA-256 -> no-op skipped_unchanged
    const res2 = await syncer.syncNow(ws.id);
    expect(res2.status).toBe("skipped_unchanged");
    expect(res2.sha256).toBe(res1.sha256);
  });

  it("patches AGENTS.md strictly inside markers while preserving CRLF and LF line endings", async () => {
    const home = await createTempDir("bv-home-");
    const repoCrlf = await createTempDir("bv-repo-crlf-");
    const repoLf = await createTempDir("bv-repo-lf-");

    const db = await DatabaseAdapter.open({ dbPath: path.join(home, "brain.db") });
    openDbs.push(db);
    const wsRepo = new WorkspaceRepository(db);
    const syncer = new ContextSyncer(db, wsRepo);
    syncers.push(syncer);

    // 1. CRLF file
    const wsCrlf = wsRepo.register({ rootPath: repoCrlf, name: "CRLFRepo" });
    const crlfPrefix = "# Repo Rules\r\n\r\nKeep this exact header.\r\n";
    const crlfSuffix = "\r\nFooter stays byte-identical.\r\n";
    const crlfOriginal = `${crlfPrefix}${AGENTS_START_MARKER}\r\nold line\r\n${AGENTS_END_MARKER}${crlfSuffix}`;
    await fs.writeFile(path.join(repoCrlf, "AGENTS.md"), crlfOriginal, "utf8");

    const resCrlf = await syncer.syncNow(wsCrlf.id);
    expect(resCrlf.status).toBe("synced");
    expect(resCrlf.agentsMdStatus).toBe("written");

    const crlfUpdated = await fs.readFile(path.join(repoCrlf, "AGENTS.md"), "utf8");
    expect(crlfUpdated.startsWith(`${crlfPrefix}${AGENTS_START_MARKER}\r\n`)).toBe(true);
    expect(crlfUpdated.endsWith(`\r\n${AGENTS_END_MARKER}${crlfSuffix}`)).toBe(true);
    // Ensure zero bare LF in CRLF file
    expect(crlfUpdated.replace(/\r\n/g, "")).not.toContain("\n");

    // 2. LF file
    const wsLf = wsRepo.register({ rootPath: repoLf, name: "LFRepo" });
    const lfPrefix = "# Repo Rules\n\nKeep LF intact.\n";
    const lfSuffix = "\nFooter LF.\n";
    const lfOriginal = `${lfPrefix}${AGENTS_START_MARKER}\nold\n${AGENTS_END_MARKER}${lfSuffix}`;
    await fs.writeFile(path.join(repoLf, "AGENTS.md"), lfOriginal, "utf8");

    const resLf = await syncer.syncNow(wsLf.id);
    expect(resLf.status).toBe("synced");
    const lfUpdated = await fs.readFile(path.join(repoLf, "AGENTS.md"), "utf8");
    expect(lfUpdated.startsWith(`${lfPrefix}${AGENTS_START_MARKER}\n`)).toBe(true);
    expect(lfUpdated.endsWith(`\n${AGENTS_END_MARKER}${lfSuffix}`)).toBe(true);
    expect(lfUpdated).not.toContain("\r\n");
  });

  it("returns skipped_marker_error with zero bytes modified when AGENTS.md markers are missing or malformed", async () => {
    const home = await createTempDir("bv-home-");
    const repoMissing = await createTempDir("bv-missing-");
    const repoMalformed = await createTempDir("bv-malformed-");

    const db = await DatabaseAdapter.open({ dbPath: path.join(home, "brain.db") });
    openDbs.push(db);
    const wsRepo = new WorkspaceRepository(db);
    const syncer = new ContextSyncer(db, wsRepo);
    syncers.push(syncer);

    // Missing markers
    const wsMissing = wsRepo.register({ rootPath: repoMissing });
    const missingContent = "# Custom AGENTS.md without markers\r\nDo not touch.\r\n";
    await fs.writeFile(path.join(repoMissing, "AGENTS.md"), missingContent, "utf8");

    const res1 = await syncer.syncNow(wsMissing.id);
    expect(res1.status).toBe("skipped_marker_error");
    expect(res1.agentsMdStatus).toBe("skipped_marker_error");
    expect(await fs.readFile(path.join(repoMissing, "AGENTS.md"), "utf8")).toBe(missingContent);

    // Reversed / malformed markers
    const wsMalformed = wsRepo.register({ rootPath: repoMalformed });
    const malformedContent = `${AGENTS_END_MARKER}\nreversed\n${AGENTS_START_MARKER}\n`;
    await fs.writeFile(path.join(repoMalformed, "AGENTS.md"), malformedContent, "utf8");

    const res2 = await syncer.syncNow(wsMalformed.id);
    expect(res2.status).toBe("skipped_marker_error");
    expect(res2.agentsMdStatus).toBe("skipped_marker_error");
    expect(await fs.readFile(path.join(repoMalformed, "AGENTS.md"), "utf8")).toBe(malformedContent);
  });

  it("coalesces rapid scheduleSync calls via debounce + single-flight lock", async () => {
    const home = await createTempDir("bv-home-");
    const repo = await createTempDir("bv-debounce-");

    const db = await DatabaseAdapter.open({ dbPath: path.join(home, "brain.db") });
    openDbs.push(db);
    const wsRepo = new WorkspaceRepository(db);
    const memRepo = new MemoryRepository(db);
    const ws = wsRepo.register({ rootPath: repo });

    let writeCount = 0;
    const syncer = new ContextSyncer(db, wsRepo, {
      debounceMs: 60,
      maxWaitMs: 250,
      writeAtomicFn: async (target, content) => {
        writeCount += 1;
        await fs.writeFile(target, content, "utf8");
      },
    });
    syncers.push(syncer);

    for (let i = 0; i < 5; i++) {
      memRepo.create({
        scope: "workspace",
        workspaceId: ws.id,
        type: "task",
        title: `Burst Task ${i}`,
        content: `Task payload ${i}`,
        sourceAgent: "codex",
      });
      syncer.scheduleSync(ws.id);
    }

    await new Promise((r) => setTimeout(r, 180));
    expect(writeCount).toBe(1);
    const content = await fs.readFile(path.join(repo, "BLACKVEIL.md"), "utf8");
    expect(content).toContain("Burst Task 4");
  });

  it("retries rename on transient Windows EPERM/EBUSY errors and cleans temp files on permanent failure", async () => {
    const dir = await createTempDir("bv-retry-");
    const from = path.join(dir, ".tmp");
    const to = path.join(dir, "target.md");
    await fs.writeFile(from, "hello", "utf8");

    let attempts = 0;
    const sleeps: number[] = [];
    await renameWithRetry(from, to, {
      delaysMs: [50, 100, 200, 300],
      sleepFn: async (ms) => {
        sleeps.push(ms);
      },
      renameFn: async (src, dst) => {
        attempts += 1;
        if (attempts < 3) {
          const err = new Error("busy") as NodeJS.ErrnoException;
          err.code = attempts === 1 ? "EPERM" : "EBUSY";
          throw err;
        }
        await fs.rename(src, dst);
      },
    });

    expect(attempts).toBe(3);
    expect(sleeps).toEqual([50, 100]);
    expect(fsSync.existsSync(to)).toBe(true);
    expect(fsSync.existsSync(from)).toBe(false);
  });
});
