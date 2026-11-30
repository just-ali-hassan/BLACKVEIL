import { execFileSync } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { type CallContext, deriveShortId, generateId, z } from "@blackveil/shared";
import { afterEach, describe, expect, it } from "vitest";
import {
  ActionLogRepository,
  ApprovalManager,
  computeApprovalActionHash,
  DatabaseAdapter,
  FileLockManager,
  MemoryRepository,
  PolicyGuardError,
  PolicyPipeline,
  type PolicyToolDescriptor,
  PruningScheduler,
  SecretRedactionFilter,
  SnapshotManager,
  validateAndCompilePolicy,
  WorkspaceRepository,
} from "../src/index.js";

const tempDirs: string[] = [];
const openDbs: DatabaseAdapter[] = [];

async function makeTempDir(prefix = "bv-2b-core-"): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeCallContext(overrides: Partial<CallContext> = {}): CallContext {
  return {
    trace_id: generateId("trc"),
    span_id: generateId("spn"),
    parent_span_id: null,
    agent_id: "claude-code",
    call_chain: ["claude-code"],
    depth: 0,
    max_depth: 3,
    max_revisits: 0,
    max_concurrent_children: 3,
    active_children_count: 0,
    remaining_tokens: 100_000,
    remaining_usd: 1.0,
    untrusted_source: null,
    workspace_id: null,
    trust_preset: "balanced",
    trace_grants: [],
    ...overrides,
  };
}

function seedTraceAndSpan(
  db: DatabaseAdapter,
  workspaceRoot: string,
  ctx: CallContext,
): { workspaceId: string; traceId: string; spanId: string } {
  const wsRepo = new WorkspaceRepository(db);
  const existingWs = wsRepo.findByRootPath(workspaceRoot);
  const ws = existingWs ?? wsRepo.register({ rootPath: workspaceRoot, name: "test-ws" });
  const now = Date.now();

  db.transaction(() => {
    const existingTrace = db.raw
      .prepare("SELECT trace_id FROM traces WHERE trace_id = ?")
      .get(ctx.trace_id);
    if (!existingTrace) {
      db.raw
        .prepare(
          `INSERT INTO traces (
            trace_id, short_id, workspace_id, root_agent, status, token_cap, usd_cap, started_at
          ) VALUES (?, ?, ?, ?, 'running', 100000, 1.0, ?)`,
        )
        .run(ctx.trace_id, deriveShortId(ctx.trace_id), ws.id, ctx.agent_id, now);
    }

    const existingSpan = db.raw
      .prepare("SELECT span_id FROM spans WHERE span_id = ?")
      .get(ctx.span_id);
    if (!existingSpan) {
      db.raw
        .prepare(
          `INSERT INTO spans (
            span_id, short_id, trace_id, parent_span_id, depth, agent_id, tool_name, risk_tier, status, started_at
          ) VALUES (?, ?, ?, ?, ?, ?, 'test_tool', 2, 'running', ?)`,
        )
        .run(
          ctx.span_id,
          deriveShortId(ctx.span_id),
          ctx.trace_id,
          ctx.parent_span_id,
          ctx.depth,
          ctx.agent_id,
          now,
        );
    }
  });

  return { workspaceId: ws.id, traceId: ctx.trace_id, spanId: ctx.span_id };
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
      await fs.rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  }
});

describe("SnapshotManager (Tier-2 Shadow Snapshots & Atomic Rollback)", () => {
  it("captures pre-mutation bytes and existed=false paths, restores atomically, and audits to action_logs", async () => {
    const root = await makeTempDir("bv-snap-");
    const bvHome = path.join(root, "bv-home");
    const snapshotsDir = path.join(bvHome, "snapshots");
    const wsRoot = path.join(root, "repo");
    await fs.mkdir(path.join(wsRoot, "src"), { recursive: true });
    await fs.mkdir(snapshotsDir, { recursive: true });

    const existingFile = path.join(wsRoot, "src", "app.ts");
    const createdFile = path.join(wsRoot, "src", "new-file.ts");
    await fs.writeFile(existingFile, "export const v = 1;\n", "utf8");

    const redactor = new SecretRedactionFilter();
    const db = await DatabaseAdapter.open({ dbPath: path.join(bvHome, "brain.db"), redactor });
    openDbs.push(db);

    const ctx = makeCallContext();
    const seeded = seedTraceAndSpan(db, wsRoot, ctx);
    const snapMgr = new SnapshotManager(db, {
      snapshotsDir,
      getBlackveilHome: () => bvHome,
    });

    const snap = await snapMgr.capture({
      workspaceId: seeded.workspaceId,
      traceId: seeded.traceId,
      spanId: seeded.spanId,
      agentId: "claude-code",
      targetPaths: [existingFile, createdFile],
    });

    expect(snap.snapshotId).toMatch(/^snp_/);
    expect(snap.fileCount).toBe(2);
    expect(snap.sizeBytes).toBe(Buffer.byteLength("export const v = 1;\n", "utf8"));
    expect(snap.pinned).toBe(false);
    expect(snap.restoredAt).toBeNull();
    expect(fsSync.existsSync(snap.manifestPath)).toBe(true);

    // Mutate existing file and create the new file
    await fs.writeFile(existingFile, "export const v = 999;\n", "utf8");
    await fs.writeFile(createdFile, "export const added = true;\n", "utf8");

    const rollbackResult = await snapMgr.rollback(snap.snapshotId);
    expect(rollbackResult.restoredFiles).toBe(1);
    expect(rollbackResult.unlinkedFiles).toBe(1);
    expect(await fs.readFile(existingFile, "utf8")).toBe("export const v = 1;\n");
    expect(fsSync.existsSync(createdFile)).toBe(false);

    const refreshed = snapMgr.getById(snap.snapshotId);
    expect(refreshed?.restoredAt).toBe(rollbackResult.restoredAt);

    const logs = new ActionLogRepository(db).list({ workspaceId: seeded.workspaceId });
    expect(logs.items.some((l) => l.eventType === "SNAPSHOT_RESTORED")).toBe(true);
  });

  it("rejects symlink/junction escapes and workspace escapes during rollback without mutating files", async () => {
    const root = await makeTempDir("bv-snap-esc-");
    const bvHome = path.join(root, "bv-home");
    const snapshotsDir = path.join(bvHome, "snapshots");
    const wsRoot = path.join(root, "repo");
    const outsideDir = path.join(root, "outside");
    await fs.mkdir(path.join(wsRoot, "sub"), { recursive: true });
    await fs.mkdir(outsideDir, { recursive: true });
    await fs.mkdir(snapshotsDir, { recursive: true });

    const targetFile = path.join(wsRoot, "sub", "config.txt");
    const outsideFile = path.join(outsideDir, "victim.txt");
    await fs.writeFile(targetFile, "original", "utf8");
    await fs.writeFile(outsideFile, "untouched-outside", "utf8");

    const db = await DatabaseAdapter.open({ dbPath: path.join(bvHome, "brain.db") });
    openDbs.push(db);
    const ctx = makeCallContext();
    const seeded = seedTraceAndSpan(db, wsRoot, ctx);

    const snapMgr = new SnapshotManager(db, {
      snapshotsDir,
      getBlackveilHome: () => bvHome,
    });

    const snap = await snapMgr.capture({
      workspaceId: seeded.workspaceId,
      traceId: seeded.traceId,
      spanId: seeded.spanId,
      agentId: "claude-code",
      targetPaths: [targetFile],
    });

    // Replace `sub` directory inside workspace with a junction pointing outside workspace
    await fs.rm(path.join(wsRoot, "sub"), { recursive: true, force: true });
    if (process.platform === "win32") {
      execFileSync("cmd", ["/c", "mklink", "/J", path.join(wsRoot, "sub"), outsideDir], {
        windowsHide: true,
      });
    } else {
      await fs.symlink(outsideDir, path.join(wsRoot, "sub"), "dir");
    }

    await expect(snapMgr.rollback(snap.snapshotId)).rejects.toMatchObject({
      code: "BLACKLIST_DENIED",
    });
    expect(await fs.readFile(outsideFile, "utf8")).toBe("untouched-outside");

    // Also test manifest tampering attempting workspace escape
    const manifestRaw = JSON.parse(await fs.readFile(snap.manifestPath, "utf8")) as {
      entries: Array<{ canonicalPath: string; relativePath: string }>;
    };
    if (manifestRaw.entries[0]) {
      manifestRaw.entries[0].relativePath = "../outside/victim.txt";
      manifestRaw.entries[0].canonicalPath = outsideFile;
      await fs.writeFile(snap.manifestPath, JSON.stringify(manifestRaw, null, 2), "utf8");
    }
    await expect(snapMgr.rollback(snap.snapshotId)).rejects.toMatchObject({
      code: "POLICY_DENIED",
    });
  });

  it("preserves pinned snapshots during chunked pruning and supports keyset pagination (zero OFFSET)", async () => {
    const root = await makeTempDir("bv-snap-prune-");
    const bvHome = path.join(root, "bv-home");
    const snapshotsDir = path.join(bvHome, "snapshots");
    const wsRoot = path.join(root, "repo");
    await fs.mkdir(wsRoot, { recursive: true });
    await fs.mkdir(snapshotsDir, { recursive: true });

    const db = await DatabaseAdapter.open({ dbPath: path.join(bvHome, "brain.db") });
    openDbs.push(db);
    const wsRepo = new WorkspaceRepository(db);
    const ws = wsRepo.register({ rootPath: wsRoot, name: "ws" });

    let clock = 1_700_000_000_000;
    const snapMgr = new SnapshotManager(db, {
      snapshotsDir,
      getBlackveilHome: () => bvHome,
      now: () => clock,
    });

    const fileA = path.join(wsRoot, "a.txt");
    await fs.writeFile(fileA, "hello", "utf8");

    const ids: string[] = [];
    for (let i = 0; i < 4; i++) {
      clock += 1_000;
      const snap = await snapMgr.capture({
        workspaceId: ws.id,
        agentId: "claude-code",
        targetPaths: [fileA],
      });
      ids.push(snap.snapshotId);
    }

    // Pin the oldest snapshot
    const pinnedSnap = snapMgr.setPinned(ids[0] ?? "", true);
    expect(pinnedSnap.pinned).toBe(true);

    // Keyset pagination: page size 2
    const page1 = snapMgr.list({ workspaceId: ws.id, limit: 2 });
    expect(page1.items).toHaveLength(2);
    expect(page1.hasMore).toBe(true);
    expect(page1.nextCursor).not.toBeNull();
    expect(page1.items[0]?.snapshotId).toBe(ids[3]);
    expect(page1.items[1]?.snapshotId).toBe(ids[2]);

    const page2 = snapMgr.list({
      workspaceId: ws.id,
      limit: 2,
      cursor: page1.nextCursor ?? undefined,
    });
    expect(page2.items).toHaveLength(2);
    expect(page2.hasMore).toBe(false);
    expect(page2.items[0]?.snapshotId).toBe(ids[1]);
    expect(page2.items[1]?.snapshotId).toBe(ids[0]);

    // Prune aged snapshots (> 7 days later): pinned snapshot MUST survive, unpinned must be deleted
    const pruner = new PruningScheduler(db, new MemoryRepository(db), {
      snapshotRetentionMs: 7 * 24 * 60 * 60 * 1000,
      now: () => clock + 8 * 24 * 60 * 60 * 1000,
      onSnapshotPruned: (pruned) => snapMgr.cleanupPrunedArtifacts(pruned),
    });

    const report = await pruner.runOnce();
    expect(report.agedSnapshotsDeleted).toBe(3);

    const remaining = snapMgr.list({ workspaceId: ws.id });
    expect(remaining.items).toHaveLength(1);
    expect(remaining.items[0]?.snapshotId).toBe(ids[0]);
    expect(remaining.items[0]?.pinned).toBe(true);
    expect(fsSync.existsSync(path.join(snapshotsDir, ids[0] ?? ""))).toBe(true);
    expect(fsSync.existsSync(path.join(snapshotsDir, ids[1] ?? ""))).toBe(false);
  });

  it("resolves differing Windows casing and 8.3 short workspace prefixes while still blocking internal/external symlink loops", async () => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), "bv-snap-prefix-test-"));
    let db: DatabaseAdapter | null = null;
    try {
      const bvHome = path.join(root, "bv-home");
      const snapshotsDir = path.join(bvHome, "snapshots");
      const wsRoot = path.join(root, "RepoMixedCase");
      const outsideDir = path.join(root, "outside");
      await fs.mkdir(path.join(wsRoot, "src"), { recursive: true });
      await fs.mkdir(outsideDir, { recursive: true });
      await fs.mkdir(snapshotsDir, { recursive: true });

      const targetFile = path.join(wsRoot, "src", "app.ts");
      const outsideFile = path.join(outsideDir, "secret.txt");
      await fs.writeFile(targetFile, "export const original = true;\n", "utf8");
      await fs.writeFile(outsideFile, "untouched", "utf8");

      db = await DatabaseAdapter.open({ dbPath: path.join(bvHome, "brain.db") });
      const ctx = makeCallContext();
      const canonicalWsRoot = fsSync.realpathSync.native(wsRoot);
      const seeded = seedTraceAndSpan(db, canonicalWsRoot, ctx);

      const snapMgr = new SnapshotManager(db, {
        snapshotsDir,
        getBlackveilHome: () => bvHome,
      });

      const candidateTargets: string[] = [path.join("src", "app.ts"), targetFile];
      let swappedWsPrefix = canonicalWsRoot;
      if (process.platform === "win32") {
        const parsed = path.parse(canonicalWsRoot);
        const flippedDrive =
          parsed.root[0] === parsed.root[0]?.toUpperCase()
            ? parsed.root.toLowerCase()
            : parsed.root.toUpperCase();
        const flippedRest = canonicalWsRoot
          .slice(parsed.root.length)
          .split(/[\\/]+/)
          .filter((seg) => seg.length > 0)
          .map((seg) => (seg === seg.toLowerCase() ? seg.toUpperCase() : seg.toLowerCase()));
        swappedWsPrefix = path.join(flippedDrive, ...flippedRest);
        candidateTargets.push(path.join(swappedWsPrefix, "src", "app.ts"));

        try {
          const shortFile = execFileSync(
            "cmd.exe",
            ["/d", "/c", 'for %I in ("%BV_SHORT_PATH_TARGET%") do @echo %~sI'],
            {
              encoding: "utf8",
              windowsHide: true,
              windowsVerbatimArguments: true,
              timeout: 2000,
              env: { ...process.env, BV_SHORT_PATH_TARGET: targetFile },
            },
          ).trim();
          if (
            shortFile.length > 0 &&
            path.isAbsolute(shortFile) &&
            shortFile !== targetFile &&
            fsSync.existsSync(shortFile)
          ) {
            candidateTargets.push(shortFile);
          }
        } catch {
          // Host/volume without 8.3 lookup support still exercises differing-case matching.
        }
      }

      for (const candidate of candidateTargets) {
        const snap = await snapMgr.capture({
          workspaceId: seeded.workspaceId,
          traceId: seeded.traceId,
          spanId: seeded.spanId,
          agentId: "claude-code",
          targetPaths: [candidate],
        });
        await fs.writeFile(targetFile, "export const original = false;\n", "utf8");
        const rb = await snapMgr.rollback(snap.snapshotId);
        expect(rb.restoredFiles).toBe(1);
        expect(await fs.readFile(targetFile, "utf8")).toBe("export const original = true;\n");
      }

      // Internal self-loop and external symlink/junction escapes must still be rejected.
      const loopPath = path.join(wsRoot, "loop");
      const extPath = path.join(wsRoot, "ext");
      const linkType = process.platform === "win32" ? "junction" : "dir";
      await fs.symlink(canonicalWsRoot, loopPath, linkType);
      await fs.symlink(outsideDir, extPath, linkType);

      const loopTarget = path.join(swappedWsPrefix, "loop", "src", "app.ts");
      const extTarget = path.join(swappedWsPrefix, "ext", "secret.txt");

      await expect(
        snapMgr.capture({
          workspaceId: seeded.workspaceId,
          traceId: seeded.traceId,
          spanId: seeded.spanId,
          agentId: "claude-code",
          targetPaths: [loopTarget],
        }),
      ).rejects.toMatchObject({ code: "BLACKLIST_DENIED" });

      await expect(
        snapMgr.capture({
          workspaceId: seeded.workspaceId,
          traceId: seeded.traceId,
          spanId: seeded.spanId,
          agentId: "claude-code",
          targetPaths: [extTarget],
        }),
      ).rejects.toMatchObject({ code: "BLACKLIST_DENIED" });
    } finally {
      if (db && !db.isClosed) {
        db.close();
      }
      await fs.rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  }, 15_000);
});

describe("ApprovalManager & PolicyPipeline Stage 6 TOCTOU / Action Hash Binding", () => {
  const FsWriteSchema = z.object({ path: z.string().min(1), content: z.string() }).strict();

  function makeTier3WriteTool(): PolicyToolDescriptor<
    z.infer<typeof FsWriteSchema>,
    { bytes: number }
  > {
    return {
      toolName: "blackveil_fs_write",
      category: "fs",
      operation: "write",
      isMutation: true,
      reversibility: "reversible_snapshot",
      defaultLockMode: "write",
      inputSchema: FsWriteSchema,
      extractTargets: (input) => ({
        paths: [{ raw: input.path, lockMode: "write", acquireLock: true }],
      }),
      classifyRisk: () => ({
        baseTier: 3,
        riskTrigger: "TIER3_WRITE_TEST",
        reversibility: "reversible_snapshot",
        reason: "Requires human approval",
      }),
    };
  }

  it("computes deterministic action_hash, unblocks on approve_once, and blocks approve_for_trace when tainted", async () => {
    const root = await makeTempDir("bv-appr-");
    const bvHome = path.join(root, "bv-home");
    const wsRoot = path.join(root, "repo");
    await fs.mkdir(wsRoot, { recursive: true });
    const targetFile = path.join(wsRoot, "main.ts");
    await fs.writeFile(targetFile, "old", "utf8");

    const h1 = computeApprovalActionHash({
      toolName: "blackveil_fs_write",
      args: { b: 2, a: { y: 1, x: 0 } },
      canonicalPaths: [targetFile],
      workspaceId: "ws_123",
    });
    const h2 = computeApprovalActionHash({
      toolName: "blackveil_fs_write",
      args: { a: { x: 0, y: 1 }, b: 2 },
      canonicalPaths: [targetFile],
      workspaceId: "ws_123",
    });
    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[0-9a-f]{64}$/);

    const db = await DatabaseAdapter.open({ dbPath: path.join(bvHome, "brain.db") });
    openDbs.push(db);
    const wsRepo = new WorkspaceRepository(db);
    const lockMgr = new FileLockManager(db);
    const actionLogRepo = new ActionLogRepository(db);
    const redactor = new SecretRedactionFilter();
    const approvalMgr = new ApprovalManager(db, { defaultTtlMs: 30_000, actionLogRepo });
    const snapMgr = new SnapshotManager(db, {
      snapshotsDir: path.join(bvHome, "snapshots"),
      getBlackveilHome: () => bvHome,
      workspaceRepo: wsRepo,
      actionLogRepo,
    });

    const cleanCtx = makeCallContext();
    const seededClean = seedTraceAndSpan(db, wsRoot, cleanCtx);
    cleanCtx.workspace_id = seededClean.workspaceId;

    const pipeline = new PolicyPipeline({
      fileLockManager: lockMgr,
      redactor,
      actionLogRepo,
      getDaemonState: () => ({ mode: "active", localOnly: false, blackveilHome: bvHome }),
      getEffectivePolicy: () => validateAndCompilePolicy({ version: 1 }),
      getWorkspace: (id) => wsRepo.getById(id),
      hasTraceGrant: ({
        context,
        toolName,
        canonicalPaths,
        canonicalUrls,
        shellCommand,
        actionHash,
      }) =>
        approvalMgr.hasApprovedTraceGrant({
          traceId: context.trace_id,
          toolName,
          canonicalPaths,
          canonicalUrls,
          workspaceId: context.workspace_id,
          shellCommand,
          actionHash,
        }),
      tier3GateHook: async (req) =>
        approvalMgr.requestApprovalAndWait({
          traceId: req.context.trace_id,
          spanId: req.context.span_id,
          agentId: req.context.agent_id,
          workspaceId: req.context.workspace_id,
          toolName: req.toolName,
          args: req.args,
          riskTrigger: req.riskTrigger,
          reversibility: req.reversibility,
          untrustedSource: req.untrustedSource,
          reason: req.reason,
          canonicalPaths: req.canonicalPaths,
          canonicalUrls: req.canonicalUrls,
          shellCommand: req.shellCommand,
          actionHash: req.actionHash,
        }),
      snapshotHook: async (snapCtx) => {
        if (!snapCtx.context.workspace_id) return null;
        const snap = await snapMgr.capture({
          workspaceId: snapCtx.context.workspace_id,
          traceId: snapCtx.context.trace_id,
          spanId: snapCtx.context.span_id,
          agentId: snapCtx.context.agent_id,
          targetPaths: snapCtx.canonicalPaths.map((p) => p.canonicalPath),
        });
        return snap.snapshotId;
      },
    });

    const tool = makeTier3WriteTool();
    const execPromise = pipeline.execute(
      tool,
      { path: "main.ts", content: "new" },
      cleanCtx,
      async (execCtx) => {
        await fs.writeFile(execCtx.canonicalPaths[0]?.canonicalPath ?? "", execCtx.input.content);
        return { bytes: 3 };
      },
    );

    // Wait a tick for approval row creation
    await new Promise((r) => setTimeout(r, 20));
    const pendingList = approvalMgr.list({ status: "pending" });
    expect(pendingList.items).toHaveLength(1);
    const apr = pendingList.items[0];
    expect(apr?.actionHash).toMatch(/^[0-9a-f]{64}$/);
    expect(apr?.allowApproveForTrace).toBe(true);

    approvalMgr.decide(apr?.approvalId ?? "", { decision: "approve_once" });
    const execResult = await execPromise;
    expect(execResult.output).toEqual({ bytes: 3 });
    expect(execResult.snapshotId).toMatch(/^snp_/);
    expect(await fs.readFile(targetFile, "utf8")).toBe("new");

    // Tainted context MUST reject approve_for_trace with POLICY_DENIED
    const taintedCtx = makeCallContext({
      trace_id: cleanCtx.trace_id,
      workspace_id: seededClean.workspaceId,
      untrusted_source: "cdp:untrusted.example",
    });
    seedTraceAndSpan(db, wsRoot, taintedCtx);

    const taintedExec = pipeline.execute(
      tool,
      { path: "main.ts", content: "tainted" },
      taintedCtx,
      async () => ({ bytes: 7 }),
    );
    await new Promise((r) => setTimeout(r, 20));
    const taintedPending = approvalMgr.list({ status: "pending" }).items[0];
    expect(taintedPending?.allowApproveForTrace).toBe(false);

    expect(() =>
      approvalMgr.decide(taintedPending?.approvalId ?? "", { decision: "approve_for_trace" }),
    ).toThrow(PolicyGuardError);
    try {
      approvalMgr.decide(taintedPending?.approvalId ?? "", { decision: "approve_for_trace" });
    } catch (err) {
      expect((err as PolicyGuardError).code).toBe("POLICY_DENIED");
    }

    // Deny cleans up waiter
    approvalMgr.decide(taintedPending?.approvalId ?? "", { decision: "deny", note: "blocked" });
    await expect(taintedExec).rejects.toMatchObject({ code: "POLICY_DENIED" });
    approvalMgr.dispose();
  });

  it("fails closed on post-approval TOCTOU action_hash drift, TTL expiry, and panic revocation", async () => {
    const root = await makeTempDir("bv-toctou-");
    const bvHome = path.join(root, "bv-home");
    const wsRoot = path.join(root, "repo");
    const dirA = path.join(wsRoot, "dirA");
    const dirB = path.join(wsRoot, "dirB");
    const linkPath = path.join(wsRoot, "mutable");
    await fs.mkdir(dirA, { recursive: true });
    await fs.mkdir(dirB, { recursive: true });
    await fs.writeFile(path.join(dirA, "target.txt"), "a", "utf8");
    await fs.writeFile(path.join(dirB, "target.txt"), "b", "utf8");

    if (process.platform === "win32") {
      execFileSync("cmd", ["/c", "mklink", "/J", linkPath, dirA], { windowsHide: true });
    } else {
      await fs.symlink(dirA, linkPath, "dir");
    }

    const db = await DatabaseAdapter.open({ dbPath: path.join(bvHome, "brain.db") });
    openDbs.push(db);
    const wsRepo = new WorkspaceRepository(db);
    const lockMgr = new FileLockManager(db);
    const actionLogRepo = new ActionLogRepository(db);
    const redactor = new SecretRedactionFilter();
    const approvalMgr = new ApprovalManager(db, { defaultTtlMs: 5_000, actionLogRepo });
    let nextTtlMs: number | undefined;

    const ctx1 = makeCallContext();
    const seeded = seedTraceAndSpan(db, wsRoot, ctx1);
    ctx1.workspace_id = seeded.workspaceId;

    const pipeline = new PolicyPipeline({
      fileLockManager: lockMgr,
      redactor,
      actionLogRepo,
      getDaemonState: () => ({ mode: "active", localOnly: false, blackveilHome: bvHome }),
      getEffectivePolicy: () => validateAndCompilePolicy({ version: 1 }),
      getWorkspace: (id) => wsRepo.getById(id),
      tier3GateHook: async (req) =>
        approvalMgr.requestApprovalAndWait({
          traceId: req.context.trace_id,
          spanId: req.context.span_id,
          agentId: req.context.agent_id,
          workspaceId: req.context.workspace_id,
          toolName: req.toolName,
          args: req.args,
          riskTrigger: req.riskTrigger,
          reversibility: req.reversibility,
          untrustedSource: req.untrustedSource,
          reason: req.reason,
          canonicalPaths: req.canonicalPaths,
          canonicalUrls: req.canonicalUrls,
          shellCommand: req.shellCommand,
          actionHash: req.actionHash,
          ...(nextTtlMs !== undefined ? { ttlMs: nextTtlMs } : {}),
        }),
    });

    const tool = makeTier3WriteTool();

    // 1. TOCTOU symlink swap to another non-blacklisted workspace file fails closed on action_hash drift
    const toctouPromise = pipeline.execute(
      tool,
      { path: path.join("mutable", "target.txt"), content: "hijack" },
      ctx1,
      async () => ({ bytes: 6 }),
    );
    await new Promise((r) => setTimeout(r, 15));
    const apr1 = approvalMgr.list({ status: "pending" }).items[0];
    await fs.rm(linkPath, { recursive: true, force: true });
    if (process.platform === "win32") {
      execFileSync("cmd", ["/c", "mklink", "/J", linkPath, dirB], { windowsHide: true });
    } else {
      await fs.symlink(dirB, linkPath, "dir");
    }
    approvalMgr.decide(apr1?.approvalId ?? "", { decision: "approve_once" });
    await expect(toctouPromise).rejects.toMatchObject({ code: "POLICY_DENIED" });

    // 2. TTL expiry -> APPROVAL_TIMEOUT and status='expired'
    nextTtlMs = 80;
    const ctx2 = makeCallContext({ trace_id: ctx1.trace_id, workspace_id: seeded.workspaceId });
    seedTraceAndSpan(db, wsRoot, ctx2);
    await expect(
      pipeline.execute(tool, { path: "dirA/target.txt", content: "late" }, ctx2, async () => ({
        bytes: 4,
      })),
    ).rejects.toMatchObject({ code: "APPROVAL_TIMEOUT" });
    nextTtlMs = undefined;

    // 3. Panic halt -> marks all pending revoked_kill and immediately rejects waiters with PANIC_HALT_ACTIVE
    const ctx3 = makeCallContext({ trace_id: ctx1.trace_id, workspace_id: seeded.workspaceId });
    seedTraceAndSpan(db, wsRoot, ctx3);
    const panicPromise = pipeline.execute(
      tool,
      { path: "dirA/target.txt", content: "killed" },
      ctx3,
      async () => ({ bytes: 6 }),
    );
    await new Promise((r) => setTimeout(r, 15));
    const revoked = approvalMgr.revokeAllPending("PANIC_HALT_ACTIVE");
    expect(revoked).toHaveLength(1);
    expect(revoked[0]?.status).toBe("revoked_kill");
    await expect(panicPromise).rejects.toMatchObject({ code: "PANIC_HALT_ACTIVE" });

    approvalMgr.dispose();
  });

  it("blocks vacuous approve_for_trace matching on non-path tools and catches window TOCTOU drift", async () => {
    const root = await makeTempDir("bv-win-toctou-");
    const bvHome = path.join(root, "bv-home");
    const wsRoot = path.join(root, "repo");
    await fs.mkdir(wsRoot, { recursive: true });

    const db = await DatabaseAdapter.open({ dbPath: path.join(bvHome, "brain.db") });
    openDbs.push(db);
    const wsRepo = new WorkspaceRepository(db);
    const lockMgr = new FileLockManager(db);
    const actionLogRepo = new ActionLogRepository(db);
    const redactor = new SecretRedactionFilter();
    const approvalMgr = new ApprovalManager(db, { defaultTtlMs: 5_000, actionLogRepo });

    const ctx = makeCallContext();
    const seeded = seedTraceAndSpan(db, wsRoot, ctx);
    ctx.workspace_id = seeded.workspaceId;

    let currentWindowTitle = "Safe Document";
    const pipeline = new PolicyPipeline({
      fileLockManager: lockMgr,
      redactor,
      actionLogRepo,
      getDaemonState: () => ({ mode: "active", localOnly: false, blackveilHome: bvHome }),
      getEffectivePolicy: () => validateAndCompilePolicy({ version: 1 }),
      getWorkspace: (id) => wsRepo.getById(id),
      driverWindowMetaResolver: async (hwnd) => ({
        hwnd,
        pid: 4242,
        exe_name: "notepad.exe",
        title: currentWindowTitle,
        is_elevated: false,
      }),
      hasTraceGrant: ({
        context,
        toolName,
        canonicalPaths,
        canonicalUrls,
        shellCommand,
        actionHash,
      }) =>
        approvalMgr.hasApprovedTraceGrant({
          traceId: context.trace_id,
          toolName,
          canonicalPaths,
          canonicalUrls,
          workspaceId: context.workspace_id,
          shellCommand,
          actionHash,
        }),
      tier3GateHook: async (req) =>
        approvalMgr.requestApprovalAndWait({
          traceId: req.context.trace_id,
          spanId: req.context.span_id,
          agentId: req.context.agent_id,
          workspaceId: req.context.workspace_id,
          toolName: req.toolName,
          args: req.args,
          riskTrigger: req.riskTrigger,
          reversibility: req.reversibility,
          untrustedSource: req.untrustedSource,
          reason: req.reason,
          canonicalPaths: req.canonicalPaths,
          canonicalUrls: req.canonicalUrls,
          shellCommand: req.shellCommand,
          actionHash: req.actionHash,
        }),
    });

    const uiTool: PolicyToolDescriptor<{ hwnd: string; text: string }, { ok: boolean }> = {
      toolName: "blackveil_window_type",
      category: "desktop",
      operation: "exec",
      isMutation: true,
      reversibility: "reversible_snapshot",
      inputSchema: z.object({ hwnd: z.string(), text: z.string() }),
      extractTargets: (input) => ({ windows: [{ hwnd: input.hwnd }] }),
      classifyRisk: () => ({
        baseTier: 3,
        riskTrigger: "UIA_WRITE",
        reason: "Requires approval",
      }),
    };

    // 1. approve_for_trace on non-path/non-url tool covers identical call, NOT different args
    const p1 = pipeline.execute(uiTool, { hwnd: "0x100", text: "hello" }, ctx, async () => ({
      ok: true,
    }));
    await new Promise((r) => setTimeout(r, 15));
    const apr1 = approvalMgr.list({ status: "pending" }).items[0];
    approvalMgr.decide(apr1?.approvalId ?? "", { decision: "approve_for_trace" });
    await expect(p1).resolves.toMatchObject({ output: { ok: true } });

    const ctxSame = makeCallContext({ trace_id: ctx.trace_id, workspace_id: seeded.workspaceId });
    seedTraceAndSpan(db, wsRoot, ctxSame);
    await expect(
      pipeline.execute(uiTool, { hwnd: "0x100", text: "hello" }, ctxSame, async () => ({
        ok: true,
      })),
    ).resolves.toMatchObject({ output: { ok: true } });

    const ctxDiff = makeCallContext({ trace_id: ctx.trace_id, workspace_id: seeded.workspaceId });
    seedTraceAndSpan(db, wsRoot, ctxDiff);
    const pDiff = pipeline.execute(
      uiTool,
      { hwnd: "0x100", text: "different-command" },
      ctxDiff,
      async () => ({ ok: true }),
    );
    await new Promise((r) => setTimeout(r, 15));
    const pendingDiff = approvalMgr.list({ status: "pending" }).items;
    expect(pendingDiff).toHaveLength(1);
    approvalMgr.decide(pendingDiff[0]?.approvalId ?? "", { decision: "deny" });
    await expect(pDiff).rejects.toMatchObject({ code: "POLICY_DENIED" });

    // 2. Blanket CallContext trace_grant without path_pattern/domain_pattern must NOT bypass Stage 6
    const ctxBlanket = makeCallContext({
      trace_id: ctx.trace_id,
      workspace_id: seeded.workspaceId,
      trace_grants: [{ tool_name: "blackveil_window_type", reversibility: "reversible_snapshot" }],
    });
    seedTraceAndSpan(db, wsRoot, ctxBlanket);
    const pBlanket = pipeline.execute(
      uiTool,
      { hwnd: "0x100", text: "blanket-attempt" },
      ctxBlanket,
      async () => ({ ok: true }),
    );
    await new Promise((r) => setTimeout(r, 15));
    const pendingBlanket = approvalMgr.list({ status: "pending" }).items;
    expect(pendingBlanket).toHaveLength(1);
    approvalMgr.decide(pendingBlanket[0]?.approvalId ?? "", { decision: "deny" });
    await expect(pBlanket).rejects.toMatchObject({ code: "POLICY_DENIED" });

    // 3. Window title change during approval wait fails closed on post-approval TOCTOU action_hash drift
    const ctxWin = makeCallContext({ trace_id: ctx.trace_id, workspace_id: seeded.workspaceId });
    seedTraceAndSpan(db, wsRoot, ctxWin);
    const pWin = pipeline.execute(uiTool, { hwnd: "0x200", text: "hi" }, ctxWin, async () => ({
      ok: true,
    }));
    await new Promise((r) => setTimeout(r, 15));
    const aprWin = approvalMgr.list({ status: "pending" }).items[0];
    currentWindowTitle = "Switched Window Title";
    approvalMgr.decide(aprWin?.approvalId ?? "", { decision: "approve_once" });
    await expect(pWin).rejects.toMatchObject({ code: "POLICY_DENIED" });

    approvalMgr.dispose();
  });
});
