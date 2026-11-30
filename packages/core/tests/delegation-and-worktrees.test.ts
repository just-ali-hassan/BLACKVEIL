import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { type CallContext, deriveShortId, generateId } from "@blackveil/shared";
import { afterEach, describe, expect, it } from "vitest";
import {
  ActionLogRepository,
  type DatabaseAdapter,
  DatabaseAdapter as DbAdapter,
  DelegationControllerRegistry,
  FileLockManager,
  PolicyGuardError,
  PolicyPipeline,
  SecretRedactionFilter,
  StreamingRedactorBuffer,
  signCallContext,
  TraceRepository,
  validateAndCompilePolicy,
  validateDelegationGuards,
  verifyCallContext,
  WorkspaceRepository,
  WorktreeManager,
} from "../src/index.js";

const execFileAsync = promisify(execFile);

const tempRoots: string[] = [];
const openDbs: DatabaseAdapter[] = [];

async function makeTempDir(prefix = "bv-core-3b-"): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempRoots.push(dir);
  return dir;
}

async function runGitInitRepo(repoDir: string): Promise<string> {
  await fs.mkdir(repoDir, { recursive: true });
  await execFileAsync("git", ["init"], { cwd: repoDir, shell: false });
  await execFileAsync("git", ["config", "user.email", "test@blackveil.local"], {
    cwd: repoDir,
    shell: false,
  });
  await execFileAsync("git", ["config", "user.name", "Blackveil Test"], {
    cwd: repoDir,
    shell: false,
  });
  await fs.writeFile(path.join(repoDir, "README.md"), "# Test Repo\n", "utf8");
  await execFileAsync("git", ["add", "README.md"], { cwd: repoDir, shell: false });
  await execFileAsync("git", ["commit", "-m", "initial commit"], { cwd: repoDir, shell: false });
  const { stdout } = await execFileAsync("git", ["rev-parse", "HEAD"], {
    cwd: repoDir,
    shell: false,
  });
  return stdout.trim();
}

function makeBaseContext(overrides: Partial<CallContext> = {}): CallContext {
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
    remaining_tokens: 10_000,
    remaining_usd: 1.0,
    untrusted_source: null,
    workspace_id: null,
    trust_preset: "balanced",
    trace_grants: [],
    ...overrides,
  };
}

afterEach(async () => {
  while (openDbs.length > 0) {
    const db = openDbs.pop();
    if (db && !db.isClosed) {
      db.close();
    }
  }
  while (tempRoots.length > 0) {
    const dir = tempRoots.pop();
    if (dir) {
      for (let i = 0; i < 5; i++) {
        try {
          await fs.rm(dir, { recursive: true, force: true });
          break;
        } catch {
          await new Promise((r) => setTimeout(r, 80));
        }
      }
    }
  }
});

describe("Phase 3B BLACKVEIL_CALL_SIG & Delegation Guards", () => {
  it("signs and verifies valid call context, propagating trace, depth, call_chain, budgets, and taint", async () => {
    const home = await makeTempDir();
    const db = await DbAdapter.open({ dbPath: path.join(home, "brain.db") });
    openDbs.push(db);
    const wsRepo = new WorkspaceRepository(db);
    const traceRepo = new TraceRepository(db);
    const repoDir = path.join(home, "repo");
    await fs.mkdir(repoDir, { recursive: true });
    const ws = wsRepo.register({ rootPath: repoDir, name: "ws-sig" });

    const traceId = generateId("trc");
    const parentSpanId = generateId("spn");
    traceRepo.createTrace({
      traceId,
      workspaceId: ws.id,
      rootAgent: "claude-code",
      tokenCap: 5000,
      usdCap: 2.5,
    });
    traceRepo.startSpan({
      spanId: parentSpanId,
      traceId,
      parentSpanId: null,
      depth: 1,
      agentId: "codex-cli",
      toolName: "blackveil_delegate_task",
      untrustedSource: "cli:codex-cli",
    });

    const key = randomBytes(32);
    const sig = signCallContext(key, {
      traceId,
      parentSpanId,
      depth: 1,
      parentAgent: "codex-cli",
      clientId: "codex-cli",
      callChain: ["claude-code", "codex-cli"],
      remainingTokens: 8000,
      remainingUsd: 5.0,
      untrustedSource: null,
      workspaceId: ws.id,
      ttlMs: 60_000,
    });

    const verified = verifyCallContext(key, sig, {
      activeSpanLookup: (id) => traceRepo.lookupActiveSpanForCallSig(id),
    });

    expect(verified.traceId).toBe(traceId);
    expect(verified.parentSpanId).toBe(parentSpanId);
    expect(verified.depth).toBe(2); // Incremented server-side
    expect(verified.callChain).toEqual(["claude-code", "codex-cli"]);
    // Monotonically capped to trace_cap - tokens_used (5000 < 8000, 2.5 < 5.0)
    expect(verified.remainingTokens).toBe(5000);
    expect(verified.remainingUsd).toBe(2.5);
    // Monotonic taint inherited from active DB span even though payload had null
    expect(verified.untrustedSource).toBe("cli:codex-cli");
    expect(verified.workspaceId).toBe(ws.id);

    // Tampered payload, wrong key, expired token, mismatched header, revoked nonce, settled span all fail closed
    const parts = sig.split(".");
    const tamperedSig = `${parts[0]}.${parts[1]}.${parts[2]?.slice(0, -2)}AA`;
    expect(() => verifyCallContext(key, tamperedSig)).toThrow(PolicyGuardError);
    expect(() => verifyCallContext(randomBytes(32), sig)).toThrow(PolicyGuardError);
    expect(() => verifyCallContext(key, sig, { now: Date.now() + 120_000 })).toThrow(/expired/i);
    expect(() =>
      verifyCallContext(key, sig, {
        claimedHeaders: { depth: "1foo" },
      }),
    ).toThrow(/base-10 integer/i);
    expect(() =>
      verifyCallContext(key, sig, {
        claimedHeaders: { depth: "0" },
      }),
    ).toThrow(/depth/i);
    expect(() =>
      verifyCallContext(key, sig, {
        isNonceRevoked: () => true,
      }),
    ).toThrow(/revoked/i);

    // Settling the parent span blocks subsequent reuse
    traceRepo.settleSpan({ spanId: parentSpanId, status: "completed" });
    expect(() =>
      verifyCallContext(key, sig, {
        activeSpanLookup: (id) => traceRepo.lookupActiveSpanForCallSig(id),
      }),
    ).toThrow(/inactive/i);
  });

  it("enforces LOOP_BLOCKED, DEPTH_CAP, and monotonic BUDGET_CAP guards", () => {
    const base = makeBaseContext({
      agent_id: "codex-cli",
      call_chain: ["claude-code", "codex-cli"],
      depth: 1,
      max_depth: 3,
      remaining_tokens: 1000,
      remaining_usd: 0.25,
    });

    // Self-delegation -> LOOP_BLOCKED
    expect(() =>
      validateDelegationGuards({
        parentContext: base,
        targetAgentId: "codex-cli",
        targetRequiresCloud: false,
      }),
    ).toThrowError(expect.objectContaining({ code: "LOOP_BLOCKED" }));

    // A -> B -> A cycle -> LOOP_BLOCKED
    expect(() =>
      validateDelegationGuards({
        parentContext: base,
        targetAgentId: "claude-code",
        targetRequiresCloud: false,
      }),
    ).toThrowError(expect.objectContaining({ code: "LOOP_BLOCKED" }));

    // Depth cap -> DEPTH_CAP
    expect(() =>
      validateDelegationGuards({
        parentContext: { ...base, depth: 3 },
        targetAgentId: "ollama",
        targetRequiresCloud: false,
      }),
    ).toThrowError(expect.objectContaining({ code: "DEPTH_CAP" }));

    // Budget clamping & exhaustion -> BUDGET_CAP
    const clamped = validateDelegationGuards({
      parentContext: base,
      targetAgentId: "ollama",
      targetRequiresCloud: false,
      requestedMaxTokens: 50_000,
      requestedMaxUsd: 10.0,
    });
    expect(clamped.childBudgetTokens).toBe(1000);
    expect(clamped.childBudgetUsd).toBe(0.25);

    expect(() =>
      validateDelegationGuards({
        parentContext: { ...base, remaining_tokens: 0 },
        targetAgentId: "ollama",
        targetRequiresCloud: false,
      }),
    ).toThrowError(expect.objectContaining({ code: "BUDGET_CAP" }));

    expect(() =>
      validateDelegationGuards({
        parentContext: { ...base, remaining_usd: 0 },
        targetAgentId: "xai-grok",
        targetRequiresCloud: true,
      }),
    ).toThrowError(expect.objectContaining({ code: "BUDGET_CAP" }));
  });

  it("persists traces & spans, settles budgets atomically, paginates with keyset cursor, and supports cancel/kill", async () => {
    const home = await makeTempDir();
    const secretVal = "sk-proj-trace-secret-value-998877665544";
    const redactor = new SecretRedactionFilter();
    redactor.registerSecret(secretVal, "test");

    const db = await DbAdapter.open({ dbPath: path.join(home, "brain.db"), redactor });
    openDbs.push(db);
    const wsRepo = new WorkspaceRepository(db);
    const traceRepo = new TraceRepository(db);
    const wsDir = path.join(home, "ws");
    await fs.mkdir(wsDir, { recursive: true });
    const ws = wsRepo.register({ rootPath: wsDir, name: "ws-traces" });

    const traceIds: string[] = [];
    for (let i = 0; i < 4; i++) {
      const tid = generateId("trc");
      traceIds.push(tid);
      traceRepo.createTrace({
        traceId: tid,
        workspaceId: ws.id,
        rootAgent: "claude-code",
        tokenCap: 10_000,
        usdCap: 1.0,
        startedAt: 1_700_000_000_000 + i * 1000,
      });
    }

    const activeTraceId = traceIds[3] as string;
    const rootSpanId = generateId("spn");
    const childSpanId = generateId("spn");
    traceRepo.startSpan({
      spanId: rootSpanId,
      traceId: activeTraceId,
      parentSpanId: null,
      depth: 0,
      agentId: "claude-code",
      toolName: "blackveil_delegate_task",
      inputSummary: { prompt: `Use ${secretVal}` },
    });
    traceRepo.startSpan({
      spanId: childSpanId,
      traceId: activeTraceId,
      parentSpanId: rootSpanId,
      depth: 1,
      agentId: "ollama",
      toolName: "blackveil_delegate_task",
    });

    traceRepo.settleSpan({
      spanId: childSpanId,
      status: "completed",
      untrustedSource: "http:ollama",
      outputSummary: { text: `Result with ${secretVal}` },
      tokensIn: 120,
      tokensOut: 80,
      usdCost: 0.04,
      durationMs: 42,
    });

    const tree = traceRepo.getTraceWithSpans(activeTraceId);
    expect(tree).not.toBeNull();
    expect(tree?.trace.tokensUsed).toBe(200);
    expect(tree?.trace.usdUsed).toBeCloseTo(0.04, 6);
    expect(tree?.trace.untrustedSource).toBe("http:ollama");
    expect(tree?.spans).toHaveLength(2);
    expect(tree?.spans[0]?.inputJson).not.toContain(secretVal);
    expect(tree?.spans[1]?.outputJson).not.toContain(secretVal);

    // Keyset pagination (zero OFFSET)
    const page1 = traceRepo.listTraces({ workspaceId: ws.id, limit: 2 });
    expect(page1.items).toHaveLength(2);
    expect(page1.hasMore).toBe(true);
    expect(page1.nextCursor).not.toBeNull();

    const page2 = traceRepo.listTraces({
      workspaceId: ws.id,
      limit: 2,
      cursor: page1.nextCursor as string,
    });
    expect(page2.items).toHaveLength(2);
    expect(page2.hasMore).toBe(false);
    expect(page2.items[1]?.traceId).toBe(traceIds[0]);

    // Cancel & panic kill
    const cancelRes = traceRepo.cancelTrace(activeTraceId);
    expect(cancelRes.cancelled).toBe(true);
    expect(cancelRes.trace?.status).toBe("cancelled");

    const killRes = traceRepo.markPanicKilled();
    expect(killRes.killedTraces).toBe(3);

    // Verify DelegationControllerRegistry aborts controllers
    const registry = new DelegationControllerRegistry();
    const ctrl = new AbortController();
    registry.register({
      spanId: rootSpanId,
      traceId: activeTraceId,
      controller: ctrl,
      nonce: "abc12345",
    });
    expect(registry.abortAll(new PolicyGuardError("PANIC_HALT_ACTIVE", "panic"))).toBe(1);
    expect(ctrl.signal.aborted).toBe(true);
    expect(registry.isNonceRevoked("abc12345")).toBe(true);
  });
});

describe("Phase 3B WorktreeManager & Cross-Span Isolation", () => {
  it("creates isolated worktrees, leaves main repo clean, redacts diffs, blocks cross-span access with BLACKLIST_DENIED, and cleans up", async () => {
    const root = await makeTempDir("bv-wt-3b-");
    const bvHome = path.join(root, "blackveil-home");
    const worktreesDir = path.join(bvHome, "worktrees");
    const repoDir = path.join(root, "git-repo");
    const secretVal = "sk-ant-worktree-secret-1122334455";

    await fs.mkdir(worktreesDir, { recursive: true });
    await runGitInitRepo(repoDir);

    const redactor = new SecretRedactionFilter();
    redactor.registerSecret(secretVal, "test-wt");
    const db = await DbAdapter.open({ dbPath: path.join(bvHome, "brain.db"), redactor });
    openDbs.push(db);

    const wsRepo = new WorkspaceRepository(db);
    const actionLogRepo = new ActionLogRepository(db);
    const fileLockManager = new FileLockManager(db);
    const ws = wsRepo.register({ rootPath: repoDir, name: "wt-ws", trustPreset: "balanced" });

    const wtManager = new WorktreeManager(db, {
      worktreesDir,
      workspaceRepo: wsRepo,
      actionLogRepo,
    });

    // Rejects non-git workspace cleanly
    const nonGitDir = path.join(root, "plain-dir");
    await fs.mkdir(nonGitDir, { recursive: true });
    const nonGitWs = wsRepo.register({ rootPath: nonGitDir, name: "non-git" });
    await expect(
      wtManager.createWorktree({ workspaceId: nonGitWs.id, spanId: generateId("spn") }),
    ).rejects.toThrowError(expect.objectContaining({ code: "VALIDATION_ERROR" }));

    // Create Span A worktree strictly under BLACKVEIL_HOME/worktrees/<ws_hash_10>/<span_short_id>/
    const spanA = generateId("spn");
    const spanB = generateId("spn");
    const spanAShort = deriveShortId(spanA);
    const created = await wtManager.createWorktree({ workspaceId: ws.id, spanId: spanA });

    expect(created.record.branchName).toBe(`bv/span-${spanAShort}`);
    expect(created.record.worktreePath.replace(/\\/g, "/").toLowerCase()).toContain(
      `/worktrees/${ws.wsHash10.toLowerCase()}/${spanAShort}`,
    );

    // Edit file inside Span A worktree; main repo checkout must stay completely untouched
    const wtFile = path.join(created.record.worktreePath, "feature.txt");
    await fs.writeFile(wtFile, `hello worktree\ntoken=${secretVal}\n`, "utf8");
    expect(fsSync.existsSync(path.join(repoDir, "feature.txt"))).toBe(false);

    // PolicyPipeline allows Span A inside its own worktree, and blocks Span B with BLACKLIST_DENIED
    const pipeline = new PolicyPipeline({
      fileLockManager,
      redactor,
      actionLogRepo,
      getDaemonState: () => ({
        mode: "active",
        localOnly: false,
        blackveilHome: bvHome,
      }),
      getEffectivePolicy: () => validateAndCompilePolicy({ version: 1 }),
      getWorkspace: (id) => wsRepo.getById(id),
    });

    const readDescriptor = {
      toolName: "read_file",
      category: "fs" as const,
      operation: "read" as const,
      isMutation: false,
      reversibility: "reversible_snapshot" as const,
      inputSchema: {
        safeParse: (v: unknown) => ({ success: true as const, data: v as { path: string } }),
      },
      extractTargets: (i: { path: string }) => ({ paths: [{ raw: i.path }] }),
      classifyRisk: () => ({ baseTier: 1 as const, reason: "read" }),
    };

    const spanACtx = makeBaseContext({
      span_id: spanA,
      workspace_id: ws.id,
      scope_paths: [created.record.worktreePath],
    });
    const spanARes = await pipeline.execute(
      readDescriptor,
      { path: wtFile },
      spanACtx,
      async () => "ok",
    );
    expect(spanARes.output).toBe("ok");

    // Span B tries to read Span A's worktree -> BLACKLIST_DENIED
    const spanBCtx = makeBaseContext({
      span_id: spanB,
      workspace_id: ws.id,
    });
    await expect(
      pipeline.execute(readDescriptor, { path: wtFile }, spanBCtx, async () => "should-not-run"),
    ).rejects.toThrowError(expect.objectContaining({ code: "BLACKLIST_DENIED" }));

    // Finalize worktree: captures redacted diff summary and prunes cleanly
    const finalized = await wtManager.finalizeWorktree(created.record.worktreeId, {
      retain: false,
    });
    expect(finalized.record.status).toBe("pruned");
    expect(finalized.diff.isDirty).toBe(true);
    expect(finalized.diff.changedFiles).toContain("feature.txt");
    expect(finalized.diff.diffText).not.toContain(secretVal);
    expect(finalized.diff.statusPorcelain).toContain("feature.txt");
    expect(fsSync.existsSync(created.record.worktreePath)).toBe(false);

    // Create another worktree, leave orphan dir, and verify sweepOrphanedWorktrees cleans up
    const spanC = generateId("spn");
    const orphanRes = await wtManager.createWorktree({ workspaceId: ws.id, spanId: spanC });
    await wtManager.finalizeWorktree(orphanRes.record.worktreeId, { interrupted: false });
    const strayDir = path.join(worktreesDir, ws.wsHash10, "strayorphan1");
    await fs.mkdir(strayDir, { recursive: true });
    const sweep = await wtManager.sweepOrphanedWorktrees();
    expect(sweep.removedOrphanDirs).toBeGreaterThanOrEqual(1);
    expect(fsSync.existsSync(strayDir)).toBe(false);
  }, 20_000);

  it("enforces atomic budget reservation & fan-out ceiling in BEGIN IMMEDIATE, nonce session-binding, and streaming chunk redaction", async () => {
    const home = await makeTempDir("bv-atom-3b-");
    const db = await DbAdapter.open({ dbPath: path.join(home, "brain.db") });
    openDbs.push(db);
    const wsRepo = new WorkspaceRepository(db);
    const traceRepo = new TraceRepository(db);
    const repoDir = path.join(home, "ws-atom");
    await fs.mkdir(repoDir, { recursive: true });
    const ws = wsRepo.register({ rootPath: repoDir, name: "ws-atom" });

    const rootTraceId = generateId("trc");
    const rootSpanId = generateId("spn");
    traceRepo.createTrace({
      traceId: rootTraceId,
      workspaceId: ws.id,
      rootAgent: "claude-code",
      tokenCap: 1000,
      usdCap: 1.0,
    });
    traceRepo.startSpan({
      spanId: rootSpanId,
      traceId: rootTraceId,
      parentSpanId: null,
      depth: 0,
      agentId: "claude-code",
      toolName: "blackveil_delegate_task",
    });

    const parentCtx = makeBaseContext({
      trace_id: rootTraceId,
      span_id: rootSpanId,
      workspace_id: ws.id,
      remaining_tokens: 1000,
      remaining_usd: 1.0,
    });

    // Reserve 1000 tokens for child 1 atomically
    const child1Id = generateId("spn");
    const res1 = traceRepo.reserveAndStartChildSpan({
      parentContext: parentCtx,
      workspaceId: ws.id,
      rootAgent: "claude-code",
      traceTokenCap: 1000,
      traceUsdCap: 1.0,
      childSpanId: child1Id,
      targetAgentId: "ollama",
      targetRequiresCloud: false,
      requestedMaxTokens: 1000,
      requestedMaxUsd: 1.0,
      configuredMaxDepth: 3,
      configuredMaxConcurrentChildren: 3,
      configuredMaxTraceSpans: 10,
    });
    expect(res1.guards.childBudgetTokens).toBe(1000);

    // Concurrent sibling child 2 must see 0 remaining reserved budget and fail with BUDGET_CAP
    const child2Id = generateId("spn");
    expect(() =>
      traceRepo.reserveAndStartChildSpan({
        parentContext: parentCtx,
        workspaceId: ws.id,
        rootAgent: "claude-code",
        traceTokenCap: 1000,
        traceUsdCap: 1.0,
        childSpanId: child2Id,
        targetAgentId: "gemini",
        targetRequiresCloud: false,
        requestedMaxTokens: 500,
        configuredMaxDepth: 3,
        configuredMaxConcurrentChildren: 3,
        configuredMaxTraceSpans: 10,
      }),
    ).toThrowError(expect.objectContaining({ code: "BUDGET_CAP" }));

    // Settling child 1 spending 300 tokens frees 700 remaining tokens
    traceRepo.settleSpan({ spanId: child1Id, status: "completed", tokensIn: 200, tokensOut: 100 });
    const rem = traceRepo.getTraceRemainingBudget(rootTraceId);
    expect(rem?.remainingTokens).toBe(700);

    // Nonce single-session binding & revocation
    const registry = new DelegationControllerRegistry();
    const ctrl = new AbortController();
    registry.register({ spanId: child1Id, traceId: rootTraceId, controller: ctrl });
    registry.attachNonce(child1Id, "nonce-single-1", Date.now() + 60_000);
    expect(registry.canBindNonceToNewSession("nonce-single-1")).toBe(true);
    expect(registry.bindNonceToSession("nonce-single-1", "sess_A")).toBe(true);
    expect(registry.canBindNonceToNewSession("nonce-single-1")).toBe(false);
    expect(registry.verifyOrBindNonceSession("nonce-single-1", "sess_A")).toBe(true);
    expect(registry.verifyOrBindNonceSession("nonce-single-1", "sess_B")).toBe(false);
    registry.unregister(child1Id);
    expect(registry.isNonceRevoked("nonce-single-1")).toBe(true);

    // StreamingRedactorBuffer catches secrets split across chunk boundaries
    const redactor = new SecretRedactionFilter();
    const splitVaultSecret = "bv_split_secret_value_abcdef987654";
    redactor.registerSecret(splitVaultSecret, "test");
    const streamBuf = new StreamingRedactorBuffer(redactor);
    const out1 = streamBuf.push("partial key=bv_split_secret_");
    const out2 = streamBuf.push("value_abcdef987654 and ");
    const out3 = streamBuf.push("sk-ant-api03-1234567890abcdef123456\n");
    const out4 = streamBuf.flush();
    const combined = `${out1}${out2}${out3}${out4}`;
    expect(combined).not.toContain(splitVaultSecret);
    expect(combined).not.toContain("1234567890abcdef");
    expect(combined).toContain("[REDACTED:VAULT_SECRET]");
    expect(combined).toContain("[REDACTED:ANTHROPIC_KEY]");
  });
});
