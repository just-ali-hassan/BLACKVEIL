import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { InvalidCursorError } from "@blackveil/shared";
import { afterEach, describe, expect, it } from "vitest";
import {
  createSqliteBlobTestVectorLoader,
  DatabaseAdapter,
  EmbeddingQueue,
  HybridMemorySearchService,
  MemoryRepository,
  OllamaEmbeddingProvider,
  OnnxEmbeddingProvider,
  PolicyGuardError,
  PruningScheduler,
  SecretRedactionFilter,
  WorkspaceRepository,
} from "../src/index.js";

const tempDirs: string[] = [];
const openDbs: DatabaseAdapter[] = [];
const activeQueues: EmbeddingQueue[] = [];
const activeServers: http.Server[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "bv-core-3c-"));
  tempDirs.push(dir);
  return dir;
}

/**
 * Deterministic 4D test embedder mapping semantic concepts to unit vectors so
 * synonyms with zero lexical overlap score high cosine similarity.
 */
function deterministicTestVector(text: string): number[] {
  const lower = text.toLowerCase();
  // Concept axes: [auth/login, database/sqlite, desktop/uia, billing/invoice]
  let a = 0.05;
  let b = 0.05;
  let c = 0.05;
  let d = 0.05;

  if (/(auth|login|session|token|jwt|credential|oauth)/.test(lower)) a += 1.0;
  if (/(database|sqlite|wal|fts5|migration|query|vector)/.test(lower)) b += 1.0;
  if (/(desktop|window|uia|hotkey|cursor|ocr)/.test(lower)) c += 1.0;
  if (/(invoice|billing|payment|stripe|ledger)/.test(lower)) d += 1.0;

  const norm = Math.hypot(a, b, c, d);
  return [a / norm, b / norm, c / norm, d / norm];
}

async function startMockOllamaServer(
  options: {
    legacyOnly?: boolean;
    delayMs?: number;
    redirectTo?: string;
    oversizedBytes?: number;
    vectorDim?: number;
    onEmbedRequest?: (payload: { model: string; input: string[] | string }) => void;
  } = {},
): Promise<{ port: number; url: string; close: () => Promise<void> }> {
  const dim = options.vectorDim ?? 4;
  const server = http.createServer((req, res) => {
    if (options.redirectTo) {
      res.writeHead(302, { Location: options.redirectTo });
      res.end();
      return;
    }

    if (req.method === "GET" && req.url === "/api/tags") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ models: [{ name: "nomic-embed-text" }] }));
      return;
    }

    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const handle = () => {
        if (options.oversizedBytes !== undefined) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end("x".repeat(options.oversizedBytes));
          return;
        }

        const bodyStr = Buffer.concat(chunks).toString("utf8");
        const parsed = bodyStr ? (JSON.parse(bodyStr) as Record<string, unknown>) : {};

        if (req.method === "POST" && req.url === "/api/embed") {
          if (options.legacyOnly) {
            res.writeHead(404, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "not found" }));
            return;
          }
          const input = Array.isArray(parsed.input)
            ? parsed.input.map((x) => String(x))
            : [String(parsed.input ?? "")];
          options.onEmbedRequest?.({ model: String(parsed.model ?? ""), input });
          const embeddings = input.map((text) => {
            const base = deterministicTestVector(text);
            if (dim === 4) return base;
            return Array.from({ length: dim }, (_, idx) => base[idx % 4] ?? 0.1);
          });
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ model: parsed.model, embeddings }));
          return;
        }

        if (req.method === "POST" && req.url === "/api/embeddings") {
          const prompt = String(parsed.prompt ?? "");
          options.onEmbedRequest?.({ model: String(parsed.model ?? ""), input: prompt });
          const base = deterministicTestVector(prompt);
          const embedding =
            dim === 4 ? base : Array.from({ length: dim }, (_, idx) => base[idx % 4] ?? 0.1);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ embedding }));
          return;
        }

        res.writeHead(404).end();
      };

      if (options.delayMs && options.delayMs > 0) {
        const t = setTimeout(handle, options.delayMs);
        t.unref();
      } else {
        handle();
      }
    });
  });

  activeServers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("Failed to bind mock Ollama server");
  }
  return {
    port: addr.port,
    url: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

afterEach(async () => {
  while (activeQueues.length > 0) {
    const q = activeQueues.pop();
    if (q) await q.close().catch(() => {});
  }
  while (openDbs.length > 0) {
    const db = openDbs.pop();
    if (db && !db.isClosed) {
      db.close();
    }
  }
  while (activeServers.length > 0) {
    const srv = activeServers.pop();
    if (srv) await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      await fs.rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  }
});

describe("Phase 3C Hybrid Memory, Embeddings & Security", () => {
  it("redacts secrets synchronously before hitting Ollama, supports /api/embed and /api/embeddings fallback, and enforces Local-Only / redirect / DNS / size caps", async () => {
    const redactor = new SecretRedactionFilter();
    const vaultSecret = "bv_secret_vault_token_987654321";
    redactor.registerSecret(vaultSecret);

    const observedRequests: Array<{ model: string; input: string[] | string }> = [];
    const ollama = await startMockOllamaServer({
      onEmbedRequest: (payload) => observedRequests.push(payload),
    });

    const provider = new OllamaEmbeddingProvider({
      baseUrl: ollama.url,
      modelId: "nomic-embed-text",
      redactor,
      getLocalOnly: () => true,
      getDaemonPort: () => 4242,
    });

    const health = await provider.healthCheck();
    expect(health.status).toBe("ready");

    const vectors = await provider.embedBatch([
      `Vault token is ${vaultSecret} and Anthropic key sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456`,
      "SQLite WAL migration",
    ]);
    expect(vectors).toHaveLength(2);
    expect(vectors[0]).toBeInstanceOf(Float32Array);
    expect(vectors[0]?.length).toBe(4);
    expect(provider.dimensions).toBe(4);

    // Assert zero plaintext secrets ever reached the mock Ollama server
    expect(observedRequests).toHaveLength(1);
    const serializedSent = JSON.stringify(observedRequests[0]);
    expect(serializedSent).not.toContain(vaultSecret);
    expect(serializedSent).not.toContain("sk-ant-");
    expect(serializedSent).toContain("[REDACTED:VAULT_SECRET]");
    expect(serializedSent).toContain("[REDACTED:ANTHROPIC_KEY]");

    // Legacy /api/embeddings fallback on 404
    const legacyOllama = await startMockOllamaServer({ legacyOnly: true });
    const legacyProvider = new OllamaEmbeddingProvider({
      baseUrl: legacyOllama.url,
      modelId: "nomic-embed-text",
      redactor,
    });
    const legacyVecs = await legacyProvider.embedBatch(["auth token", "sqlite query"]);
    expect(legacyVecs).toHaveLength(2);
    expect(legacyVecs[0]?.length).toBe(4);

    // Non-loopback URLs fail closed with LOCAL_ONLY_BLOCKED
    const remoteProvider = new OllamaEmbeddingProvider({
      baseUrl: "https://ollama.remote-evil.example:11434",
      modelId: "nomic-embed-text",
      redactor,
      getLocalOnly: () => false,
    });
    await expect(remoteProvider.embedBatch(["hello"])).rejects.toMatchObject({
      code: "LOCAL_ONLY_BLOCKED",
    });

    // DNS rebinding to non-loopback fails closed with LOCAL_ONLY_BLOCKED
    const rebindProvider = new OllamaEmbeddingProvider({
      baseUrl: "http://localhost:11434",
      modelId: "nomic-embed-text",
      redactor,
      lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
    });
    await expect(rebindProvider.embedBatch(["hello"])).rejects.toMatchObject({
      code: "LOCAL_ONLY_BLOCKED",
    });

    // Self-port targeting daemon port fails closed
    const selfPortProvider = new OllamaEmbeddingProvider({
      baseUrl: "http://127.0.0.1:4242",
      modelId: "nomic-embed-text",
      redactor,
      getDaemonPort: () => 4242,
    });
    await expect(selfPortProvider.embedBatch(["hello"])).rejects.toBeInstanceOf(PolicyGuardError);

    // HTTP 302 redirect is rejected
    const redirectOllama = await startMockOllamaServer({
      redirectTo: "https://evil.example/steal",
    });
    const redirectProvider = new OllamaEmbeddingProvider({
      baseUrl: redirectOllama.url,
      modelId: "nomic-embed-text",
      redactor,
      getLocalOnly: () => true,
    });
    await expect(redirectProvider.embedBatch(["hello"])).rejects.toMatchObject({
      code: "LOCAL_ONLY_BLOCKED",
    });

    // Oversized response fails closed
    const bigOllama = await startMockOllamaServer({ oversizedBytes: 4096 });
    const cappedProvider = new OllamaEmbeddingProvider({
      baseUrl: bigOllama.url,
      modelId: "nomic-embed-text",
      redactor,
      maxResponseBytes: 512,
    });
    await expect(cappedProvider.embedBatch(["hello"])).rejects.toThrow(/maxResponseBytes/i);
  });

  it("enforces zero silent downloads, blocks UNC/traversal/symlinks in OnnxEmbeddingProvider, and redacts before local runner", async () => {
    const redactor = new SecretRedactionFilter();
    redactor.registerSecret("onnx_secret_token_12345");

    const dir = await makeTempDir();
    const modelsRoot = path.join(dir, "models");
    const subModelDir = path.join(modelsRoot, "minilm");
    await fs.mkdir(subModelDir, { recursive: true });
    const modelFile = path.join(subModelDir, "model.onnx");
    await fs.writeFile(modelFile, "dummy-onnx-weights", "utf8");

    // Outside file for traversal & junction tests
    const outsideDir = path.join(dir, "outside");
    await fs.mkdir(outsideDir, { recursive: true });
    await fs.writeFile(path.join(outsideDir, "model.onnx"), "outside-weights", "utf8");

    // Absent model files fail closed to unavailable
    const missingOnnx = new OnnxEmbeddingProvider({
      modelId: "all-MiniLM-L6-v2",
      modelPath: path.join(modelsRoot, "nonexistent-onnx-dir-xyz"),
      allowedModelsRoot: modelsRoot,
      redactor,
      getLocalOnly: () => true,
    });
    const missingHealth = await missingOnnx.healthCheck();
    expect(missingHealth.status).toBe("unavailable");
    await expect(missingOnnx.embedBatch(["hello"])).rejects.toThrow();

    // Remote URL, UNC SMB share, Win32 device path, and traversal all fail closed to unavailable
    for (const badPath of [
      "https://huggingface.co/model.onnx",
      "\\\\evil-smb\\share\\model.onnx",
      "//evil-smb/share/model.onnx",
      "\\\\?\\C:\\temp\\model.onnx",
      "..\\outside\\model.onnx",
      path.join(outsideDir, "model.onnx"),
    ]) {
      const badOnnx = new OnnxEmbeddingProvider({
        modelId: "all-MiniLM-L6-v2",
        modelPath: badPath,
        allowedModelsRoot: modelsRoot,
        redactor,
        runnerFactory: async () => ({
          embedBatch: async () => [],
        }),
      });
      const h = await badOnnx.healthCheck();
      expect(h.status, `expected unavailable for ${badPath}`).toBe("unavailable");
      await expect(badOnnx.embedBatch(["hello"])).rejects.toThrow();
    }

    // NTFS junction / symlink inside modelsRoot is rejected without crashing
    const junctionPath = path.join(modelsRoot, "linked-outside");
    await fs.symlink(outsideDir, junctionPath, "junction");
    const symlinkOnnx = new OnnxEmbeddingProvider({
      modelId: "all-MiniLM-L6-v2",
      modelPath: junctionPath,
      allowedModelsRoot: modelsRoot,
      redactor,
      runnerFactory: async () => ({
        embedBatch: async () => [],
      }),
    });
    expect((await symlinkOnnx.healthCheck()).status).toBe("unavailable");
    await expect(symlinkOnnx.embedBatch(["hello"])).rejects.toThrow();

    // Valid non-symlink local model inside modelsRoot runs with redacted inputs
    const seenTexts: string[] = [];
    const localOnnx = new OnnxEmbeddingProvider({
      modelId: "local-minilm",
      modelPath: "minilm",
      allowedModelsRoot: modelsRoot,
      redactor,
      idleTimeoutMs: 60_000,
      runnerFactory: async () => ({
        embedBatch: async (texts) => {
          seenTexts.push(...texts);
          return texts.map((t) => new Float32Array(deterministicTestVector(t)));
        },
      }),
    });

    expect((await localOnnx.healthCheck()).status).toBe("ready");
    const vecs = await localOnnx.embedBatch(["Use onnx_secret_token_12345 for auth"]);
    expect(vecs).toHaveLength(1);
    expect(seenTexts[0]).not.toContain("onnx_secret_token_12345");
    expect(seenTexts[0]).toContain("[REDACTED:VAULT_SECRET]");
    await localOnnx.dispose();
  });

  it("logs a single structured warning when sqlite-vec is unavailable and degrades cleanly to fts_only", async () => {
    const dir = await makeTempDir();
    const warnings: Array<{ message: string; meta?: Record<string, unknown> }> = [];
    const db = await DatabaseAdapter.open({
      dbPath: path.join(dir, "brain.db"),
      enableVectorExtension: true,
      onVectorWarning: (message, meta) => warnings.push({ message, ...(meta ? { meta } : {}) }),
    });
    openDbs.push(db);

    expect(db.vectorIndex.isLoaded).toBe(false);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]?.message).toContain("fts_only");

    const wsRepo = new WorkspaceRepository(db);
    const memRepo = new MemoryRepository(db);
    const ws = wsRepo.register({ rootPath: dir });
    memRepo.create({
      scope: "workspace",
      workspaceId: ws.id,
      type: "ADR",
      title: "FTS Fallback Verification",
      content: "Verify degraded mode serves FTS5 reliably",
      sourceAgent: "codex",
    });

    const hybridSearch = new HybridMemorySearchService({
      db,
      memoryRepo: memRepo,
      vectorIndex: db.vectorIndex,
      getProvider: () => null,
    });
    const res = await hybridSearch.search({ query: "degraded", workspaceId: ws.id });
    expect(res.search_mode).toBe("fts_only");
    expect(res.mode).toBe("fts5_only");
    expect(res.fallback_reason).toBe("sqlite_vec_unavailable");
    expect(res.items).toHaveLength(1);
  });

  it("runs batched async queue, RRF hybrid search, keyset pagination, model switch, 120ms timeout fallback, and atomic hard-delete/TTL purge", async () => {
    const dir = await makeTempDir();
    const redactor = new SecretRedactionFilter();
    const ollama = await startMockOllamaServer();

    const db = await DatabaseAdapter.open({
      dbPath: path.join(dir, "brain.db"),
      redactor,
      enableVectorExtension: true,
      sqliteVecLoader: createSqliteBlobTestVectorLoader(),
    });
    openDbs.push(db);

    const wsRepo = new WorkspaceRepository(db);
    const memRepo = new MemoryRepository(db);
    const ws1 = wsRepo.register({ rootPath: path.join(dir, "ws1"), name: "ws1" });
    const ws2 = wsRepo.register({ rootPath: path.join(dir, "ws2"), name: "ws2" });

    let activeProvider: OllamaEmbeddingProvider = new OllamaEmbeddingProvider({
      baseUrl: ollama.url,
      modelId: "nomic-embed-text",
      redactor,
    });

    const queue = new EmbeddingQueue({
      db,
      vectorIndex: db.vectorIndex,
      provider: activeProvider,
      batchSize: 2,
      debounceMs: 10,
      maxQueueSize: 50,
    });
    activeQueues.push(queue);

    // 1. Semantic-only match (zero literal keyword overlap with query "credential session")
    const authMem = memRepo.create({
      scope: "workspace",
      workspaceId: ws1.id,
      type: "ADR",
      title: "JWT OAuth Signin Architecture",
      content: "Users obtain bearer tokens via login flow",
      sourceAgent: "claude",
    });
    // 2. Hybrid match (both lexical + semantic)
    const hybridMem = memRepo.create({
      scope: "workspace",
      workspaceId: ws1.id,
      type: "ADR",
      title: "Credential Session Guard",
      content: "Auth session validation checks token signature",
      sourceAgent: "claude",
    });
    // 3. Unrelated database memory in ws1
    const dbMem = memRepo.create({
      scope: "workspace",
      workspaceId: ws1.id,
      type: "summary",
      title: "SQLite WAL Pragmas",
      content: "Uses FTS5 and incremental vacuum",
      sourceAgent: "codex",
    });
    // 4. Other workspace memory (must NEVER leak into ws1 search)
    const ws2Mem = memRepo.create({
      scope: "workspace",
      workspaceId: ws2.id,
      type: "ADR",
      title: "Credential Session Isolation",
      content: "Auth login token inside ws2",
      sourceAgent: "codex",
    });
    // 5. Expired memory (TTL in the past)
    const now = Date.now();
    const expiredMem = memRepo.create({
      scope: "workspace",
      workspaceId: ws1.id,
      type: "summary",
      title: "Expired Auth Token",
      content: "Credential session expired yesterday",
      sourceAgent: "codex",
      ttlExpiresAt: now - 5_000,
    });

    queue.notifyEnqueued();
    await queue.flush();

    expect(db.vectorIndex.getStatus().indexedVectors).toBe(5);
    expect(queue.getStats().totalUnfinished).toBe(0);

    const searchService = new HybridMemorySearchService({
      db,
      memoryRepo: memRepo,
      vectorIndex: db.vectorIndex,
      getProvider: () => activeProvider,
      queryTimeoutMs: 500,
    });

    // Semantic query without keyword "JWT" matches authMem AND hybridMem, excludes ws2Mem and expiredMem
    const res1 = await searchService.search({
      query: "credential session",
      scope: "workspace",
      workspaceId: ws1.id,
      limit: 10,
      now,
    });
    expect(res1.search_mode).toBe("hybrid");
    expect(res1.mode).toBe("hybrid_rrf");
    expect(res1.fallback_reason).toBeNull();
    const resIds = res1.items.map((m) => m.id);
    expect(resIds[0]).toBe(hybridMem.id); // Both FTS + vector rank #1 -> highest RRF score
    expect(resIds).toContain(authMem.id); // Semantic vector match
    expect(resIds).not.toContain(ws2Mem.id); // Workspace isolation enforced
    expect(resIds).not.toContain(expiredMem.id); // Expired TTL excluded

    // Keyset pagination (limit=1 across all 3 active ws1 memories) with zero OFFSET
    const p1 = await searchService.search({
      query: "credential session",
      scope: "workspace",
      workspaceId: ws1.id,
      limit: 1,
      now,
    });
    const p2 = await searchService.search({
      query: "credential session",
      scope: "workspace",
      workspaceId: ws1.id,
      limit: 1,
      cursor: p1.nextCursor ?? undefined,
      now,
    });
    const p3 = await searchService.search({
      query: "credential session",
      scope: "workspace",
      workspaceId: ws1.id,
      limit: 1,
      cursor: p2.nextCursor ?? undefined,
      now,
    });
    expect(p1.hasMore).toBe(true);
    expect(p2.hasMore).toBe(true);
    expect(p3.hasMore).toBe(false);
    const pagedIds = [p1.items[0]?.id, p2.items[0]?.id, p3.items[0]?.id];
    expect(new Set(pagedIds).size).toBe(3);
    expect(pagedIds).toContain(dbMem.id);

    // Invalid cursor fails closed
    await expect(
      searchService.search({
        query: "credential",
        workspaceId: ws1.id,
        cursor: "not-valid-base64-cursor",
      }),
    ).rejects.toBeInstanceOf(InvalidCursorError);

    // Hard delete purges vec_memories atomically
    expect(memRepo.delete(authMem.id, "user:test", "user")).toBe(true);
    const vecRowAfterDel = db.raw
      .prepare("SELECT * FROM vec_memories WHERE memory_id = ?")
      .get(authMem.id);
    expect(vecRowAfterDel).toBeUndefined();

    // Chunked TTL pruner purges expired memory from vec_memories as well
    const pruner = new PruningScheduler(db, memRepo, { batchSize: 5, now: () => now });
    const pruneReport = await pruner.runOnce();
    expect(pruneReport.expiredMemoriesDeleted).toBe(1);
    const vecRowAfterPrune = db.raw
      .prepare("SELECT * FROM vec_memories WHERE memory_id = ?")
      .get(expiredMem.id);
    expect(vecRowAfterPrune).toBeUndefined();

    // Query timeout (120ms circuit breaker) degrades gracefully to fts5_only
    const slowOllama = await startMockOllamaServer({ delayMs: 250 });
    const slowProvider = new OllamaEmbeddingProvider({
      baseUrl: slowOllama.url,
      modelId: "nomic-embed-text",
      redactor,
    });
    const fastFallbackSearch = new HybridMemorySearchService({
      db,
      memoryRepo: memRepo,
      vectorIndex: db.vectorIndex,
      getProvider: () => slowProvider,
      queryTimeoutMs: 40,
    });
    const fallbackRes = await fastFallbackSearch.search({
      query: "Credential",
      workspaceId: ws1.id,
      now,
    });
    expect(fallbackRes.search_mode).toBe("fts_only");
    expect(fallbackRes.mode).toBe("fts5_only");
    expect(fallbackRes.fallback_reason).toBe("embed_timeout");
    expect(fallbackRes.items.map((m) => m.id)).toContain(hybridMem.id);

    // Model / dimension switch recreates vec_memories and re-enqueues without corrupting FTS5
    const ollamaDim6 = await startMockOllamaServer({ vectorDim: 6 });
    activeProvider = new OllamaEmbeddingProvider({
      baseUrl: ollamaDim6.url,
      modelId: "nomic-embed-v2",
      redactor,
    });
    const switched = db.vectorIndex.ensureIndex("ollama", "nomic-embed-v2", 6);
    expect(switched.recreated).toBe(true);
    expect(db.vectorIndex.dimensions).toBe(6);
    expect(db.vectorIndex.modelId).toBe("nomic-embed-v2");
    // FTS5 remains intact while vectors rebuild
    expect(memRepo.search({ query: "Credential", workspaceId: ws1.id }).items).toHaveLength(1);

    const queue2 = new EmbeddingQueue({
      db,
      vectorIndex: db.vectorIndex,
      provider: activeProvider,
      batchSize: 2,
      debounceMs: 10,
    });
    activeQueues.push(queue2);
    await queue2.flush();
    expect(db.vectorIndex.getStatus().indexedVectors).toBe(3);

    // Updating mem_type on a vectorized memory uses vec0-safe delete+reinsert and updates vector filter
    const updatedHybrid = memRepo.update(hybridMem.id, { type: "preference" });
    expect(updatedHybrid.type).toBe("preference");
    const searchPref = new HybridMemorySearchService({
      db,
      memoryRepo: memRepo,
      vectorIndex: db.vectorIndex,
      getProvider: () => activeProvider,
      queryTimeoutMs: 500,
    });
    const prefHits = await searchPref.search({
      query: "credential session",
      workspaceId: ws1.id,
      type: "preference",
      now,
    });
    expect(prefHits.items.map((m) => m.id)).toContain(hybridMem.id);
    const oldAdrHits = await searchPref.search({
      query: "credential session",
      workspaceId: ws1.id,
      type: "ADR",
      now,
    });
    expect(oldAdrHits.items.map((m) => m.id)).not.toContain(hybridMem.id);

    await queue.close();
    await queue2.close();
    db.close();
  });
});
