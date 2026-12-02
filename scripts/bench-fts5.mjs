import { createHash } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DatabaseAdapter,
  MemoryRepository,
  WorkspaceRepository,
} from "../packages/core/dist/index.js";
import { generateId } from "../packages/shared/dist/index.js";

const SAMPLE_TOPICS = [
  "sqlite wal checkpoint architecture",
  "windows job object process isolation",
  "ntfs protected dacl owner security",
  "fts5 bm25 ranking keyset pagination",
  "mcp schema pinning anti rug pull",
  "browser cdp isolated profile guard",
  "uia background automation expected pid",
  "cursor handoff physical override abort",
  "secret redaction filter high entropy",
  "delegation call tree loop depth cap",
  "hybrid rrf vector search circuit breaker",
  "context syncer atomic write debounce",
];

const SAMPLE_AGENTS = ["claude-code", "codex-cli", "antigravity", "gemini", "ollama"];
const SAMPLE_TYPES = ["ADR", "task", "summary", "preference"];

function percentile(sorted, pct) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((pct / 100) * sorted.length) - 1));
  return sorted[idx] ?? 0;
}

function parseCliArgs(argv) {
  let rows = Number.parseInt(process.env.BLACKVEIL_BENCH_ROWS ?? "50000", 10);
  let queries = 100;
  let maxP95Ms = Number.parseFloat(process.env.BLACKVEIL_BENCH_MAX_P95_MS ?? "50");
  let json = false;

  for (const arg of argv) {
    if (arg.startsWith("--rows=")) {
      rows = Number.parseInt(arg.slice("--rows=".length), 10);
    } else if (arg.startsWith("--queries=")) {
      queries = Number.parseInt(arg.slice("--queries=".length), 10);
    } else if (arg.startsWith("--max-p95-ms=")) {
      maxP95Ms = Number.parseFloat(arg.slice("--max-p95-ms=".length));
    } else if (arg === "--json") {
      json = true;
    }
  }

  return {
    rows: Number.isFinite(rows) && rows > 0 ? rows : 50_000,
    queries: Number.isFinite(queries) && queries > 0 ? queries : 100,
    maxP95Ms: Number.isFinite(maxP95Ms) && maxP95Ms > 0 ? maxP95Ms : 50,
    json,
  };
}

/**
 * Benchmarks FTS5 + keyset-paginated queries over `rows` memories (default 50,000).
 */
export async function runFts5Benchmark(options = {}) {
  const rows = options.rows ?? Number.parseInt(process.env.BLACKVEIL_BENCH_ROWS ?? "50000", 10);
  const queries = options.queries ?? 100;
  const maxP95Ms =
    options.maxP95Ms ?? Number.parseFloat(process.env.BLACKVEIL_BENCH_MAX_P95_MS ?? "50");

  const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), "bv-bench-fts5-"));
  const dbPath = path.join(tmpRoot, "brain.db");
  const backupsDir = path.join(tmpRoot, "backups");
  const wsPathA = path.join(tmpRoot, "ws-alpha");
  const wsPathB = path.join(tmpRoot, "ws-beta");
  await fs.mkdir(wsPathA, { recursive: true });
  await fs.mkdir(wsPathB, { recursive: true });

  let db = null;
  try {
    db = await DatabaseAdapter.open({
      dbPath,
      backupsDir,
      synchronous: "NORMAL",
      runMigrations: true,
      runCrashRecovery: false,
    });

    const wsRepo = new WorkspaceRepository(db);
    const wsA = wsRepo.register({ rootPath: wsPathA, name: "bench-alpha" });
    const wsB = wsRepo.register({ rootPath: wsPathB, name: "bench-beta" });
    const memoryRepo = new MemoryRepository(db);

    const insertStart = performance.now();
    const insertStmt = db.prepare(`
      INSERT INTO memories (
        id, scope, workspace_id, type, title, content, content_hash,
        tags_json, tags_text, source_agent, pinned, ttl_expires_at,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
    `);

    const baseTs = Date.now() - rows * 10;
    const batchSize = Math.max(1, Math.min(rows, 50_000));
    for (let offset = 0; offset < rows; offset += batchSize) {
      const end = Math.min(rows, offset + batchSize);
      db.transaction(() => {
        for (let i = offset; i < end; i++) {
          const topic = SAMPLE_TOPICS[i % SAMPLE_TOPICS.length] ?? "sqlite wal";
          const agent = SAMPLE_AGENTS[i % SAMPLE_AGENTS.length] ?? "claude-code";
          const type = SAMPLE_TYPES[i % SAMPLE_TYPES.length] ?? "summary";
          const moduleSlug = `mod${i % 120}`;
          const componentSlug = `comp${i % 60}`;
          const isGlobal = i % 5 === 0;
          const wsId = isGlobal ? null : i % 2 === 0 ? wsA.id : wsB.id;
          const scope = isGlobal ? "global" : "workspace";
          const pinned = i % 50 === 0 ? 1 : 0;
          const title = `${topic} ${moduleSlug} decision #${i}`;
          const content =
            `Record ${i} documenting ${topic} in ${moduleSlug} (${componentSlug}) by ${agent}. ` +
            `Marker tok${i % 300} batch${Math.floor(i / 200)}.`;
          const tags = [type.toLowerCase(), agent, moduleSlug];
          const tagsJson = JSON.stringify(tags);
          const tagsText = tags.join(" ");
          const hash = createHash("sha256")
            .update(`${title}\0${content}\0${tagsText}`, "utf8")
            .digest("hex");
          const ts = baseTs + i * 10;

          insertStmt.run(
            generateId("mem"),
            scope,
            wsId,
            type,
            title,
            content,
            hash,
            tagsJson,
            tagsText,
            agent,
            pinned,
            ts,
            ts,
          );
        }
      });
    }
    const insertMs = Number((performance.now() - insertStart).toFixed(2));

    // Verify EXPLAIN QUERY PLAN uses FTS5 virtual table and B-Tree index without OFFSET
    const explainFtsPlan = db
      .explainQueryPlan(
        `SELECT m.*, bm25(memories_fts, 3.0, 1.0, 2.0) AS bm25_score
         FROM memories_fts
         JOIN memories m ON m.seq = memories_fts.rowid
         WHERE memories_fts MATCH ? AND m.workspace_id = ?
         ORDER BY bm25(memories_fts, 3.0, 1.0, 2.0) ASC, m.seq DESC
         LIMIT 21`,
        '"sqlite" "wal"',
        wsA.id,
      )
      .map((r) => r.detail);

    const explainListPlan = db
      .explainQueryPlan(
        `SELECT * FROM memories
         WHERE workspace_id = ? AND scope = 'workspace'
         ORDER BY pinned DESC, updated_at DESC, seq DESC
         LIMIT 51`,
        wsA.id,
      )
      .map((r) => r.detail);

    // Warm-up 5 queries
    for (let w = 0; w < 5; w++) {
      memoryRepo.search({ query: "sqlite wal", workspaceId: wsA.id, limit: 20 });
    }

    const latenciesMs = [];
    for (let q = 0; q < queries; q++) {
      const topic = SAMPLE_TOPICS[q % SAMPLE_TOPICS.length] ?? "sqlite wal";
      const moduleSlug = `mod${q % 120}`;
      const terms = `${topic.split(" ").slice(0, 2).join(" ")} ${moduleSlug}`;
      const useWorkspace = q % 3 !== 0;

      const t0 = performance.now();
      const firstPage = memoryRepo.search({
        query: terms,
        ...(useWorkspace ? { workspaceId: q % 2 === 0 ? wsA.id : wsB.id } : { scope: "global" }),
        limit: 20,
      });
      if (firstPage.hasMore && firstPage.nextCursor && q % 4 === 0) {
        // Exercise keyset cursor page 2 (zero OFFSET)
        memoryRepo.search({
          query: terms,
          ...(useWorkspace ? { workspaceId: q % 2 === 0 ? wsA.id : wsB.id } : { scope: "global" }),
          cursor: firstPage.nextCursor,
          limit: 20,
        });
      }
      const elapsed = performance.now() - t0;
      latenciesMs.push(elapsed);
    }

    const sorted = [...latenciesMs].sort((a, b) => a - b);
    const mean = latenciesMs.reduce((acc, v) => acc + v, 0) / latenciesMs.length;
    const p50 = Number(percentile(sorted, 50).toFixed(3));
    const p95 = Number(percentile(sorted, 95).toFixed(3));
    const p99 = Number(percentile(sorted, 99).toFixed(3));
    const max = Number((sorted[sorted.length - 1] ?? 0).toFixed(3));

    return {
      ok: p95 <= maxP95Ms,
      rows,
      queries,
      insertMs,
      maxP95Ms,
      latencyMs: {
        p50,
        p95,
        p99,
        max,
        mean: Number(mean.toFixed(3)),
      },
      explainFtsPlan,
      explainListPlan,
    };
  } finally {
    if (db && !db.isClosed) {
      db.close();
    }
    await fs.rm(tmpRoot, { recursive: true, force: true }).catch(() => {});
  }
}

function isExecutedDirectly() {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    return (
      fsSync.realpathSync.native(fileURLToPath(import.meta.url)) ===
      fsSync.realpathSync.native(path.resolve(argv1))
    );
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  const opts = parseCliArgs(process.argv.slice(2));
  runFts5Benchmark(opts)
    .then((result) => {
      if (opts.json) {
        process.stdout.write(`${JSON.stringify(result)}\n`);
      } else {
        process.stdout.write(
          `BLACKVEIL FTS5 Benchmark (${result.rows} rows, ${result.queries} queries, insert=${result.insertMs}ms)\n` +
            `  p50=${result.latencyMs.p50}ms  p95=${result.latencyMs.p95}ms  p99=${result.latencyMs.p99}ms  max=${result.latencyMs.max}ms  mean=${result.latencyMs.mean}ms (ceiling p95 <= ${result.maxP95Ms}ms)\n` +
            `  FTS plan: ${result.explainFtsPlan.join(" | ")}\n` +
            `  List plan: ${result.explainListPlan.join(" | ")}\n`,
        );
      }
      if (!result.ok) {
        process.stderr.write(
          `FAIL: FTS5 p95 latency ${result.latencyMs.p95}ms exceeded ${result.maxP95Ms}ms\n`,
        );
        process.exit(1);
      }
    })
    .catch((err) => {
      process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    });
}
