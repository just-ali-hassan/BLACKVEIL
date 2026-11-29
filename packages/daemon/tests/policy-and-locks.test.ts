import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { deriveShortId, generateId } from "@blackveil/shared";
import { afterEach, describe, expect, it } from "vitest";
import { BlackveilDaemon, bootstrapBlackveilHome } from "../src/index.js";

const tempHomes: string[] = [];
const activeDaemons: BlackveilDaemon[] = [];

async function makeIsolatedHome(): Promise<string> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "bv-daemon-policy-"));
  tempHomes.push(root);
  return path.join(root, "blackveil-home");
}

afterEach(async () => {
  while (activeDaemons.length > 0) {
    const daemon = activeDaemons.pop();
    if (daemon) {
      await daemon.stop().catch(() => {});
    }
  }
  while (tempHomes.length > 0) {
    const dir = tempHomes.pop();
    if (dir) {
      for (let i = 0; i < 5; i++) {
        try {
          await fs.rm(dir, { recursive: true, force: true });
          break;
        } catch {
          await new Promise((r) => setTimeout(r, 100));
        }
      }
    }
  }
});

describe("Daemon Policy Boot Validation & GET /api/v1/locks", () => {
  it("fails closed on boot if policy.yaml contains invalid schema or monotonic negation (!)", async () => {
    const home = await makeIsolatedHome();
    const bootstrap = await bootstrapBlackveilHome({ blackveilHome: home });

    await fs.writeFile(
      bootstrap.paths.policyPath,
      "version: 1\ndefault_trust_preset: balanced\nblacklists:\n  paths:\n    - '!**/.env'\n  windows: []\n  domains: []\n",
      "utf8",
    );

    await expect(
      BlackveilDaemon.start({ blackveilHome: home, port: 0, safeMode: true }),
    ).rejects.toThrow(/monotonic|Negation/i);
  });

  it("serves authenticated GET /api/v1/locks with ISO-8601 timestamps, workspace filtering, expiry purge, and panic revocation", async () => {
    const home = await makeIsolatedHome();
    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
    });
    activeDaemons.push(daemon);

    const baseUrl = `http://127.0.0.1:${daemon.port}`;
    const authHeaders = { Authorization: `Bearer ${daemon.authToken}` };

    // Unauthenticated rejected with 401
    const unauth = await fetch(`${baseUrl}/api/v1/locks`);
    expect(unauth.status).toBe(401);

    // Invalid workspace_id query parameter -> 400 VALIDATION_ERROR
    const badQuery = await fetch(`${baseUrl}/api/v1/locks?workspace_id=not-a-ws-id`, {
      headers: authHeaders,
    });
    expect(badQuery.status).toBe(400);
    const badQueryJson = (await badQuery.json()) as { ok: false; error: { code: string } };
    expect(badQueryJson.error.code).toBe("VALIDATION_ERROR");

    // Seed two workspaces, spans, and locks (including 1 already-expired lock)
    const ws1Dir = path.join(path.dirname(home), "ws1");
    const ws2Dir = path.join(path.dirname(home), "ws2");
    await fs.mkdir(ws1Dir, { recursive: true });
    await fs.mkdir(ws2Dir, { recursive: true });
    const ws1 = daemon.workspaceRepo.register({ rootPath: ws1Dir, name: "ws1" });
    const ws2 = daemon.workspaceRepo.register({ rootPath: ws2Dir, name: "ws2" });

    const trc1 = generateId("trc");
    const trc2 = generateId("trc");
    const spn1 = generateId("spn");
    const spn2 = generateId("spn");
    const spnExpired = generateId("spn");
    const now = Date.now();

    daemon.db.transaction(() => {
      daemon.db.raw
        .prepare(
          "INSERT INTO traces (trace_id, short_id, workspace_id, root_agent, status, token_cap, usd_cap, started_at) VALUES (?, ?, ?, 'claude-code', 'running', 100000, 1.0, ?)",
        )
        .run(trc1, deriveShortId(trc1), ws1.id, now);
      daemon.db.raw
        .prepare(
          "INSERT INTO traces (trace_id, short_id, workspace_id, root_agent, status, token_cap, usd_cap, started_at) VALUES (?, ?, ?, 'codex-cli', 'running', 100000, 1.0, ?)",
        )
        .run(trc2, deriveShortId(trc2), ws2.id, now);

      for (const [spn, trc, agent] of [
        [spn1, trc1, "claude-code"],
        [spn2, trc2, "codex-cli"],
        [spnExpired, trc1, "gemini"],
      ] as const) {
        daemon.db.raw
          .prepare(
            "INSERT INTO spans (span_id, short_id, trace_id, depth, agent_id, tool_name, risk_tier, status, started_at) VALUES (?, ?, ?, 0, ?, 'blackveil_fs_write', 2, 'running', ?)",
          )
          .run(spn, deriveShortId(spn), trc, agent, now);
      }
    });

    daemon.fileLockManager.acquire({
      path: path.join(ws1Dir, "src", "policy.ts"),
      spanId: spn1,
      workspaceId: ws1.id,
      agentId: "claude-code",
      mode: "write",
      ttlMs: 30_000,
      now,
    });
    daemon.fileLockManager.acquire({
      path: path.join(ws2Dir, "src", "app.ts"),
      spanId: spn2,
      workspaceId: ws2.id,
      agentId: "codex-cli",
      mode: "read",
      ttlMs: 30_000,
      now,
    });
    // Insert an already-expired lock directly to verify GET /api/v1/locks purges/excludes it
    daemon.db.transaction(() => {
      daemon.db.raw
        .prepare(
          "INSERT INTO file_locks (canonical_path, span_id, workspace_id, agent_id, mode, acquired_at, expires_at) VALUES (?, ?, ?, 'gemini', 'read', ?, ?)",
        )
        .run(path.join(ws1Dir, "stale.ts"), spnExpired, ws1.id, now - 10_000, now - 1_000);
    });

    const allRes = await fetch(`${baseUrl}/api/v1/locks`, { headers: authHeaders });
    expect(allRes.status).toBe(200);
    const allJson = (await allRes.json()) as {
      ok: boolean;
      data: {
        locks: Array<{
          canonical_path: string;
          span_id: string;
          workspace_id: string;
          agent_id: string;
          mode: string;
          acquired_at: string;
          expires_at: string;
          expires_in_ms: number;
        }>;
        count: number;
      };
    };
    expect(allJson.ok).toBe(true);
    expect(allJson.data.count).toBe(2);
    expect(allJson.data.locks).toHaveLength(2);
    for (const lock of allJson.data.locks) {
      expect(lock.acquired_at).toMatch(/^\d{4}-\d{2}-\d{2}T/);
      expect(lock.expires_at).toMatch(/^\d{4}-\d{2}-\d{2}T/);
      expect(lock.expires_in_ms).toBeGreaterThan(0);
    }

    // Filter by workspace_id
    const ws1Res = await fetch(`${baseUrl}/api/v1/locks?workspace_id=${ws1.id}`, {
      headers: authHeaders,
    });
    expect(ws1Res.status).toBe(200);
    const ws1Json = (await ws1Res.json()) as {
      ok: boolean;
      data: { count: number; locks: Array<{ span_id: string }> };
    };
    expect(ws1Json.data.count).toBe(1);
    expect(ws1Json.data.locks[0]?.span_id).toBe(spn1);

    // Panic kill releases all locks immediately
    const killRes = await fetch(`${baseUrl}/api/v1/panic/kill`, {
      method: "POST",
      headers: authHeaders,
    });
    expect(killRes.status).toBe(200);

    const postKillRes = await fetch(`${baseUrl}/api/v1/locks`, { headers: authHeaders });
    const postKillJson = (await postKillRes.json()) as {
      ok: boolean;
      data: { count: number; locks: unknown[] };
    };
    expect(postKillJson.data.count).toBe(0);
    expect(postKillJson.data.locks).toEqual([]);
  }, 20_000);
});
