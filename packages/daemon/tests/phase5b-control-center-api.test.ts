import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import YAML from "yaml";
import { BlackveilDaemon, bootstrapBlackveilHome } from "../src/index.js";

const tempRoots: string[] = [];
const activeDaemons: BlackveilDaemon[] = [];

async function makeIsolatedHome(): Promise<string> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "bv-daemon-5b-"));
  tempRoots.push(root);
  return path.join(root, "blackveil-home");
}

function extractCookieValue(setCookieHeader: string | null, name: string): string | null {
  if (!setCookieHeader) return null;
  const firstSegment = setCookieHeader.split(";")[0] ?? "";
  const eqIdx = firstSegment.indexOf("=");
  if (eqIdx === -1) return null;
  if (firstSegment.slice(0, eqIdx).trim() !== name) return null;
  return firstSegment.slice(eqIdx + 1).trim();
}

afterEach(async () => {
  delete process.env.BV_PHASE5B_TEST_SECRET;
  while (activeDaemons.length > 0) {
    const d = activeDaemons.pop();
    if (d) await d.stop().catch(() => {});
  }
  while (tempRoots.length > 0) {
    const dir = tempRoots.pop();
    if (dir) {
      for (let i = 0; i < 6; i++) {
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

describe("Phase 5B Control Center REST API Routes (Audit, Secrets Metadata, Sync Preview/Trigger)", () => {
  it("enforces auth perimeter, CSRF on mutations, keyset pagination (zero OFFSET), metadata-only secrets, and synchronous secret redaction", async () => {
    const secretVal = "sk-live-phase5b-secret-value-998877";
    process.env.BV_PHASE5B_TEST_SECRET = secretVal;

    const home = await makeIsolatedHome();
    const wsDir = path.join(path.dirname(home), "workspace");
    await fs.mkdir(wsDir, { recursive: true });

    const boot = await bootstrapBlackveilHome({ blackveilHome: home, createDefaults: true });
    await fs.writeFile(
      boot.paths.agentsPath,
      YAML.stringify({
        version: 1,
        agents: {
          "custom-secret-ref": {
            name: "Custom Secret Ref Agent",
            tier: "custom",
            role: "worker",
            enabled: true,
            network_scope: "local",
            transport: "openai_http",
            base_url: "http://127.0.0.1:11434/v1",
            model: "local-test",
            secret_ref: "cred://blackveil/phase5b_api_key",
            cost_tier: "free_local",
            health_check: { mode: "http_models", timeout_ms: 2000 },
          },
        },
      }),
      "utf8",
    );

    const daemon = await BlackveilDaemon.start({
      blackveilHome: home,
      port: 0,
      safeMode: true,
    });
    activeDaemons.push(daemon);
    daemon.redactor.registerSecret(secretVal, "test.phase5b");

    const baseUrl = `http://127.0.0.1:${daemon.port}`;
    const ws = daemon.workspaceRepo.register({ rootPath: wsDir, name: "phase5b-ws" });

    // Seed durable memory containing a secret to verify redaction across memory + sync-preview
    daemon.memoryRepo.create({
      scope: "workspace",
      workspaceId: ws.id,
      type: "summary",
      title: `Leak check ${secretVal}`,
      content: `Bearer ${secretVal}`,
      tags: ["security"],
      sourceAgent: "claude-code",
      pinned: true,
    });

    // Seed 3 action_logs rows (including one containing raw secret in summary/meta)
    for (let i = 1; i <= 3; i++) {
      daemon.actionLogRepo.append({
        workspaceId: ws.id,
        eventType: i === 2 ? "BLACKLIST_DENIED" : "TOOL_ALLOWED",
        actor: "claude-code",
        riskTier: i === 2 ? 3 : 1,
        status: i === 2 ? "denied" : "completed",
        summary: `Audit item ${i} with secret ${secretVal}`,
        meta: { tool_name: `tool_${i}`, leaked: secretVal },
        createdAt: 1_764_500_000_000 + i * 1_000,
      });
    }

    // 1. Unauthenticated requests fail closed (401 UNAUTHORIZED, zero CORS)
    for (const unauthPath of [
      "/api/v1/audit",
      "/api/v1/activity",
      "/api/v1/secrets",
      `/api/v1/workspaces/${ws.id}/sync-preview`,
    ]) {
      const res = await fetch(`${baseUrl}${unauthPath}`);
      expect(res.status).toBe(401);
      expect(res.headers.get("access-control-allow-origin")).toBeNull();
    }

    // 2. Establish browser session cookie + RAM CSRF token
    const ticketRes = await fetch(`${baseUrl}/api/v1/auth/ticket`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${daemon.authToken}`,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    expect(ticketRes.status).toBe(200);
    const ticket = ((await ticketRes.json()) as { data: { ticket: string } }).data.ticket;

    const sessionRes = await fetch(`${baseUrl}/api/v1/auth/session`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ticket }),
    });
    expect(sessionRes.status).toBe(200);
    const csrfToken = ((await sessionRes.json()) as { data: { csrf_token: string } }).data
      .csrf_token;
    const sessionCookie = extractCookieValue(sessionRes.headers.get("set-cookie"), "bv_session");
    expect(sessionCookie).toBeTruthy();

    // 3. Keyset pagination on GET /api/v1/audit (zero OFFSET) + synchronous redaction
    const page1Res = await fetch(`${baseUrl}/api/v1/audit?limit=2&workspace_id=${ws.id}`, {
      headers: { Cookie: `bv_session=${sessionCookie}` },
    });
    expect(page1Res.status).toBe(200);
    const page1Raw = await page1Res.text();
    expect(page1Raw).not.toContain(secretVal);
    expect(page1Raw).toContain("[REDACTED:");

    const page1Json = JSON.parse(page1Raw) as {
      ok: true;
      data: {
        logs: Array<{
          log_id: number;
          decision: string;
          tool_name: string | null;
          summary: string;
        }>;
        count: number;
      };
      meta: { has_more?: boolean; next_cursor?: string };
    };
    expect(page1Json.data.logs).toHaveLength(2);
    expect(page1Json.meta.has_more).toBe(true);
    expect(page1Json.meta.next_cursor).toBeTruthy();

    const page2Res = await fetch(
      `${baseUrl}/api/v1/audit?limit=2&workspace_id=${ws.id}&cursor=${encodeURIComponent(
        page1Json.meta.next_cursor ?? "",
      )}`,
      {
        headers: { Cookie: `bv_session=${sessionCookie}` },
      },
    );
    expect(page2Res.status).toBe(200);
    const page2Json = (await page2Res.json()) as {
      data: { logs: Array<{ log_id: number; decision: string }> };
      meta: { has_more?: boolean };
    };
    expect(page2Json.data.logs.length).toBeGreaterThanOrEqual(1);
    const page1Ids = new Set(page1Json.data.logs.map((l) => l.log_id));
    for (const row of page2Json.data.logs) {
      expect(page1Ids.has(row.log_id)).toBe(false);
    }

    // Invalid cursor fails closed with 400 INVALID_CURSOR
    const badCursorRes = await fetch(`${baseUrl}/api/v1/audit?cursor=not-a-valid-cursor`, {
      headers: { Cookie: `bv_session=${sessionCookie}` },
    });
    expect(badCursorRes.status).toBe(400);
    const badCursorJson = (await badCursorRes.json()) as { error: { code: string } };
    expect(badCursorJson.error.code).toBe("INVALID_CURSOR");

    // /api/v1/activity alias matches /api/v1/audit
    const activityRes = await fetch(`${baseUrl}/api/v1/activity?limit=1&tier=3`, {
      headers: { Cookie: `bv_session=${sessionCookie}` },
    });
    expect(activityRes.status).toBe(200);
    const activityJson = (await activityRes.json()) as {
      data: { logs: Array<{ decision: string; risk_tier: number | null }> };
    };
    expect(activityJson.data.logs[0]?.decision).toBe("DENY");
    expect(activityJson.data.logs[0]?.risk_tier).toBe(3);

    // 4. GET /api/v1/secrets returns metadata-only key names (zero secret values)
    const secretsRes = await fetch(`${baseUrl}/api/v1/secrets`, {
      headers: { Cookie: `bv_session=${sessionCookie}` },
    });
    expect(secretsRes.status).toBe(200);
    const secretsRaw = await secretsRes.text();
    expect(secretsRaw).not.toContain(secretVal);
    const secretsJson = JSON.parse(secretsRaw) as {
      data: {
        keys: string[];
        referenced_keys: Array<{ key_name: string; agent_id: string }>;
        source: string;
      };
    };
    expect(secretsJson.data.source).toBe("unavailable"); // safeMode=true -> no driver spawned
    expect(
      secretsJson.data.referenced_keys.some(
        (r) => r.key_name === "phase5b_api_key" && r.agent_id === "custom-secret-ref",
      ),
    ).toBe(true);

    // 5. GET /api/v1/workspaces/:id/sync-preview + CSRF-protected POST /sync
    const previewRes = await fetch(`${baseUrl}/api/v1/workspaces/${ws.id}/sync-preview`, {
      headers: { Cookie: `bv_session=${sessionCookie}` },
    });
    expect(previewRes.status).toBe(200);
    const previewRaw = await previewRes.text();
    expect(previewRaw).not.toContain(secretVal);
    expect(previewRaw).toContain("[REDACTED:");

    // Missing CSRF on POST /sync fails closed with 403 INVALID_ORIGIN
    const missingCsrfSyncRes = await fetch(`${baseUrl}/api/v1/workspaces/${ws.id}/sync`, {
      method: "POST",
      headers: {
        Cookie: `bv_session=${sessionCookie}`,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    expect(missingCsrfSyncRes.status).toBe(403);

    // Valid CSRF triggers atomic sync to BLACKVEIL.md
    const syncRes = await fetch(`${baseUrl}/api/v1/workspaces/${ws.id}/sync`, {
      method: "POST",
      headers: {
        Cookie: `bv_session=${sessionCookie}`,
        "X-Blackveil-Csrf": csrfToken,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    expect(syncRes.status).toBe(200);
    const syncJson = (await syncRes.json()) as {
      data: { workspace_id: string; status: string; byte_count: number };
    };
    expect(syncJson.data.workspace_id).toBe(ws.id);
    expect(syncJson.data.status).toBe("synced");

    const writtenMd = await fs.readFile(path.join(wsDir, "BLACKVEIL.md"), "utf8");
    expect(writtenMd).not.toContain(secretVal);
    expect(writtenMd).toContain("[REDACTED:");
  }, 20_000);
});
