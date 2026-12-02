import type {
  AuditLogDto,
  PolicyInfoDto,
  SecretsListData,
  SnapshotDto,
  WorkspaceDto,
} from "@blackveil/shared";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetAuthClientStateForTests, setCsrfToken } from "../src/lib/api.js";
import { SafetyView } from "../src/views/SafetyView.js";

const SAMPLE_WS: WorkspaceDto = {
  id: "ws_01JZX8Q4M2K9P7W3N5B6V8C1D0",
  root_path: "A:/Projects/demo",
  ws_hash_10: "1234567890",
  name: "demo",
  trust_preset: "balanced",
  last_sync_hash: null,
  last_sync_at: null,
  created_at: "2026-12-01T10:00:00.000Z",
  updated_at: "2026-12-01T10:00:00.000Z",
};

function jsonEnvelope(data: unknown, metaExtra: Record<string, unknown> = {}): Response {
  return new Response(
    JSON.stringify({
      ok: true,
      data,
      meta: {
        request_id: "req_01JZX8Q4M2K9P7W3N5B6V8C1D0",
        latency_ms: 2,
        ...metaExtra,
      },
    }),
    { status: 200, headers: { "Content-Type": "application/json" } },
  );
}

describe("SafetyView (Slice 5B)", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    resetAuthClientStateForTests();
    setCsrfToken("csrf-safety-token-001");
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("locks Local-Only toggle when BLACKVEIL_LOCAL_ONLY=1 is active, toggles when unlocked, executes pin + confirmed rollback, renders audit rows inertly, and shows zero secret values", async () => {
    const xssPayload = '<img src=x onerror="alert(1)">';
    const rawSecretValue = "sk-super-secret-value-never-shown";

    const lockedPolicy: PolicyInfoDto = {
      version: 1,
      default_trust_preset: "balanced",
      approval_ttl_ms: 300_000,
      local_only: true,
      local_only_locked: true,
      features: {
        hybrid_vector_search: false,
        git_worktree_isolation: true,
        desktop_control: true,
        desktop_input_handoff: true,
        browser_control: true,
        live_browser_attach: false,
        cloud_vlm_ocr: false,
      },
      kernel_immutable_summary: {
        sensitive_paths_count: 10,
        sensitive_windows_count: 21,
        sensitive_domains_count: 55,
      },
      custom_blacklists: { paths: ["secret.key"], windows: [], domains: [] },
    };

    const snap: SnapshotDto = {
      snapshot_id: "snp_01JZX8Q4M2K9P7W3N5B6V8C1S1",
      trace_id: "trc_01JZX8Q4M2K9P7W3N5B6V8C1A1",
      span_id: "spn_01JZX8Q4M2K9P7W3N5B6V8C1B1",
      workspace_id: SAMPLE_WS.id,
      agent_id: "claude-code",
      kind: "tier2_pre_mutation",
      manifest_path: "A:/snapshots/snp_1/manifest.json",
      git_head: null,
      file_count: 1,
      size_bytes: 512,
      pinned: false,
      restored_at: null,
      created_at: "2026-12-01T10:00:00.000Z",
    };

    const auditRow: AuditLogDto = {
      log_id: 42,
      trace_id: snap.trace_id,
      span_id: snap.span_id,
      workspace_id: SAMPLE_WS.id,
      event_type: "TOOL_DENIED",
      tool_name: "blackveil_shell_exec",
      actor: "claude-code",
      risk_tier: 3,
      status: "denied",
      decision: "DENY",
      summary: `Blocked command ${xssPayload}`,
      meta: null,
      created_at: "2026-12-01T10:00:02.000Z",
    };

    const secretsMeta: SecretsListData = {
      keys: ["anthropic_api_key", "openai_api_key"],
      referenced_keys: [
        {
          key_name: "anthropic_api_key",
          agent_id: "claude-code",
          secret_status: "configured",
        },
      ],
      count: 2,
      source: "credential_manager",
      driver_status: "ready",
    };

    let policyState = lockedPolicy;
    const recorded: Array<{ url: string; method: string; csrf: string | null; body: unknown }> = [];

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = (init?.method ?? "GET").toUpperCase();
        const headers = (init?.headers ?? {}) as Record<string, string>;
        const body = init?.body ? JSON.parse(String(init.body)) : undefined;
        recorded.push({ url, method, csrf: headers["X-Blackveil-Csrf"] ?? null, body });

        if (url === "/api/v1/policy") {
          return jsonEnvelope(policyState);
        }
        if (url === "/api/v1/policy/local-only" && method === "PATCH") {
          policyState = {
            ...policyState,
            local_only: Boolean((body as { local_only: boolean }).local_only),
          };
          return jsonEnvelope({
            local_only: policyState.local_only,
            local_only_locked: policyState.local_only_locked,
          });
        }
        if (url === "/api/v1/secrets") {
          return jsonEnvelope(secretsMeta);
        }
        if (url.startsWith("/api/v1/snapshots?")) {
          return jsonEnvelope({
            snapshots: [snap],
            count: 1,
            storage_used_bytes: 512,
            storage_cap_bytes: 2 * 1024 * 1024 * 1024,
          });
        }
        if (url === `/api/v1/snapshots/${snap.snapshot_id}` && method === "PATCH") {
          return jsonEnvelope({ ...snap, pinned: true });
        }
        if (url === `/api/v1/snapshots/${snap.snapshot_id}/rollback` && method === "POST") {
          return jsonEnvelope({
            snapshot_id: snap.snapshot_id,
            workspace_id: SAMPLE_WS.id,
            restored_at: "2026-12-01T10:05:00.000Z",
            restored_files: 1,
            unlinked_files: 0,
            pre_restore_snapshot_id: "snp_01JZX8Q4M2K9P7W3N5B6V8C1S2",
          });
        }
        if (url.startsWith("/api/v1/audit?")) {
          return jsonEnvelope({ logs: [auditRow], count: 1 });
        }
        return jsonEnvelope({});
      }),
    );

    const { container, rerender } = render(<SafetyView workspaces={[SAMPLE_WS]} />);

    // 1. Locked BLACKVEIL_LOCAL_ONLY=1 switch is disabled
    const localOnlySwitch = await screen.findByRole("switch", { name: "Local-Only Mode" });
    expect((localOnlySwitch as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/BLACKVEIL_LOCAL_ONLY=1 environment lock is active/)).toBeTruthy();

    // 2. Vault metadata shows key names only (zero values)
    expect(screen.getByText("openai_api_key")).toBeTruthy();
    expect(screen.getByText(/blackveil secret set/)).toBeTruthy();
    expect(container.textContent).not.toContain(rawSecretValue);

    // 3. Audit log XSS payload rendered strictly as inert text
    expect(await screen.findByText(`Blocked command ${xssPayload}`)).toBeTruthy();
    expect(container.querySelectorAll("img").length).toBe(0);

    // 4. Pin snapshot with X-Blackveil-Csrf
    fireEvent.click(screen.getByRole("button", { name: "Pin" }));
    await waitFor(() => {
      const pinCall = recorded.find(
        (r) => r.url === `/api/v1/snapshots/${snap.snapshot_id}` && r.method === "PATCH",
      );
      expect(pinCall).toBeTruthy();
      expect(pinCall?.csrf).toBe("csrf-safety-token-001");
      expect(pinCall?.body).toEqual({ pinned: true });
    });

    // 5. Rollback requires explicit confirmation before firing POST /rollback
    fireEvent.click(screen.getByRole("button", { name: "Rollback" }));
    expect(recorded.some((r) => r.url === `/api/v1/snapshots/${snap.snapshot_id}/rollback`)).toBe(
      false,
    );
    fireEvent.click(screen.getByRole("button", { name: "Confirm Rollback" }));
    await waitFor(() => {
      const rbCall = recorded.find(
        (r) => r.url === `/api/v1/snapshots/${snap.snapshot_id}/rollback` && r.method === "POST",
      );
      expect(rbCall).toBeTruthy();
      expect(rbCall?.csrf).toBe("csrf-safety-token-001");
    });

    // 6. Unlocked Local-Only Mode toggles with CSRF
    policyState = { ...lockedPolicy, local_only: false, local_only_locked: false };
    rerender(<SafetyView workspaces={[SAMPLE_WS]} safetyVersion={1} />);
    await waitFor(() => {
      const btn = screen.getByRole("switch", { name: "Local-Only Mode" }) as HTMLButtonElement;
      expect(btn.disabled).toBe(false);
    });
    fireEvent.click(screen.getByRole("switch", { name: "Local-Only Mode" }));
    await waitFor(() => {
      const toggleCall = recorded.find(
        (r) => r.url === "/api/v1/policy/local-only" && r.method === "PATCH",
      );
      expect(toggleCall).toBeTruthy();
      expect(toggleCall?.csrf).toBe("csrf-safety-token-001");
      expect(toggleCall?.body).toEqual({ local_only: true });
    });
  });

  it("coalesces rapid safetyVersion bursts, discards stale responses, and preserves paginated snapshots/audit logs", async () => {
    const policy: PolicyInfoDto = {
      version: 1,
      default_trust_preset: "balanced",
      approval_ttl_ms: 300_000,
      local_only: false,
      local_only_locked: false,
      features: {
        hybrid_vector_search: false,
        git_worktree_isolation: true,
        desktop_control: true,
        desktop_input_handoff: true,
        browser_control: true,
        live_browser_attach: false,
        cloud_vlm_ocr: false,
      },
      kernel_immutable_summary: {
        sensitive_paths_count: 10,
        sensitive_windows_count: 21,
        sensitive_domains_count: 55,
      },
      custom_blacklists: { paths: [], windows: [], domains: [] },
    };

    const makeAudit = (id: number, summary: string): AuditLogDto => ({
      log_id: id,
      trace_id: "trc_01JZX8Q4M2K9P7W3N5B6V8C1A1",
      span_id: "spn_01JZX8Q4M2K9P7W3N5B6V8C1B1",
      workspace_id: SAMPLE_WS.id,
      event_type: "TOOL_ALLOWED",
      tool_name: "blackveil_memory_search",
      actor: "claude-code",
      risk_tier: 1,
      status: "allowed",
      decision: "ALLOW",
      summary,
      meta: null,
      created_at: "2026-12-01T10:00:00.000Z",
    });

    const snap1: SnapshotDto = {
      snapshot_id: "snp_01JZX8Q4M2K9P7W3N5B6V8C1S1",
      trace_id: "trc_01JZX8Q4M2K9P7W3N5B6V8C1A1",
      span_id: "spn_01JZX8Q4M2K9P7W3N5B6V8C1B1",
      workspace_id: SAMPLE_WS.id,
      agent_id: "claude-code",
      kind: "tier2_pre_mutation",
      manifest_path: "A:/snapshots/snp_1/manifest.json",
      git_head: null,
      file_count: 1,
      size_bytes: 512,
      pinned: false,
      restored_at: null,
      created_at: "2026-12-01T10:00:00.000Z",
    };

    let auditCallCount = 0;
    const deferredAudit: {
      resolve: ((res: Response) => void) | null;
      signal: AbortSignal | null | undefined;
    } = { resolve: null, signal: undefined };

    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === "/api/v1/policy") {
          return Promise.resolve(jsonEnvelope(policy));
        }
        if (url === "/api/v1/secrets") {
          return Promise.resolve(
            jsonEnvelope({
              keys: [],
              referenced_keys: [],
              count: 0,
              source: "credential_manager",
              driver_status: "ready",
            } satisfies SecretsListData),
          );
        }
        if (url.startsWith("/api/v1/snapshots?")) {
          return Promise.resolve(
            jsonEnvelope(
              {
                snapshots: [snap1],
                count: 1,
                storage_used_bytes: 512,
                storage_cap_bytes: 2 * 1024 * 1024 * 1024,
              },
              { has_more: false },
            ),
          );
        }
        if (url.startsWith("/api/v1/audit?") && url.includes("cursor=cur_aud_2")) {
          return Promise.resolve(
            jsonEnvelope({ logs: [makeAudit(2, "Audit Page 2")], count: 1 }, { has_more: false }),
          );
        }
        if (url.startsWith("/api/v1/audit?")) {
          auditCallCount += 1;
          if (auditCallCount === 1) {
            return Promise.resolve(
              jsonEnvelope(
                { logs: [makeAudit(1, "Audit Page 1")], count: 1 },
                { has_more: true, next_cursor: "cur_aud_2" },
              ),
            );
          }
          if (auditCallCount === 2) {
            deferredAudit.signal = init?.signal;
            return new Promise<Response>((resolve) => {
              deferredAudit.resolve = resolve;
            });
          }
          return Promise.resolve(
            jsonEnvelope({ logs: [makeAudit(3, "Audit Fresh")], count: 1 }, { has_more: false }),
          );
        }
        return Promise.resolve(jsonEnvelope({}));
      }),
    );

    const { rerender } = render(<SafetyView workspaces={[SAMPLE_WS]} safetyVersion={0} />);
    expect(await screen.findByText("Audit Page 1")).toBeTruthy();
    expect(auditCallCount).toBe(1);

    // Rapid consecutive safetyVersion increments coalesce into one debounced fetch
    rerender(<SafetyView workspaces={[SAMPLE_WS]} safetyVersion={1} />);
    rerender(<SafetyView workspaces={[SAMPLE_WS]} safetyVersion={2} />);
    rerender(<SafetyView workspaces={[SAMPLE_WS]} safetyVersion={3} />);
    expect(auditCallCount).toBe(1);

    await new Promise((r) => setTimeout(r, 260));
    expect(auditCallCount).toBe(2);

    // Supersede in-flight audit fetch #2 -> fetch #2 aborted cleanly, fetch #3 renders fresh state
    rerender(<SafetyView workspaces={[SAMPLE_WS]} safetyVersion={4} />);
    expect(await screen.findByText("Audit Fresh")).toBeTruthy();
    expect(auditCallCount).toBe(3);
    expect(deferredAudit.signal?.aborted).toBe(true);

    // Out-of-order late resolution must be discarded
    deferredAudit.resolve?.(
      jsonEnvelope({ logs: [makeAudit(9, "Audit Stale")], count: 1 }, { has_more: false }),
    );
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByText("Audit Stale")).toBeNull();

    // Multi-page Load More preservation on Audit Logs
    auditCallCount = 0;
    rerender(<SafetyView workspaces={[SAMPLE_WS]} safetyVersion={5} />);
    expect(await screen.findByText("Audit Page 1")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Load More Audit Logs" }));
    expect(await screen.findByText("Audit Page 2")).toBeTruthy();

    rerender(<SafetyView workspaces={[SAMPLE_WS]} safetyVersion={6} />);
    expect(
      await screen.findByRole("button", { name: /New updates available — Refresh/i }),
    ).toBeTruthy();
    expect(screen.getByText("Audit Page 1")).toBeTruthy();
    expect(screen.getByText("Audit Page 2")).toBeTruthy();
  });
});
