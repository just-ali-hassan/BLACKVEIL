import type { ApprovalDto, WorkspaceDto } from "@blackveil/shared";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App.js";
import { resetAuthClientStateForTests } from "../src/lib/api.js";

class MockWebSocket {
  static instances: MockWebSocket[] = [];
  readonly url: string;
  private listeners = new Map<string, Set<(evt: unknown) => void>>();

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
    queueMicrotask(() => {
      this.dispatch("open", {});
      this.dispatch("message", {
        data: JSON.stringify({
          v: 1,
          ts: new Date().toISOString(),
          type: "welcome",
          instance_id: "inst_01JZX8Q4M2K9P7W3N5B6V8C1D0",
          current_seq: 1,
          oldest_seq: 1,
          replayed_count: 0,
        }),
      });
    });
  }

  addEventListener(type: string, cb: (evt: unknown) => void): void {
    const set = this.listeners.get(type) ?? new Set();
    set.add(cb);
    this.listeners.set(type, set);
  }

  removeEventListener(type: string, cb: (evt: unknown) => void): void {
    this.listeners.get(type)?.delete(cb);
  }

  dispatch(type: string, evt: unknown): void {
    for (const cb of this.listeners.get(type) ?? []) {
      cb(evt);
    }
  }

  close(): void {
    this.dispatch("close", { code: 1000 });
  }
}

const SAMPLE_WORKSPACE: WorkspaceDto = {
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

function makeApproval(overrides: Partial<ApprovalDto> = {}): ApprovalDto {
  return {
    approval_id: "apr_01JZX8Q4M2K9P7W3N5B6V8C1D1",
    trace_id: "trc_01JZX8Q4M2K9P7W3N5B6V8C1D2",
    span_id: "spn_01JZX8Q4M2K9P7W3N5B6V8C1D3",
    agent_id: "claude-code",
    risk_trigger: "SHELL_INSTALL",
    reversibility: "reversible_snapshot",
    untrusted_source: null,
    action_hash: "a".repeat(64),
    allow_approve_for_trace: true,
    payload_preview: {
      tool_name: "shell_exec",
      workspace_id: SAMPLE_WORKSPACE.id,
      reason: "Install package",
      shell_command: "pnpm add zod",
      canonical_paths: ["A:/Projects/demo/package.json"],
      canonical_urls: [],
    },
    scope_grant: null,
    status: "pending",
    decision_note: null,
    expires_at: new Date(Date.now() + 180_000).toISOString(),
    created_at: new Date().toISOString(),
    decided_at: null,
    ...overrides,
  };
}

function jsonResponse(data: unknown, status = 200): Response {
  const ok = status >= 200 && status < 300;
  return new Response(
    JSON.stringify(
      ok
        ? {
            ok: true,
            data,
            meta: { request_id: "req_01JZX8Q4M2K9P7W3N5B6V8C1D0", latency_ms: 2 },
          }
        : {
            ok: false,
            error: data,
          },
    ),
    {
      status,
      headers: { "Content-Type": "application/json" },
    },
  );
}

describe("Phase 5A Web Control Center Auth, Shell & Command Deck", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    resetAuthClientStateForTests();
    MockWebSocket.instances = [];
    vi.stubGlobal("WebSocket", MockWebSocket);
    window.history.replaceState(null, "", "/");
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("renders Session Locked screen when unauthenticated and persists nothing to Web Storage", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse(
          {
            code: "UNAUTHORIZED",
            message: "Missing session",
            retryable: false,
            request_id: "req_01JZX8Q4M2K9P7W3N5B6V8C1D0",
          },
          401,
        ),
      ),
    );

    render(<App />);

    expect(await screen.findByText(/SESSION LOCKED/i)).toBeTruthy();
    expect(screen.getByText("blackveil ui")).toBeTruthy();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("redeems ?ticket= on boot, scrubs URL via history.replaceState, disables Approve for Trace on tainted/CURSOR_HANDOFF, dispatches CSRF actions, and renders XSS safely", async () => {
    window.history.replaceState(null, "", "/?ticket=boot-ticket-secret-123");
    const replaceStateSpy = vi.spyOn(window.history, "replaceState");

    const xssPayload = "<img src=x onerror=alert(1)>";
    const taintedApproval = makeApproval({
      approval_id: "apr_01JZX8Q4M2K9P7W3N5B6V8C1A1",
      untrusted_source: "cdp:untrusted.example",
      allow_approve_for_trace: false,
      payload_preview: {
        tool_name: "shell_exec",
        workspace_id: SAMPLE_WORKSPACE.id,
        tainted: true,
        reason: xssPayload,
        shell_command: `echo ${xssPayload}`,
        canonical_paths: [],
        canonical_urls: [],
      },
    });
    const handoffApproval = makeApproval({
      approval_id: "apr_01JZX8Q4M2K9P7W3N5B6V8C1A2",
      risk_trigger: "CURSOR_HANDOFF",
      allow_approve_for_trace: true, // even if true, UI must disable for CURSOR_HANDOFF
      payload_preview: {
        tool_name: "desktop_input_handoff",
        workspace_id: SAMPLE_WORKSPACE.id,
        reason: "Click target button",
        canonical_paths: [],
        canonical_urls: [],
      },
    });
    const normalApproval = makeApproval({
      approval_id: "apr_01JZX8Q4M2K9P7W3N5B6V8C1A3",
      risk_trigger: "SHELL_INSTALL",
      allow_approve_for_trace: true,
    });

    const recordedCalls: Array<{
      url: string;
      method: string;
      csrf: string | null;
      body: unknown;
    }> = [];

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      recordedCalls.push({
        url,
        method,
        csrf: headers["X-Blackveil-Csrf"] ?? null,
        body,
      });

      if (url === "/api/v1/auth/session" && method === "POST") {
        expect(body).toEqual({ ticket: "boot-ticket-secret-123" });
        return jsonResponse({
          authenticated: true,
          auth_mode: "session",
          instance_id: "inst_01JZX8Q4M2K9P7W3N5B6V8C1D0",
          csrf_token: "csrf-ram-token-xyz",
          expires_at: "2026-12-02T10:00:00.000Z",
        });
      }

      if (url === "/api/v1/status") {
        return jsonResponse({
          daemon_mode: "active",
          driver_status: "ready",
          active_locks_count: 1,
          pending_approvals_count: 3,
          retained_dirty_worktrees_count: 0,
          active_handoff: null,
          active_browsers_count: 0,
          session_tokens: 0,
          session_usd: 0,
          local_only: true,
          local_only_locked: false,
          last_panic_receipt: null,
        });
      }

      if (url === "/api/v1/health") {
        return jsonResponse({
          pid: 1234,
          instance_id: "inst_01JZX8Q4M2K9P7W3N5B6V8C1D0",
          version: "0.0.1",
          uptime_ms: 1000,
          driver_status: "ready",
          db_status: "ok",
          ws_clients: 1,
          memory_search_mode: "fts_only",
          sqlite_vec_loaded: false,
          pending_vectors: 0,
        });
      }

      if (url.startsWith("/api/v1/approvals")) {
        if (url.endsWith("/decide")) {
          const id = url.split("/")[4] ?? "apr_01JZX8Q4M2K9P7W3N5B6V8C1D1";
          return jsonResponse(makeApproval({ approval_id: id, status: "approved_once" }));
        }
        return jsonResponse({
          approvals: [taintedApproval, handoffApproval, normalApproval],
          count: 3,
        });
      }

      if (url === "/api/v1/locks") {
        return jsonResponse({
          locks: [
            {
              canonical_path: "A:/Projects/demo/src/app.ts",
              span_id: "spn_01JZX8Q4M2K9P7W3N5B6V8C1D3",
              workspace_id: SAMPLE_WORKSPACE.id,
              agent_id: "claude-code",
              mode: "write",
              acquired_at: new Date().toISOString(),
              expires_at: new Date(Date.now() + 20_000).toISOString(),
              expires_in_ms: 20_000,
            },
          ],
          count: 1,
        });
      }

      if (url === "/api/v1/workspaces") {
        return jsonResponse({ workspaces: [SAMPLE_WORKSPACE], count: 1 });
      }

      if (url === "/api/v1/panic/kill" && method === "POST") {
        return jsonResponse({
          daemon_mode: "panic_halt",
          ts: new Date().toISOString(),
          source: "api",
          terminated_jobs: 1,
          revoked_approvals: 3,
          released_locks: 1,
          retained_dirty_worktrees: 0,
        });
      }

      return jsonResponse({});
    });

    vi.stubGlobal("fetch", fetchMock);

    const { container } = render(<App />);

    // Ticket scrubbed immediately via history.replaceState and zero web storage persisted
    await waitFor(() => {
      expect(replaceStateSpy).toHaveBeenCalled();
      expect(window.location.search).toBe("");
    });
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);

    // Tactical shell & all 5 nav buttons rendered
    expect(await screen.findByText("BLACKVEIL")).toBeTruthy();
    expect(await screen.findByText("LOCAL ONLY")).toBeTruthy();
    const nav = screen.getByLabelText("Primary navigation");
    for (const label of ["Command Deck", "Traces", "Memory", "Agents", "Safety"]) {
      expect(within(nav).getByRole("button", { name: new RegExp(label, "i") })).toBeTruthy();
    }

    // Command Deck approvals rendered
    expect(await screen.findByText("Tier-3 Approval Inbox")).toBeTruthy();
    expect(screen.getByText(/UNTRUSTED INPUT CONTEXT/)).toBeTruthy();

    // XSS payload rendered strictly as inert text (no img tag created)
    expect(screen.getByText(xssPayload)).toBeTruthy();
    expect(container.querySelectorAll("img").length).toBe(0);

    // Approve for Trace buttons: disabled for tainted (index 0) and CURSOR_HANDOFF (index 1), enabled for normal (index 2)
    const traceGrantButtons = screen.getAllByRole("button", { name: /Approve for Trace/i });
    expect(traceGrantButtons).toHaveLength(3);
    expect((traceGrantButtons[0] as HTMLButtonElement).disabled).toBe(true);
    expect((traceGrantButtons[1] as HTMLButtonElement).disabled).toBe(true);
    expect((traceGrantButtons[2] as HTMLButtonElement).disabled).toBe(false);

    // Dispatch Approve Once with X-Blackveil-Csrf
    const approveOnceButtons = screen.getAllByRole("button", { name: /Approve Once/i });
    const firstApproveBtn = approveOnceButtons[0];
    if (!firstApproveBtn) throw new Error("Expected Approve Once button");
    fireEvent.click(firstApproveBtn);
    await waitFor(() => {
      const decideCall = recordedCalls.find(
        (c) =>
          c.url.endsWith("/decide") &&
          (c.body as { decision?: string })?.decision === "approve_once",
      );
      expect(decideCall).toBeTruthy();
      expect(decideCall?.csrf).toBe("csrf-ram-token-xyz");
      expect(decideCall?.body).toEqual({ decision: "approve_once" });
    });

    // Wait for first approval to settle and clear from pending count, then Deny the next card
    await waitFor(() => {
      expect(screen.getAllByRole("button", { name: /^Deny$/i })).toHaveLength(2);
    });
    const denyButtons = screen.getAllByRole("button", { name: /^Deny$/i });
    const firstDenyBtn = denyButtons[0];
    if (!firstDenyBtn) throw new Error("Expected Deny button");
    fireEvent.click(firstDenyBtn);
    await waitFor(() => {
      const denyCall = recordedCalls.find(
        (c) => c.url.endsWith("/decide") && (c.body as { decision?: string })?.decision === "deny",
      );
      expect(denyCall).toBeTruthy();
      expect(denyCall?.csrf).toBe("csrf-ram-token-xyz");
      expect(denyCall?.body).toEqual({ decision: "deny" });
    });

    // Inject live WS event containing XSS payload and verify inert rendering
    const ws = MockWebSocket.instances[0];
    expect(ws).toBeTruthy();
    ws?.dispatch("message", {
      data: JSON.stringify({
        v: 1,
        seq: 2,
        ts: new Date().toISOString(),
        type: "memory.updated",
        workspace_id: SAMPLE_WORKSPACE.id,
        payload: { note: xssPayload },
      }),
    });
    expect(await screen.findByText("memory.updated")).toBeTruthy();
    expect(container.querySelectorAll("img").length).toBe(0);

    // Trigger PANIC KILL with X-Blackveil-Csrf
    fireEvent.click(screen.getByRole("button", { name: /KILL/i }));
    await waitFor(() => {
      const killCall = recordedCalls.find((c) => c.url === "/api/v1/panic/kill");
      expect(killCall).toBeTruthy();
      expect(killCall?.csrf).toBe("csrf-ram-token-xyz");
    });
    expect(await screen.findByText(/PANIC HALT ACTIVE/)).toBeTruthy();

    // Navigate to lazy stubbed route tab
    fireEvent.click(within(nav).getByRole("button", { name: /Traces/i }));
    expect(await screen.findByRole("heading", { name: "Traces" })).toBeTruthy();
  });
});
