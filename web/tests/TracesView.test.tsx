import type {
  SpanDetailDto,
  SpanSummaryDto,
  TraceSummaryDto,
  WorkspaceDto,
} from "@blackveil/shared";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetAuthClientStateForTests, setCsrfToken } from "../src/lib/api.js";
import { TracesView } from "../src/views/TracesView.js";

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

describe("TracesView (Slice 5B)", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    resetAuthClientStateForTests();
    setCsrfToken("csrf-traces-token-123");
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("renders cursor-paginated traces, hierarchical span tree, taint banner, CSRF cancel, and inert XSS payloads", async () => {
    const xssPayload = '<img src=x onerror="alert(1)"><a href="javascript:alert(2)">click</a>';
    const trace1: TraceSummaryDto = {
      trace_id: "trc_01JZX8Q4M2K9P7W3N5B6V8C1A1",
      short_id: "01JZX8Q4M2K9",
      workspace_id: SAMPLE_WS.id,
      root_agent: "claude-code",
      status: "running",
      token_cap: 10_000,
      usd_cap: 2.0,
      tokens_used: 4_500,
      usd_used: 0.45,
      untrusted_source: `cdp:${xssPayload}`,
      span_count: 2,
      started_at: "2026-12-01T10:00:00.000Z",
      ended_at: null,
    };
    const trace2: TraceSummaryDto = {
      trace_id: "trc_01JZX8Q4M2K9P7W3N5B6V8C1A2",
      short_id: "01JZX8Q4M2KA",
      workspace_id: SAMPLE_WS.id,
      root_agent: "ollama",
      status: "completed",
      token_cap: 5_000,
      usd_cap: 0,
      tokens_used: 500,
      usd_used: 0,
      untrusted_source: null,
      span_count: 1,
      started_at: "2026-12-01T09:00:00.000Z",
      ended_at: "2026-12-01T09:00:05.000Z",
    };

    const rootSpan: SpanSummaryDto = {
      span_id: "spn_01JZX8Q4M2K9P7W3N5B6V8C1B1",
      short_id: "01JZX8Q4M2B1",
      trace_id: trace1.trace_id,
      parent_span_id: null,
      depth: 0,
      agent_id: "claude-code",
      tool_name: "blackveil_delegate_task",
      risk_tier: 2,
      status: "running",
      guard_code: null,
      untrusted_source: null,
      worktree_path: null,
      lock_wait_ms: 0,
      duration_ms: 120,
      tokens_in: 100,
      tokens_out: 200,
      usd_cost: 0.01,
      started_at: "2026-12-01T10:00:00.000Z",
      ended_at: null,
    };

    const childSpan: SpanSummaryDto = {
      ...rootSpan,
      span_id: "spn_01JZX8Q4M2K9P7W3N5B6V8C1B2",
      short_id: "01JZX8Q4M2B2",
      parent_span_id: rootSpan.span_id,
      depth: 1,
      agent_id: "codex-cli",
      tool_name: "blackveil_shell_exec",
      risk_tier: 3,
      untrusted_source: `cdp:${xssPayload}`,
      started_at: "2026-12-01T10:00:01.000Z",
    };

    const childSpanDetail: SpanDetailDto = {
      ...childSpan,
      input_json: JSON.stringify({ cmd: xssPayload }),
      output_json: JSON.stringify({ stdout: `safe ${xssPayload}` }),
      error_json: null,
    };

    const recorded: Array<{ url: string; method: string; csrf: string | null }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = (init?.method ?? "GET").toUpperCase();
        const headers = (init?.headers ?? {}) as Record<string, string>;
        recorded.push({ url, method, csrf: headers["X-Blackveil-Csrf"] ?? null });

        if (url.startsWith("/api/v1/traces?") && !url.includes("cursor=")) {
          return jsonEnvelope(
            { traces: [trace1], count: 1 },
            { has_more: true, next_cursor: "cursor_trc_2" },
          );
        }
        if (url.includes("cursor=cursor_trc_2")) {
          return jsonEnvelope({ traces: [trace2], count: 1 }, { has_more: false });
        }
        if (url === `/api/v1/traces/${trace1.trace_id}` && method === "GET") {
          return jsonEnvelope({ trace: trace1, spans: [rootSpan, childSpan] });
        }
        if (url === `/api/v1/traces/${trace1.trace_id}/cancel` && method === "POST") {
          return jsonEnvelope({
            trace: { ...trace1, status: "cancelled" },
            cancelled_spans: 2,
            aborted_controllers: 1,
          });
        }
        if (url === `/api/v1/spans/${childSpan.span_id}`) {
          return jsonEnvelope(childSpanDetail);
        }
        if (url.startsWith("/api/v1/worktrees")) {
          return jsonEnvelope({ worktrees: [], count: 0 });
        }
        return jsonEnvelope({});
      }),
    );

    const { container } = render(<TracesView workspaces={[SAMPLE_WS]} />);

    // Taint banner & hierarchical span tree rendered
    expect(await screen.findByText(/UNTRUSTED \/ TAINTED PROVENANCE/)).toBeTruthy();
    expect(await screen.findByText("blackveil_shell_exec")).toBeTruthy();
    expect(screen.getByText("d0")).toBeTruthy();
    expect(screen.getByText("d1")).toBeTruthy();

    // Load More cursor pagination
    fireEvent.click(screen.getByRole("button", { name: "Load More" }));
    expect(await screen.findByText("ollama")).toBeTruthy();

    // Inspect child span -> XSS rendered strictly as inert text
    fireEvent.click(screen.getByText("blackveil_shell_exec"));
    expect(await screen.findByText("Redacted Input")).toBeTruthy();
    const xssMatches = await screen.findAllByText(
      new RegExp(xssPayload.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")),
    );
    expect(xssMatches.length).toBeGreaterThanOrEqual(2);
    expect(container.querySelectorAll("img").length).toBe(0);
    expect(container.querySelectorAll("a").length).toBe(0);

    // Cancel running trace with X-Blackveil-Csrf
    fireEvent.click(screen.getByRole("button", { name: /Cancel Trace/i }));
    await waitFor(() => {
      const cancelReq = recorded.find(
        (r) => r.url === `/api/v1/traces/${trace1.trace_id}/cancel` && r.method === "POST",
      );
      expect(cancelReq).toBeTruthy();
      expect(cancelReq?.csrf).toBe("csrf-traces-token-123");
    });

    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("requires explicit confirmation before discarding a retained_dirty worktree", async () => {
    const trace1: TraceSummaryDto = {
      trace_id: "trc_01JZX8Q4M2K9P7W3N5B6V8C1A1",
      short_id: "01JZX8Q4M2K9",
      workspace_id: SAMPLE_WS.id,
      root_agent: "claude-code",
      status: "failed",
      token_cap: 10_000,
      usd_cap: 2.0,
      tokens_used: 4_500,
      usd_used: 0.45,
      untrusted_source: null,
      span_count: 1,
      started_at: "2026-12-01T10:00:00.000Z",
      ended_at: "2026-12-01T10:05:00.000Z",
    };
    const rootSpan: SpanSummaryDto = {
      span_id: "spn_01JZX8Q4M2K9P7W3N5B6V8C1B1",
      short_id: "01JZX8Q4M2B1",
      trace_id: trace1.trace_id,
      parent_span_id: null,
      depth: 0,
      agent_id: "claude-code",
      tool_name: "blackveil_delegate_task",
      risk_tier: 2,
      status: "failed",
      guard_code: null,
      untrusted_source: null,
      worktree_path: "A:/wt/1",
      lock_wait_ms: 0,
      duration_ms: 120,
      tokens_in: 100,
      tokens_out: 200,
      usd_cost: 0.01,
      started_at: "2026-12-01T10:00:00.000Z",
      ended_at: "2026-12-01T10:05:00.000Z",
    };
    const dirtyWorktree = {
      worktree_id: "wt_01JZX8Q4M2K9P7W3N5B6V8C1W1",
      workspace_id: SAMPLE_WS.id,
      span_id: rootSpan.span_id,
      branch_name: "blackveil/spn_01JZX8Q4M2K9P7W3N5B6V8C1B1",
      worktree_path: "A:/wt/1",
      base_head: "a".repeat(40),
      status: "retained_dirty" as const,
      created_at: "2026-12-01T10:00:00.000Z",
      updated_at: "2026-12-01T10:05:00.000Z",
    };

    const recorded: Array<{ url: string; method: string; csrf: string | null }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = (init?.method ?? "GET").toUpperCase();
        const headers = (init?.headers ?? {}) as Record<string, string>;
        recorded.push({ url, method, csrf: headers["X-Blackveil-Csrf"] ?? null });

        if (url.startsWith("/api/v1/traces?")) {
          return jsonEnvelope({ traces: [trace1], count: 1 }, { has_more: false });
        }
        if (url === `/api/v1/traces/${trace1.trace_id}` && method === "GET") {
          return jsonEnvelope({ trace: trace1, spans: [rootSpan] });
        }
        if (url.startsWith("/api/v1/worktrees?")) {
          return jsonEnvelope({ worktrees: [dirtyWorktree], count: 1 });
        }
        if (url === `/api/v1/worktrees/${dirtyWorktree.worktree_id}/discard` && method === "POST") {
          return jsonEnvelope({ ...dirtyWorktree, status: "discarded" });
        }
        return jsonEnvelope({});
      }),
    );

    render(<TracesView workspaces={[SAMPLE_WS]} />);

    const discardBtn = await screen.findByRole("button", { name: "Discard" });
    fireEvent.click(discardBtn);

    // Must open confirmation dialog without firing POST /discard yet
    const dialog = screen.getByRole("alertdialog", { name: "Confirm worktree discard" });
    expect(dialog.textContent).toContain(dirtyWorktree.worktree_id);
    expect(dialog.textContent).toContain(dirtyWorktree.branch_name);
    expect(recorded.some((r) => r.url.endsWith("/discard"))).toBe(false);

    // Cancel aborts without calling API
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("alertdialog", { name: "Confirm worktree discard" })).toBeNull();
    expect(recorded.some((r) => r.url.endsWith("/discard"))).toBe(false);

    // Confirm triggers POST /discard with CSRF
    fireEvent.click(screen.getByRole("button", { name: "Discard" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm Discard" }));
    await waitFor(() => {
      const discardReq = recorded.find(
        (r) =>
          r.url === `/api/v1/worktrees/${dirtyWorktree.worktree_id}/discard` && r.method === "POST",
      );
      expect(discardReq).toBeTruthy();
      expect(discardReq?.csrf).toBe("csrf-traces-token-123");
    });
  });

  it("coalesces rapid traceVersion increments and discards aborted out-of-order responses", async () => {
    const makeTrace = (agent: string): TraceSummaryDto => ({
      trace_id: "trc_01JZX8Q4M2K9P7W3N5B6V8C1A1",
      short_id: "01JZX8Q4M2K9",
      workspace_id: SAMPLE_WS.id,
      root_agent: agent,
      status: "running",
      token_cap: 10_000,
      usd_cap: 2.0,
      tokens_used: 100,
      usd_used: 0.01,
      untrusted_source: null,
      span_count: 1,
      started_at: "2026-12-01T10:00:00.000Z",
      ended_at: null,
    });

    let listFetchCount = 0;
    const deferred: {
      resolve: ((res: Response) => void) | null;
      signal: AbortSignal | null | undefined;
    } = { resolve: null, signal: undefined };

    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.startsWith("/api/v1/traces?")) {
          listFetchCount += 1;
          if (listFetchCount === 1) {
            return Promise.resolve(
              jsonEnvelope({ traces: [makeTrace("initial-agent")], count: 1 }, { has_more: false }),
            );
          }
          if (listFetchCount === 2) {
            deferred.signal = init?.signal;
            return new Promise<Response>((resolve) => {
              deferred.resolve = resolve;
            });
          }
          return Promise.resolve(
            jsonEnvelope({ traces: [makeTrace("fresh-agent")], count: 1 }, { has_more: false }),
          );
        }
        if (url === "/api/v1/traces/trc_01JZX8Q4M2K9P7W3N5B6V8C1A1") {
          return Promise.resolve(jsonEnvelope({ trace: makeTrace("initial-agent"), spans: [] }));
        }
        if (url.startsWith("/api/v1/worktrees?")) {
          return Promise.resolve(jsonEnvelope({ worktrees: [], count: 0 }));
        }
        return Promise.resolve(jsonEnvelope({}));
      }),
    );

    const { rerender } = render(<TracesView workspaces={[SAMPLE_WS]} traceVersion={0} />);
    expect(await screen.findByText("initial-agent")).toBeTruthy();
    expect(listFetchCount).toBe(1);

    // Rapid consecutive increments must coalesce into a single debounced fetch
    rerender(<TracesView workspaces={[SAMPLE_WS]} traceVersion={1} />);
    rerender(<TracesView workspaces={[SAMPLE_WS]} traceVersion={2} />);
    rerender(<TracesView workspaces={[SAMPLE_WS]} traceVersion={3} />);
    expect(listFetchCount).toBe(1);

    await new Promise((r) => setTimeout(r, 260));
    expect(listFetchCount).toBe(2);

    // Supersede in-flight fetch #2 with another update -> fetch #2 is aborted cleanly
    rerender(<TracesView workspaces={[SAMPLE_WS]} traceVersion={4} />);
    expect(await screen.findByText("fresh-agent")).toBeTruthy();
    expect(listFetchCount).toBe(3);
    expect(deferred.signal?.aborted).toBe(true);

    // Out-of-order late resolution of fetch #2 must not overwrite fresher state or raise error
    deferred.resolve?.(
      jsonEnvelope({ traces: [makeTrace("stale-agent")], count: 1 }, { has_more: false }),
    );
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByText("stale-agent")).toBeNull();
    expect(screen.getByText("fresh-agent")).toBeTruthy();
  });
});
