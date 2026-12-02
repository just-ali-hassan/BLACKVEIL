import type { MemoryDto, MemoryStatusDto, WorkspaceDto } from "@blackveil/shared";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetAuthClientStateForTests, setCsrfToken } from "../src/lib/api.js";
import { MemoryView } from "../src/views/MemoryView.js";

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

const FTS_STATUS: MemoryStatusDto = {
  search_mode: "fts_only",
  mode: "fts5_only",
  hybrid_enabled: true,
  sqlite_vec_loaded: false,
  fallback_reason: "sqlite_vec_unavailable",
  provider: "none",
  model: "nomic-embed-text",
  dimensions: null,
  provider_health: {
    status: "unavailable",
    provider: "none",
    model_id: "nomic-embed-text",
    dimensions: null,
    reason: "Provider disabled",
    latency_ms: 0,
  },
  total_memories: 1,
  indexed_vectors: 0,
  pending_vectors: 0,
  failed_vectors: 0,
};

function jsonEnvelope(data: unknown, metaExtra: Record<string, unknown> = {}): Response {
  return new Response(
    JSON.stringify({
      ok: true,
      data,
      meta: {
        request_id: "req_01JZX8Q4M2K9P7W3N5B6V8C1D0",
        latency_ms: 3,
        ...metaExtra,
      },
    }),
    { status: 200, headers: { "Content-Type": "application/json" } },
  );
}

describe("MemoryView (Slice 5B)", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    resetAuthClientStateForTests();
    setCsrfToken("csrf-memory-token-456");
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("displays fts_only mode, creates and deletes memories with CSRF, renders XSS inertly, and avoids Web Storage", async () => {
    const xssPayload = '<script>window.__xss=1</script><img src=x onerror="alert(1)">';
    const initialMem: MemoryDto = {
      id: "mem_01JZX8Q4M2K9P7W3N5B6V8C1M1",
      scope: "workspace",
      workspace_id: SAMPLE_WS.id,
      type: "ADR",
      title: "SQLite Keyset ADR",
      content: `Keep keyset pagination ${xssPayload}`,
      tags: ["sqlite"],
      source_agent: "claude-code",
      pinned: true,
      ttl_expires_at: null,
      created_at: "2026-12-01T10:00:00.000Z",
      updated_at: "2026-12-01T10:00:00.000Z",
    };

    const createdMem: MemoryDto = {
      ...initialMem,
      id: "mem_01JZX8Q4M2K9P7W3N5B6V8C1M2",
      type: "summary",
      title: "Created Summary",
      content: "Verified CSRF header",
      source_agent: "user:web",
    };

    let currentItems: MemoryDto[] = [initialMem];
    const recorded: Array<{ url: string; method: string; csrf: string | null; body: unknown }> = [];

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = (init?.method ?? "GET").toUpperCase();
        const headers = (init?.headers ?? {}) as Record<string, string>;
        const body = init?.body ? JSON.parse(String(init.body)) : undefined;
        recorded.push({ url, method, csrf: headers["X-Blackveil-Csrf"] ?? null, body });

        if (url === "/api/v1/memories/status") {
          return jsonEnvelope(FTS_STATUS);
        }
        if (url.startsWith("/api/v1/memories/search")) {
          return jsonEnvelope({
            items: currentItems,
            count: currentItems.length,
            mode: "fts5_only",
            search_mode: "fts_only",
            fallback_reason: "sqlite_vec_unavailable",
            latency_ms: 4,
            pending_vectors: 0,
          });
        }
        if (url.startsWith("/api/v1/memories?") && method === "GET") {
          return jsonEnvelope({ items: currentItems, count: currentItems.length });
        }
        if (url === "/api/v1/memories" && method === "POST") {
          currentItems = [createdMem, ...currentItems];
          return jsonEnvelope({ memory: createdMem });
        }
        if (url === `/api/v1/memories/${createdMem.id}` && method === "DELETE") {
          currentItems = currentItems.filter((m) => m.id !== createdMem.id);
          return jsonEnvelope({ deleted: true, id: createdMem.id });
        }
        if (url.endsWith("/sync-preview")) {
          return jsonEnvelope({
            workspace_id: SAMPLE_WS.id,
            blackveil_md: "# BLACKVEIL.md\n",
            byte_count: 15,
            byte_budget: 8192,
            sha256: "a".repeat(64),
            last_sync_at: null,
            agents_managed_block: "<!-- BLACKVEIL:START -->\n<!-- BLACKVEIL:END -->",
            marker_status: "ok",
          });
        }
        if (url.endsWith("/sync") && method === "POST") {
          return jsonEnvelope({
            workspace_id: SAMPLE_WS.id,
            status: "synced",
            blackveil_md_status: "written",
            agents_md_status: "written",
            sha256: "a".repeat(64),
            byte_count: 15,
          });
        }
        return jsonEnvelope({});
      }),
    );

    const { container } = render(<MemoryView workspaces={[SAMPLE_WS]} />);

    // Verify fts_only indicator and inert XSS content
    expect(await screen.findByTestId("memory-search-mode-badge")).toBeTruthy();
    expect(screen.getByTestId("memory-search-mode-badge").textContent).toContain("fts_only");
    expect(await screen.findByText(`Keep keyset pagination ${xssPayload}`)).toBeTruthy();
    expect(container.querySelectorAll("img").length).toBe(0);
    expect(container.querySelectorAll("script").length).toBe(0);

    // Run hybrid search
    const searchInput = screen.getByLabelText("Search memories");
    fireEvent.change(searchInput, { target: { value: "keyset" } });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => {
      expect(recorded.some((r) => r.url.includes("/api/v1/memories/search?q=keyset"))).toBe(true);
    });

    // Create memory with X-Blackveil-Csrf
    fireEvent.click(screen.getByRole("button", { name: /New Memory/i }));
    fireEvent.change(screen.getByPlaceholderText("Concise memory title"), {
      target: { value: "Created Summary" },
    });
    fireEvent.change(
      screen.getByPlaceholderText("Memory body (secrets are redacted automatically pre-write)"),
      { target: { value: "Verified CSRF header" } },
    );
    fireEvent.click(screen.getByRole("button", { name: "Save Memory" }));

    await waitFor(() => {
      const postCall = recorded.find((r) => r.url === "/api/v1/memories" && r.method === "POST");
      expect(postCall).toBeTruthy();
      expect(postCall?.csrf).toBe("csrf-memory-token-456");
    });

    // Delete newly created memory with X-Blackveil-Csrf
    fireEvent.click(await screen.findByRole("button", { name: /Delete Memory/i }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm Hard Delete" }));
    await waitFor(() => {
      const delCall = recorded.find(
        (r) => r.url === `/api/v1/memories/${createdMem.id}` && r.method === "DELETE",
      );
      expect(delCall).toBeTruthy();
      expect(delCall?.csrf).toBe("csrf-memory-token-456");
    });

    // Trigger context sync with CSRF
    fireEvent.click(await screen.findByRole("button", { name: /Sync Context Now/i }));
    await waitFor(() => {
      const syncCall = recorded.find((r) => r.url.endsWith("/sync") && r.method === "POST");
      expect(syncCall).toBeTruthy();
      expect(syncCall?.csrf).toBe("csrf-memory-token-456");
    });

    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("coalesces rapid memoryVersion bursts, discards stale responses, and preserves Load More pages", async () => {
    const makeMemory = (id: string, title: string): MemoryDto => ({
      id,
      scope: "workspace",
      workspace_id: SAMPLE_WS.id,
      type: "ADR",
      title,
      content: `${title} content`,
      tags: ["adr"],
      source_agent: "claude-code",
      pinned: false,
      ttl_expires_at: null,
      created_at: "2026-12-01T10:00:00.000Z",
      updated_at: "2026-12-01T10:00:00.000Z",
    });

    const memPage1 = makeMemory("mem_01JZX8Q4M2K9P7W3N5B6V8C1M1", "Page 1 ADR");
    const memPage2 = makeMemory("mem_01JZX8Q4M2K9P7W3N5B6V8C1M2", "Page 2 ADR");
    const memFresh = makeMemory("mem_01JZX8Q4M2K9P7W3N5B6V8C1M3", "Fresh WS ADR");
    const memStale = makeMemory("mem_01JZX8Q4M2K9P7W3N5B6V8C1M4", "Stale Out-Of-Order ADR");

    let listCallCount = 0;
    const deferred: {
      resolve: ((res: Response) => void) | null;
      signal: AbortSignal | null | undefined;
    } = { resolve: null, signal: undefined };

    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === "/api/v1/memories/status") {
          return Promise.resolve(jsonEnvelope(FTS_STATUS));
        }
        if (url.endsWith("/sync-preview")) {
          return Promise.resolve(
            jsonEnvelope({
              workspace_id: SAMPLE_WS.id,
              blackveil_md: "# BLACKVEIL.md\n",
              byte_count: 15,
              byte_budget: 8192,
              sha256: "a".repeat(64),
              last_sync_at: null,
              agents_managed_block: "<!-- BLACKVEIL:START -->\n<!-- BLACKVEIL:END -->",
              marker_status: "ok",
            }),
          );
        }
        if (url.startsWith("/api/v1/memories?") && url.includes("cursor=cur_mem_2")) {
          return Promise.resolve(
            jsonEnvelope({ items: [memPage2], count: 1 }, { has_more: false }),
          );
        }
        if (url.startsWith("/api/v1/memories?")) {
          listCallCount += 1;
          if (listCallCount === 1) {
            return Promise.resolve(
              jsonEnvelope(
                { items: [memPage1], count: 1 },
                { has_more: true, next_cursor: "cur_mem_2" },
              ),
            );
          }
          if (listCallCount === 2) {
            deferred.signal = init?.signal;
            return new Promise<Response>((resolve) => {
              deferred.resolve = resolve;
            });
          }
          return Promise.resolve(
            jsonEnvelope({ items: [memFresh], count: 1 }, { has_more: false }),
          );
        }
        return Promise.resolve(jsonEnvelope({}));
      }),
    );

    const { rerender } = render(<MemoryView workspaces={[SAMPLE_WS]} memoryVersion={0} />);
    expect(await screen.findByText("Page 1 ADR")).toBeTruthy();
    expect(listCallCount).toBe(1);

    // Rapid consecutive memoryVersion increments coalesce into one debounced fetch
    rerender(<MemoryView workspaces={[SAMPLE_WS]} memoryVersion={1} />);
    rerender(<MemoryView workspaces={[SAMPLE_WS]} memoryVersion={2} />);
    rerender(<MemoryView workspaces={[SAMPLE_WS]} memoryVersion={3} />);
    expect(listCallCount).toBe(1);

    await new Promise((r) => setTimeout(r, 260));
    expect(listCallCount).toBe(2);

    // Supersede in-flight fetch #2 -> fetch #2 aborted cleanly, fetch #3 renders fresh state
    rerender(<MemoryView workspaces={[SAMPLE_WS]} memoryVersion={4} />);
    expect(await screen.findByText("Fresh WS ADR")).toBeTruthy();
    expect(listCallCount).toBe(3);
    expect(deferred.signal?.aborted).toBe(true);

    // Stale late resolution must be discarded
    deferred.resolve?.(jsonEnvelope({ items: [memStale], count: 1 }, { has_more: false }));
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByText("Stale Out-Of-Order ADR")).toBeNull();

    // Now test multi-page preservation: reset to page 1 + Load More
    listCallCount = 0;
    rerender(<MemoryView workspaces={[SAMPLE_WS]} memoryVersion={5} />);
    expect(await screen.findByText("Page 1 ADR")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Load More" }));
    expect(await screen.findByText("Page 2 ADR")).toBeTruthy();

    // Subsequent memoryVersion increment must preserve paginated items and show non-destructive Refresh banner
    rerender(<MemoryView workspaces={[SAMPLE_WS]} memoryVersion={6} />);
    expect(await screen.findByText(/New updates available/)).toBeTruthy();
    expect(screen.getByText("Page 1 ADR")).toBeTruthy();
    expect(screen.getByText("Page 2 ADR")).toBeTruthy();
  });
});
