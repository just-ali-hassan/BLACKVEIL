import type { AgentSummaryDto, McpToolPinDto } from "@blackveil/shared";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetAuthClientStateForTests, setCsrfToken } from "../src/lib/api.js";
import { AgentsView } from "../src/views/AgentsView.js";

function jsonEnvelope(data: unknown): Response {
  return new Response(
    JSON.stringify({
      ok: true,
      data,
      meta: { request_id: "req_01JZX8Q4M2K9P7W3N5B6V8C1D0", latency_ms: 2 },
    }),
    { status: 200, headers: { "Content-Type": "application/json" } },
  );
}

describe("AgentsView (Slice 5B)", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    resetAuthClientStateForTests();
    setCsrfToken("csrf-agents-token-789");
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("renders agent list + SCHEMA_DRIFT alert, toggles enabled state and runs health check with X-Blackveil-Csrf", async () => {
    const cliAgent: AgentSummaryDto = {
      agent_id: "claude-code",
      name: "Claude Code",
      is_preset: true,
      tier: "tier1",
      role: "bidirectional",
      adapter: "headless_cli",
      transport: "cli",
      enabled: false,
      network_scope: "cloud",
      local_only_compatible: false,
      cost_tier: "high",
      trust_level: "balanced",
      capabilities: ["deep-code"],
      priority: 20,
      model: null,
      secret_ref: "cred://blackveil/anthropic_api_key",
      secret_status: "configured",
      status: "OFFLINE",
      detected_version: null,
      active_spans_count: 0,
      timeout_ms: 60_000,
      idle_timeout_ms: 90_000,
      mcp_pin_status: null,
    };

    const mcpAgent: AgentSummaryDto = {
      ...cliAgent,
      agent_id: "custom-mcp",
      name: "Custom MCP",
      is_preset: false,
      tier: "custom",
      role: "worker",
      adapter: "mcp_client",
      transport: "mcp",
      enabled: true,
      network_scope: "local",
      local_only_compatible: true,
      cost_tier: "free_local",
      secret_ref: null,
      secret_status: "not_required",
      status: "DEGRADED",
      mcp_pin_status: {
        pinned_count: 1,
        drifted_tools: ["summarize"],
        last_pinned_at: "2026-12-01T10:00:00.000Z",
      },
    };

    const pinDto: McpToolPinDto = {
      agent_id: "custom-mcp",
      tool_name: "summarize",
      namespaced_name: "ext_custom_mcp_summarize",
      schema_sha256: "b".repeat(64),
      sanitized_description: "Summarize workspace files",
      pinned_at: "2026-12-01T10:00:00.000Z",
      updated_at: "2026-12-01T10:00:00.000Z",
    };

    const recorded: Array<{ url: string; method: string; csrf: string | null; body: unknown }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = (init?.method ?? "GET").toUpperCase();
        const headers = (init?.headers ?? {}) as Record<string, string>;
        const body = init?.body ? JSON.parse(String(init.body)) : undefined;
        recorded.push({ url, method, csrf: headers["X-Blackveil-Csrf"] ?? null, body });

        if (url === "/api/v1/agents" && method === "GET") {
          return jsonEnvelope({ agents: [cliAgent, mcpAgent], count: 2, local_only: false });
        }
        if (url === "/api/v1/agents/claude-code" && method === "PATCH") {
          return jsonEnvelope({ ...cliAgent, enabled: true });
        }
        if (url === "/api/v1/agents/claude-code/health" && method === "POST") {
          return jsonEnvelope({
            agent_id: "claude-code",
            status: "HEALTHY",
            latency_ms: 14,
            checked_at: "2026-12-01T10:01:00.000Z",
            detected_version: "2.1.0",
            error_code: null,
            message: "ok",
          });
        }
        if (url === "/api/v1/agents/custom-mcp/pins" && method === "GET") {
          return jsonEnvelope({ agent_id: "custom-mcp", pins: [pinDto], count: 1 });
        }
        return jsonEnvelope({});
      }),
    );

    render(<AgentsView />);

    // Prominent SCHEMA_DRIFT alert
    expect(await screen.findByText(/SCHEMA_DRIFT ALERT/)).toBeTruthy();
    expect(screen.getByText(/cred:\/\/blackveil\/anthropic_api_key/)).toBeTruthy();

    // Toggle enabled state with CSRF
    fireEvent.click(screen.getByRole("button", { name: "Enable" }));
    await waitFor(() => {
      const patchCall = recorded.find(
        (r) => r.url === "/api/v1/agents/claude-code" && r.method === "PATCH",
      );
      expect(patchCall).toBeTruthy();
      expect(patchCall?.csrf).toBe("csrf-agents-token-789");
      expect(patchCall?.body).toEqual({ enabled: true });
    });

    // Run health check with CSRF
    const healthButtons = screen.getAllByRole("button", { name: "Run Health Check" });
    const firstHealthBtn = healthButtons[0];
    if (!firstHealthBtn) throw new Error("Expected Run Health Check button");
    fireEvent.click(firstHealthBtn);
    await waitFor(() => {
      const healthCall = recorded.find(
        (r) => r.url === "/api/v1/agents/claude-code/health" && r.method === "POST",
      );
      expect(healthCall).toBeTruthy();
      expect(healthCall?.csrf).toBe("csrf-agents-token-789");
    });

    // Inspect MCP pins
    const inspectBtns = screen.getAllByRole("button", { name: "Inspect Pins" });
    const firstInspectBtn = inspectBtns[0];
    if (!firstInspectBtn) throw new Error("Expected Inspect Pins button");
    fireEvent.click(firstInspectBtn);
    expect(await screen.findByText(`sha256:${pinDto.schema_sha256}`)).toBeTruthy();
  });

  it("requires explicit two-step confirmation before re-pinning MCP tool schemas", async () => {
    const mcpAgent: AgentSummaryDto = {
      agent_id: "custom-mcp",
      name: "Custom MCP",
      is_preset: false,
      tier: "custom",
      role: "worker",
      adapter: "mcp_client",
      transport: "mcp",
      enabled: true,
      network_scope: "local",
      local_only_compatible: true,
      cost_tier: "free_local",
      trust_level: "balanced",
      capabilities: ["summarize"],
      priority: 50,
      model: null,
      secret_ref: null,
      secret_status: "not_required",
      status: "DEGRADED",
      detected_version: null,
      active_spans_count: 0,
      timeout_ms: 60_000,
      idle_timeout_ms: 90_000,
      mcp_pin_status: {
        pinned_count: 1,
        drifted_tools: ["summarize"],
        last_pinned_at: "2026-12-01T10:00:00.000Z",
      },
    };

    const pinDto: McpToolPinDto = {
      agent_id: "custom-mcp",
      tool_name: "summarize",
      namespaced_name: "ext_custom_mcp_summarize",
      schema_sha256: "c".repeat(64),
      sanitized_description: "Summarize workspace files",
      pinned_at: "2026-12-01T10:00:00.000Z",
      updated_at: "2026-12-01T10:00:00.000Z",
    };

    const recorded: Array<{ url: string; method: string; csrf: string | null }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = (init?.method ?? "GET").toUpperCase();
        const headers = (init?.headers ?? {}) as Record<string, string>;
        recorded.push({ url, method, csrf: headers["X-Blackveil-Csrf"] ?? null });

        if (url === "/api/v1/agents" && method === "GET") {
          return jsonEnvelope({ agents: [mcpAgent], count: 1, local_only: false });
        }
        if (url === "/api/v1/agents/custom-mcp/pins" && method === "GET") {
          return jsonEnvelope({ agent_id: "custom-mcp", pins: [pinDto], count: 1 });
        }
        if (url === "/api/v1/agents/custom-mcp/pins/repin" && method === "POST") {
          return jsonEnvelope({ agent_id: "custom-mcp", pins: [pinDto], count: 1 });
        }
        return jsonEnvelope({});
      }),
    );

    render(<AgentsView />);

    const inspectPinsButtons = await screen.findAllByRole("button", { name: "Inspect Pins" });
    const firstInspectPinsBtn = inspectPinsButtons[0];
    if (!firstInspectPinsBtn) throw new Error("Expected Inspect Pins button");
    fireEvent.click(firstInspectPinsBtn);
    expect(await screen.findByText(`sha256:${pinDto.schema_sha256}`)).toBeTruthy();

    // First click opens two-step confirmation dialog without calling POST /repin
    fireEvent.click(screen.getByRole("button", { name: "Re-Pin Reviewed Schemas" }));
    const dialog = screen.getByRole("alertdialog", { name: "Confirm MCP schema re-pin" });
    expect(dialog.textContent).toContain("custom-mcp");
    expect(recorded.some((r) => r.url.endsWith("/pins/repin"))).toBe(false);

    // Cancel aborts without calling API
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("alertdialog", { name: "Confirm MCP schema re-pin" })).toBeNull();
    expect(recorded.some((r) => r.url.endsWith("/pins/repin"))).toBe(false);

    // Explicit Confirm Re-Pin fires POST /pins/repin with CSRF
    fireEvent.click(screen.getByRole("button", { name: "Re-Pin Reviewed Schemas" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm Re-Pin" }));
    await waitFor(() => {
      const repinCall = recorded.find(
        (r) => r.url === "/api/v1/agents/custom-mcp/pins/repin" && r.method === "POST",
      );
      expect(repinCall).toBeTruthy();
      expect(repinCall?.csrf).toBe("csrf-agents-token-789");
    });
  });
});
