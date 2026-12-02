import type {
  AgentHealthResultDto,
  AgentHealthStatus,
  AgentSummaryDto,
  McpToolPinDto,
} from "@blackveil/shared";
import { Activity, AlertTriangle, Bot, CheckCircle2, FileCode2, ShieldAlert } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  checkAgentHealth,
  checkAllAgentsHealth,
  fetchAgentPins,
  fetchAgents,
  fetchAgentsConfig,
  type RedactedAgentConfigView,
  repinAgentTools,
  toggleAgentEnabled,
} from "../lib/api.js";

export interface AgentsViewProps {
  readonly localOnly?: boolean;
}

function agentStatusClass(status: AgentHealthStatus): string {
  switch (status) {
    case "HEALTHY":
      return "border-safe/35 bg-safe/10 text-safe";
    case "DEGRADED":
      return "border-warn/35 bg-warn/10 text-warn";
    case "OFFLINE":
      return "border-danger/35 bg-danger/10 text-danger";
    case "LOCAL-ONLY":
      return "border-border-strong bg-surface-elevated text-text-secondary";
  }
}

export function AgentsView({ localOnly: parentLocalOnly }: AgentsViewProps) {
  const [agents, setAgents] = useState<AgentSummaryDto[]>([]);
  const [localOnly, setLocalOnly] = useState(parentLocalOnly ?? false);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [busyToggleId, setBusyToggleId] = useState<string | null>(null);
  const [busyHealthId, setBusyHealthId] = useState<string | null>(null);
  const [checkingAll, setCheckingAll] = useState(false);
  const [healthResults, setHealthResults] = useState<Record<string, AgentHealthResultDto>>({});

  // Redacted agents.yaml inspector
  const [configOpen, setConfigOpen] = useState(false);
  const [redactedConfig, setRedactedConfig] = useState<RedactedAgentConfigView | null>(null);

  // MCP Schema Pin Inspector
  const [inspectedMcpAgent, setInspectedMcpAgent] = useState<AgentSummaryDto | null>(null);
  const [mcpPins, setMcpPins] = useState<McpToolPinDto[]>([]);
  const [loadingPins, setLoadingPins] = useState(false);
  const [confirmRepinAgentId, setConfirmRepinAgentId] = useState<string | null>(null);
  const [repinning, setRepinning] = useState(false);

  const loadAgents = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await fetchAgents();
      setAgents(res.agents);
      setLocalOnly(res.local_only);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load agents");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAgents();
  }, [loadAgents]);

  useEffect(() => {
    if (parentLocalOnly !== undefined) {
      setLocalOnly(parentLocalOnly);
    }
  }, [parentLocalOnly]);

  const handleToggleEnabled = async (agent: AgentSummaryDto) => {
    setBusyToggleId(agent.agent_id);
    setErrorMsg(null);
    try {
      const updated = await toggleAgentEnabled(agent.agent_id, !agent.enabled);
      setAgents((prev) => prev.map((a) => (a.agent_id === updated.agent_id ? updated : a)));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to toggle agent state");
    } finally {
      setBusyToggleId(null);
    }
  };

  const handleRunHealthCheck = async (agentId: string) => {
    setBusyHealthId(agentId);
    setErrorMsg(null);
    try {
      const result = await checkAgentHealth(agentId);
      setHealthResults((prev) => ({ ...prev, [agentId]: result }));
      await loadAgents();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Health check failed");
    } finally {
      setBusyHealthId(null);
    }
  };

  const handleRunAllHealth = async () => {
    setCheckingAll(true);
    setErrorMsg(null);
    try {
      const res = await checkAllAgentsHealth();
      const map: Record<string, AgentHealthResultDto> = {};
      for (const item of res.results) {
        map[item.agent_id] = item;
      }
      setHealthResults((prev) => ({ ...prev, ...map }));
      await loadAgents();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Bulk health check failed");
    } finally {
      setCheckingAll(false);
    }
  };

  const handleOpenConfig = async () => {
    if (configOpen) {
      setConfigOpen(false);
      return;
    }
    setErrorMsg(null);
    try {
      const cfg = await fetchAgentsConfig();
      setRedactedConfig(cfg);
      setConfigOpen(true);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load redacted agents.yaml");
    }
  };

  const handleInspectPins = async (agent: AgentSummaryDto) => {
    setInspectedMcpAgent(agent);
    setConfirmRepinAgentId(null);
    setLoadingPins(true);
    setErrorMsg(null);
    try {
      const res = await fetchAgentPins(agent.agent_id);
      setMcpPins(res.pins);
    } catch (err) {
      setMcpPins([]);
      setErrorMsg(err instanceof Error ? err.message : "Failed to load MCP pins");
    } finally {
      setLoadingPins(false);
    }
  };

  const handleRepinTools = async (agentId: string) => {
    setRepinning(true);
    setErrorMsg(null);
    try {
      const res = await repinAgentTools(agentId);
      setMcpPins(res.pins);
      setConfirmRepinAgentId(null);
      await loadAgents();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to re-pin MCP schemas");
      setConfirmRepinAgentId(null);
    } finally {
      setRepinning(false);
    }
  };

  const driftedAgents = agents.filter(
    (a) =>
      (a.mcp_pin_status && a.mcp_pin_status.drifted_tools.length > 0) ||
      healthResults[a.agent_id]?.error_code === "SCHEMA_DRIFT" ||
      healthResults[a.agent_id]?.drift_detected === true,
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-y-auto p-4 space-y-4">
      {/* Header Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-[6px] border border-border-subtle bg-surface-base p-3">
        <div className="flex items-center gap-2.5">
          <Bot className="h-4 w-4 text-info" strokeWidth={1.5} aria-hidden="true" />
          <div>
            <h2 className="text-[14px] font-medium text-text-primary">
              Connected Agents & Adapters ({agents.length})
            </h2>
            <p className="font-mono text-[11px] text-text-muted">
              CLI, OpenAI HTTP & MCP clients · local_only={String(localOnly)}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void handleOpenConfig()}
            className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[4px] border border-border-strong bg-surface-elevated px-2.5 font-mono text-[11px] text-text-primary hover:bg-surface-hover"
          >
            <FileCode2 className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
            <span>{configOpen ? "Hide agents.yaml" : "Inspect agents.yaml"}</span>
          </button>

          <button
            type="button"
            disabled={checkingAll}
            onClick={() => void handleRunAllHealth()}
            className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[4px] border border-info/40 bg-info/15 px-3 font-mono text-[11px] font-medium text-text-primary hover:bg-info/25 disabled:opacity-50"
          >
            <Activity className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
            <span>{checkingAll ? "Checking All..." : "Test All Health"}</span>
          </button>
        </div>
      </div>

      {/* Prominent SCHEMA_DRIFT Rug-Pull Alert Banner */}
      {driftedAgents.length > 0 && (
        <div
          role="alert"
          className="rounded-[6px] border border-danger bg-panic-banner p-3 font-mono text-[12px] text-text-primary"
        >
          <div className="flex items-center gap-2 font-semibold text-danger">
            <ShieldAlert className="h-4 w-4 shrink-0" strokeWidth={1.5} aria-hidden="true" />
            <span>SCHEMA_DRIFT ALERT — External MCP Tool Definition Mutated</span>
          </div>
          <div className="mt-1.5 space-y-1 text-[11px] text-text-secondary">
            {driftedAgents.map((a) => (
              <div key={a.agent_id} className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  agent={a.agent_id} · drifted_tools=
                  {a.mcp_pin_status?.drifted_tools.join(", ") || "detected"}
                </span>
                <button
                  type="button"
                  onClick={() => void handleInspectPins(a)}
                  className="cursor-pointer rounded-[4px] border border-danger/40 bg-danger/15 px-2 py-0.5 text-danger hover:bg-danger/25"
                >
                  Inspect Pins
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {errorMsg && (
        <div
          role="alert"
          className="rounded-[4px] border border-danger/40 bg-danger/10 px-3 py-2 font-mono text-[12px] text-danger"
        >
          {errorMsg}
        </div>
      )}

      {/* Redacted agents.yaml Viewer */}
      {configOpen && redactedConfig && (
        <div className="rounded-[6px] border border-border-strong bg-surface-elevated p-3.5">
          <div className="mb-2 flex items-center justify-between font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted">
            <span>Redacted agents.yaml (v{redactedConfig.version}) · Secret refs only</span>
            <span>{redactedConfig.agents.length} entries</span>
          </div>
          <pre className="max-h-56 overflow-auto rounded-[4px] border border-border-subtle bg-surface-canvas p-2.5 font-mono text-[11px] text-text-primary">
            {JSON.stringify(redactedConfig, null, 2)}
          </pre>
        </div>
      )}

      {/* Registered Agent Adapters Table */}
      <div className="overflow-x-auto rounded-[6px] border border-border-subtle bg-surface-base">
        <table className="w-full border-collapse text-left font-mono text-[11px]">
          <thead>
            <tr className="border-b border-border-subtle bg-surface-canvas text-[10px] uppercase tracking-[0.06em] text-text-muted">
              <th className="px-3 py-2">Agent & Kind</th>
              <th className="px-3 py-2">Health</th>
              <th className="px-3 py-2">Capabilities</th>
              <th className="px-3 py-2">Config & Secret Metadata</th>
              <th className="px-3 py-2">MCP Pins</th>
              <th className="px-3 py-2 text-right">Controls</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border-subtle">
            {loading && agents.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-3 py-4 text-text-muted">
                  Loading agents...
                </td>
              </tr>
            ) : (
              agents.map((agent) => {
                const liveHealth = healthResults[agent.agent_id];
                const effectiveStatus = liveHealth?.status ?? agent.status;
                const isDrift =
                  (agent.mcp_pin_status && agent.mcp_pin_status.drifted_tools.length > 0) ||
                  liveHealth?.error_code === "SCHEMA_DRIFT" ||
                  liveHealth?.drift_detected === true;

                return (
                  <tr key={agent.agent_id} className="hover:bg-surface-hover">
                    <td className="px-3 py-2.5 align-top">
                      <div className="flex items-center gap-1.5">
                        <span className="text-[12px] font-semibold text-text-primary">
                          {agent.name}
                        </span>
                        <span className="rounded-[3px] border border-border-subtle bg-surface-canvas px-1 py-0.5 text-[10px] text-text-muted">
                          {agent.tier}
                        </span>
                      </div>
                      <div className="mt-0.5 text-text-secondary">
                        {agent.agent_id} · {agent.adapter} ({agent.transport})
                      </div>
                      <div className="mt-0.5 text-text-muted">
                        scope={agent.network_scope} · role={agent.role}
                        {agent.detected_version ? ` · ver=${agent.detected_version}` : ""}
                      </div>
                    </td>

                    <td className="px-3 py-2.5 align-top">
                      <span
                        className={`inline-block rounded-[4px] border px-1.5 py-0.5 text-[10px] font-medium ${agentStatusClass(
                          effectiveStatus,
                        )}`}
                      >
                        {effectiveStatus}
                      </span>
                      {liveHealth && (
                        <div className="mt-1 text-text-muted tabular-nums">
                          {liveHealth.latency_ms}ms
                          {liveHealth.error_code ? ` · ${liveHealth.error_code}` : ""}
                        </div>
                      )}
                      {liveHealth?.message && (
                        <div className="mt-0.5 max-w-[220px] truncate text-text-secondary">
                          {liveHealth.message}
                        </div>
                      )}
                    </td>

                    <td className="px-3 py-2.5 align-top">
                      <div className="flex max-w-[220px] flex-wrap gap-1">
                        {agent.capabilities.map((cap) => (
                          <span
                            key={cap}
                            className="rounded-[3px] border border-border-subtle bg-surface-canvas px-1.5 py-0.5 text-[10px] text-text-secondary"
                          >
                            {cap}
                          </span>
                        ))}
                      </div>
                    </td>

                    <td className="px-3 py-2.5 align-top text-text-secondary">
                      <div>enabled={String(agent.enabled)}</div>
                      {agent.model && <div>model={agent.model}</div>}
                      <div>
                        secret={agent.secret_status}
                        {agent.secret_ref ? ` (${agent.secret_ref})` : ""}
                      </div>
                    </td>

                    <td className="px-3 py-2.5 align-top">
                      {agent.transport === "mcp" ? (
                        <div className="space-y-1">
                          <div className="flex items-center gap-1.5 tabular-nums">
                            {isDrift ? (
                              <span className="inline-flex items-center gap-1 rounded-[4px] border border-danger/40 bg-danger/15 px-1.5 py-0.5 text-[10px] font-semibold text-danger">
                                <AlertTriangle className="h-3 w-3" strokeWidth={1.5} />
                                <span>SCHEMA_DRIFT</span>
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 rounded-[4px] border border-safe/35 bg-safe/10 px-1.5 py-0.5 text-[10px] text-safe">
                                <CheckCircle2 className="h-3 w-3" strokeWidth={1.5} />
                                <span>{agent.mcp_pin_status?.pinned_count ?? 0} pinned</span>
                              </span>
                            )}
                          </div>
                          <button
                            type="button"
                            onClick={() => void handleInspectPins(agent)}
                            className="cursor-pointer rounded-[4px] border border-border-subtle bg-surface-canvas px-2 py-0.5 text-[10px] text-text-primary hover:bg-surface-elevated"
                          >
                            Inspect Pins
                          </button>
                        </div>
                      ) : (
                        <span className="text-text-disabled">—</span>
                      )}
                    </td>

                    <td className="px-3 py-2.5 text-right align-top">
                      <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                        <button
                          type="button"
                          disabled={busyToggleId === agent.agent_id}
                          onClick={() => void handleToggleEnabled(agent)}
                          aria-pressed={agent.enabled}
                          className={`inline-flex h-7 cursor-pointer items-center rounded-[4px] border px-2 text-[11px] disabled:opacity-50 ${
                            agent.enabled
                              ? "border-safe/35 bg-safe/10 text-safe hover:bg-safe/20"
                              : "border-border-strong bg-surface-canvas text-text-secondary hover:bg-surface-elevated"
                          }`}
                        >
                          {agent.enabled ? "Disable" : "Enable"}
                        </button>

                        <button
                          type="button"
                          disabled={busyHealthId === agent.agent_id}
                          onClick={() => void handleRunHealthCheck(agent.agent_id)}
                          className="inline-flex h-7 cursor-pointer items-center rounded-[4px] border border-info/40 bg-info/15 px-2 text-[11px] text-text-primary hover:bg-info/25 disabled:opacity-50"
                        >
                          {busyHealthId === agent.agent_id ? "Checking..." : "Run Health Check"}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* MCP Schema Pin Inspector Panel */}
      {inspectedMcpAgent && (
        <section
          aria-label="MCP schema pin inspector"
          className="rounded-[6px] border border-border-strong bg-surface-elevated p-3.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-subtle pb-2.5">
            <div>
              <h3 className="font-mono text-[12px] font-semibold text-text-primary">
                MCP Schema Pins · {inspectedMcpAgent.agent_id}
              </h3>
              <p className="font-mono text-[11px] text-text-muted">
                SHA-256 anti-rug-pull hashes stored in brain_meta
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={repinning}
                onClick={() => setConfirmRepinAgentId(inspectedMcpAgent.agent_id)}
                className="inline-flex h-8 cursor-pointer items-center rounded-[4px] border border-warn/40 bg-warn/15 px-2.5 font-mono text-[11px] text-warn hover:bg-warn/25 disabled:opacity-50"
              >
                {repinning ? "Re-Pinning..." : "Re-Pin Reviewed Schemas"}
              </button>
              <button
                type="button"
                onClick={() => {
                  setConfirmRepinAgentId(null);
                  setInspectedMcpAgent(null);
                }}
                className="inline-flex h-8 cursor-pointer items-center rounded-[4px] border border-border-subtle bg-surface-canvas px-2.5 font-mono text-[11px] text-text-secondary"
              >
                Close
              </button>
            </div>
          </div>

          {confirmRepinAgentId === inspectedMcpAgent.agent_id && (
            <div
              role="alertdialog"
              aria-label="Confirm MCP schema re-pin"
              className="mt-2.5 rounded-[4px] border border-warn bg-warn/10 p-3 font-mono text-[11px]"
            >
              <div className="font-semibold text-warn">
                Confirm MCP Schema Re-Pin: {inspectedMcpAgent.agent_id}
              </div>
              <div className="mt-1 text-text-secondary">
                Re-pinning accepts the newly discovered external MCP tool schemas and clears any
                active SCHEMA_DRIFT rug-pull alert for this agent.
              </div>
              <div className="mt-2 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmRepinAgentId(null)}
                  className="inline-flex h-7 cursor-pointer items-center rounded-[4px] border border-border-subtle bg-surface-canvas px-2.5 text-text-secondary hover:bg-surface-hover"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={repinning}
                  onClick={() => void handleRepinTools(inspectedMcpAgent.agent_id)}
                  className="inline-flex h-7 cursor-pointer items-center rounded-[4px] border border-danger/40 bg-danger/20 px-3 font-semibold text-danger hover:bg-danger/30 disabled:opacity-50"
                >
                  {repinning ? "Re-Pinning..." : "Confirm Re-Pin"}
                </button>
              </div>
            </div>
          )}

          {loadingPins ? (
            <p className="mt-2 font-mono text-[11px] text-text-muted">Loading pinned schemas...</p>
          ) : mcpPins.length === 0 ? (
            <p className="mt-2 font-mono text-[11px] text-text-muted">
              No pinned MCP tools recorded yet for this agent. Run health check or invoke a tool to
              pin.
            </p>
          ) : (
            <div className="mt-2.5 space-y-2">
              {mcpPins.map((pin) => {
                const isToolDrifted =
                  inspectedMcpAgent.mcp_pin_status?.drifted_tools.includes(pin.tool_name) ?? false;
                return (
                  <div
                    key={pin.namespaced_name}
                    className={`rounded-[4px] border p-2.5 font-mono text-[11px] ${
                      isToolDrifted
                        ? "border-danger bg-danger/10"
                        : "border-border-subtle bg-surface-canvas"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-text-primary">
                        {pin.tool_name} ({pin.namespaced_name})
                      </span>
                      <span className="text-text-muted">sha256:{pin.schema_sha256}</span>
                    </div>
                    <p className="mt-1 text-text-secondary">{pin.sanitized_description}</p>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      )}
    </div>
  );
}

export default AgentsView;
