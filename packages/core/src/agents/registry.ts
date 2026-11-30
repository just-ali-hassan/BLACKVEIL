import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import {
  type AgentHealthResultDto,
  type AgentSecretStatus,
  type AgentSummaryDto,
  type AgentsDefaults,
  type AgentsYaml,
  AgentsYamlSchema,
  type MergedAgentEntry,
  mergeAgentsWithPresets,
} from "@blackveil/shared";
import { atomicWriteFile } from "../internal/atomic-fs.js";
import { PolicyGuardError } from "../policy/errors.js";
import type { SecretRedactionFilter } from "../redaction/filter.js";
import type { McpSchemaPinStore } from "./schema-pinning.js";
import type {
  AgentAdapter,
  AgentAdapterFactory,
  AgentHealthCheckResult,
  SecretResolver,
  YamlCodec,
} from "./types.js";

export interface AgentRegistryOptions {
  readonly yaml: AgentsYaml;
  readonly filePath?: string;
  readonly yamlCodec?: YamlCodec;
  readonly secretResolver: SecretResolver;
  readonly redactor: SecretRedactionFilter;
  readonly adapterFactory?: AgentAdapterFactory;
  readonly getLocalOnly?: () => boolean;
  readonly pinStore?: McpSchemaPinStore;
}

export interface RedactedAgentConfigView {
  readonly version: 1;
  readonly defaults: AgentsDefaults;
  readonly agents: Array<{
    readonly agent_id: string;
    readonly name: string;
    readonly is_preset: boolean;
    readonly tier: string;
    readonly role: string;
    readonly adapter: string;
    readonly transport: string;
    readonly enabled: boolean;
    readonly network_scope: "local" | "cloud";
    readonly local_only_compatible: boolean;
    readonly secret_ref: string | null;
    readonly secret_status: AgentSecretStatus;
    readonly model: string | null;
    readonly capabilities: readonly string[];
    readonly timeout_ms: number;
    readonly idle_timeout_ms: number;
  }>;
}

export function toAgentHealthResultDto(res: AgentHealthCheckResult): AgentHealthResultDto {
  return {
    agent_id: res.agentId,
    status: res.status,
    latency_ms: res.latencyMs,
    checked_at: new Date(res.checkedAt).toISOString(),
    detected_version: res.detectedVersion,
    error_code: res.errorCode,
    message: res.message,
    ...(res.pinnedToolsCount !== undefined ? { pinned_tools_count: res.pinnedToolsCount } : {}),
    ...(res.driftDetected !== undefined ? { drift_detected: res.driftDetected } : {}),
  };
}

/**
 * Central agent registry (`agents.yaml` loader, 9-preset + custom agent merger,
 * on-demand `SecretResolver` credential lookup, and health check orchestrator).
 */
export class AgentRegistry {
  private rawYaml: AgentsYaml;
  private defaults: AgentsDefaults;
  private mergedAgents = new Map<string, MergedAgentEntry>();
  private readonly healthCache = new Map<string, AgentHealthCheckResult>();
  private readonly activeSpans = new Map<string, number>();

  private readonly filePath: string | null;
  private readonly yamlCodec: YamlCodec | null;
  private readonly secretResolver: SecretResolver;
  private readonly redactor: SecretRedactionFilter;
  private adapterFactory: AgentAdapterFactory | null;
  private readonly getLocalOnly: () => boolean;
  private readonly pinStore: McpSchemaPinStore | null;

  constructor(options: AgentRegistryOptions) {
    this.filePath = options.filePath ? path.resolve(options.filePath) : null;
    this.yamlCodec = options.yamlCodec ?? null;
    this.secretResolver = options.secretResolver;
    this.redactor = options.redactor;
    this.adapterFactory = options.adapterFactory ?? null;
    this.getLocalOnly = options.getLocalOnly ?? (() => false);
    this.pinStore = options.pinStore ?? null;

    const { defaults, agents } = AgentRegistry.validateAndMerge(options.yaml);
    this.rawYaml = options.yaml;
    this.defaults = defaults;
    for (const [id, entry] of Object.entries(agents)) {
      this.mergedAgents.set(id, entry);
    }
  }

  private static validateAndMerge(raw: unknown): {
    parsedYaml: AgentsYaml;
    defaults: AgentsDefaults;
    agents: Record<string, MergedAgentEntry>;
  } {
    const parsed = AgentsYamlSchema.safeParse(raw);
    if (!parsed.success) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `Invalid agents.yaml schema: ${parsed.error.message}`,
        { stage: 2 },
      );
    }

    try {
      const merged = mergeAgentsWithPresets(parsed.data);
      return {
        parsedYaml: parsed.data,
        defaults: merged.defaults,
        agents: merged.agents,
      };
    } catch (err) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `Failed to merge agents.yaml presets: ${err instanceof Error ? err.message : String(err)}`,
        { stage: 2 },
      );
    }
  }

  static fromYamlObject(raw: unknown, options: Omit<AgentRegistryOptions, "yaml">): AgentRegistry {
    const { parsedYaml } = AgentRegistry.validateAndMerge(raw);
    return new AgentRegistry({ ...options, yaml: parsedYaml });
  }

  static fromYamlText(
    yamlText: string,
    options: Omit<AgentRegistryOptions, "yaml"> & { yamlCodec: YamlCodec },
  ): AgentRegistry {
    let parsedRaw: unknown;
    try {
      parsedRaw = options.yamlCodec.parse(yamlText);
    } catch (err) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `Malformed YAML in agents.yaml: ${err instanceof Error ? err.message : String(err)}`,
        { stage: 2 },
      );
    }
    return AgentRegistry.fromYamlObject(parsedRaw, options);
  }

  static async loadFromFile(
    filePath: string,
    options: Omit<AgentRegistryOptions, "yaml" | "filePath"> & { yamlCodec: YamlCodec },
  ): Promise<AgentRegistry> {
    const resolved = path.resolve(filePath);
    if (!fsSync.existsSync(resolved)) {
      throw new PolicyGuardError("NOT_FOUND", `agents.yaml not found at ${resolved}`, {
        stage: 2,
      });
    }
    const rawText = await fs.readFile(resolved, "utf8");
    return AgentRegistry.fromYamlText(rawText, { ...options, filePath: resolved });
  }

  setAdapterFactory(factory: AgentAdapterFactory): void {
    this.adapterFactory = factory;
  }

  getDefaults(): AgentsDefaults {
    return this.defaults;
  }

  getRawYaml(): AgentsYaml {
    return this.rawYaml;
  }

  listAgents(): MergedAgentEntry[] {
    return [...this.mergedAgents.values()].sort(
      (a, b) => a.config.priority - b.config.priority || a.id.localeCompare(b.id),
    );
  }

  getAgent(agentId: string): MergedAgentEntry | null {
    return this.mergedAgents.get(agentId) ?? null;
  }

  requireAgent(agentId: string): MergedAgentEntry {
    const entry = this.mergedAgents.get(agentId);
    if (!entry) {
      throw new PolicyGuardError("NOT_FOUND", `Agent not found: ${agentId}`, { stage: 2 });
    }
    return entry;
  }

  /**
   * Reloads `agents.yaml` from disk, failing closed without mutating active state on error.
   */
  async reloadFromFile(): Promise<void> {
    if (!this.filePath || !this.yamlCodec) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        "AgentRegistry is not backed by a file path and YAML codec",
      );
    }
    const rawText = await fs.readFile(this.filePath, "utf8");
    let parsedRaw: unknown;
    try {
      parsedRaw = this.yamlCodec.parse(rawText);
    } catch (err) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `Malformed YAML in agents.yaml: ${err instanceof Error ? err.message : String(err)}`,
        { stage: 2 },
      );
    }

    const { parsedYaml, defaults, agents } = AgentRegistry.validateAndMerge(parsedRaw);
    this.rawYaml = parsedYaml;
    this.defaults = defaults;
    this.mergedAgents = new Map(Object.entries(agents));
  }

  /**
   * Updates `enabled` for an agent and atomically persists `agents.yaml` if file-backed.
   */
  async setEnabled(agentId: string, enabled: boolean): Promise<MergedAgentEntry> {
    const existing = this.requireAgent(agentId);
    const currentAgentEntry = this.rawYaml.agents[agentId];
    const nextRawEntry = currentAgentEntry
      ? { ...currentAgentEntry, enabled }
      : existing.is_preset
        ? { enabled }
        : { ...existing.config, enabled };

    const nextCandidate: AgentsYaml = {
      ...this.rawYaml,
      agents: {
        ...this.rawYaml.agents,
        [agentId]: nextRawEntry,
      },
    };

    const { parsedYaml, defaults, agents } = AgentRegistry.validateAndMerge(nextCandidate);

    if (this.filePath && this.yamlCodec) {
      const content = this.yamlCodec.stringify(parsedYaml);
      await atomicWriteFile(this.filePath, content);
    }

    this.rawYaml = parsedYaml;
    this.defaults = defaults;
    this.mergedAgents = new Map(Object.entries(agents));
    return this.requireAgent(agentId);
  }

  /**
   * Resolves an agent's credential strictly on demand by `secret_ref` without persisting it.
   */
  async resolveAgentSecret(agentId: string): Promise<string | null> {
    const entry = this.requireAgent(agentId);
    const secretRef = entry.config.secret_ref;
    if (!secretRef) return null;
    const value = await this.secretResolver.resolveSecretRef(secretRef);
    if (value !== null && value.length > 0) {
      this.redactor.registerSecret(value, `agent:${agentId}`);
    }
    return value;
  }

  async getSecretStatus(agentId: string): Promise<AgentSecretStatus> {
    const entry = this.requireAgent(agentId);
    const secretRef = entry.config.secret_ref;
    if (!secretRef) return "not_required";
    return this.secretResolver.hasSecretRef(secretRef);
  }

  createAdapter(agentId: string): AgentAdapter {
    const entry = this.requireAgent(agentId);
    if (!this.adapterFactory) {
      throw new PolicyGuardError(
        "INTERNAL_ERROR",
        `No adapterFactory registered for agent '${agentId}'`,
      );
    }
    return this.adapterFactory(entry);
  }

  /**
   * Runs a local/endpoint health check for `agentId`, respecting `local_only` mode.
   */
  async checkHealth(agentId: string, signal?: AbortSignal): Promise<AgentHealthCheckResult> {
    const entry = this.requireAgent(agentId);
    const now = Date.now();

    if (this.getLocalOnly() && !entry.local_only_compatible) {
      const blocked: AgentHealthCheckResult = {
        agentId,
        status: "LOCAL-ONLY",
        latencyMs: 0,
        checkedAt: now,
        detectedVersion: null,
        errorCode: "LOCAL_ONLY_BLOCKED",
        message: `Agent '${agentId}' has network_scope='${entry.config.network_scope}' and is blocked in Local-Only Mode`,
      };
      this.healthCache.set(agentId, blocked);
      return blocked;
    }

    if (!this.adapterFactory) {
      throw new PolicyGuardError(
        "INTERNAL_ERROR",
        `Cannot run healthCheck for '${agentId}' without adapterFactory`,
      );
    }

    const adapter = this.adapterFactory(entry);
    try {
      const res = await adapter.healthCheck(signal);
      const safeRes: AgentHealthCheckResult = {
        ...res,
        message: res.message ? this.redactor.redactText(res.message).text : null,
      };
      this.healthCache.set(agentId, safeRes);
      return safeRes;
    } finally {
      await adapter.dispose().catch(() => {});
    }
  }

  /**
   * Runs bounded-concurrency health checks across all enabled agents.
   */
  async checkAllHealth(
    options: { concurrency?: number; includeDisabled?: boolean; signal?: AbortSignal } = {},
  ): Promise<AgentHealthCheckResult[]> {
    const concurrency = Math.max(1, Math.min(8, options.concurrency ?? 4));
    const targets = this.listAgents().filter((a) => options.includeDisabled || a.config.enabled);
    const results: AgentHealthCheckResult[] = [];
    let cursor = 0;

    const worker = async (): Promise<void> => {
      while (cursor < targets.length) {
        const idx = cursor;
        cursor += 1;
        const target = targets[idx];
        if (!target) continue;
        const res = await this.checkHealth(target.id, options.signal);
        results.push(res);
      }
    };

    const workers = Array.from({ length: Math.min(concurrency, targets.length) }, () => worker());
    await Promise.all(workers);
    return results.sort((a, b) => a.agentId.localeCompare(b.agentId));
  }

  getCachedHealth(agentId: string): AgentHealthCheckResult | null {
    return this.healthCache.get(agentId) ?? null;
  }

  incrementActiveSpan(agentId: string): void {
    this.activeSpans.set(agentId, (this.activeSpans.get(agentId) ?? 0) + 1);
  }

  decrementActiveSpan(agentId: string): void {
    const cur = this.activeSpans.get(agentId) ?? 0;
    if (cur <= 1) {
      this.activeSpans.delete(agentId);
    } else {
      this.activeSpans.set(agentId, cur - 1);
    }
  }

  getActiveSpanCount(agentId: string): number {
    return this.activeSpans.get(agentId) ?? 0;
  }

  async getAgentSummaries(): Promise<AgentSummaryDto[]> {
    const localOnly = this.getLocalOnly();
    const agents = this.listAgents();
    const out: AgentSummaryDto[] = [];

    for (const entry of agents) {
      const secretStatus = await this.getSecretStatus(entry.id);
      const cached = this.healthCache.get(entry.id);
      const effectiveStatus =
        localOnly && !entry.local_only_compatible
          ? ("LOCAL-ONLY" as const)
          : (cached?.status ?? (entry.config.enabled ? "OFFLINE" : "OFFLINE"));

      let mcpPinStatus: AgentSummaryDto["mcp_pin_status"] = null;
      if (entry.config.transport === "mcp" && this.pinStore) {
        const pins = this.pinStore.getPins(entry.id);
        const lastPinnedMs = pins.reduce((max, p) => Math.max(max, p.updatedAt), 0);
        mcpPinStatus = {
          pinned_count: pins.length,
          drifted_tools: [],
          last_pinned_at: lastPinnedMs > 0 ? new Date(lastPinnedMs).toISOString() : null,
        };
      }

      out.push({
        agent_id: entry.id,
        name: entry.name,
        is_preset: entry.is_preset,
        tier: entry.config.tier,
        role: entry.config.role,
        adapter: entry.adapter,
        transport: entry.config.transport,
        enabled: entry.config.enabled,
        network_scope: entry.config.network_scope,
        local_only_compatible: entry.local_only_compatible,
        cost_tier: entry.config.cost_tier,
        trust_level: entry.config.trust_level,
        capabilities: [...entry.config.capabilities],
        priority: entry.config.priority,
        model: entry.config.transport === "openai_http" ? entry.config.model : null,
        secret_ref: entry.config.secret_ref ?? null,
        secret_status: secretStatus,
        status: effectiveStatus,
        detected_version: cached?.detectedVersion ?? null,
        active_spans_count: this.getActiveSpanCount(entry.id),
        timeout_ms: entry.timeout_ms,
        idle_timeout_ms: entry.idle_timeout_ms,
        ...(entry.config.transport === "mcp" ? { mcp_pin_status: mcpPinStatus } : {}),
      });
    }

    return out;
  }

  async getRedactedConfig(): Promise<RedactedAgentConfigView> {
    const agents = this.listAgents();
    const list = await Promise.all(
      agents.map(async (entry) => ({
        agent_id: entry.id,
        name: entry.name,
        is_preset: entry.is_preset,
        tier: entry.config.tier,
        role: entry.config.role,
        adapter: entry.adapter,
        transport: entry.config.transport,
        enabled: entry.config.enabled,
        network_scope: entry.config.network_scope,
        local_only_compatible: entry.local_only_compatible,
        secret_ref: entry.config.secret_ref ?? null,
        secret_status: await this.getSecretStatus(entry.id),
        model: entry.config.transport === "openai_http" ? entry.config.model : null,
        capabilities: [...entry.config.capabilities],
        timeout_ms: entry.timeout_ms,
        idle_timeout_ms: entry.idle_timeout_ms,
      })),
    );

    return {
      version: 1,
      defaults: this.defaults,
      agents: list,
    };
  }
}
