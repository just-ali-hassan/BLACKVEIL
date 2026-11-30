import { z } from "zod";
import { ErrorCodeSchema } from "./api.js";
import {
  type AgentBudgets,
  type AgentConfigEntry,
  AgentConfigEntrySchema,
  AgentIdSchema,
  type AgentPresetOverride,
  type AgentsDefaults,
  type AgentsYaml,
  BUILTIN_AGENT_PRESET_IDS,
  type BuiltinAgentPresetId,
  TrustPresetSchema,
} from "./config.js";

export const AgentAdapterKindSchema = z.enum(["headless_cli", "openai_http", "mcp_client"]);
export type AgentAdapterKind = z.infer<typeof AgentAdapterKindSchema>;

export const AgentHealthStatusSchema = z.enum(["HEALTHY", "DEGRADED", "OFFLINE", "LOCAL-ONLY"]);
export type AgentHealthStatus = z.infer<typeof AgentHealthStatusSchema>;

export const AgentSecretStatusSchema = z.enum([
  "not_required",
  "configured",
  "missing",
  "unavailable",
]);
export type AgentSecretStatus = z.infer<typeof AgentSecretStatusSchema>;

export const AgentHealthResultDtoSchema = z
  .object({
    agent_id: AgentIdSchema,
    status: AgentHealthStatusSchema,
    latency_ms: z.number().int().nonnegative(),
    checked_at: z.string().datetime(),
    detected_version: z.string().nullable().default(null),
    error_code: ErrorCodeSchema.nullable().default(null),
    message: z.string().nullable().default(null),
    pinned_tools_count: z.number().int().nonnegative().optional(),
    drift_detected: z.boolean().optional(),
  })
  .strict();

export type AgentHealthResultDto = z.infer<typeof AgentHealthResultDtoSchema>;

export const McpPinSummarySchema = z
  .object({
    pinned_count: z.number().int().nonnegative(),
    drifted_tools: z.array(z.string()),
    last_pinned_at: z.string().datetime().nullable(),
  })
  .strict();

export type McpPinSummary = z.infer<typeof McpPinSummarySchema>;

export const AgentSummaryDtoSchema = z
  .object({
    agent_id: AgentIdSchema,
    name: z.string().min(1),
    is_preset: z.boolean(),
    tier: z.enum(["tier1", "tier2", "custom"]),
    role: z.enum(["client", "worker", "bidirectional"]),
    adapter: AgentAdapterKindSchema,
    transport: z.enum(["cli", "mcp", "openai_http"]),
    enabled: z.boolean(),
    network_scope: z.enum(["local", "cloud"]),
    local_only_compatible: z.boolean(),
    cost_tier: z.enum(["free_local", "low", "medium", "high"]),
    trust_level: TrustPresetSchema,
    capabilities: z.array(z.string()),
    priority: z.number().int(),
    model: z.string().nullable(),
    secret_ref: z.string().nullable(),
    secret_status: AgentSecretStatusSchema,
    status: AgentHealthStatusSchema,
    detected_version: z.string().nullable(),
    active_spans_count: z.number().int().nonnegative(),
    timeout_ms: z.number().int().positive(),
    idle_timeout_ms: z.number().int().positive(),
    mcp_pin_status: McpPinSummarySchema.nullable().optional(),
  })
  .strict();

export type AgentSummaryDto = z.infer<typeof AgentSummaryDtoSchema>;

export const AgentsListDataSchema = z
  .object({
    agents: z.array(AgentSummaryDtoSchema),
    count: z.number().int().nonnegative(),
    local_only: z.boolean(),
  })
  .strict();

export type AgentsListData = z.infer<typeof AgentsListDataSchema>;

export const AgentPatchBodySchema = z
  .object({
    enabled: z.boolean(),
  })
  .strict();

export type AgentPatchBody = z.infer<typeof AgentPatchBodySchema>;

export const McpToolPinDtoSchema = z
  .object({
    agent_id: AgentIdSchema,
    tool_name: z.string().min(1),
    namespaced_name: z.string().min(1),
    schema_sha256: z.string().length(64),
    sanitized_description: z.string(),
    pinned_at: z.string().datetime(),
    updated_at: z.string().datetime(),
  })
  .strict();

export type McpToolPinDto = z.infer<typeof McpToolPinDtoSchema>;

export const McpAgentPinsDataSchema = z
  .object({
    agent_id: AgentIdSchema,
    pins: z.array(McpToolPinDtoSchema),
    count: z.number().int().nonnegative(),
  })
  .strict();

export type McpAgentPinsData = z.infer<typeof McpAgentPinsDataSchema>;

export const McpRepinBodySchema = z
  .object({
    tool_names: z.array(z.string().min(1)).optional(),
  })
  .strict();

export type McpRepinBody = z.infer<typeof McpRepinBodySchema>;

export const BUILTIN_AGENT_PRESETS: Record<BuiltinAgentPresetId, AgentConfigEntry> = {
  antigravity: AgentConfigEntrySchema.parse({
    name: "Antigravity",
    tier: "tier1",
    role: "bidirectional",
    enabled: false,
    network_scope: "cloud",
    local_only_compatible: false,
    transport: "cli",
    command: "agy",
    args: ["--input-format", "stream-json", "--output-format", "stream-json"],
    pty: false,
    output_mode: "stream_json",
    prompt_mode: "stdin_json_line",
    env_allowlist: [],
    capabilities: ["architecture", "deep-code", "long-context"],
    priority: 10,
    cost_tier: "high",
    trust_level: "balanced",
    health_check: { mode: "version_cmd", timeout_ms: 3000 },
  }),
  "claude-code": AgentConfigEntrySchema.parse({
    name: "Claude Code",
    tier: "tier1",
    role: "bidirectional",
    enabled: false,
    network_scope: "cloud",
    local_only_compatible: false,
    transport: "cli",
    command: "claude",
    args: ["-p", "--output-format", "stream-json", "--verbose", "--include-partial-messages"],
    pty: false,
    output_mode: "stream_json",
    prompt_mode: "stdin_raw",
    env_allowlist: [],
    secret_ref: "cred://blackveil/anthropic_api_key",
    secret_env_var: "ANTHROPIC_API_KEY",
    capabilities: ["deep-code", "architecture", "fast-edit"],
    priority: 20,
    cost_tier: "high",
    trust_level: "balanced",
    health_check: { mode: "version_cmd", timeout_ms: 3000 },
  }),
  "codex-cli": AgentConfigEntrySchema.parse({
    name: "Codex CLI",
    tier: "tier1",
    role: "bidirectional",
    enabled: false,
    network_scope: "cloud",
    local_only_compatible: false,
    transport: "cli",
    command: "codex",
    args: ["exec", "--json", "--ephemeral"],
    pty: false,
    output_mode: "stream_json",
    prompt_mode: "stdin_raw",
    env_allowlist: [],
    secret_ref: "cred://blackveil/openai_api_key",
    secret_env_var: "OPENAI_API_KEY",
    capabilities: ["deep-code", "fast-edit"],
    priority: 30,
    cost_tier: "high",
    trust_level: "balanced",
    health_check: { mode: "version_cmd", timeout_ms: 3000 },
  }),
  gemini: AgentConfigEntrySchema.parse({
    name: "Gemini CLI",
    tier: "tier1",
    role: "bidirectional",
    enabled: false,
    network_scope: "cloud",
    local_only_compatible: false,
    transport: "cli",
    command: "gemini",
    args: ["-p", "", "--output-format", "stream-json"],
    pty: false,
    output_mode: "stream_json",
    prompt_mode: "stdin_raw",
    env_allowlist: [],
    secret_ref: "cred://blackveil/gemini_api_key",
    secret_env_var: "GEMINI_API_KEY",
    capabilities: ["long-context", "deep-code", "vision"],
    priority: 40,
    cost_tier: "medium",
    trust_level: "balanced",
    health_check: { mode: "version_cmd", timeout_ms: 3000 },
  }),
  ollama: AgentConfigEntrySchema.parse({
    name: "Ollama (Local)",
    tier: "tier1",
    role: "worker",
    enabled: true,
    network_scope: "local",
    local_only_compatible: true,
    transport: "openai_http",
    base_url: "http://127.0.0.1:11434/v1",
    api_style: "chat_completions",
    model: "qwen2.5-coder:14b",
    max_context_tokens: 32_768,
    pricing: { input_per_1m: 0, output_per_1m: 0 },
    capabilities: ["local-fast", "cheap-summary"],
    priority: 10,
    cost_tier: "free_local",
    trust_level: "balanced",
    health_check: { mode: "http_models", timeout_ms: 3000 },
  }),
  opencode: AgentConfigEntrySchema.parse({
    name: "OpenCode",
    tier: "tier2",
    role: "bidirectional",
    enabled: false,
    network_scope: "cloud",
    local_only_compatible: false,
    transport: "cli",
    command: "opencode",
    args: ["run", "--format", "json", "--archived"],
    pty: false,
    output_mode: "stream_json",
    prompt_mode: "stdin_raw",
    env_allowlist: [],
    capabilities: ["deep-code", "fast-edit"],
    priority: 50,
    cost_tier: "medium",
    trust_level: "balanced",
    health_check: { mode: "version_cmd", timeout_ms: 3000 },
  }),
  "meta-muse": AgentConfigEntrySchema.parse({
    name: "Meta Muse",
    tier: "tier2",
    role: "worker",
    enabled: false,
    network_scope: "cloud",
    local_only_compatible: false,
    transport: "openai_http",
    base_url: "https://api.meta.ai/v1",
    api_style: "responses",
    model: "muse-ember-1.0",
    secret_ref: "cred://blackveil/meta_muse_key",
    max_context_tokens: 131_072,
    pricing: { input_per_1m: 0.1, output_per_1m: 0.5 },
    capabilities: ["cheap-summary", "fast-edit", "long-context"],
    priority: 60,
    cost_tier: "low",
    trust_level: "balanced",
    health_check: { mode: "http_models", timeout_ms: 3000 },
  }),
  "xai-grok": AgentConfigEntrySchema.parse({
    name: "xAI Grok",
    tier: "tier2",
    role: "worker",
    enabled: false,
    network_scope: "cloud",
    local_only_compatible: false,
    transport: "openai_http",
    base_url: "https://api.x.ai/v1",
    api_style: "responses",
    model: "grok-4.7",
    secret_ref: "cred://blackveil/xai_grok_key",
    max_context_tokens: 131_072,
    pricing: { input_per_1m: 2.0, output_per_1m: 6.0 },
    capabilities: ["deep-code", "web-research"],
    priority: 70,
    cost_tier: "medium",
    trust_level: "balanced",
    health_check: { mode: "http_models", timeout_ms: 3000 },
  }),
  "nvidia-nim": AgentConfigEntrySchema.parse({
    name: "NVIDIA NIM",
    tier: "tier2",
    role: "worker",
    enabled: false,
    network_scope: "cloud",
    local_only_compatible: false,
    transport: "openai_http",
    base_url: "https://integrate.api.nvidia.com/v1",
    api_style: "chat_completions",
    model: "meta/llama-3.3-70b-instruct",
    secret_ref: "cred://blackveil/nvidia_nim_key",
    max_context_tokens: 131_072,
    pricing: { input_per_1m: 0.2, output_per_1m: 0.6 },
    capabilities: ["cheap-summary", "deep-code", "vision"],
    priority: 80,
    cost_tier: "low",
    trust_level: "balanced",
    health_check: { mode: "http_models", timeout_ms: 3000 },
  }),
};

export function transportToAdapterKind(transport: AgentConfigEntry["transport"]): AgentAdapterKind {
  switch (transport) {
    case "cli":
      return "headless_cli";
    case "openai_http":
      return "openai_http";
    case "mcp":
      return "mcp_client";
  }
}

export interface MergedAgentEntry {
  readonly id: string;
  readonly name: string;
  readonly is_preset: boolean;
  readonly adapter: AgentAdapterKind;
  readonly local_only_compatible: boolean;
  readonly timeout_ms: number;
  readonly idle_timeout_ms: number;
  readonly max_revisits: 0 | 1;
  readonly budgets: AgentBudgets;
  readonly config: AgentConfigEntry;
}

const PRESET_ID_SET = new Set<string>(BUILTIN_AGENT_PRESET_IDS);

function mergePresetWithOverride(
  preset: AgentConfigEntry,
  override: AgentConfigEntry | AgentPresetOverride,
): AgentConfigEntry {
  // If user explicitly switched transport on a built-in preset, parse as full entry.
  if (override.transport !== undefined && override.transport !== preset.transport) {
    return AgentConfigEntrySchema.parse(override);
  }

  const mergedHealthCheck = override.health_check
    ? { ...preset.health_check, ...override.health_check }
    : preset.health_check;

  const mergedBudgets =
    preset.budgets || override.budgets ? { ...preset.budgets, ...override.budgets } : undefined;

  const baseMerged: Record<string, unknown> = {
    ...preset,
    ...override,
    health_check: mergedHealthCheck,
    ...(mergedBudgets !== undefined ? { budgets: mergedBudgets } : {}),
  };

  // Sync local_only_compatible when override updates network_scope without explicitly specifying it.
  if (override.network_scope !== undefined && override.local_only_compatible === undefined) {
    baseMerged.local_only_compatible = override.network_scope === "local";
  }

  if (preset.transport === "openai_http") {
    const httpOverride = override as Partial<
      Extract<AgentConfigEntry, { transport: "openai_http" }>
    >;
    if (httpOverride.pricing) {
      baseMerged.pricing = { ...preset.pricing, ...httpOverride.pricing };
    }
  }

  return AgentConfigEntrySchema.parse(baseMerged);
}

/**
 * Merges the 9 built-in presets with user-supplied `agents.yaml` overrides and custom agents.
 * Fails closed via Zod v4 if any merged or custom agent violates schema invariants.
 */
export function mergeAgentsWithPresets(yaml: AgentsYaml): {
  defaults: AgentsDefaults;
  agents: Record<string, MergedAgentEntry>;
} {
  const merged: Record<string, MergedAgentEntry> = {};

  const buildResolved = (
    id: string,
    isPreset: boolean,
    config: AgentConfigEntry,
  ): MergedAgentEntry => ({
    id,
    name: config.name ?? id,
    is_preset: isPreset,
    adapter: transportToAdapterKind(config.transport),
    local_only_compatible: config.local_only_compatible ?? config.network_scope === "local",
    timeout_ms: config.timeout_ms ?? yaml.defaults.timeout_ms,
    idle_timeout_ms: config.idle_timeout_ms ?? yaml.defaults.idle_timeout_ms,
    max_revisits: config.max_revisits ?? yaml.defaults.max_revisits,
    budgets: {
      max_tokens: config.budgets?.max_tokens ?? yaml.defaults.max_trace_tokens,
      max_usd: config.budgets?.max_usd ?? yaml.defaults.max_trace_usd,
    },
    config,
  });

  for (const presetId of BUILTIN_AGENT_PRESET_IDS) {
    const preset = BUILTIN_AGENT_PRESETS[presetId];
    const override = yaml.agents[presetId];
    const resolvedConfig = override ? mergePresetWithOverride(preset, override) : preset;
    merged[presetId] = buildResolved(presetId, true, resolvedConfig);
  }

  for (const [id, entry] of Object.entries(yaml.agents)) {
    if (PRESET_ID_SET.has(id)) continue;
    const validCustom = AgentConfigEntrySchema.parse(entry);
    merged[id] = buildResolved(id, false, validCustom);
  }

  return {
    defaults: yaml.defaults,
    agents: merged,
  };
}
