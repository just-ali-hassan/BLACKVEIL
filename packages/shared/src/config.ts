import { z } from "zod";

const SECRET_REF_REGEX = /^(?:cred:\/\/blackveil\/[a-zA-Z0-9._-]+|\$\{[A-Z0-9_]+\})$/;
const KNOWN_PLAINTEXT_KEY_PREFIXES = [
  "sk-ant-",
  "sk-proj-",
  "sk-",
  "AIza",
  "nvapi-",
  "xai-",
  "ghp_",
  "gho_",
  "github_pat_",
  "AKIA",
  "ASIA",
];

function validateSecretRef(value: string, ctx: z.RefinementCtx): void {
  for (const prefix of KNOWN_PLAINTEXT_KEY_PREFIXES) {
    if (value.startsWith(prefix)) {
      ctx.addIssue({
        code: "custom",
        message: `Plaintext secret rejected ('${prefix}...'). Store secrets via 'blackveil secret set <key>' and reference 'cred://blackveil/<key>' or '\${ENV_VAR}'.`,
      });
      return;
    }
  }
  if (!SECRET_REF_REGEX.test(value)) {
    ctx.addIssue({
      code: "custom",
      message:
        "Invalid secret_ref: must be 'cred://blackveil/<key>' or '$" +
        "{ENV_VAR}' (zero plaintext secrets).",
    });
  }
}

export const SecretRefSchema = z.string().min(1).superRefine(validateSecretRef);

export const FeatureFlagsSchema = z
  .object({
    hybrid_vector_search: z.boolean().default(false),
    git_worktree_isolation: z.boolean().default(true),
    desktop_control: z.boolean().default(true),
    desktop_input_handoff: z.boolean().default(true),
    browser_control: z.boolean().default(true),
    live_browser_attach: z.boolean().default(false),
    cloud_vlm_ocr: z.boolean().default(false),
  })
  .strict();

export const ConfigYamlSchema = z
  .object({
    version: z.literal(1),
    port: z.number().int().min(1024).max(65535).default(4242),
    local_only: z.boolean().default(false),
    hotkey: z
      .object({
        panic_chord: z.string().min(1).default("Ctrl+Alt+Esc"),
        fallbacks: z.array(z.string().min(1)).default(["Ctrl+Alt+Pause"]),
      })
      .strict()
      .default({ panic_chord: "Ctrl+Alt+Esc", fallbacks: ["Ctrl+Alt+Pause"] }),
    retention: z
      .object({
        logs_days: z.number().int().positive().default(14),
        traces_days: z.number().int().positive().default(30),
        snapshots_days: z.number().int().positive().default(7),
      })
      .strict()
      .default({ logs_days: 14, traces_days: 30, snapshots_days: 7 }),
    embeddings: z
      .object({
        provider: z.enum(["ollama", "onnx", "none"]).default("ollama"),
        model: z.string().min(1).default("nomic-embed-text"),
        base_url: z.string().url().default("http://127.0.0.1:11434"),
        onnx_model_path: z.string().min(1).optional(),
        dimensions: z.number().int().positive().max(8192).optional(),
        batch_size: z.number().int().min(1).max(128).default(16),
        debounce_ms: z.number().int().min(0).max(30_000).default(250),
        max_queue_size: z.number().int().min(1).max(10_000).default(500),
        query_timeout_ms: z.number().int().min(10).max(10_000).default(120),
      })
      .strict()
      .default({
        provider: "ollama",
        model: "nomic-embed-text",
        base_url: "http://127.0.0.1:11434",
        batch_size: 16,
        debounce_ms: 250,
        max_queue_size: 500,
        query_timeout_ms: 120,
      }),
    features: FeatureFlagsSchema.default({
      hybrid_vector_search: false,
      git_worktree_isolation: true,
      desktop_control: true,
      desktop_input_handoff: true,
      browser_control: true,
      live_browser_attach: false,
      cloud_vlm_ocr: false,
    }),
  })
  .strict();

export type ConfigYaml = z.infer<typeof ConfigYamlSchema>;

export const TrustPresetSchema = z.enum(["strict", "balanced", "dev_fast"]);

export type TrustPreset = z.infer<typeof TrustPresetSchema>;

function validateBlacklistEntries(
  entries: readonly string[],
  field: "paths" | "windows" | "domains",
  ctx: z.RefinementCtx,
): void {
  for (let i = 0; i < entries.length; i++) {
    const raw = entries[i] ?? "";
    const trimmed = raw.trim();
    if (trimmed.length === 0) {
      ctx.addIssue({
        code: "custom",
        path: [field, i],
        message: "Blacklist entry must not be blank",
      });
      continue;
    }
    if (trimmed.includes("\0")) {
      ctx.addIssue({
        code: "custom",
        path: [field, i],
        message: "Blacklist entry must not contain null bytes",
      });
      continue;
    }
    if (trimmed.startsWith("!")) {
      ctx.addIssue({
        code: "custom",
        path: [field, i],
        message:
          "Negation/allow-override patterns ('!...') are forbidden: policy.yaml blacklists are strictly monotonic",
      });
    }
  }
}

export const PolicyBlacklistsSchema = z
  .object({
    paths: z.array(z.string().min(1)).default([]),
    windows: z.array(z.string().min(1)).default([]),
    domains: z.array(z.string().min(1)).default([]),
  })
  .strict()
  .superRefine((val, ctx) => {
    validateBlacklistEntries(val.paths, "paths", ctx);
    validateBlacklistEntries(val.windows, "windows", ctx);
    validateBlacklistEntries(val.domains, "domains", ctx);
  });

export type PolicyBlacklists = z.infer<typeof PolicyBlacklistsSchema>;

export const PolicyYamlSchema = z
  .object({
    version: z.literal(1),
    default_trust_preset: TrustPresetSchema.default("balanced"),
    approval_ttl_ms: z.number().int().positive().max(3_600_000).default(300_000),
    blacklists: PolicyBlacklistsSchema.default({ paths: [], windows: [], domains: [] }),
  })
  .strict();

export type PolicyYaml = z.infer<typeof PolicyYamlSchema>;

export const BUILTIN_AGENT_PRESET_IDS = [
  "antigravity",
  "claude-code",
  "codex-cli",
  "gemini",
  "ollama",
  "opencode",
  "meta-muse",
  "xai-grok",
  "nvidia-nim",
] as const;

export type BuiltinAgentPresetId = (typeof BUILTIN_AGENT_PRESET_IDS)[number];

const BUILTIN_PRESET_ID_SET = new Set<string>(BUILTIN_AGENT_PRESET_IDS);
const RESERVED_AGENT_IDS = new Set(["kernel", "user", "system", "all", "default"]);

function isLoopbackHostname(hostname: string): boolean {
  const norm = hostname
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "")
    .toLowerCase();
  return (
    norm === "127.0.0.1" ||
    norm === "localhost" ||
    norm === "::1" ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(norm)
  );
}

export const AgentIdSchema = z
  .string()
  .regex(
    /^[a-z0-9][a-z0-9/_-]{1,40}$/,
    "Agent ID must match ^[a-z0-9][a-z0-9/_-]{1,40}$ (lowercase alphanumeric, '/', '_', '-')",
  )
  .superRefine((id, ctx) => {
    if (RESERVED_AGENT_IDS.has(id)) {
      ctx.addIssue({
        code: "custom",
        message: `Agent ID '${id}' is reserved`,
      });
    }
    if (id.includes("..") || id.includes("//") || id.endsWith("/")) {
      ctx.addIssue({
        code: "custom",
        message: `Agent ID '${id}' contains invalid path segments`,
      });
    }
  });

export const AgentHealthCheckSchema = z
  .object({
    mode: z.enum(["version_cmd", "http_models", "mcp_ping"]),
    timeout_ms: z.number().int().positive().max(60_000).default(3000),
    min_version: z.string().min(1).optional(),
  })
  .strict();

export type AgentHealthCheckConfig = z.infer<typeof AgentHealthCheckSchema>;

export const AgentBudgetsSchema = z
  .object({
    max_tokens: z.number().int().positive().optional(),
    max_usd: z.number().nonnegative().optional(),
  })
  .strict();

export type AgentBudgets = z.infer<typeof AgentBudgetsSchema>;

const AgentBaseSchema = z.object({
  name: z.string().min(1).max(80).optional(),
  tier: z.enum(["tier1", "tier2", "custom"]),
  role: z.enum(["client", "worker", "bidirectional"]),
  enabled: z.boolean(),
  network_scope: z.enum(["local", "cloud"]),
  local_only_compatible: z.boolean().optional(),
  capabilities: z.array(z.string().min(1)).default([]),
  priority: z.number().int().default(50),
  cost_tier: z.enum(["free_local", "low", "medium", "high"]),
  trust_level: TrustPresetSchema.default("balanced"),
  timeout_ms: z.number().int().positive().max(900_000).optional(),
  idle_timeout_ms: z.number().int().positive().max(900_000).optional(),
  max_revisits: z.union([z.literal(0), z.literal(1)]).optional(),
  budgets: AgentBudgetsSchema.optional(),
  health_check: AgentHealthCheckSchema,
});

const CliAgentSchema = AgentBaseSchema.extend({
  transport: z.literal("cli"),
  command: z.string().min(1),
  args: z.array(z.string()).default([]),
  pty: z.boolean().default(false),
  output_mode: z.enum(["text", "stream_json"]).default("stream_json"),
  prompt_mode: z.enum(["stdin_raw", "stdin_json_line", "arg_prompt_file"]).default("stdin_raw"),
  env_allowlist: z.array(z.string().min(1)).default([]),
  secret_ref: SecretRefSchema.optional(),
  secret_env_var: z
    .string()
    .regex(/^[A-Z_][A-Z0-9_]*$/, "secret_env_var must be an uppercase env var name")
    .optional(),
}).strict();

const McpAgentSchema = AgentBaseSchema.extend({
  transport: z.literal("mcp"),
  mcp_mode: z.enum(["stdio", "streamable_http"]),
  command: z.string().min(1).optional(),
  args: z.array(z.string()).default([]),
  server_url: z.string().url().optional(),
  env_allowlist: z.array(z.string().min(1)).default([]),
  secret_ref: SecretRefSchema.optional(),
  secret_env_var: z
    .string()
    .regex(/^[A-Z_][A-Z0-9_]*$/, "secret_env_var must be an uppercase env var name")
    .optional(),
  allowed_tools: z.array(z.string().min(1)).default([]),
  blocked_tools: z.array(z.string().min(1)).default([]),
  read_only_tools: z.array(z.string().min(1)).default([]),
  require_approval_tools: z.array(z.string().min(1)).default([]),
  expose_as_mcp_tools: z.boolean().default(false),
}).strict();

const OpenAiHttpPricingSchema = z
  .object({
    input_per_1m: z.number().nonnegative().default(0),
    output_per_1m: z.number().nonnegative().default(0),
    cached_input_per_1m: z.number().nonnegative().optional(),
  })
  .strict();

const OpenAiHttpAgentSchema = AgentBaseSchema.extend({
  transport: z.literal("openai_http"),
  base_url: z.string().url(),
  api_style: z.enum(["chat_completions", "responses"]).default("chat_completions"),
  model: z.string().min(1),
  secret_ref: SecretRefSchema.optional(),
  max_context_tokens: z.number().int().positive().default(32_768),
  supports_stream_usage: z.boolean().optional(),
  pricing: OpenAiHttpPricingSchema.default({ input_per_1m: 0, output_per_1m: 0 }),
}).strict();

function extractUrlSchemeAndHost(rawUrl: string): { protocol: string; hostname: string } | null {
  const match = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]+)/.exec(rawUrl.trim());
  if (!match?.[1] || !match[2]) return null;
  const protocol = `${match[1].toLowerCase()}:`;
  const authority = match[2];
  const atIdx = authority.lastIndexOf("@");
  const hostPort = atIdx !== -1 ? authority.slice(atIdx + 1) : authority;
  let hostname = hostPort;
  if (hostPort.startsWith("[")) {
    const closeIdx = hostPort.indexOf("]");
    hostname = closeIdx !== -1 ? hostPort.slice(1, closeIdx) : hostPort;
  } else {
    const colonIdx = hostPort.indexOf(":");
    hostname = colonIdx !== -1 ? hostPort.slice(0, colonIdx) : hostPort;
  }
  return { protocol, hostname: hostname.toLowerCase() };
}

function validateAgentEntryConstraints(
  entry:
    | z.infer<typeof CliAgentSchema>
    | z.infer<typeof McpAgentSchema>
    | z.infer<typeof OpenAiHttpAgentSchema>,
  ctx: z.RefinementCtx,
): void {
  if (
    entry.local_only_compatible !== undefined &&
    entry.local_only_compatible !== (entry.network_scope === "local")
  ) {
    ctx.addIssue({
      code: "custom",
      path: ["local_only_compatible"],
      message: "local_only_compatible must match network_scope === 'local'",
    });
  }

  if (entry.transport === "mcp") {
    if (entry.mcp_mode === "stdio" && !entry.command) {
      ctx.addIssue({
        code: "custom",
        path: ["command"],
        message: "command is required when mcp_mode is 'stdio'",
      });
    }
    if (entry.mcp_mode === "streamable_http") {
      if (!entry.server_url) {
        ctx.addIssue({
          code: "custom",
          path: ["server_url"],
          message: "server_url is required when mcp_mode is 'streamable_http'",
        });
      } else {
        const parsed = extractUrlSchemeAndHost(entry.server_url);
        if (!parsed || (parsed.protocol !== "http:" && parsed.protocol !== "https:")) {
          ctx.addIssue({
            code: "custom",
            path: ["server_url"],
            message: "server_url must use http: or https:",
          });
        } else if (entry.network_scope === "local" && !isLoopbackHostname(parsed.hostname)) {
          ctx.addIssue({
            code: "custom",
            path: ["server_url"],
            message: "local mcp server_url must target a loopback host (127.0.0.1, localhost, ::1)",
          });
        }
      }
    }
  }

  if (entry.transport === "openai_http") {
    const parsed = extractUrlSchemeAndHost(entry.base_url);
    if (!parsed || (parsed.protocol !== "http:" && parsed.protocol !== "https:")) {
      ctx.addIssue({
        code: "custom",
        path: ["base_url"],
        message: "base_url must use http: or https:",
      });
    } else if (entry.network_scope === "local" && !isLoopbackHostname(parsed.hostname)) {
      ctx.addIssue({
        code: "custom",
        path: ["base_url"],
        message:
          "local openai_http base_url must target a loopback host (127.0.0.1, localhost, ::1)",
      });
    }
  }
}

export const AgentConfigEntrySchema = z
  .discriminatedUnion("transport", [CliAgentSchema, McpAgentSchema, OpenAiHttpAgentSchema])
  .superRefine(validateAgentEntryConstraints);

export type CliAgentConfig = z.infer<typeof CliAgentSchema>;
export type McpAgentConfig = z.infer<typeof McpAgentSchema>;
export type OpenAiHttpAgentConfig = z.infer<typeof OpenAiHttpAgentSchema>;
export type AgentConfigEntry = z.infer<typeof AgentConfigEntrySchema>;

/**
 * Partial override allowed exclusively for the 9 built-in preset IDs in `agents.yaml`.
 */
export const AgentPresetOverrideSchema = z
  .object({
    name: z.string().min(1).max(80).optional(),
    tier: z.enum(["tier1", "tier2", "custom"]).optional(),
    role: z.enum(["client", "worker", "bidirectional"]).optional(),
    enabled: z.boolean().optional(),
    network_scope: z.enum(["local", "cloud"]).optional(),
    local_only_compatible: z.boolean().optional(),
    transport: z.enum(["cli", "mcp", "openai_http"]).optional(),
    capabilities: z.array(z.string().min(1)).optional(),
    priority: z.number().int().optional(),
    cost_tier: z.enum(["free_local", "low", "medium", "high"]).optional(),
    trust_level: TrustPresetSchema.optional(),
    timeout_ms: z.number().int().positive().max(900_000).optional(),
    idle_timeout_ms: z.number().int().positive().max(900_000).optional(),
    max_revisits: z.union([z.literal(0), z.literal(1)]).optional(),
    budgets: AgentBudgetsSchema.optional(),
    health_check: AgentHealthCheckSchema.partial().optional(),
    command: z.string().min(1).optional(),
    args: z.array(z.string()).optional(),
    pty: z.boolean().optional(),
    output_mode: z.enum(["text", "stream_json"]).optional(),
    prompt_mode: z.enum(["stdin_raw", "stdin_json_line", "arg_prompt_file"]).optional(),
    env_allowlist: z.array(z.string().min(1)).optional(),
    secret_ref: SecretRefSchema.optional(),
    secret_env_var: z
      .string()
      .regex(/^[A-Z_][A-Z0-9_]*$/, "secret_env_var must be an uppercase env var name")
      .optional(),
    mcp_mode: z.enum(["stdio", "streamable_http"]).optional(),
    server_url: z.string().url().optional(),
    allowed_tools: z.array(z.string().min(1)).optional(),
    blocked_tools: z.array(z.string().min(1)).optional(),
    read_only_tools: z.array(z.string().min(1)).optional(),
    require_approval_tools: z.array(z.string().min(1)).optional(),
    expose_as_mcp_tools: z.boolean().optional(),
    base_url: z.string().url().optional(),
    api_style: z.enum(["chat_completions", "responses"]).optional(),
    model: z.string().min(1).optional(),
    max_context_tokens: z.number().int().positive().optional(),
    supports_stream_usage: z.boolean().optional(),
    pricing: OpenAiHttpPricingSchema.partial().optional(),
  })
  .strict();

export type AgentPresetOverride = z.infer<typeof AgentPresetOverrideSchema>;

export const AgentsDefaultsSchema = z
  .object({
    max_trace_tokens: z.number().int().positive().default(200_000),
    max_trace_usd: z.number().nonnegative().default(1.0),
    max_depth: z.number().int().min(1).max(5).default(3),
    max_concurrent_children: z.number().int().positive().default(3),
    max_trace_spans: z.number().int().positive().default(15),
    timeout_ms: z.number().int().positive().max(900_000).default(300_000),
    idle_timeout_ms: z.number().int().positive().default(90_000),
    max_revisits: z.union([z.literal(0), z.literal(1)]).default(0),
    fallback_policy: z
      .object({
        on_offline: z.boolean().default(true),
        on_degraded: z.boolean().default(false),
        on_local_only_block: z.boolean().default(true),
        respect_cost_ceiling: z.boolean().default(true),
        max_fallback_hops: z.number().int().nonnegative().default(2),
      })
      .strict()
      .default({
        on_offline: true,
        on_degraded: false,
        on_local_only_block: true,
        respect_cost_ceiling: true,
        max_fallback_hops: 2,
      }),
  })
  .strict();

export type AgentsDefaults = z.infer<typeof AgentsDefaultsSchema>;

const DEFAULT_AGENTS_DEFAULTS: AgentsDefaults = AgentsDefaultsSchema.parse({});

export const AgentsYamlSchema = z
  .object({
    version: z.literal(1),
    defaults: AgentsDefaultsSchema.default(DEFAULT_AGENTS_DEFAULTS),
    agents: z
      .record(AgentIdSchema, z.union([AgentConfigEntrySchema, AgentPresetOverrideSchema]))
      .default({}),
  })
  .strict()
  .superRefine((val, ctx) => {
    for (const [agentId, entry] of Object.entries(val.agents)) {
      if (BUILTIN_PRESET_ID_SET.has(agentId)) {
        continue;
      }
      const fullCheck = AgentConfigEntrySchema.safeParse(entry);
      if (!fullCheck.success) {
        for (const issue of fullCheck.error.issues) {
          ctx.addIssue({
            code: "custom",
            path: ["agents", agentId, ...issue.path],
            message: issue.message,
          });
        }
      }
    }
  });

export type AgentsYaml = z.infer<typeof AgentsYamlSchema>;

export const DEFAULT_CONFIG_YAML: ConfigYaml = ConfigYamlSchema.parse({ version: 1 });
export const DEFAULT_POLICY_YAML: PolicyYaml = PolicyYamlSchema.parse({ version: 1 });
export const DEFAULT_AGENTS_YAML: AgentsYaml = AgentsYamlSchema.parse({ version: 1 });
