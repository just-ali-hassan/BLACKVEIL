import { z } from "zod";

const SECRET_REF_REGEX = /^(?:cred:\/\/blackveil\/[a-zA-Z0-9._-]+|\$\{[A-Z0-9_]+\})$/;
const KNOWN_PLAINTEXT_KEY_PREFIXES = ["sk-", "AIza", "nvapi-", "xai-", "ghp_", "gho_", "AKIA"];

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
      })
      .strict()
      .default({
        provider: "ollama",
        model: "nomic-embed-text",
        base_url: "http://127.0.0.1:11434",
      }),
    features: FeatureFlagsSchema.default({
      hybrid_vector_search: false,
      git_worktree_isolation: true,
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

const AgentHealthCheckSchema = z
  .object({
    mode: z.enum(["version_cmd", "http_models", "mcp_ping"]),
    timeout_ms: z.number().int().positive().default(3000),
    min_version: z.string().min(1).optional(),
  })
  .strict();

const AgentBaseSchema = z.object({
  tier: z.enum(["tier1", "tier2", "custom"]),
  role: z.enum(["client", "worker", "bidirectional"]),
  enabled: z.boolean(),
  network_scope: z.enum(["local", "cloud"]),
  capabilities: z.array(z.string().min(1)).default([]),
  priority: z.number().int().default(50),
  cost_tier: z.enum(["free_local", "low", "medium", "high"]),
  trust_level: TrustPresetSchema.default("balanced"),
  timeout_ms: z.number().int().positive().max(900_000).optional(),
  max_revisits: z.union([z.literal(0), z.literal(1)]).optional(),
  health_check: AgentHealthCheckSchema,
});

const CliAgentSchema = AgentBaseSchema.extend({
  transport: z.literal("cli"),
  command: z.string().min(1),
  args: z.array(z.string()).default([]),
  pty: z.boolean().default(false),
  output_mode: z.enum(["text", "stream_json"]).default("stream_json"),
  env_allowlist: z.array(z.string()).default([]),
  secret_ref: SecretRefSchema.optional(),
}).strict();

const McpAgentSchema = AgentBaseSchema.extend({
  transport: z.literal("mcp"),
  mcp_mode: z.enum(["stdio", "streamable_http"]),
  command: z.string().min(1).optional(),
  args: z.array(z.string()).default([]),
  server_url: z.string().url().optional(),
  env_allowlist: z.array(z.string()).default([]),
  secret_ref: SecretRefSchema.optional(),
}).strict();

const OpenAiHttpAgentSchema = AgentBaseSchema.extend({
  transport: z.literal("openai_http"),
  base_url: z.string().url(),
  api_style: z.enum(["chat_completions", "responses"]).default("chat_completions"),
  model: z.string().min(1),
  secret_ref: SecretRefSchema.optional(),
  max_context_tokens: z.number().int().positive().default(32_768),
  pricing: z
    .object({
      input_per_1m: z.number().nonnegative().default(0),
      output_per_1m: z.number().nonnegative().default(0),
      cached_input_per_1m: z.number().nonnegative().optional(),
    })
    .strict()
    .default({ input_per_1m: 0, output_per_1m: 0 }),
}).strict();

export const AgentConfigEntrySchema = z.discriminatedUnion("transport", [
  CliAgentSchema,
  McpAgentSchema,
  OpenAiHttpAgentSchema,
]);

export const AgentsYamlSchema = z
  .object({
    version: z.literal(1),
    defaults: z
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
      .strict()
      .default({
        max_trace_tokens: 200_000,
        max_trace_usd: 1.0,
        max_depth: 3,
        max_concurrent_children: 3,
        max_trace_spans: 15,
        timeout_ms: 300_000,
        idle_timeout_ms: 90_000,
        max_revisits: 0,
        fallback_policy: {
          on_offline: true,
          on_degraded: false,
          on_local_only_block: true,
          respect_cost_ceiling: true,
          max_fallback_hops: 2,
        },
      }),
    agents: z.record(z.string().min(1), AgentConfigEntrySchema).default({}),
  })
  .strict();

export type AgentsYaml = z.infer<typeof AgentsYamlSchema>;

export const DEFAULT_CONFIG_YAML: ConfigYaml = ConfigYamlSchema.parse({ version: 1 });
export const DEFAULT_POLICY_YAML: PolicyYaml = PolicyYamlSchema.parse({ version: 1 });
export const DEFAULT_AGENTS_YAML: AgentsYaml = AgentsYamlSchema.parse({ version: 1 });
