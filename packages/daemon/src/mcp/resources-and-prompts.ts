import type {
  ContextSyncer,
  EffectivePolicy,
  FileLockManager,
  MemoryRepository,
  SecretRedactionFilter,
  WorkspaceRepository,
} from "@blackveil/core";
import { mergeAgentsWithPresets } from "@blackveil/shared";
import type { AgentsYaml } from "../config/schemas.js";
import type { McpSession } from "./session-manager.js";

export interface McpResourceDescriptor {
  readonly uri: string;
  readonly name: string;
  readonly description: string;
  readonly mimeType: string;
}

export interface McpResourceTemplateDescriptor {
  readonly uriTemplate: string;
  readonly name: string;
  readonly description: string;
  readonly mimeType: string;
}

export interface McpPromptDescriptor {
  readonly name: string;
  readonly description: string;
  readonly arguments: Array<{ name: string; description: string; required: boolean }>;
}

export interface McpReadOnlyServices {
  readonly workspaceRepo: WorkspaceRepository;
  readonly memoryRepo: MemoryRepository;
  readonly fileLockManager: FileLockManager;
  readonly syncer: ContextSyncer;
  readonly redactor: SecretRedactionFilter;
  readonly getEffectivePolicy: () => EffectivePolicy;
  readonly getLocalOnly: () => boolean;
  readonly getAgents: () => AgentsYaml;
}

export const MCP_RESOURCES: readonly McpResourceDescriptor[] = [
  {
    uri: "blackveil://workspace/state",
    name: "Workspace State (BLACKVEIL.md)",
    description: "Live rendered BLACKVEIL.md workspace context or global pinned memories.",
    mimeType: "text/markdown",
  },
  {
    uri: "blackveil://workspace/locks",
    name: "Active File Locks",
    description: "Currently held unexpired FileLockManager leases.",
    mimeType: "application/json",
  },
  {
    uri: "blackveil://agents/registry",
    name: "Connected Agents Registry",
    description: "Configured agents from agents.yaml without plaintext secrets.",
    mimeType: "application/json",
  },
  {
    uri: "blackveil://policy/summary",
    name: "Policy & Safety Summary",
    description: "Active trust preset, local_only flag, and immutable blacklist counts.",
    mimeType: "application/json",
  },
];

export const MCP_RESOURCE_TEMPLATES: readonly McpResourceTemplateDescriptor[] = [
  {
    uriTemplate: "blackveil://memory/{memory_id}",
    name: "Durable Memory Record",
    description: "Resolve a specific memory record by ID (mem_<ulid>).",
    mimeType: "application/json",
  },
];

export const MCP_PROMPTS: readonly McpPromptDescriptor[] = [
  {
    name: "blackveil_handoff_summary",
    description:
      "Distill decisions, edited files, verification state, and next steps into memory_store before switching tools.",
    arguments: [
      {
        name: "focus",
        description: "Optional topic or subsystem focus for the handoff summary",
        required: false,
      },
    ],
  },
  {
    name: "blackveil_delegate_review",
    description: "Conduct a bounded read-only second-opinion code and security review.",
    arguments: [
      {
        name: "target_scope",
        description: "Workspace directory or file path to review",
        required: true,
      },
      {
        name: "agent_or_capability",
        description: "Optional target reviewer agent ID or capability",
        required: false,
      },
    ],
  },
  {
    name: "blackveil_workspace_briefing",
    description:
      "Orient a newly opened session by reading workspace state, active locks, and recent memories.",
    arguments: [],
  },
];

export async function readMcpResource(
  uri: string,
  session: McpSession | null,
  services: McpReadOnlyServices,
): Promise<{ contents: Array<{ uri: string; mimeType: string; text: string }> } | null> {
  if (uri === "blackveil://workspace/state") {
    const wsId = session?.workspaceId ?? null;
    if (wsId !== null && services.workspaceRepo.getById(wsId)) {
      const preview = await services.syncer.preview(wsId);
      const safeMd = services.redactor.redactText(preview.blackveilMd).text;
      return {
        contents: [{ uri, mimeType: "text/markdown", text: safeMd }],
      };
    }

    const globalPinned = services.memoryRepo.list({
      scope: "global",
      pinned: true,
      limit: 20,
    });
    const lines = [
      "# BLACKVEIL Global State (workspace_bound: false)",
      "",
      ...globalPinned.items.map((m) => `- **[${m.type}] ${m.title}** (\`${m.id}\`): ${m.content}`),
    ];
    const safeText = services.redactor.redactText(lines.join("\n")).text;
    return {
      contents: [{ uri, mimeType: "text/markdown", text: safeText }],
    };
  }

  if (uri === "blackveil://workspace/locks") {
    const locks = services.fileLockManager
      .listActiveLocks({
        ...(session?.workspaceId ? { workspaceId: session.workspaceId } : {}),
      })
      .map((l) => ({
        canonical_path: l.canonicalPath,
        mode: l.mode,
        agent_id: l.agentId,
        span_id: l.spanId,
        workspace_id: l.workspaceId,
        expires_at: new Date(l.expiresAt).toISOString(),
      }));
    const safeJson = services.redactor.redactText(JSON.stringify({ locks }, null, 2)).text;
    return {
      contents: [{ uri, mimeType: "application/json", text: safeJson }],
    };
  }

  if (uri === "blackveil://agents/registry") {
    const merged = mergeAgentsWithPresets(services.getAgents());
    const localOnly = services.getLocalOnly();
    const list = Object.values(merged.agents).map((entry) => ({
      agent_id: entry.id,
      name: entry.name,
      tier: entry.config.tier,
      role: entry.config.role,
      adapter: entry.adapter,
      enabled: entry.config.enabled,
      network_scope: entry.config.network_scope,
      local_only_compatible: entry.local_only_compatible,
      status: localOnly && !entry.local_only_compatible ? "LOCAL-ONLY" : "CONFIGURED",
      cost_tier: entry.config.cost_tier,
      capabilities: entry.config.capabilities,
      transport: entry.config.transport,
    }));
    const safeJson = services.redactor.redactText(JSON.stringify({ agents: list }, null, 2)).text;
    return {
      contents: [{ uri, mimeType: "application/json", text: safeJson }],
    };
  }

  if (uri === "blackveil://policy/summary") {
    const policy = services.getEffectivePolicy();
    const ws = session?.workspaceId ? services.workspaceRepo.getById(session.workspaceId) : null;
    const summary = {
      trust_preset: ws?.trustPreset ?? policy.defaultTrustPreset,
      local_only: services.getLocalOnly(),
      approval_ttl_ms: policy.approvalTtlMs,
      immutable_blacklists: policy.kernelImmutableSummary,
      custom_blacklist_counts: {
        paths: policy.customPaths.length,
        windows: policy.customWindows.length,
        domains: policy.customDomains.length,
      },
    };
    const safeJson = services.redactor.redactText(JSON.stringify(summary, null, 2)).text;
    return {
      contents: [{ uri, mimeType: "application/json", text: safeJson }],
    };
  }

  const memPrefix = "blackveil://memory/";
  if (uri.startsWith(memPrefix)) {
    const memoryId = uri.slice(memPrefix.length).trim();
    const rec = services.memoryRepo.getById(memoryId);
    if (!rec) return null;
    const safeJson = services.redactor.redactText(
      JSON.stringify(
        {
          id: rec.id,
          scope: rec.scope,
          workspace_id: rec.workspaceId,
          type: rec.type,
          title: rec.title,
          content: rec.content,
          tags: rec.tags,
          source_agent: rec.sourceAgent,
          pinned: rec.pinned,
          created_at: new Date(rec.createdAt).toISOString(),
          updated_at: new Date(rec.updatedAt).toISOString(),
        },
        null,
        2,
      ),
    ).text;
    return {
      contents: [{ uri, mimeType: "application/json", text: safeJson }],
    };
  }

  return null;
}

export function getMcpPrompt(
  name: string,
  args: Record<string, unknown> = {},
): {
  description: string;
  messages: Array<{ role: "user"; content: { type: "text"; text: string } }>;
} | null {
  if (name === "blackveil_handoff_summary") {
    const focus = typeof args.focus === "string" && args.focus.trim() ? args.focus.trim() : "all";
    return {
      description: "Generate a concise handoff summary and save it via memory_store.",
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: `Summarize decisions, modified files, verification results, and open next steps (focus: ${focus}), then store the summary with memory_store.`,
          },
        },
      ],
    };
  }

  if (name === "blackveil_delegate_review") {
    const scope =
      typeof args.target_scope === "string" && args.target_scope.trim()
        ? args.target_scope.trim()
        : ".";
    const reviewer =
      typeof args.agent_or_capability === "string" && args.agent_or_capability.trim()
        ? args.agent_or_capability.trim()
        : "security-and-code-review";
    return {
      description: "Run a read-only second-opinion review.",
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: `Perform a read-only code and security review of '${scope}' (reviewer profile: ${reviewer}) using read_file/list_directory without mutating files.`,
          },
        },
      ],
    };
  }

  if (name === "blackveil_workspace_briefing") {
    return {
      description: "Orient the current session using workspace state and active locks.",
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: "Read blackveil://workspace/state, blackveil://workspace/locks, and search recent memories via memory_search before editing any workspace files.",
          },
        },
      ],
    };
  }

  return null;
}
