import { PolicyGuardError } from "@blackveil/core";
import type { CallContext } from "@blackveil/shared";
import { createBrowserTools } from "./browser-tools.js";
import { createDelegationTools } from "./delegation-tools.js";
import { createDesktopTools } from "./desktop-tools.js";
import { createFsTools } from "./fs-tools.js";
import { createMemoryTools } from "./memory-tools.js";
import { createShellTools } from "./shell-tools.js";
import { createSnapshotTools } from "./snapshot-tools.js";
import type {
  McpProfile,
  McpToolCallEnvelope,
  McpToolDefinition,
  McpToolRuntime,
} from "./types.js";

export class ToolNotInProfileError extends Error {
  readonly code = -32601;
  readonly toolName: string;
  readonly profile: McpProfile;

  constructor(toolName: string, profile: McpProfile) {
    super(`Tool '${toolName}' is not available in MCP profile '${profile}' (TOOL_NOT_IN_PROFILE)`);
    this.name = "ToolNotInProfileError";
    this.toolName = toolName;
    this.profile = profile;
  }
}

export class ToolNotFoundError extends Error {
  readonly code = -32601;
  readonly toolName: string;

  constructor(toolName: string) {
    super(`Unknown MCP tool: '${toolName}'`);
    this.name = "ToolNotFoundError";
    this.toolName = toolName;
  }
}

export class McpToolRegistry {
  private readonly toolsByName = new Map<string, McpToolDefinition>();
  private readonly aliasesToCanonical = new Map<string, string>();
  private readonly orderedTools: McpToolDefinition[];

  constructor() {
    this.orderedTools = [
      ...createMemoryTools(),
      ...createDelegationTools(),
      ...createFsTools(),
      ...createShellTools(),
      ...createSnapshotTools(),
      ...createBrowserTools(),
      ...createDesktopTools(),
    ];

    for (const tool of this.orderedTools) {
      this.toolsByName.set(tool.name, tool);
      if (tool.aliases) {
        for (const alias of tool.aliases) {
          this.aliasesToCanonical.set(alias, tool.name);
        }
      }
    }
  }

  listToolsForProfile(profile: McpProfile): Array<{
    name: string;
    description: string;
    inputSchema: Record<string, unknown>;
    annotations: McpToolDefinition["annotations"];
  }> {
    return this.orderedTools
      .filter((t) => t.profiles.includes(profile))
      .map((t) => ({
        name: t.name,
        description: t.description,
        inputSchema: t.inputJsonSchema,
        annotations: t.annotations,
      }));
  }

  resolveToolForProfile(name: string, profile: McpProfile): McpToolDefinition {
    const canonicalName = this.aliasesToCanonical.get(name) ?? name;
    const tool = this.toolsByName.get(canonicalName);
    if (!tool) {
      throw new ToolNotFoundError(name);
    }
    if (!tool.profiles.includes(profile)) {
      throw new ToolNotInProfileError(name, profile);
    }
    return tool;
  }

  async invokeTool(params: {
    name: string;
    args: unknown;
    profile: McpProfile;
    callContext: CallContext;
    runtime: McpToolRuntime;
    signal?: AbortSignal;
  }): Promise<McpToolCallEnvelope> {
    const tool = this.resolveToolForProfile(params.name, params.profile);
    const rawArgs =
      params.args !== undefined && params.args !== null && typeof params.args === "object"
        ? params.args
        : {};

    try {
      const pipelineResult = await params.runtime.policyPipeline.execute(
        tool.policyDescriptor,
        rawArgs,
        params.callContext,
        (execCtx) => tool.execute(execCtx, params.runtime),
        ...(params.signal !== undefined ? [{ signal: params.signal }] : []),
      );

      const structured: Record<string, unknown> = {
        ok: true,
        risk_tier: pipelineResult.riskTier,
        ...(pipelineResult.snapshotId !== null ? { snapshot_id: pipelineResult.snapshotId } : {}),
        ...(pipelineResult.untrustedSource !== null
          ? { untrusted_source: pipelineResult.untrustedSource }
          : {}),
        duration_ms: pipelineResult.durationMs,
        data: pipelineResult.output,
      };

      const redactedStructured = params.runtime.redactor.redactValue(structured).value;
      const textPayload =
        pipelineResult.wrappedUntrustedText !== null
          ? `${pipelineResult.wrappedUntrustedText}\n\n${JSON.stringify(stripUntrustedBodyFieldsForTextSummary(redactedStructured))}`
          : JSON.stringify(redactedStructured);

      const safeText = params.runtime.redactor.redactText(textPayload).text;

      return {
        content: [{ type: "text", text: safeText }],
        structuredContent: redactedStructured,
      };
    } catch (err) {
      const errUntrusted = resolveErrorUntrustedSource(err, params.callContext, params.runtime);
      const errorPayload = {
        ...this.formatToolError(err, params.runtime),
        ...(errUntrusted !== null ? { untrusted_source: errUntrusted } : {}),
      };
      const redactedError = params.runtime.redactor.redactValue(errorPayload).value;
      const text = params.runtime.redactor.redactText(JSON.stringify(redactedError)).text;

      return {
        content: [{ type: "text", text }],
        structuredContent: redactedError,
        isError: true,
      };
    }
  }

  private formatToolError(err: unknown, runtime: McpToolRuntime): Record<string, unknown> {
    if (err instanceof PolicyGuardError) {
      const safeMessage = runtime.redactor.redactText(err.message).text;
      const safeDetails =
        err.details !== undefined ? runtime.redactor.redactValue(err.details).value : undefined;
      return {
        ok: false,
        error: {
          code: err.code,
          message: safeMessage,
          retryable: err.retryable,
          ...(safeDetails !== undefined ? { details: safeDetails } : {}),
        },
      };
    }

    const rawMsg = err instanceof Error ? err.message : String(err);
    const safeMsg = runtime.redactor.redactText(rawMsg).text;
    return {
      ok: false,
      error: {
        code: "INTERNAL_ERROR",
        message: safeMsg,
        retryable: false,
      },
    };
  }
}

const UNTRUSTED_RAW_TEXT_KEYS = new Set([
  "output_text",
  "content",
  "diff_text",
  "status_porcelain",
  "text",
  "snapshot",
  "ocr_text",
  "tree_text",
  "nodes",
  "lines",
  "title",
  "windows",
  "untrusted_tree",
  "untrusted_ocr",
  "untrusted_title",
  "untrusted_windows",
]);

function stripUntrustedBodyFieldsForTextSummary(
  structured: Record<string, unknown>,
): Record<string, unknown> {
  const sanitizeNode = (val: unknown): unknown => {
    if (Array.isArray(val)) return val.map(sanitizeNode);
    if (val === null || typeof val !== "object") return val;
    const obj = val as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (UNTRUSTED_RAW_TEXT_KEYS.has(k)) {
        out[k] = "[CONTAINED_IN_UNTRUSTED_BLOCK]";
      } else {
        out[k] = sanitizeNode(v);
      }
    }
    return out;
  };

  return sanitizeNode(structured) as Record<string, unknown>;
}

function resolveErrorUntrustedSource(
  err: unknown,
  callContext: CallContext,
  runtime: McpToolRuntime,
): string | null {
  if (
    err instanceof PolicyGuardError &&
    err.details !== undefined &&
    typeof err.details.untrusted_source === "string" &&
    err.details.untrusted_source.trim().length > 0
  ) {
    return err.details.untrusted_source;
  }
  const dbTraceSource = runtime.traceRepo.getTrace(callContext.trace_id)?.untrustedSource ?? null;
  if (dbTraceSource !== null) {
    return dbTraceSource;
  }
  return callContext.untrusted_source ?? null;
}
