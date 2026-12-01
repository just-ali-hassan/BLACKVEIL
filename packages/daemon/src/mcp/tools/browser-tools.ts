import {
  DEFAULT_EXTRACTED_CONTENT_MAX_BYTES,
  DEFAULT_SCREENSHOT_MAX_BYTES,
  HARD_MAX_EXTRACTED_CONTENT_BYTES,
  HARD_MAX_SCREENSHOT_BYTES,
  HARD_MAX_SCREENSHOT_DIMENSION,
  MAX_BROWSER_EVALUATE_EXPRESSION_CHARS,
  MAX_BROWSER_EVALUATE_TIMEOUT_MS,
} from "@blackveil/adapters";
import {
  canonicalizeTargetUrl,
  checkDomainBlacklist,
  PolicyGuardError,
  tagUntrustedIngress,
} from "@blackveil/core";
import { z } from "@blackveil/shared";
import { buildMcpInputJsonSchema, type McpToolDefinition, type McpToolRuntime } from "./types.js";

const BrowserNavigateInputSchema = z
  .object({
    url: z.string().min(1).max(4096).describe("Target URL (http:, https:, or about:blank)"),
    page_id: z.string().min(1).max(64).optional().describe("Existing page ID (optional)"),
    wait_until: z
      .enum(["load", "domcontentloaded"])
      .default("load")
      .describe("Navigation readiness condition"),
    timeout_ms: z
      .number()
      .int()
      .min(500)
      .max(60_000)
      .default(15_000)
      .describe("Navigation timeout in ms"),
    mode: z
      .enum(["isolated", "live"])
      .default("isolated")
      .describe(
        "isolated (headless Job-Object profile) or live (headed; requires live_browser_attach + Tier 3)",
      ),
    authenticated_session: z
      .boolean()
      .default(false)
      .describe("Set true when interacting with an external authenticated session (always Tier 3)"),
  })
  .strict();

type BrowserNavigateInput = z.infer<typeof BrowserNavigateInputSchema>;

const BrowserClickInputSchema = z
  .object({
    selector: z.string().min(1).max(2048).describe("CSS selector to click"),
    page_id: z.string().min(1).max(64).optional().describe("Target page ID"),
    timeout_ms: z.number().int().min(100).max(30_000).default(15_000),
    authenticated_session: z.boolean().default(false),
  })
  .strict();

type BrowserClickInput = z.infer<typeof BrowserClickInputSchema>;

const BrowserTypeInputSchema = z
  .object({
    selector: z.string().min(1).max(2048).describe("CSS selector for input/textarea"),
    text: z.string().max(16_384).describe("Text to type into element"),
    page_id: z.string().min(1).max(64).optional().describe("Target page ID"),
    clear: z.boolean().default(false).describe("Clear existing value before typing"),
    sensitive: z.boolean().default(false).describe("Treat input as sensitive secret"),
    timeout_ms: z.number().int().min(100).max(30_000).default(15_000),
    authenticated_session: z.boolean().default(false),
  })
  .strict();

type BrowserTypeInput = z.infer<typeof BrowserTypeInputSchema>;

const BrowserPressKeyInputSchema = z
  .object({
    key: z.string().min(1).max(32).describe("Key name (e.g. Enter, Tab, Escape, a)"),
    page_id: z.string().min(1).max(64).optional().describe("Target page ID"),
    modifiers: z
      .array(z.enum(["Alt", "Control", "Meta", "Shift"]))
      .max(4)
      .optional()
      .describe("Optional modifier keys"),
    authenticated_session: z.boolean().default(false),
  })
  .strict();

type BrowserPressKeyInput = z.infer<typeof BrowserPressKeyInputSchema>;

const BrowserExtractInputSchema = z
  .object({
    page_id: z.string().min(1).max(64).optional().describe("Target page ID"),
    include_html: z.boolean().default(false).describe("Include redacted outerHTML"),
    include_links: z.boolean().default(true).describe("Include extracted links"),
    max_bytes: z
      .number()
      .int()
      .min(256)
      .max(HARD_MAX_EXTRACTED_CONTENT_BYTES)
      .default(DEFAULT_EXTRACTED_CONTENT_MAX_BYTES)
      .describe("Max extracted UTF-8 bytes (default 32 KB)"),
  })
  .strict();

type BrowserExtractInput = z.infer<typeof BrowserExtractInputSchema>;

const BrowserScreenshotInputSchema = z
  .object({
    page_id: z.string().min(1).max(64).optional().describe("Target page ID"),
    format: z.enum(["png", "jpeg"]).default("png"),
    quality: z.number().int().min(1).max(100).default(80),
    full_page: z.boolean().default(false),
    max_width: z.number().int().min(1).max(HARD_MAX_SCREENSHOT_DIMENSION).default(1280),
    max_height: z.number().int().min(1).max(HARD_MAX_SCREENSHOT_DIMENSION).default(720),
    max_bytes: z
      .number()
      .int()
      .min(1024)
      .max(HARD_MAX_SCREENSHOT_BYTES)
      .default(DEFAULT_SCREENSHOT_MAX_BYTES),
  })
  .strict();

type BrowserScreenshotInput = z.infer<typeof BrowserScreenshotInputSchema>;

const BrowserEvaluateInputSchema = z
  .object({
    expression: z
      .string()
      .min(1)
      .max(MAX_BROWSER_EVALUATE_EXPRESSION_CHARS)
      .describe("Restricted JavaScript expression to evaluate in active page"),
    page_id: z.string().min(1).max(64).optional().describe("Target page ID"),
    timeout_ms: z.number().int().min(100).max(MAX_BROWSER_EVALUATE_TIMEOUT_MS).default(5_000),
    max_output_bytes: z
      .number()
      .int()
      .min(256)
      .max(HARD_MAX_EXTRACTED_CONTENT_BYTES)
      .default(DEFAULT_EXTRACTED_CONTENT_MAX_BYTES),
    authenticated_session: z.boolean().default(false),
  })
  .strict();

type BrowserEvaluateInput = z.infer<typeof BrowserEvaluateInputSchema>;

const BrowserCloseInputSchema = z
  .object({
    page_id: z.string().min(1).max(64).optional().describe("Page ID to close"),
    close_session: z
      .boolean()
      .default(false)
      .describe("Close entire trace browser session and purge profile transient state"),
  })
  .strict();

type BrowserCloseInput = z.infer<typeof BrowserCloseInputSchema>;

function requireBrowserManager(runtime: McpToolRuntime) {
  if (!runtime.browserManager) {
    throw new PolicyGuardError("DRIVER_UNAVAILABLE", "DaemonBrowserManager is not initialized", {
      stage: 8,
      retryable: true,
    });
  }
  return runtime.browserManager;
}

function assertStage8NotAbortedOrHalted(signal: AbortSignal, runtime: McpToolRuntime): void {
  if (runtime.getDaemonMode() === "panic_halt") {
    throw new PolicyGuardError(
      "PANIC_HALT_ACTIVE",
      "Browser execution blocked: daemon is in panic_halt",
      { stage: 8 },
    );
  }
  if (signal.aborted) {
    throw new PolicyGuardError("IDLE_TIMEOUT", "Browser execution aborted prior to dispatch", {
      stage: 8,
    });
  }
}

async function acquireStage8Backend(params: {
  traceId: string;
  spanId: string;
  pageId?: string | undefined;
  signal: AbortSignal;
  runtime: McpToolRuntime;
  explicitLive?: boolean;
}) {
  assertStage8NotAbortedOrHalted(params.signal, params.runtime);
  const manager = requireBrowserManager(params.runtime);
  const isLive = params.explicitLive ?? manager.isLiveTrace(params.traceId);
  const backend = await manager.getOrCreateBackend({
    traceId: params.traceId,
    spanId: params.spanId,
    isLive,
    signal: params.signal,
  });
  if (params.signal.aborted || params.runtime.getDaemonMode() === "panic_halt") {
    await manager.closeTrace(params.traceId, "panic_halt_mid_launch").catch(() => 0);
    assertStage8NotAbortedOrHalted(params.signal, params.runtime);
  }
  return { manager, backend, isLive };
}

function extractActiveBrowserUrlTargets(
  pageId: string | undefined,
  extCtx?: {
    readonly context: { readonly trace_id: string };
    readonly resolveActiveBrowserUrl?: (traceId: string, pageId?: string) => string | null;
  },
): { urls?: string[] } {
  const activeUrl = extCtx?.resolveActiveBrowserUrl?.(extCtx.context.trace_id, pageId);
  return activeUrl ? { urls: [activeUrl] } : {};
}

function assertActiveBrowserPagePermitted(
  runtime: McpToolRuntime,
  traceId: string,
  pageId?: string,
): void {
  const manager = requireBrowserManager(runtime);
  const activeUrl = manager.getActivePageUrl(traceId, pageId);
  if (!activeUrl || activeUrl === "about:blank") return;

  const canonical = canonicalizeTargetUrl(activeUrl);
  const effectivePolicy = runtime.getEffectivePolicy?.();
  if (effectivePolicy) {
    const hit = checkDomainBlacklist(canonical, effectivePolicy);
    if (hit.blocked) {
      throw new PolicyGuardError("BLACKLIST_DENIED", hit.reason ?? "Domain blacklisted", {
        stage: 8,
        details: { origin: canonical.origin, rule: hit.rule },
      });
    }
  }
  if (runtime.getLocalOnly() && !canonical.isLoopback) {
    throw new PolicyGuardError(
      "LOCAL_ONLY_BLOCKED",
      `Non-loopback active browser page '${canonical.origin}' is blocked in Local-Only Mode`,
      { stage: 8, details: { origin: canonical.origin } },
    );
  }
}

export function createBrowserTools(): McpToolDefinition[] {
  const browserNavigate: McpToolDefinition<BrowserNavigateInput, Record<string, unknown>> = {
    name: "browser_navigate",
    aliases: ["blackveil_browser_navigate"],
    description:
      "Navigate a lazy-launched, Job-Object-contained isolated browser (or opt-in Tier-3 live/headed session) to a URL after PolicyPipeline & BrowserGuard perimeter checks.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    profiles: ["operator", "full"],
    inputZodSchema: BrowserNavigateInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, BrowserNavigateInputSchema),
    policyDescriptor: {
      toolName: "browser_navigate",
      category: "browser",
      operation: "exec",
      isMutation: false,
      reversibility: "reversible_snapshot",
      requiresDriver: true,
      requiredFeatureFlag: "browser_control",
      inputSchema: BrowserNavigateInputSchema,
      assertRuntimePermits: (input, state, stage) => {
        if (state.features?.browser_control === false) {
          throw new PolicyGuardError(
            "FEATURE_DISABLED",
            "Feature 'browser_control' is disabled in config.yaml",
            { stage },
          );
        }
        if (input.mode === "live" && state.features?.live_browser_attach !== true) {
          throw new PolicyGuardError(
            "FEATURE_DISABLED",
            "Live/headed browser mode is disabled in config.yaml (features.live_browser_attach=false)",
            { stage },
          );
        }
      },
      extractTargets: (input) => ({
        urls: [input.url],
      }),
      classifyRisk: ({ input, trustPreset, canonicalUrls, isLiveBrowserSession }) => {
        if (input.mode === "live" || input.authenticated_session || isLiveBrowserSession) {
          return {
            baseTier: 3,
            riskTrigger: "LIVE_BROWSER_ATTACH",
            reversibility: "irreversible",
            reason:
              "Live/headed or authenticated-session browser navigation requires Tier 3 Approve Once",
          };
        }
        const target = canonicalUrls[0];
        const isLocalOrBlank =
          target === undefined || target.isLoopback || target.href === "about:blank";
        if (!isLocalOrBlank && trustPreset === "strict") {
          return {
            baseTier: 3,
            riskTrigger: "EXTERNAL_BROWSER_NAVIGATION",
            reversibility: "reversible_snapshot",
            reason: "strict preset requires Tier 3 approval for non-loopback browser navigation",
          };
        }
        return {
          baseTier: 1,
          reversibility: "reversible_snapshot",
          reason: isLocalOrBlank
            ? "Isolated loopback browser navigation"
            : "Isolated browser navigation",
        };
      },
      taintOutputOnSuccess: ({ output }) => {
        const src =
          typeof output.source === "string" && output.source.length > 0
            ? output.source
            : "browser:about:blank";
        const wrappedTitle =
          typeof output.title === "string" && output.title.length > 0 ? output.title : undefined;
        return {
          untrustedSource: src,
          ...(wrappedTitle !== undefined ? { preWrappedText: wrappedTitle } : {}),
        };
      },
    },
    execute: async (execCtx, runtime) => {
      const manager = requireBrowserManager(runtime);
      const explicitLive =
        execCtx.input.mode === "live" || manager.isLiveTrace(execCtx.context.trace_id);
      const { backend, isLive } = await acquireStage8Backend({
        traceId: execCtx.context.trace_id,
        spanId: execCtx.context.span_id,
        signal: execCtx.signal,
        runtime,
        explicitLive,
      });

      const res = await backend.navigate(execCtx.input.url, {
        ...(execCtx.input.page_id !== undefined ? { pageId: execCtx.input.page_id } : {}),
        waitUntil: execCtx.input.wait_until,
        timeoutMs: execCtx.input.timeout_ms,
      });

      const wrappedTitle = tagUntrustedIngress({
        content: res.title,
        source: res.untrustedSource,
        spanId: execCtx.context.span_id,
      }).wrapped;

      return {
        page_id: res.pageId,
        url: res.url,
        title: wrappedTitle,
        status: res.status,
        mode: isLive ? "live" : "isolated",
        source: res.untrustedSource,
      };
    },
  };

  const browserClick: McpToolDefinition<BrowserClickInput, Record<string, unknown>> = {
    name: "browser_click",
    aliases: ["blackveil_browser_click"],
    description: "Click a CSS selector on the active browser page via CDP.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    profiles: ["operator", "full"],
    inputZodSchema: BrowserClickInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, BrowserClickInputSchema),
    policyDescriptor: {
      toolName: "browser_click",
      category: "browser",
      operation: "exec",
      isMutation: true,
      reversibility: "reversible_snapshot",
      requiresDriver: true,
      requiredFeatureFlag: "browser_control",
      inputSchema: BrowserClickInputSchema,
      extractTargets: (input, extCtx) => extractActiveBrowserUrlTargets(input.page_id, extCtx),
      classifyRisk: ({ input, trustPreset, isLiveBrowserSession }) => {
        if (input.authenticated_session || isLiveBrowserSession) {
          return {
            baseTier: 3,
            riskTrigger: "LIVE_BROWSER_ATTACH",
            reversibility: "irreversible",
            reason: "Live/authenticated browser interaction requires Tier 3 Approve Once",
          };
        }
        if (trustPreset === "strict") {
          return {
            baseTier: 3,
            riskTrigger: "STRICT_BROWSER_MUTATION",
            reversibility: "reversible_snapshot",
            reason: "strict preset requires Tier 3 approval for browser interaction",
          };
        }
        return {
          baseTier: 2,
          reversibility: "reversible_snapshot",
          reason: "Isolated browser DOM click",
        };
      },
    },
    execute: async (execCtx, runtime) => {
      assertStage8NotAbortedOrHalted(execCtx.signal, runtime);
      assertActiveBrowserPagePermitted(runtime, execCtx.context.trace_id, execCtx.input.page_id);
      const { backend } = await acquireStage8Backend({
        traceId: execCtx.context.trace_id,
        spanId: execCtx.context.span_id,
        pageId: execCtx.input.page_id,
        signal: execCtx.signal,
        runtime,
      });
      const res = await backend.click(execCtx.input.selector, {
        ...(execCtx.input.page_id !== undefined ? { pageId: execCtx.input.page_id } : {}),
        timeoutMs: execCtx.input.timeout_ms,
      });
      return { page_id: res.pageId, selector: res.selector };
    },
  };

  const browserType: McpToolDefinition<BrowserTypeInput, Record<string, unknown>> = {
    name: "browser_type",
    aliases: ["blackveil_browser_type"],
    description:
      "Type text into a browser input/textarea matching selector, detecting sensitive password/OTP fields for vault redaction.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    profiles: ["operator", "full"],
    inputZodSchema: BrowserTypeInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, BrowserTypeInputSchema),
    policyDescriptor: {
      toolName: "browser_type",
      category: "browser",
      operation: "exec",
      isMutation: true,
      reversibility: "reversible_snapshot",
      requiresDriver: true,
      requiredFeatureFlag: "browser_control",
      inputSchema: BrowserTypeInputSchema,
      extractTargets: (input, extCtx) => extractActiveBrowserUrlTargets(input.page_id, extCtx),
      classifyRisk: ({ input, trustPreset, isLiveBrowserSession }) => {
        if (input.authenticated_session || isLiveBrowserSession) {
          return {
            baseTier: 3,
            riskTrigger: "LIVE_BROWSER_ATTACH",
            reversibility: "irreversible",
            reason: "Live/authenticated browser form input requires Tier 3 Approve Once",
          };
        }
        if (trustPreset === "strict") {
          return {
            baseTier: 3,
            riskTrigger: "STRICT_BROWSER_MUTATION",
            reversibility: "reversible_snapshot",
            reason: "strict preset requires Tier 3 approval for browser form input",
          };
        }
        return {
          baseTier: 2,
          reversibility: "reversible_snapshot",
          reason: "Isolated browser form input",
        };
      },
    },
    execute: async (execCtx, runtime) => {
      assertStage8NotAbortedOrHalted(execCtx.signal, runtime);
      assertActiveBrowserPagePermitted(runtime, execCtx.context.trace_id, execCtx.input.page_id);
      const { backend } = await acquireStage8Backend({
        traceId: execCtx.context.trace_id,
        spanId: execCtx.context.span_id,
        pageId: execCtx.input.page_id,
        signal: execCtx.signal,
        runtime,
      });
      const res = await backend.type(execCtx.input.selector, execCtx.input.text, {
        ...(execCtx.input.page_id !== undefined ? { pageId: execCtx.input.page_id } : {}),
        clear: execCtx.input.clear,
        sensitive: execCtx.input.sensitive,
        timeoutMs: execCtx.input.timeout_ms,
      });
      return {
        page_id: res.pageId,
        selector: res.selector,
        is_sensitive_field: res.isSensitiveField,
        length: res.length,
      };
    },
  };

  const browserPressKey: McpToolDefinition<BrowserPressKeyInput, Record<string, unknown>> = {
    name: "browser_press_key",
    aliases: ["blackveil_browser_press_key"],
    description:
      "Dispatch a keyboard key press (with optional modifiers) on the active browser page.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    profiles: ["operator", "full"],
    inputZodSchema: BrowserPressKeyInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, BrowserPressKeyInputSchema),
    policyDescriptor: {
      toolName: "browser_press_key",
      category: "browser",
      operation: "exec",
      isMutation: true,
      reversibility: "reversible_snapshot",
      requiresDriver: true,
      requiredFeatureFlag: "browser_control",
      inputSchema: BrowserPressKeyInputSchema,
      extractTargets: (input, extCtx) => extractActiveBrowserUrlTargets(input.page_id, extCtx),
      classifyRisk: ({ input, trustPreset, isLiveBrowserSession }) => {
        if (input.authenticated_session || isLiveBrowserSession) {
          return {
            baseTier: 3,
            riskTrigger: "LIVE_BROWSER_ATTACH",
            reversibility: "irreversible",
            reason: "Live/authenticated browser key press requires Tier 3 Approve Once",
          };
        }
        if (trustPreset === "strict") {
          return {
            baseTier: 3,
            riskTrigger: "STRICT_BROWSER_MUTATION",
            reversibility: "reversible_snapshot",
            reason: "strict preset requires Tier 3 approval for browser key press",
          };
        }
        return {
          baseTier: 2,
          reversibility: "reversible_snapshot",
          reason: "Isolated browser key press",
        };
      },
    },
    execute: async (execCtx, runtime) => {
      assertStage8NotAbortedOrHalted(execCtx.signal, runtime);
      assertActiveBrowserPagePermitted(runtime, execCtx.context.trace_id, execCtx.input.page_id);
      const { backend } = await acquireStage8Backend({
        traceId: execCtx.context.trace_id,
        spanId: execCtx.context.span_id,
        pageId: execCtx.input.page_id,
        signal: execCtx.signal,
        runtime,
      });
      const res = await backend.pressKey(execCtx.input.key, {
        ...(execCtx.input.page_id !== undefined ? { pageId: execCtx.input.page_id } : {}),
        ...(execCtx.input.modifiers !== undefined ? { modifiers: execCtx.input.modifiers } : {}),
      });
      return { page_id: res.pageId, key: res.key };
    },
  };

  const browserExtract: McpToolDefinition<BrowserExtractInput, Record<string, unknown>> = {
    name: "browser_extract",
    aliases: ["blackveil_browser_extract", "blackveil_browser_snapshot"],
    description:
      "Extract redacted page text, headings, and links wrapped in nonce-hardened <blackveil_untrusted_data> and taint the MCP session and trace.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    profiles: ["operator", "full"],
    inputZodSchema: BrowserExtractInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, BrowserExtractInputSchema),
    policyDescriptor: {
      toolName: "browser_extract",
      category: "browser",
      operation: "read",
      isMutation: false,
      reversibility: "reversible_snapshot",
      requiresDriver: true,
      requiredFeatureFlag: "browser_control",
      inputSchema: BrowserExtractInputSchema,
      extractTargets: (input, extCtx) => extractActiveBrowserUrlTargets(input.page_id, extCtx),
      classifyRisk: ({ isLiveBrowserSession }) => {
        if (isLiveBrowserSession) {
          return {
            baseTier: 3,
            riskTrigger: "LIVE_BROWSER_ATTACH",
            reversibility: "irreversible",
            reason: "Live browser DOM extraction requires Tier 3 Approve Once",
          };
        }
        return {
          baseTier: 1,
          reversibility: "reversible_snapshot",
          reason: "Isolated browser content extraction (redacted & untrusted-tagged)",
        };
      },
      taintOutputOnSuccess: ({ output }) => {
        const src =
          typeof output.source === "string" && output.source.length > 0
            ? output.source
            : "browser:about:blank";
        // BrowserBackend.extractContent already wraps `content`, `html`, and `structured` in
        // `<blackveil_untrusted_data>`; return `untrustedSource` without re-escaping those tags.
        return { untrustedSource: src };
      },
    },
    execute: async (execCtx, runtime) => {
      assertStage8NotAbortedOrHalted(execCtx.signal, runtime);
      assertActiveBrowserPagePermitted(runtime, execCtx.context.trace_id, execCtx.input.page_id);
      const { backend } = await acquireStage8Backend({
        traceId: execCtx.context.trace_id,
        spanId: execCtx.context.span_id,
        pageId: execCtx.input.page_id,
        signal: execCtx.signal,
        runtime,
      });
      const res = await backend.extractContent({
        ...(execCtx.input.page_id !== undefined ? { pageId: execCtx.input.page_id } : {}),
        includeHtml: execCtx.input.include_html,
        includeLinks: execCtx.input.include_links,
        maxBytes: execCtx.input.max_bytes,
      });

      return {
        page_id: res.pageId,
        url: res.url,
        content: res.content,
        ...(res.html !== undefined ? { html: res.html } : {}),
        structured: res.structured,
        nonce: res.nonce,
        source: res.source,
        truncated: res.truncated,
        redaction_count: res.redactionCount,
      };
    },
  };

  const browserScreenshot: McpToolDefinition<BrowserScreenshotInput, Record<string, unknown>> = {
    name: "browser_screenshot",
    aliases: ["blackveil_browser_screenshot"],
    description:
      "Capture a bounded viewport or full-page screenshot from the active browser page with strict dimension and byte caps.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    profiles: ["operator", "full"],
    inputZodSchema: BrowserScreenshotInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, BrowserScreenshotInputSchema),
    policyDescriptor: {
      toolName: "browser_screenshot",
      category: "browser",
      operation: "read",
      isMutation: false,
      reversibility: "reversible_snapshot",
      requiresDriver: true,
      requiredFeatureFlag: "browser_control",
      inputSchema: BrowserScreenshotInputSchema,
      extractTargets: (input, extCtx) => extractActiveBrowserUrlTargets(input.page_id, extCtx),
      classifyRisk: ({ isLiveBrowserSession }) => {
        if (isLiveBrowserSession) {
          return {
            baseTier: 3,
            riskTrigger: "LIVE_BROWSER_ATTACH",
            reversibility: "irreversible",
            reason: "Live browser screenshot requires Tier 3 Approve Once",
          };
        }
        return {
          baseTier: 1,
          reversibility: "reversible_snapshot",
          reason: "Bounded isolated browser screenshot",
        };
      },
    },
    execute: async (execCtx, runtime) => {
      assertStage8NotAbortedOrHalted(execCtx.signal, runtime);
      assertActiveBrowserPagePermitted(runtime, execCtx.context.trace_id, execCtx.input.page_id);
      const { backend } = await acquireStage8Backend({
        traceId: execCtx.context.trace_id,
        spanId: execCtx.context.span_id,
        pageId: execCtx.input.page_id,
        signal: execCtx.signal,
        runtime,
      });
      const res = await backend.screenshot({
        ...(execCtx.input.page_id !== undefined ? { pageId: execCtx.input.page_id } : {}),
        format: execCtx.input.format,
        quality: execCtx.input.quality,
        fullPage: execCtx.input.full_page,
        maxWidth: execCtx.input.max_width,
        maxHeight: execCtx.input.max_height,
        maxBytes: execCtx.input.max_bytes,
      });

      return {
        page_id: res.pageId,
        url: res.url,
        format: res.format,
        mime_type: res.mimeType,
        width: res.width,
        height: res.height,
        byte_length: res.byteLength,
        sha256: res.sha256,
        data_base64: res.dataBase64,
      };
    },
  };

  const browserEvaluate: McpToolDefinition<BrowserEvaluateInput, Record<string, unknown>> = {
    name: "browser_evaluate",
    aliases: ["blackveil_browser_evaluate"],
    description:
      "Evaluate a restricted, timeout-bounded JavaScript expression in the active page, redacting secrets and wrapping output in <blackveil_untrusted_data>.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    profiles: ["operator", "full"],
    inputZodSchema: BrowserEvaluateInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, BrowserEvaluateInputSchema),
    policyDescriptor: {
      toolName: "browser_evaluate",
      category: "browser",
      operation: "exec",
      isMutation: true,
      reversibility: "reversible_snapshot",
      requiresDriver: true,
      requiredFeatureFlag: "browser_control",
      inputSchema: BrowserEvaluateInputSchema,
      extractTargets: (input, extCtx) => extractActiveBrowserUrlTargets(input.page_id, extCtx),
      classifyRisk: ({ input, trustPreset, isLiveBrowserSession }) => {
        if (input.authenticated_session || isLiveBrowserSession) {
          return {
            baseTier: 3,
            riskTrigger: "LIVE_BROWSER_ATTACH",
            reversibility: "irreversible",
            reason: "Live/authenticated browser JS evaluation requires Tier 3 Approve Once",
          };
        }
        if (trustPreset === "strict") {
          return {
            baseTier: 3,
            riskTrigger: "STRICT_BROWSER_EVALUATE",
            reversibility: "reversible_snapshot",
            reason: "strict preset requires Tier 3 approval for browser_evaluate",
          };
        }
        return {
          baseTier: 2,
          reversibility: "reversible_snapshot",
          reason: "Restricted isolated browser JS evaluation",
        };
      },
      taintOutputOnSuccess: ({ output }) => {
        const src =
          typeof output.source === "string" && output.source.length > 0
            ? output.source
            : "browser:about:blank";
        return { untrustedSource: src };
      },
    },
    execute: async (execCtx, runtime) => {
      assertStage8NotAbortedOrHalted(execCtx.signal, runtime);
      assertActiveBrowserPagePermitted(runtime, execCtx.context.trace_id, execCtx.input.page_id);
      const { backend } = await acquireStage8Backend({
        traceId: execCtx.context.trace_id,
        spanId: execCtx.context.span_id,
        pageId: execCtx.input.page_id,
        signal: execCtx.signal,
        runtime,
      });
      const res = await backend.evaluate(execCtx.input.expression, {
        ...(execCtx.input.page_id !== undefined ? { pageId: execCtx.input.page_id } : {}),
        timeoutMs: execCtx.input.timeout_ms,
        maxOutputBytes: execCtx.input.max_output_bytes,
      });

      return {
        page_id: res.pageId,
        url: res.url,
        result: res.result,
        nonce: res.nonce,
        source: res.source,
        truncated: res.truncated,
        redaction_count: res.redactionCount,
      };
    },
  };

  const browserClose: McpToolDefinition<BrowserCloseInput, Record<string, unknown>> = {
    name: "browser_close",
    aliases: ["blackveil_browser_close", "browser_close_tab"],
    description:
      "Close a browser tab or terminate the trace's browser session, purging transient cookies and storage.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    profiles: ["operator", "full"],
    inputZodSchema: BrowserCloseInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, BrowserCloseInputSchema),
    policyDescriptor: {
      toolName: "browser_close",
      category: "browser",
      operation: "exec",
      isMutation: false,
      reversibility: "reversible_snapshot",
      requiresDriver: false,
      requiredFeatureFlag: "browser_control",
      inputSchema: BrowserCloseInputSchema,
      classifyRisk: () => ({
        baseTier: 1,
        reversibility: "reversible_snapshot",
        reason: "Browser tab/session teardown and transient storage purge",
      }),
    },
    execute: async (execCtx, runtime) => {
      const manager = requireBrowserManager(runtime);
      return manager.closePageOrSession({
        traceId: execCtx.context.trace_id,
        ...(execCtx.input.page_id !== undefined ? { pageId: execCtx.input.page_id } : {}),
        closeSession: execCtx.input.close_session,
      });
    },
  };

  return [
    browserNavigate,
    browserClick,
    browserType,
    browserPressKey,
    browserExtract,
    browserScreenshot,
    browserEvaluate,
    browserClose,
  ] as McpToolDefinition[];
}
