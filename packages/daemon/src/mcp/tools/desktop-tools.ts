import { randomBytes } from "node:crypto";
import fs from "node:fs/promises";
import {
  DriverRpcError,
  DriverTimeoutError,
  DriverUnavailableError,
  type RustDriverRpcClient,
  type UiaNode,
  type WindowMeta,
} from "@blackveil/adapters";
import {
  type CanonicalWindowMeta,
  canonicalizeWindowMeta,
  checkWindowBlacklist,
  type EffectivePolicy,
  PolicyGuardError,
  type SecretRedactionFilter,
  tagUntrustedIngress,
} from "@blackveil/core";
import {
  CropRectSchema,
  DESKTOP_LIMITS,
  DRIVER_DESKTOP_RPC_CODE_MAP,
  deriveShortId,
  HwndStringSchema,
  InputActionKindSchema,
  InspectTreeParamsSchema,
  InvokePatternParamsSchema,
  UiaPatternSchema,
  z,
} from "@blackveil/shared";
import { buildMcpInputJsonSchema, type McpToolDefinition, type McpToolRuntime } from "./types.js";

const DEFAULT_EMPTY_EFFECTIVE_POLICY: EffectivePolicy = {
  version: 1,
  defaultTrustPreset: "balanced",
  approvalTtlMs: 300_000,
  customPaths: [],
  customWindows: [],
  customDomains: [],
  kernelImmutableSummary: {
    sensitivePathsCount: 18,
    sensitiveWindowsCount: 0,
    sensitiveDomainsCount: 0,
  },
};

const ALLOWLISTED_DEV_UIA_EXES = new Set([
  "code.exe",
  "cursor.exe",
  "windsurf.exe",
  "devenv.exe",
  "windowsterminal.exe",
  "wt.exe",
  "notepad.exe",
]);

const LOW_RISK_UIA_PATTERNS = new Set(["Toggle", "SelectionItem", "Scroll"]);

const ListWindowsInputSchema = z
  .object({
    visible_only: z
      .boolean()
      .default(true)
      .describe("Return only visible top-level windows (default true)"),
  })
  .strict();

type ListWindowsInput = z.infer<typeof ListWindowsInputSchema>;
type InspectTreeInput = z.infer<typeof InspectTreeParamsSchema>;
type InvokePatternInput = z.infer<typeof InvokePatternParamsSchema>;

const DesktopScreenOcrInputSchema = z
  .object({
    hwnd: HwndStringSchema.optional().describe("Target window HWND (0x...)"),
    expected_pid: z
      .number()
      .int()
      .positive()
      .optional()
      .describe("Expected PID bound to HWND for TOCTOU verification"),
    region: CropRectSchema.optional().describe("Screen crop [x, y, width, height]"),
    crop: CropRectSchema.optional().describe("Window crop [x, y, width, height]"),
    lang: z.string().min(1).max(32).optional().describe("BCP-47 OCR language tag"),
    cloud_vlm: z
      .boolean()
      .default(false)
      .describe("Opt-in Cloud VLM screenshot upload (disabled by default)"),
  })
  .strict()
  .refine((val) => val.hwnd === undefined || val.expected_pid !== undefined, {
    message: "expected_pid is required when hwnd is provided",
    path: ["expected_pid"],
  });

type DesktopScreenOcrInput = z.infer<typeof DesktopScreenOcrInputSchema>;

const DesktopInputHandoffInputSchema = z
  .object({
    hwnd: HwndStringSchema.describe("Target window HWND (0x...)"),
    expected_pid: z.number().int().positive().describe("Expected PID bound to HWND"),
    action_type: InputActionKindSchema.describe("Foreground input action type"),
    arming_delay_ms: z
      .number()
      .int()
      .min(DESKTOP_LIMITS.MIN_HANDOFF_ARMING_DELAY_MS)
      .max(10_000)
      .default(DESKTOP_LIMITS.MIN_HANDOFF_ARMING_DELAY_MS)
      .describe("Arming delay in ms (>= 500 ms)"),
    timeout_ms: z
      .number()
      .int()
      .positive()
      .max(DESKTOP_LIMITS.MAX_HANDOFF_TIMEOUT_MS)
      .default(DESKTOP_LIMITS.DEFAULT_HANDOFF_TIMEOUT_MS)
      .describe("Handoff timeout in ms"),
    mouse_threshold_px: z
      .number()
      .int()
      .min(1)
      .max(200)
      .default(DESKTOP_LIMITS.DEFAULT_MOUSE_THRESHOLD_PX)
      .describe("Physical mouse override abort threshold in px"),
    x: z.number().int().min(-32_768).max(32_768).optional().describe("Client-relative X"),
    y: z.number().int().min(-32_768).max(32_768).optional().describe("Client-relative Y"),
    text: z
      .string()
      .max(DESKTOP_LIMITS.MAX_INPUT_TEXT_LEN)
      .optional()
      .describe("Text payload for type action"),
    keys: z
      .array(z.string().min(1).max(32))
      .min(1)
      .max(6)
      .optional()
      .describe("Key chord for hotkey action"),
    delta_x: z.number().int().min(-10_000).max(10_000).optional().describe("Horizontal scroll"),
    delta_y: z.number().int().min(-10_000).max(10_000).optional().describe("Vertical scroll"),
  })
  .strict();

type DesktopInputHandoffInput = z.infer<typeof DesktopInputHandoffInputSchema>;

export function mapDriverRpcErrorToPolicyError(err: unknown, stage = 8): PolicyGuardError {
  if (err instanceof PolicyGuardError) {
    return err;
  }
  if (err instanceof DriverRpcError) {
    const mappedCode = err.errorCode ?? DRIVER_DESKTOP_RPC_CODE_MAP[err.code];
    if (mappedCode === "BLACKLIST_DENIED") {
      return new PolicyGuardError("BLACKLIST_DENIED", `BLACKLIST_DENIED: ${err.message}`, {
        stage,
        details: { driver_error_code: "BLACKLIST_DENIED", rpc_code: err.code },
      });
    }
    if (mappedCode === "UIPI_ELEVATED_WINDOW") {
      return new PolicyGuardError("UIPI_ELEVATED_WINDOW", `UIPI_ELEVATED_WINDOW: ${err.message}`, {
        stage,
        details: { driver_error_code: "UIPI_ELEVATED_WINDOW", rpc_code: err.code },
      });
    }
    if (mappedCode === "FEATURE_DISABLED") {
      return new PolicyGuardError("FEATURE_DISABLED", `FEATURE_DISABLED: ${err.message}`, {
        stage,
        details: { driver_error_code: "FEATURE_DISABLED", rpc_code: err.code },
      });
    }
    if (mappedCode === "OCR_UNAVAILABLE" || mappedCode === "CAPTURE_FAILED") {
      return new PolicyGuardError("DRIVER_UNAVAILABLE", `${mappedCode}: ${err.message}`, {
        stage,
        retryable: true,
        details: { driver_error_code: mappedCode, rpc_code: err.code },
      });
    }
    if (mappedCode !== undefined) {
      return new PolicyGuardError("POLICY_DENIED", `${mappedCode}: ${err.message}`, {
        stage,
        details: { driver_error_code: mappedCode, rpc_code: err.code },
      });
    }
    return new PolicyGuardError("INTERNAL_ERROR", err.message, {
      stage,
      details: { rpc_code: err.code },
    });
  }
  if (err instanceof DriverUnavailableError) {
    return new PolicyGuardError("SAFE_MODE_ACTIVE", err.message, {
      stage,
      retryable: true,
    });
  }
  if (err instanceof DriverTimeoutError) {
    return new PolicyGuardError("IDLE_TIMEOUT", err.message, { stage });
  }
  return new PolicyGuardError("INTERNAL_ERROR", err instanceof Error ? err.message : String(err), {
    stage,
  });
}

function getReadyDriver(runtime: McpToolRuntime): RustDriverRpcClient {
  const driver = runtime.getDriverClient();
  if (driver?.currentStatus !== "ready") {
    throw new PolicyGuardError(
      "SAFE_MODE_ACTIVE",
      "blackveil-driver is unavailable or in Safe Mode; desktop tools require the active sidecar",
      { stage: 8, retryable: true },
    );
  }
  return driver;
}

function getEffectivePolicy(runtime: McpToolRuntime): EffectivePolicy {
  return runtime.getEffectivePolicy?.() ?? DEFAULT_EMPTY_EFFECTIVE_POLICY;
}

function assertResolvedWindowPidMatches(
  canonicalWindows: readonly CanonicalWindowMeta[],
  hwnd: string,
  expectedPid: number,
  stage: number,
): void {
  const win = canonicalWindows[0];
  if (!win) {
    throw new PolicyGuardError(
      "DRIVER_UNAVAILABLE",
      `Missing resolved window metadata for ${hwnd}`,
      {
        stage,
        retryable: true,
      },
    );
  }
  if (win.pid !== expectedPid) {
    throw new PolicyGuardError(
      "POLICY_DENIED",
      `WINDOW_CHANGED: Target window ${hwnd} PID mismatch (expected=${expectedPid}, actual=${win.pid})`,
      {
        stage,
        details: {
          driver_error_code: "WINDOW_CHANGED",
          hwnd,
          expected_pid: expectedPid,
          actual_pid: win.pid,
        },
      },
    );
  }
}

async function verifyLiveWindowBeforeExecution(
  driver: RustDriverRpcClient,
  hwnd: string,
  expectedPid: number,
  policy: EffectivePolicy,
  stage = 8,
): Promise<WindowMeta> {
  let meta: WindowMeta;
  try {
    meta = await driver.uia.getWindowMeta({ hwnd });
  } catch (err) {
    throw mapDriverRpcErrorToPolicyError(err, stage);
  }

  const canonical = canonicalizeWindowMeta({
    hwnd: meta.hwnd,
    pid: meta.pid,
    exe_name: meta.exe_name,
    exe_path: meta.exe_path,
    title: meta.title,
    class_name: meta.class_name,
    is_elevated: meta.is_elevated,
  });

  const blacklistHit = checkWindowBlacklist(canonical, policy);
  if (blacklistHit.blocked) {
    if (blacklistHit.category === "uipi") {
      throw new PolicyGuardError(
        "UIPI_ELEVATED_WINDOW",
        blacklistHit.reason ?? `Elevated UIPI window '${meta.exe_name}' blocked`,
        {
          stage,
          details: {
            driver_error_code: "UIPI_ELEVATED_WINDOW",
            hwnd: meta.hwnd,
            pid: meta.pid,
            exe_name: meta.exe_name,
          },
        },
      );
    }
    throw new PolicyGuardError(
      "BLACKLIST_DENIED",
      blacklistHit.reason ?? `Blacklisted window '${meta.exe_name}' denied`,
      {
        stage,
        details: {
          driver_error_code: "BLACKLIST_DENIED",
          hwnd: meta.hwnd,
          pid: meta.pid,
          exe_name: meta.exe_name,
        },
      },
    );
  }

  if (meta.blacklisted) {
    throw new PolicyGuardError(
      "BLACKLIST_DENIED",
      `BLACKLIST_DENIED: Window ${meta.hwnd} ('${meta.exe_name}') is blacklisted`,
      {
        stage,
        details: {
          driver_error_code: "BLACKLIST_DENIED",
          hwnd: meta.hwnd,
          pid: meta.pid,
          exe_name: meta.exe_name,
        },
      },
    );
  }

  if (meta.pid !== expectedPid) {
    throw new PolicyGuardError(
      "POLICY_DENIED",
      `WINDOW_CHANGED: Target window ${meta.hwnd} PID drifted before Stage 8 (expected=${expectedPid}, actual=${meta.pid})`,
      {
        stage,
        details: {
          driver_error_code: "WINDOW_CHANGED",
          hwnd: meta.hwnd,
          expected_pid: expectedPid,
          actual_pid: meta.pid,
        },
      },
    );
  }

  return meta;
}

function redactUiaNodes(nodes: readonly UiaNode[], redactor: SecretRedactionFilter): UiaNode[] {
  return nodes.map((node) => ({
    runtime_id: [...node.runtime_id],
    role: redactor.redactText(node.role).text,
    control_type: redactor.redactText(node.control_type).text,
    name: redactor.redactText(node.name).text,
    ...(node.automation_id !== undefined
      ? { automation_id: redactor.redactText(node.automation_id).text }
      : {}),
    ...(node.value !== undefined ? { value: redactor.redactText(node.value).text } : {}),
    patterns: [...node.patterns],
    bounds: { ...node.bounds },
    is_enabled: node.is_enabled,
    is_offscreen: node.is_offscreen,
    ...(node.children !== undefined ? { children: redactUiaNodes(node.children, redactor) } : {}),
  }));
}

function formatUiaTreeSummary(
  nodes: readonly UiaNode[],
  maxChars = 32 * 1024,
): { text: string; truncated: boolean } {
  const lines: string[] = [];
  let charCount = 0;
  let truncated = false;

  const visit = (node: UiaNode, depth: number): void => {
    if (truncated) return;
    const indent = "  ".repeat(depth);
    const idPart = node.automation_id ? ` #${node.automation_id}` : "";
    const valPart = node.value !== undefined ? ` value=${JSON.stringify(node.value)}` : "";
    const line = `${indent}[${node.control_type || node.role}] "${node.name}"${idPart}${valPart} patterns=[${node.patterns.join(",")}] rid=[${node.runtime_id.join(",")}]`;
    if (charCount + line.length + 1 > maxChars) {
      truncated = true;
      return;
    }
    lines.push(line);
    charCount += line.length + 1;
    if (node.children) {
      for (const child of node.children) {
        visit(child, depth + 1);
      }
    }
  };

  for (const root of nodes) {
    visit(root, 0);
  }

  return { text: lines.join("\n"), truncated };
}

function countUiaNodes(nodes: readonly UiaNode[]): number {
  let count = 0;
  for (const n of nodes) {
    count += 1;
    if (n.children && n.children.length > 0) {
      count += countUiaNodes(n.children);
    }
  }
  return count;
}

export function createDesktopTools(): McpToolDefinition[] {
  const listWindows: McpToolDefinition<ListWindowsInput, Record<string, unknown>> = {
    name: "desktop_list_windows",
    aliases: ["blackveil_desktop_list_windows"],
    description:
      "List visible non-blacklisted desktop windows with hwnd, PID, bounds, UIPI elevation status, redacted metadata, and nonce-wrapped untrusted titles (blacklisted windows omitted).",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    profiles: ["operator", "full"],
    inputZodSchema: ListWindowsInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, ListWindowsInputSchema),
    policyDescriptor: {
      toolName: "desktop_list_windows",
      category: "desktop",
      operation: "read",
      isMutation: false,
      reversibility: "reversible_snapshot",
      requiresDriver: true,
      requiredFeatureFlag: "desktop_control",
      inputSchema: ListWindowsInputSchema,
      classifyRisk: () => ({
        baseTier: 1,
        reason:
          "Read-only desktop window enumeration with blacklist omission and untrusted title tagging",
      }),
      taintOutputOnSuccess: ({ output }) => {
        const wrapped =
          typeof output.untrusted_windows === "string" && output.untrusted_windows.length > 0
            ? output.untrusted_windows
            : null;
        if (!wrapped) return null;
        return {
          untrustedSource: "desktop:windows",
          preWrappedText: wrapped,
        };
      },
    },
    execute: async (execCtx, runtime) => {
      const driver = getReadyDriver(runtime);
      const effectivePolicy = getEffectivePolicy(runtime);

      let res: { windows: WindowMeta[] };
      try {
        res = await driver.uia.listWindows({ visible_only: execCtx.input.visible_only });
      } catch (err) {
        throw mapDriverRpcErrorToPolicyError(err, 8);
      }

      const sharedNonce = randomBytes(4).toString("hex");
      const summaryLines: string[] = [];
      const windows: Array<Record<string, unknown>> = [];

      for (const w of res.windows) {
        const canonical = canonicalizeWindowMeta({
          hwnd: w.hwnd,
          pid: w.pid,
          exe_name: w.exe_name,
          exe_path: w.exe_path,
          title: w.title,
          class_name: w.class_name,
          is_elevated: w.is_elevated,
        });
        const hit = checkWindowBlacklist(canonical, effectivePolicy);
        const isBlacklisted = w.blacklisted || (hit.blocked && hit.category === "window");

        // Silently omit blacklisted windows (never leak password-manager existence, pid, hwnd, or bounds).
        if (isBlacklisted) {
          continue;
        }

        const safeExe = runtime.redactor.redactText(w.exe_name).text;
        const safeProcess = runtime.redactor.redactText(w.process_name).text;
        const safePath = runtime.redactor.redactText(w.exe_path).text;
        const safeTitle = runtime.redactor.redactText(w.title).text;
        const safeClass = runtime.redactor.redactText(w.class_name).text;

        const wrappedTitle = tagUntrustedIngress({
          content: safeTitle,
          source: "desktop:windows",
          spanId: execCtx.context.span_id,
          nonce: sharedNonce,
        }).wrapped;

        summaryLines.push(
          `${w.hwnd} pid=${w.pid} exe=${safeExe} title=${JSON.stringify(safeTitle)}`,
        );
        windows.push({
          hwnd: w.hwnd,
          pid: w.pid,
          exe_name: safeExe,
          process_name: safeProcess,
          exe_path: safePath,
          title: wrappedTitle,
          class_name: safeClass,
          is_elevated: w.is_elevated,
          ...(w.is_foreground !== undefined ? { is_foreground: w.is_foreground } : {}),
          bounds: { ...w.bounds },
        });
      }

      const untrustedWindowsBlock =
        windows.length > 0
          ? tagUntrustedIngress({
              content: summaryLines.join("\n"),
              source: "desktop:windows",
              spanId: execCtx.context.span_id,
              nonce: sharedNonce,
            }).wrapped
          : "";

      return {
        windows,
        count: windows.length,
        ...(untrustedWindowsBlock.length > 0 ? { untrusted_windows: untrustedWindowsBlock } : {}),
      };
    },
  };

  const inspectTree: McpToolDefinition<InspectTreeInput, Record<string, unknown>> = {
    name: "desktop_inspect_tree",
    aliases: ["blackveil_desktop_inspect_tree", "blackveil_desktop_inspect_uia"],
    description:
      "Inspect a window's Windows UI Automation accessibility tree within strict depth/node caps, verifying expected_pid and wrapping untrusted desktop text.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    profiles: ["operator", "full"],
    inputZodSchema: InspectTreeParamsSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, InspectTreeParamsSchema),
    policyDescriptor: {
      toolName: "desktop_inspect_tree",
      category: "desktop",
      operation: "read",
      isMutation: false,
      reversibility: "reversible_snapshot",
      requiresDriver: true,
      requiredFeatureFlag: "desktop_control",
      inputSchema: InspectTreeParamsSchema,
      extractTargets: (input) => ({
        windows: [{ hwnd: input.hwnd }],
      }),
      validateResolvedTargets: ({ input, canonicalWindows, stage }) => {
        assertResolvedWindowPidMatches(canonicalWindows, input.hwnd, input.expected_pid, stage);
      },
      classifyRisk: () => ({
        baseTier: 1,
        reason: "Read-only background UI Automation inspection (depth/node bounded)",
      }),
      taintOutputOnSuccess: ({ input, output }) => {
        const exe =
          typeof output.exe_name === "string" && output.exe_name.length > 0
            ? output.exe_name
            : "window";
        const hwnd = typeof output.hwnd === "string" ? output.hwnd : input.hwnd;
        const wrapped = typeof output.untrusted_tree === "string" ? output.untrusted_tree : "";
        return {
          untrustedSource: `desktop:uia:${exe}:${hwnd}`,
          preWrappedText: wrapped,
        };
      },
    },
    execute: async (execCtx, runtime) => {
      const driver = getReadyDriver(runtime);
      const effectivePolicy = getEffectivePolicy(runtime);
      const meta = await verifyLiveWindowBeforeExecution(
        driver,
        execCtx.input.hwnd,
        execCtx.input.expected_pid,
        effectivePolicy,
        8,
      );

      let tree: Awaited<ReturnType<RustDriverRpcClient["uia"]["inspectTree"]>>;
      try {
        tree = await driver.uia.inspectTree({
          hwnd: execCtx.input.hwnd,
          expected_pid: execCtx.input.expected_pid,
          max_depth: execCtx.input.max_depth ?? DESKTOP_LIMITS.MAX_UIA_DEPTH,
          max_nodes: execCtx.input.max_nodes ?? DESKTOP_LIMITS.MAX_UIA_NODES,
          timeout_ms: execCtx.input.timeout_ms ?? DESKTOP_LIMITS.DEFAULT_UIA_TIMEOUT_MS,
        });
      } catch (err) {
        throw mapDriverRpcErrorToPolicyError(err, 8);
      }

      const redactedNodes = redactUiaNodes(tree.nodes, runtime.redactor);
      const summary = formatUiaTreeSummary(redactedNodes);
      const safeExe = runtime.redactor.redactText(meta.exe_name).text;
      const safeTitle = runtime.redactor.redactText(meta.title).text;
      const source = `desktop:uia:${safeExe}:${tree.hwnd}`;

      const combinedPayload = `Window Title: ${safeTitle}\n\n${summary.text}\n\nNodes JSON:\n${JSON.stringify(redactedNodes)}`;
      const wrappedTree = tagUntrustedIngress({
        content: combinedPayload,
        source,
        spanId: execCtx.context.span_id,
      }).wrapped;

      return {
        hwnd: tree.hwnd,
        pid: tree.pid,
        exe_name: safeExe,
        node_count: countUiaNodes(redactedNodes),
        truncated: tree.truncated || summary.truncated,
        untrusted_tree: wrappedTree,
      };
    },
  };

  const invokePattern: McpToolDefinition<InvokePatternInput, Record<string, unknown>> = {
    name: "desktop_invoke_pattern",
    aliases: ["blackveil_desktop_invoke_pattern", "blackveil_desktop_invoke_uia"],
    description:
      "Invoke a background-first UIA control pattern (Invoke, Value, Toggle, SelectionItem, Scroll) without moving the cursor, bound to hwnd, expected_pid, and runtime_id.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    profiles: ["operator", "full"],
    inputZodSchema: InvokePatternParamsSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, InvokePatternParamsSchema),
    policyDescriptor: {
      toolName: "desktop_invoke_pattern",
      category: "desktop",
      operation: "exec",
      isMutation: true,
      reversibility: "reversible_snapshot",
      requiresDriver: true,
      requiredFeatureFlag: "desktop_control",
      inputSchema: InvokePatternParamsSchema,
      extractTargets: (input) => ({
        windows: [{ hwnd: input.hwnd }],
      }),
      validateResolvedTargets: ({ input, canonicalWindows, stage }) => {
        assertResolvedWindowPidMatches(canonicalWindows, input.hwnd, input.expected_pid, stage);
      },
      classifyRisk: ({ input, trustPreset, canonicalWindows }) => {
        const win = canonicalWindows[0];
        const exeLower = win?.exeNameLower ?? "";
        const isAllowlistedDevApp = ALLOWLISTED_DEV_UIA_EXES.has(exeLower);

        if (trustPreset === "strict") {
          return {
            baseTier: 3,
            riskTrigger: "STRICT_UIA_INVOKE",
            reversibility: input.pattern === "Value" ? "irreversible" : "reversible_snapshot",
            reason: "strict preset requires Tier 3 human approval for UIA pattern invocation",
          };
        }

        if (input.pattern === "Value") {
          return {
            baseTier: 3,
            riskTrigger: "UIA_VALUE_MUTATION",
            reversibility: "irreversible",
            reason: `UIA Value pattern mutation on '${exeLower || input.hwnd}' requires Tier 3 approval`,
          };
        }

        if (input.pattern === "Invoke" && !(trustPreset === "dev_fast" && isAllowlistedDevApp)) {
          return {
            baseTier: 3,
            riskTrigger: "UIA_INVOKE_MUTATION",
            reversibility: "reversible_snapshot",
            reason: `UIA Invoke pattern on '${exeLower || input.hwnd}' requires Tier 3 approval`,
          };
        }

        if (isAllowlistedDevApp && LOW_RISK_UIA_PATTERNS.has(input.pattern)) {
          return {
            baseTier: 2,
            reversibility: "reversible_snapshot",
            reason: `Allowlisted dev-app UIA ${input.pattern} pattern`,
          };
        }

        if (trustPreset === "dev_fast" && isAllowlistedDevApp) {
          return {
            baseTier: 2,
            reversibility: "reversible_snapshot",
            reason: `dev_fast allowlisted dev-app UIA ${input.pattern} pattern`,
          };
        }

        return {
          baseTier: 3,
          riskTrigger: "UIA_NON_DEV_APP",
          reversibility: "reversible_snapshot",
          reason: `UIA ${input.pattern} on non-allowlisted app '${exeLower || input.hwnd}' requires Tier 3 approval`,
        };
      },
    },
    execute: async (execCtx, runtime) => {
      const driver = getReadyDriver(runtime);
      const effectivePolicy = getEffectivePolicy(runtime);
      const meta = await verifyLiveWindowBeforeExecution(
        driver,
        execCtx.input.hwnd,
        execCtx.input.expected_pid,
        effectivePolicy,
        8,
      );

      try {
        const res = await driver.uia.invokePattern({
          hwnd: execCtx.input.hwnd,
          expected_pid: execCtx.input.expected_pid,
          runtime_id: execCtx.input.runtime_id,
          pattern: execCtx.input.pattern,
          ...(execCtx.input.value !== undefined ? { value: execCtx.input.value } : {}),
        });
        return {
          ok: res.ok,
          hwnd: meta.hwnd,
          pid: meta.pid,
          exe_name: runtime.redactor.redactText(meta.exe_name).text,
          pattern: UiaPatternSchema.parse(execCtx.input.pattern),
          runtime_id: execCtx.input.runtime_id,
        };
      } catch (err) {
        throw mapDriverRpcErrorToPolicyError(err, 8);
      }
    },
  };

  const screenOcr: McpToolDefinition<DesktopScreenOcrInput, Record<string, unknown>> = {
    name: "desktop_screen_ocr",
    aliases: ["blackveil_desktop_screen_ocr", "blackveil_desktop_ocr"],
    description:
      "Run local on-device WinRT OCR (zero network calls by default), redact secrets, and wrap extracted text in nonce-hardened <blackveil_untrusted_data>. Opt-in Cloud VLM upload requires config.yaml flag + non-Local-Only + Tier-3 Approve Once.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    profiles: ["operator", "full"],
    inputZodSchema: DesktopScreenOcrInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, DesktopScreenOcrInputSchema),
    policyDescriptor: {
      toolName: "desktop_screen_ocr",
      category: "desktop",
      operation: "read",
      isMutation: false,
      reversibility: "reversible_snapshot",
      requiresDriver: true,
      requiredFeatureFlag: "desktop_control",
      inputSchema: DesktopScreenOcrInputSchema,
      assertRuntimePermits: (input, state, stage) => {
        if (state.features?.desktop_control === false) {
          throw new PolicyGuardError(
            "FEATURE_DISABLED",
            "Feature 'desktop_control' is disabled in config.yaml",
            { stage },
          );
        }
        if (input.cloud_vlm) {
          if (state.features?.cloud_vlm_ocr !== true) {
            throw new PolicyGuardError(
              "FEATURE_DISABLED",
              "Opt-in Cloud VLM OCR upload is disabled in config.yaml (features.cloud_vlm_ocr=false)",
              { stage },
            );
          }
          if (state.localOnly) {
            throw new PolicyGuardError(
              "LOCAL_ONLY_BLOCKED",
              "Cloud VLM screenshot upload is blocked while Local-Only Mode is active",
              { stage },
            );
          }
        }
      },
      extractTargets: (input) => ({
        ...(input.hwnd !== undefined ? { windows: [{ hwnd: input.hwnd }] } : {}),
      }),
      validateResolvedTargets: ({ input, canonicalWindows, stage }) => {
        if (input.hwnd !== undefined && input.expected_pid !== undefined) {
          assertResolvedWindowPidMatches(canonicalWindows, input.hwnd, input.expected_pid, stage);
        }
      },
      classifyRisk: ({ input }) => {
        if (input.cloud_vlm) {
          return {
            baseTier: 3,
            riskTrigger: "CLOUD_VLM_UPLOAD",
            reversibility: "irreversible",
            reason: "Cloud VLM screenshot upload requires Tier 3 Approve Once",
          };
        }
        return {
          baseTier: 1,
          reversibility: "reversible_snapshot",
          reason: "Local on-device Windows.Media.Ocr (zero network calls)",
        };
      },
      taintOutputOnSuccess: ({ input, output }) => {
        const exe =
          typeof output.exe_name === "string" && output.exe_name.length > 0
            ? output.exe_name
            : "screen";
        const source = input.hwnd ? `desktop:ocr:${exe}:${input.hwnd}` : "desktop:ocr:screen";
        const wrapped = typeof output.untrusted_ocr === "string" ? output.untrusted_ocr : "";
        return {
          untrustedSource: source,
          preWrappedText: wrapped,
        };
      },
    },
    execute: async (execCtx, runtime) => {
      const driver = getReadyDriver(runtime);
      const effectivePolicy = getEffectivePolicy(runtime);
      let meta: WindowMeta | null = null;
      if (execCtx.input.hwnd !== undefined && execCtx.input.expected_pid !== undefined) {
        meta = await verifyLiveWindowBeforeExecution(
          driver,
          execCtx.input.hwnd,
          execCtx.input.expected_pid,
          effectivePolicy,
          8,
        );
      }

      let tmpPngPath: string | null = null;
      try {
        if (execCtx.input.cloud_vlm) {
          const tmpDir = runtime.tmpDir;
          if (!tmpDir) {
            throw new PolicyGuardError(
              "FEATURE_DISABLED",
              "Cloud VLM capture requires daemon private tmp_dir",
              { stage: 8 },
            );
          }
          if (execCtx.input.hwnd !== undefined && execCtx.input.expected_pid !== undefined) {
            const cap = await driver.capture.windowPngTmp({
              hwnd: execCtx.input.hwnd,
              expected_pid: execCtx.input.expected_pid,
              ...(execCtx.input.crop !== undefined ? { crop: execCtx.input.crop } : {}),
              tmp_dir: tmpDir,
            });
            tmpPngPath = cap.path;
          } else {
            const cap = await driver.screen.capture({
              ...(execCtx.input.region !== undefined ? { region: execCtx.input.region } : {}),
              ...(execCtx.input.crop !== undefined ? { crop: execCtx.input.crop } : {}),
              output: "temp_file",
              tmp_dir: tmpDir,
            });
            tmpPngPath = cap.path ?? null;
          }
        }

        const ocrRes = await driver.screen.ocr({
          ...(execCtx.input.hwnd !== undefined ? { hwnd: execCtx.input.hwnd } : {}),
          ...(execCtx.input.expected_pid !== undefined
            ? { expected_pid: execCtx.input.expected_pid }
            : {}),
          ...(execCtx.input.region !== undefined ? { region: execCtx.input.region } : {}),
          ...(execCtx.input.crop !== undefined ? { crop: execCtx.input.crop } : {}),
          ...(execCtx.input.lang !== undefined ? { lang: execCtx.input.lang } : {}),
        });

        const safeText = runtime.redactor.redactText(ocrRes.text).text;
        const safeLines = ocrRes.lines.map((line) => ({
          text: runtime.redactor.redactText(line.text).text,
          bbox: [...line.bbox],
        }));
        const safeExe = meta ? runtime.redactor.redactText(meta.exe_name).text : null;
        const source =
          execCtx.input.hwnd !== undefined
            ? `desktop:ocr:${safeExe ?? "screen"}:${execCtx.input.hwnd}`
            : "desktop:ocr:screen";
        const ocrCombined = `${safeText}\n\nLines JSON:\n${JSON.stringify(safeLines)}`;
        const wrappedOcr = tagUntrustedIngress({
          content: ocrCombined,
          source,
          spanId: execCtx.context.span_id,
        }).wrapped;

        return {
          width: ocrRes.width,
          height: ocrRes.height,
          language: ocrRes.language,
          line_count: safeLines.length,
          engine: "windows_media_ocr",
          bounds: execCtx.input.crop ?? execCtx.input.region ?? meta?.bounds ?? null,
          cloud_vlm: execCtx.input.cloud_vlm,
          exe_name: safeExe,
          hwnd: meta?.hwnd ?? execCtx.input.hwnd ?? null,
          untrusted_ocr: wrappedOcr,
        };
      } catch (err) {
        throw mapDriverRpcErrorToPolicyError(err, 8);
      } finally {
        if (tmpPngPath !== null) {
          await fs.unlink(tmpPngPath).catch(() => {});
        }
      }
    },
  };

  const inputHandoff: McpToolDefinition<DesktopInputHandoffInput, Record<string, unknown>> = {
    name: "desktop_input_handoff",
    aliases: ["blackveil_desktop_input_handoff", "blackveil_desktop_foreground_input"],
    description:
      "Gated Tier-3 foreground SendInput (CURSOR_HANDOFF) with >= 500 ms arming delay, physical mouse/keyboard override instant abort, guaranteed modifier reset, and hwnd/expected_pid TOCTOU verification.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    profiles: ["operator", "full"],
    inputZodSchema: DesktopInputHandoffInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, DesktopInputHandoffInputSchema),
    policyDescriptor: {
      toolName: "desktop_input_handoff",
      category: "desktop",
      operation: "exec",
      isMutation: true,
      reversibility: "irreversible",
      requiresDriver: true,
      requiredFeatureFlag: "desktop_control",
      inputSchema: DesktopInputHandoffInputSchema,
      assertRuntimePermits: (_input, state, stage) => {
        if (state.features?.desktop_control === false) {
          throw new PolicyGuardError(
            "FEATURE_DISABLED",
            "Feature 'desktop_control' is disabled in config.yaml",
            { stage },
          );
        }
        if (state.features?.desktop_input_handoff === false) {
          throw new PolicyGuardError(
            "FEATURE_DISABLED",
            "Feature 'desktop_input_handoff' is disabled in config.yaml",
            { stage },
          );
        }
      },
      extractTargets: (input) => ({
        windows: [{ hwnd: input.hwnd }],
      }),
      validateResolvedTargets: ({ input, canonicalWindows, stage }) => {
        assertResolvedWindowPidMatches(canonicalWindows, input.hwnd, input.expected_pid, stage);
      },
      classifyRisk: () => ({
        baseTier: 3,
        riskTrigger: "CURSOR_HANDOFF",
        reversibility: "irreversible",
        reason: "Foreground SendInput (CURSOR_HANDOFF) strictly requires Tier 3 Approve Once",
      }),
    },
    execute: async (execCtx, runtime) => {
      if (execCtx.signal.aborted) {
        throw new PolicyGuardError(
          "IDLE_TIMEOUT",
          "CURSOR_HANDOFF aborted prior to driver dispatch",
          { stage: 8 },
        );
      }

      const driver = getReadyDriver(runtime);
      const effectivePolicy = getEffectivePolicy(runtime);
      const meta = await verifyLiveWindowBeforeExecution(
        driver,
        execCtx.input.hwnd,
        execCtx.input.expected_pid,
        effectivePolicy,
        8,
      );

      const armingDelayMs = Math.max(
        DESKTOP_LIMITS.MIN_HANDOFF_ARMING_DELAY_MS,
        execCtx.input.arming_delay_ms,
      );
      const handoffId = `hnd_${deriveShortId(execCtx.context.span_id)}_${randomBytes(3).toString("hex")}`;

      let handoffClaimed = false;
      runtime.onHandoffStateChange?.({
        action: "claim",
        state: {
          handoff_id: handoffId,
          hwnd: meta.hwnd,
          expected_pid: meta.pid,
          action_type: execCtx.input.action_type,
          state: "arming",
          arming_delay_ms: armingDelayMs,
          started_at: new Date().toISOString(),
        },
      });
      handoffClaimed = true;

      try {
        const res = await driver.input.handoff(
          {
            handoff_id: handoffId,
            hwnd: meta.hwnd,
            expected_pid: execCtx.input.expected_pid,
            action_type: execCtx.input.action_type,
            arming_delay_ms: armingDelayMs,
            timeout_ms: execCtx.input.timeout_ms,
            mouse_threshold_px: execCtx.input.mouse_threshold_px,
            ...(execCtx.input.x !== undefined ? { x: execCtx.input.x } : {}),
            ...(execCtx.input.y !== undefined ? { y: execCtx.input.y } : {}),
            ...(execCtx.input.text !== undefined ? { text: execCtx.input.text } : {}),
            ...(execCtx.input.keys !== undefined ? { keys: execCtx.input.keys } : {}),
            ...(execCtx.input.delta_x !== undefined ? { delta_x: execCtx.input.delta_x } : {}),
            ...(execCtx.input.delta_y !== undefined ? { delta_y: execCtx.input.delta_y } : {}),
          },
          { signal: execCtx.signal },
        );

        return {
          ok: res.ok,
          handoff_id: res.handoff_id,
          hwnd: meta.hwnd,
          expected_pid: execCtx.input.expected_pid,
          action_type: execCtx.input.action_type,
          arming_delay_ms: res.arming_delay_ms,
          executed: res.executed,
        };
      } catch (err) {
        if (execCtx.signal.aborted) {
          await driver.input
            .abort({ handoff_id: handoffId, reason: "abort_signal" })
            .catch(() => {});
        }
        throw mapDriverRpcErrorToPolicyError(err, 8);
      } finally {
        if (handoffClaimed) {
          runtime.onHandoffStateChange?.({ action: "release", handoff_id: handoffId });
        }
      }
    },
  };

  return [listWindows, inspectTree, invokePattern, screenOcr, inputHandoff] as McpToolDefinition[];
}
