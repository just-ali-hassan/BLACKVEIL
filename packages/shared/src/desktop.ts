import { z } from "zod";

/**
 * Shared desktop & driver IPC safety bounds matching `drivers/common/src/lib.rs`.
 */
export const DESKTOP_LIMITS = {
  MAX_UIA_DEPTH: 6,
  MAX_UIA_NODES: 400,
  DEFAULT_UIA_TIMEOUT_MS: 4_000,
  MAX_UIA_TIMEOUT_MS: 10_000,
  MAX_INLINE_CAPTURE_BYTES: 512 * 1024,
  MAX_TMP_CAPTURE_BYTES: 8 * 1024 * 1024,
  MAX_CAPTURE_DIMENSION: 4096,
  MAX_INPUT_TEXT_LEN: 4096,
  MIN_HANDOFF_ARMING_DELAY_MS: 500,
  DEFAULT_HANDOFF_TIMEOUT_MS: 10_000,
  MAX_HANDOFF_TIMEOUT_MS: 30_000,
  DEFAULT_MOUSE_THRESHOLD_PX: 12,
} as const;

/**
 * Canonical desktop driver error symbols mapped to JSON-RPC domain codes (`-32000..-32099`).
 */
export const DRIVER_DESKTOP_ERROR_CODES = [
  "WINDOW_STALE",
  "UIPI_ELEVATED_WINDOW",
  "ELEMENT_STALE",
  "PATTERN_UNSUPPORTED",
  "BLACKLIST_DENIED",
  "LOCKED_SESSION",
  "FEATURE_DISABLED",
  "WINDOW_CHANGED",
  "HANDOFF_NOT_ACTIVE",
  "PHYSICAL_OVERRIDE_ABORT",
  "OCR_UNAVAILABLE",
  "CAPTURE_FAILED",
] as const;

export const DriverDesktopErrorCodeSchema = z.enum(DRIVER_DESKTOP_ERROR_CODES);
export type DriverDesktopErrorCode = z.infer<typeof DriverDesktopErrorCodeSchema>;

export const DRIVER_DESKTOP_RPC_CODE_MAP: Record<number, DriverDesktopErrorCode> = {
  [-32010]: "WINDOW_STALE",
  [-32011]: "UIPI_ELEVATED_WINDOW",
  [-32012]: "ELEMENT_STALE",
  [-32013]: "PATTERN_UNSUPPORTED",
  [-32014]: "BLACKLIST_DENIED",
  [-32015]: "LOCKED_SESSION",
  [-32016]: "FEATURE_DISABLED",
  [-32017]: "WINDOW_CHANGED",
  [-32020]: "HANDOFF_NOT_ACTIVE",
  [-32021]: "PHYSICAL_OVERRIDE_ABORT",
  [-32040]: "OCR_UNAVAILABLE",
  [-32041]: "CAPTURE_FAILED",
};

export const HwndStringSchema = z
  .string()
  .regex(/^(?:0x[0-9a-fA-F]{1,16}|[1-9][0-9]*)$/, "Expected non-zero hex or decimal HWND");

export const WindowBoundsSchema = z
  .object({
    x: z.number().int(),
    y: z.number().int(),
    width: z.number().int(),
    height: z.number().int(),
  })
  .strict();

export type WindowBounds = z.infer<typeof WindowBoundsSchema>;

export const WindowMetaSchema = z
  .object({
    hwnd: z.string().min(1),
    pid: z.number().int().nonnegative(),
    exe_name: z.string(),
    process_name: z.string().default(""),
    exe_path: z.string(),
    title: z.string(),
    class_name: z.string(),
    is_elevated: z.boolean(),
    blacklisted: z.boolean().default(false),
    is_foreground: z.boolean().optional(),
    bounds: WindowBoundsSchema,
  })
  .strict();

export type WindowMeta = z.infer<typeof WindowMetaSchema>;

export const ListWindowsParamsSchema = z
  .object({
    visible_only: z.boolean().optional(),
  })
  .strict();

export type ListWindowsParams = z.infer<typeof ListWindowsParamsSchema>;

export const ListWindowsResultSchema = z
  .object({
    windows: z.array(WindowMetaSchema),
  })
  .strict();

export type ListWindowsResult = z.infer<typeof ListWindowsResultSchema>;

export const GetWindowMetaParamsSchema = z
  .object({
    hwnd: HwndStringSchema,
  })
  .strict();

export type GetWindowMetaParams = z.infer<typeof GetWindowMetaParamsSchema>;

export const InspectTreeParamsSchema = z
  .object({
    hwnd: HwndStringSchema,
    expected_pid: z.number().int().positive(),
    max_depth: z.number().int().min(1).max(DESKTOP_LIMITS.MAX_UIA_DEPTH).optional(),
    max_nodes: z.number().int().min(1).max(DESKTOP_LIMITS.MAX_UIA_NODES).optional(),
    timeout_ms: z.number().int().min(100).max(DESKTOP_LIMITS.MAX_UIA_TIMEOUT_MS).optional(),
  })
  .strict();

export type InspectTreeParams = z.infer<typeof InspectTreeParamsSchema>;

export interface UiaNode {
  runtime_id: number[];
  role: string;
  control_type: string;
  name: string;
  automation_id?: string | undefined;
  value?: string | undefined;
  patterns: string[];
  bounds: WindowBounds;
  is_enabled: boolean;
  is_offscreen: boolean;
  children?: UiaNode[] | undefined;
}

export const UiaNodeSchema: z.ZodType<UiaNode> = z.lazy(() =>
  z
    .object({
      runtime_id: z.array(z.number().int()),
      role: z.string(),
      control_type: z.string().default(""),
      name: z.string(),
      automation_id: z.string().optional(),
      value: z.string().optional(),
      patterns: z.array(z.string()),
      bounds: WindowBoundsSchema,
      is_enabled: z.boolean().default(true),
      is_offscreen: z.boolean().default(false),
      children: z.array(UiaNodeSchema).optional(),
    })
    .strict(),
);

export const InspectTreeResultSchema = z
  .object({
    hwnd: z.string().min(1),
    pid: z.number().int().positive(),
    truncated: z.boolean(),
    nodes: z.array(UiaNodeSchema),
  })
  .strict();

export type InspectTreeResult = z.infer<typeof InspectTreeResultSchema>;

export const UiaPatternSchema = z.enum(["Invoke", "Value", "Toggle", "SelectionItem", "Scroll"]);

export type UiaPattern = z.infer<typeof UiaPatternSchema>;

export const InvokePatternParamsSchema = z
  .object({
    hwnd: HwndStringSchema,
    expected_pid: z.number().int().positive(),
    runtime_id: z.array(z.number().int()).min(1).max(16),
    pattern: UiaPatternSchema,
    value: z.string().max(DESKTOP_LIMITS.MAX_INPUT_TEXT_LEN).optional(),
  })
  .strict();

export type InvokePatternParams = z.infer<typeof InvokePatternParamsSchema>;

export const CropRectSchema = z.tuple([
  z.number().int(),
  z.number().int(),
  z.number().int().positive().max(DESKTOP_LIMITS.MAX_CAPTURE_DIMENSION),
  z.number().int().positive().max(DESKTOP_LIMITS.MAX_CAPTURE_DIMENSION),
]);

export const ScreenCaptureOutputSchema = z.enum(["inline_base64", "temp_file"]);
export type ScreenCaptureOutput = z.infer<typeof ScreenCaptureOutputSchema>;

export const ScreenCaptureParamsSchema = z
  .object({
    hwnd: HwndStringSchema.optional(),
    expected_pid: z.number().int().positive().optional(),
    region: CropRectSchema.optional(),
    crop: CropRectSchema.optional(),
    output: ScreenCaptureOutputSchema.default("inline_base64"),
    tmp_dir: z.string().min(1).optional(),
    max_bytes: z.number().int().positive().max(DESKTOP_LIMITS.MAX_TMP_CAPTURE_BYTES).optional(),
  })
  .strict()
  .refine((val) => val.hwnd === undefined || val.expected_pid !== undefined, {
    message: "expected_pid is required when hwnd is provided",
    path: ["expected_pid"],
  });

export type ScreenCaptureParams = z.infer<typeof ScreenCaptureParamsSchema>;

export const ScreenCaptureResultSchema = z
  .object({
    width: z.number().int().positive(),
    height: z.number().int().positive(),
    format: z.string().min(1),
    size_bytes: z.number().int().nonnegative(),
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
    png_base64: z.string().optional(),
    path: z.string().optional(),
  })
  .strict();

export type ScreenCaptureResult = z.infer<typeof ScreenCaptureResultSchema>;

export const CaptureWindowPngTmpParamsSchema = z
  .object({
    hwnd: HwndStringSchema,
    expected_pid: z.number().int().positive(),
    crop: CropRectSchema.optional(),
    tmp_dir: z.string().min(1).optional(),
  })
  .strict();

export type CaptureWindowPngTmpParams = z.infer<typeof CaptureWindowPngTmpParamsSchema>;

export const CaptureWindowPngTmpResultSchema = z
  .object({
    path: z.string().min(1),
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
    width: z.number().int().positive(),
    height: z.number().int().positive(),
    size_bytes: z.number().int().nonnegative(),
  })
  .strict();

export type CaptureWindowPngTmpResult = z.infer<typeof CaptureWindowPngTmpResultSchema>;

export const ScreenOcrParamsSchema = z
  .object({
    hwnd: HwndStringSchema.optional(),
    expected_pid: z.number().int().positive().optional(),
    region: CropRectSchema.optional(),
    crop: CropRectSchema.optional(),
    lang: z.string().min(1).max(32).optional(),
  })
  .strict()
  .refine((val) => val.hwnd === undefined || val.expected_pid !== undefined, {
    message: "expected_pid is required when hwnd is provided",
    path: ["expected_pid"],
  });

export type ScreenOcrParams = z.infer<typeof ScreenOcrParamsSchema>;

export const CaptureWindowOcrParamsSchema = z
  .object({
    hwnd: HwndStringSchema,
    expected_pid: z.number().int().positive(),
    lang: z.string().min(1).max(32).optional(),
    crop: CropRectSchema.optional(),
  })
  .strict();

export type CaptureWindowOcrParams = z.infer<typeof CaptureWindowOcrParamsSchema>;

export const OcrLineSchema = z
  .object({
    text: z.string(),
    bbox: z.tuple([z.number().int(), z.number().int(), z.number().int(), z.number().int()]),
  })
  .strict();

export type OcrLine = z.infer<typeof OcrLineSchema>;

export const CaptureWindowOcrResultSchema = z
  .object({
    width: z.number().int().nonnegative(),
    height: z.number().int().nonnegative(),
    language: z.string().default(""),
    text: z.string(),
    lines: z.array(OcrLineSchema),
  })
  .strict();

export type CaptureWindowOcrResult = z.infer<typeof CaptureWindowOcrResultSchema>;

export const InputActionKindSchema = z.enum(["click", "double_click", "type", "hotkey", "scroll"]);

export type InputActionKind = z.infer<typeof InputActionKindSchema>;

export const InputHandoffParamsSchema = z
  .object({
    handoff_id: z.string().min(1).max(128),
    hwnd: HwndStringSchema,
    expected_pid: z.number().int().positive(),
    action_type: InputActionKindSchema,
    arming_delay_ms: z.number().int().nonnegative().optional(),
    timeout_ms: z.number().int().positive().max(DESKTOP_LIMITS.MAX_HANDOFF_TIMEOUT_MS).optional(),
    mouse_threshold_px: z.number().int().min(1).max(200).optional(),
    x: z.number().int().optional(),
    y: z.number().int().optional(),
    text: z.string().max(DESKTOP_LIMITS.MAX_INPUT_TEXT_LEN).optional(),
    keys: z.array(z.string().min(1).max(32)).min(1).max(6).optional(),
    delta_x: z.number().int().optional(),
    delta_y: z.number().int().optional(),
  })
  .strict();

export type InputHandoffParams = z.infer<typeof InputHandoffParamsSchema>;

export const InputHandoffResultSchema = z
  .object({
    ok: z.boolean(),
    handoff_id: z.string().min(1),
    arming_delay_ms: z.number().int().min(DESKTOP_LIMITS.MIN_HANDOFF_ARMING_DELAY_MS),
    executed: z.boolean(),
  })
  .strict();

export type InputHandoffResult = z.infer<typeof InputHandoffResultSchema>;

export const InputAbortParamsSchema = z
  .object({
    handoff_id: z.string().min(1).max(128).optional(),
    reason: z.string().max(256).optional(),
  })
  .strict();

export type InputAbortParams = z.infer<typeof InputAbortParamsSchema>;

export const InputAbortResultSchema = z
  .object({
    aborted: z.boolean(),
    handoff_id: z.string().optional(),
    released_keys: z.array(z.string()),
  })
  .strict();

export type InputAbortResult = z.infer<typeof InputAbortResultSchema>;

export const StartHandoffMonitorParamsSchema = z
  .object({
    handoff_id: z.string().min(1).max(128),
    expected_hwnd: HwndStringSchema,
    expected_pid: z.number().int().positive(),
    arming_delay_ms: z.number().int().nonnegative().optional(),
    mouse_threshold_px: z.number().int().min(1).max(200).optional(),
  })
  .strict();

export type StartHandoffMonitorParams = z.infer<typeof StartHandoffMonitorParamsSchema>;

export const StartHandoffMonitorResultSchema = z
  .object({
    active: z.boolean(),
  })
  .strict();

export type StartHandoffMonitorResult = z.infer<typeof StartHandoffMonitorResultSchema>;

export const InputActionParamsSchema = z
  .object({
    handoff_id: z.string().min(1).max(128),
    expected_hwnd: HwndStringSchema,
    expected_pid: z.number().int().positive(),
    action: InputActionKindSchema,
    x: z.number().int().optional(),
    y: z.number().int().optional(),
    text: z.string().max(DESKTOP_LIMITS.MAX_INPUT_TEXT_LEN).optional(),
    keys: z.array(z.string().min(1).max(32)).min(1).max(6).optional(),
    delta_x: z.number().int().optional(),
    delta_y: z.number().int().optional(),
  })
  .strict();

export type InputActionParams = z.infer<typeof InputActionParamsSchema>;

export const StopHandoffMonitorParamsSchema = z
  .object({
    handoff_id: z.string().min(1).max(128),
  })
  .strict();

export type StopHandoffMonitorParams = z.infer<typeof StopHandoffMonitorParamsSchema>;

export const InputArmingNotificationSchema = z
  .object({
    handoff_id: z.string().min(1),
    hwnd: z.string().min(1),
    expected_pid: z.number().int().positive(),
    arming_delay_ms: z.number().int().min(DESKTOP_LIMITS.MIN_HANDOFF_ARMING_DELAY_MS),
    ts_ms: z.number().int().nonnegative(),
  })
  .strict();

export type InputArmingNotification = z.infer<typeof InputArmingNotificationSchema>;
