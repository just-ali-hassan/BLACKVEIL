import type {
  CaptureWindowOcrParams,
  CaptureWindowOcrResult,
  CaptureWindowPngTmpParams,
  CaptureWindowPngTmpResult,
  DriverDesktopErrorCode,
  GetWindowMetaParams,
  InputAbortParams,
  InputAbortResult,
  InputActionKind,
  InputActionParams,
  InputArmingNotification,
  InputHandoffParams,
  InputHandoffResult,
  InspectTreeParams,
  InspectTreeResult,
  InvokePatternParams,
  ListWindowsParams,
  ListWindowsResult,
  OcrLine,
  ScreenCaptureOutput,
  ScreenCaptureParams,
  ScreenCaptureResult,
  ScreenOcrParams,
  StartHandoffMonitorParams,
  StartHandoffMonitorResult,
  StopHandoffMonitorParams,
  UiaNode,
  UiaPattern,
  WindowBounds,
  WindowMeta,
} from "@blackveil/shared";

export type {
  CaptureWindowOcrParams,
  CaptureWindowOcrResult,
  CaptureWindowPngTmpParams,
  CaptureWindowPngTmpResult,
  DriverDesktopErrorCode,
  GetWindowMetaParams,
  InputAbortParams,
  InputAbortResult,
  InputActionKind,
  InputActionParams,
  InputArmingNotification,
  InputHandoffParams,
  InputHandoffResult,
  InspectTreeParams,
  InspectTreeResult,
  InvokePatternParams,
  ListWindowsParams,
  ListWindowsResult,
  OcrLine,
  ScreenCaptureOutput,
  ScreenCaptureParams,
  ScreenCaptureResult,
  ScreenOcrParams,
  StartHandoffMonitorParams,
  StartHandoffMonitorResult,
  StopHandoffMonitorParams,
  UiaNode,
  UiaPattern,
  WindowBounds,
  WindowMeta,
};

export const DRIVER_PROTOCOL_VERSION = 1 as const;
export const DRIVER_MAX_FRAME_BYTES = 1024 * 1024;
export const DRIVER_STDERR_MAX_LINE_BYTES = 16 * 1024;

export type DriverClientStatus = "stopped" | "starting" | "ready" | "restarting" | "safe_mode";

export interface JsonRpcErrorPayload {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcResponseFrame {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: JsonRpcErrorPayload;
}

export interface JsonRpcNotificationFrame {
  jsonrpc: "2.0";
  method: string;
  params: unknown;
}

export interface DriverPingParams {
  ts_ms: number;
}

export interface DriverPingResult {
  ts_ms: number;
  uptime_ms: number;
  active_jobs: number;
  active_handoff: boolean;
}

export interface HotkeyStatus {
  registered: boolean;
  chord: string;
}

export interface DriverCapabilitiesResult {
  protocol_version: number;
  driver_version: string;
  pid: number;
  os: string;
  arch: string;
  traits: string[];
  hotkey: HotkeyStatus;
  ocr_languages: string[];
}

export interface DriverShutdownParams {
  timeout_ms?: number;
}

export interface DriverShutdownResult {
  terminated_jobs: number;
}

export interface OkResult {
  ok: boolean;
}

export type StdinEncoding = "utf8" | "base64";

export interface ProcSpawnParams {
  span_id: string;
  cmd: string;
  args?: string[];
  cwd: string;
  env_allowlist?: string[];
  env_overrides?: Record<string, string>;
  pty?: boolean;
  cols?: number;
  rows?: number;
}

export interface ProcSpawnResult {
  job_id: string;
  pid: number;
}

export interface ProcWriteStdinParams {
  job_id: string;
  data: string;
  encoding: StdinEncoding;
  close_stdin?: boolean;
}

export interface ProcWriteStdinResult {
  bytes_written: number;
}

export interface ProcResizePtyParams {
  job_id: string;
  cols: number;
  rows: number;
}

export interface ProcKillJobParams {
  job_id: string;
  reason: string;
}

export interface ProcKillJobResult {
  terminated: boolean;
}

export interface ProcKillAllParams {
  reason: string;
}

export interface ProcKillAllResult {
  terminated_jobs: number;
  active_handoff_aborted: boolean;
}

export interface HotkeyRegisterParams {
  chord?: string;
  fallbacks?: string[];
}

export interface HotkeyRegisterResult {
  registered: boolean;
  active_chord: string;
}

export interface ResetModifiersResult {
  released_keys: string[];
}

export interface SecretGetParams {
  key: string;
}

export interface SecretGetResult {
  found: boolean;
  value?: string;
}

export interface SecretSetParams {
  key: string;
  value: string;
}

export interface SecretDeleteParams {
  key: string;
}

export interface SecretDeleteResult {
  deleted: boolean;
}

export interface SecretListKeysResult {
  keys: string[];
}

export interface ToastShowApprovalParams {
  approval_id: string;
  agent_name: string;
  risk_trigger: string;
  reversibility: string;
  summary: string;
  expires_at_ms: number;
}

export interface ToastShowApprovalResult {
  shown: boolean;
}

export interface ToastDismissParams {
  approval_id: string;
}

export interface KillTriggeredNotification {
  source: string;
  chord: string;
  terminated_jobs: number;
  active_handoff_aborted: boolean;
  ts_ms: number;
}

export type ToastActionKind = "deny" | "inspect";

export interface ToastActionNotification {
  approval_id: string;
  action: ToastActionKind;
  ts_ms: number;
}

export type ProcOutputStream = "stdout" | "stderr" | "pty";

export interface ProcOutputNotification {
  job_id: string;
  span_id: string;
  stream: ProcOutputStream;
  seq: number;
  encoding: StdinEncoding;
  chunk: string;
  truncated?: boolean;
}

export type JobKilledBy = "normal" | "kill_job" | "kill_all" | "hotkey" | "idle_timeout";

export interface JobExitedNotification {
  job_id: string;
  span_id: string;
  exit_code: number;
  killed_by: JobKilledBy;
  duration_ms: number;
}

export type HandoffAbortTrigger =
  | "mouse_move"
  | "key_press"
  | "hotkey"
  | "api_abort"
  | "window_drift"
  | "blacklist_popup"
  | "timeout";

export interface HandoffUserAbortNotification {
  handoff_id: string;
  trigger: HandoffAbortTrigger;
  ts_ms: number;
}

export interface DriverStderrRecord {
  raw: string;
  parsed: Record<string, unknown> | null;
  truncated: boolean;
  redactionCount: number;
}

export interface DriverRpcLogEntry {
  rpcId: string;
  method: string;
  phase: "request" | "response" | "error";
  durationMs?: number;
  errorCode?: number;
  errorMessage?: string;
  params?: unknown;
  result?: unknown;
}

export class DriverRpcError extends Error {
  readonly code: number;
  readonly errorCode?: string | undefined;
  readonly data: unknown;

  constructor(code: number, message: string, data?: unknown, errorCode?: string) {
    super(message);
    this.name = "DriverRpcError";
    this.code = code;
    this.errorCode = errorCode;
    this.data = data;
  }
}

export class DriverProtocolMismatchError extends Error {
  readonly code = "PROTOCOL_MISMATCH" as const;

  constructor(message: string) {
    super(message);
    this.name = "DriverProtocolMismatchError";
  }
}

export class DriverUnavailableError extends Error {
  readonly code = "DRIVER_UNAVAILABLE" as const;

  constructor(message: string) {
    super(message);
    this.name = "DriverUnavailableError";
  }
}

export class DriverTimeoutError extends Error {
  readonly method: string;
  readonly timeoutMs: number;

  constructor(method: string, timeoutMs: number) {
    super(`Driver RPC call '${method}' timed out after ${timeoutMs} ms`);
    this.name = "DriverTimeoutError";
    this.method = method;
    this.timeoutMs = timeoutMs;
  }
}
