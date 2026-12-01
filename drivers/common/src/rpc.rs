//! Serde JSON-RPC 2.0 NDJSON frames and platform-neutral method DTOs (`docs/API.md` §4).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::JsonRpcError;

/// JSON-RPC 2.0 protocol version string.
pub const JSONRPC_VERSION: &str = "2.0";

/// JSON-RPC 2.0 request identifier (string or signed integer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestId {
    String(String),
    Number(i64),
}

/// Inbound JSON-RPC 2.0 request frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<RequestId>,
    pub method: String,
    #[serde(default = "default_null_value")]
    pub params: serde_json::Value,
}

fn default_null_value() -> serde_json::Value {
    serde_json::Value::Null
}

/// Outbound JSON-RPC 2.0 response frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Option<RequestId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Builds a successful JSON-RPC 2.0 response frame.
    #[must_use]
    pub fn ok(id: Option<RequestId>, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Builds an error JSON-RPC 2.0 response frame.
    #[must_use]
    pub fn err(id: Option<RequestId>, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// Outbound unsolicited JSON-RPC 2.0 notification frame (no `id`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcNotification {
    pub jsonrpc: String,
    pub method: String,
    pub params: serde_json::Value,
}

impl JsonRpcNotification {
    /// Builds a JSON-RPC 2.0 notification frame.
    #[must_use]
    pub fn new(method: impl Into<String>, params: serde_json::Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            method: method.into(),
            params,
        }
    }
}

/// Priority lane for outbound `stdout` serialization (`docs/API.md` §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PriorityLane {
    /// Safety/control frames (`driver.kill_triggered`, `driver.handoff_user_abort`,
    /// `driver.toast_action`, `driver.ping`, `driver.capabilities`, `driver.shutdown`).
    Priority,
    /// Standard RPC responses and `driver.proc_output` streaming notifications.
    Standard,
}

/// Outbound frame queued for the sole `stdout` writer thread.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OutboundFrame {
    Response(JsonRpcResponse),
    Notification(JsonRpcNotification),
}

// ---------------------------------------------------------------------------
// Core driver lifecycle DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverPingParams {
    pub ts_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverPingResult {
    pub ts_ms: u64,
    pub uptime_ms: u64,
    pub active_jobs: usize,
    pub active_handoff: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverCapabilitiesParams {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotkeyStatus {
    pub registered: bool,
    pub chord: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverCapabilitiesResult {
    pub protocol_version: u32,
    pub driver_version: String,
    pub pid: u32,
    pub os: String,
    pub arch: String,
    pub traits: Vec<String>,
    pub hotkey: HotkeyStatus,
    pub ocr_languages: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverShutdownParams {
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverShutdownResult {
    pub terminated_jobs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OkResult {
    pub ok: bool,
}

impl OkResult {
    /// Returns `{ "ok": true }`.
    #[must_use]
    pub const fn success() -> Self {
        Self { ok: true }
    }
}

// ---------------------------------------------------------------------------
// ProcessSupervisor DTOs (`proc.*`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcSpawnParams {
    pub span_id: String,
    pub cmd: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub cwd: String,
    #[serde(default)]
    pub env_allowlist: Vec<String>,
    #[serde(default)]
    pub env_overrides: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub pty: bool,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcSpawnResult {
    pub job_id: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdinEncoding {
    Utf8,
    Base64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcWriteStdinParams {
    pub job_id: String,
    pub data: String,
    pub encoding: StdinEncoding,
    #[serde(default)]
    pub close_stdin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcWriteStdinResult {
    pub bytes_written: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcResizePtyParams {
    pub job_id: String,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcKillJobParams {
    pub job_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcKillJobResult {
    pub terminated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcKillAllParams {
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcKillAllResult {
    pub terminated_jobs: usize,
    pub active_handoff_aborted: bool,
}

// ---------------------------------------------------------------------------
// UiAutomationBackend DTOs (`uia.*`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListWindowsParams {
    #[serde(default)]
    pub visible_only: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowBounds {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowMeta {
    pub hwnd: String,
    pub pid: u32,
    pub exe_name: String,
    #[serde(default)]
    pub process_name: String,
    pub exe_path: String,
    pub title: String,
    pub class_name: String,
    pub is_elevated: bool,
    #[serde(default)]
    pub blacklisted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_foreground: Option<bool>,
    pub bounds: WindowBounds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListWindowsResult {
    pub windows: Vec<WindowMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetWindowMetaParams {
    pub hwnd: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectTreeParams {
    pub hwnd: String,
    pub expected_pid: u32,
    #[serde(default)]
    pub max_depth: Option<u32>,
    #[serde(default)]
    pub max_nodes: Option<u32>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiaNode {
    pub runtime_id: Vec<i32>,
    pub role: String,
    #[serde(default)]
    pub control_type: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub patterns: Vec<String>,
    pub bounds: WindowBounds,
    #[serde(default = "default_true")]
    pub is_enabled: bool,
    #[serde(default)]
    pub is_offscreen: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<UiaNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectTreeResult {
    pub hwnd: String,
    pub pid: u32,
    pub truncated: bool,
    pub nodes: Vec<UiaNode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiaPattern {
    Invoke,
    Value,
    Toggle,
    SelectionItem,
    Scroll,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvokePatternParams {
    pub hwnd: String,
    pub expected_pid: u32,
    pub runtime_id: Vec<i32>,
    pub pattern: UiaPattern,
    #[serde(default)]
    pub value: Option<String>,
}

// ---------------------------------------------------------------------------
// InputBackend DTOs (`input.*`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartHandoffMonitorParams {
    pub handoff_id: String,
    pub expected_hwnd: String,
    pub expected_pid: u32,
    #[serde(default)]
    pub arming_delay_ms: Option<u64>,
    #[serde(default)]
    pub mouse_threshold_px: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartHandoffMonitorResult {
    pub active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputActionKind {
    Click,
    DoubleClick,
    Type,
    Hotkey,
    Scroll,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InputActionParams {
    pub handoff_id: String,
    pub expected_hwnd: String,
    pub expected_pid: u32,
    pub action: InputActionKind,
    #[serde(default)]
    pub x: Option<i32>,
    #[serde(default)]
    pub y: Option<i32>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub keys: Option<Vec<String>>,
    #[serde(default)]
    pub delta_x: Option<i32>,
    #[serde(default)]
    pub delta_y: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopHandoffMonitorParams {
    pub handoff_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetModifiersResult {
    pub released_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InputHandoffParams {
    pub handoff_id: String,
    pub hwnd: String,
    pub expected_pid: u32,
    pub action_type: InputActionKind,
    #[serde(default)]
    pub arming_delay_ms: Option<u64>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub mouse_threshold_px: Option<u32>,
    #[serde(default)]
    pub x: Option<i32>,
    #[serde(default)]
    pub y: Option<i32>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub keys: Option<Vec<String>>,
    #[serde(default)]
    pub delta_x: Option<i32>,
    #[serde(default)]
    pub delta_y: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputHandoffResult {
    pub ok: bool,
    pub handoff_id: String,
    pub arming_delay_ms: u64,
    pub executed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputAbortParams {
    #[serde(default)]
    pub handoff_id: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputAbortResult {
    pub aborted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_id: Option<String>,
    pub released_keys: Vec<String>,
}

// ---------------------------------------------------------------------------
// ScreenCaptureBackend & OcrBackend DTOs (`capture.*` / `screen.*`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureWindowOcrParams {
    pub hwnd: String,
    pub expected_pid: u32,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub crop: Option<[i32; 4]>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenOcrParams {
    #[serde(default)]
    pub hwnd: Option<String>,
    #[serde(default)]
    pub expected_pid: Option<u32>,
    #[serde(default)]
    pub region: Option<[i32; 4]>,
    #[serde(default)]
    pub crop: Option<[i32; 4]>,
    #[serde(default)]
    pub lang: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcrLine {
    pub text: String,
    pub bbox: [i32; 4],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureWindowOcrResult {
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub language: String,
    pub text: String,
    pub lines: Vec<OcrLine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureWindowPngTmpParams {
    pub hwnd: String,
    pub expected_pid: u32,
    #[serde(default)]
    pub crop: Option<[i32; 4]>,
    #[serde(default)]
    pub tmp_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureWindowPngTmpResult {
    pub path: String,
    pub sha256: String,
    pub width: u32,
    pub height: u32,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenCaptureOutput {
    #[default]
    InlineBase64,
    TempFile,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenCaptureParams {
    #[serde(default)]
    pub hwnd: Option<String>,
    #[serde(default)]
    pub expected_pid: Option<u32>,
    #[serde(default)]
    pub region: Option<[i32; 4]>,
    #[serde(default)]
    pub crop: Option<[i32; 4]>,
    #[serde(default)]
    pub output: ScreenCaptureOutput,
    #[serde(default)]
    pub tmp_dir: Option<String>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenCaptureResult {
    pub width: u32,
    pub height: u32,
    pub format: String,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub png_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

// ---------------------------------------------------------------------------
// HotkeyWatchdog DTOs (`hotkey.*`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotkeyRegisterParams {
    #[serde(default)]
    pub chord: Option<String>,
    #[serde(default)]
    pub fallbacks: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotkeyRegisterResult {
    pub registered: bool,
    pub active_chord: String,
}

// ---------------------------------------------------------------------------
// NotificationBackend DTOs (`toast.*`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToastShowApprovalParams {
    pub approval_id: String,
    pub agent_name: String,
    pub risk_trigger: String,
    pub reversibility: String,
    pub summary: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToastShowApprovalResult {
    pub shown: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToastDismissParams {
    pub approval_id: String,
}

// ---------------------------------------------------------------------------
// SecretStoreBackend DTOs (`secret.*`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretGetParams {
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretGetResult {
    pub found: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretSetParams {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretDeleteParams {
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretDeleteResult {
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretListKeysResult {
    pub keys: Vec<String>,
}

// ---------------------------------------------------------------------------
// Unsolicited Driver -> Daemon Notifications (`docs/API.md` §4.3)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillTriggeredNotification {
    pub source: String,
    pub chord: String,
    pub terminated_jobs: usize,
    pub active_handoff_aborted: bool,
    pub ts_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToastActionKind {
    Deny,
    Inspect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToastActionNotification {
    pub approval_id: String,
    pub action: ToastActionKind,
    pub ts_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcOutputStream {
    Stdout,
    Stderr,
    Pty,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcOutputNotification {
    pub job_id: String,
    pub span_id: String,
    pub stream: ProcOutputStream,
    pub seq: u64,
    pub encoding: StdinEncoding,
    pub chunk: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKilledBy {
    Normal,
    KillJob,
    KillAll,
    Hotkey,
    IdleTimeout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobExitedNotification {
    pub job_id: String,
    pub span_id: String,
    pub exit_code: i32,
    pub killed_by: JobKilledBy,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffAbortTrigger {
    MouseMove,
    KeyPress,
    Hotkey,
    ApiAbort,
    WindowDrift,
    BlacklistPopup,
    Timeout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffUserAbortNotification {
    pub handoff_id: String,
    pub trigger: HandoffAbortTrigger,
    pub ts_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputArmingNotification {
    pub handoff_id: String,
    pub hwnd: String,
    pub expected_pid: u32,
    pub arming_delay_ms: u64,
    pub ts_ms: u64,
}
