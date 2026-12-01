//! Platform-agnostic OS abstraction traits (`docs/ARCHITECTURE.md` §5.1).
//!
//! Zero OS-native types (such as Win32 `HWND`, `HRESULT`, or `PWSTR`) may appear
//! anywhere in this module.

use crate::error::DriverResult;
use crate::rpc::{
    CaptureWindowOcrParams, CaptureWindowOcrResult, CaptureWindowPngTmpParams,
    CaptureWindowPngTmpResult, GetWindowMetaParams, HotkeyRegisterParams, HotkeyRegisterResult,
    HotkeyStatus, InputAbortParams, InputAbortResult, InputActionParams, InputHandoffParams,
    InputHandoffResult, InspectTreeParams, InspectTreeResult, InvokePatternParams,
    ListWindowsParams, ListWindowsResult, OkResult, ProcKillAllParams, ProcKillAllResult,
    ProcKillJobParams, ProcKillJobResult, ProcResizePtyParams, ProcSpawnParams, ProcSpawnResult,
    ProcWriteStdinParams, ProcWriteStdinResult, ResetModifiersResult, ScreenCaptureParams,
    ScreenCaptureResult, ScreenOcrParams, SecretDeleteParams, SecretDeleteResult, SecretGetParams,
    SecretGetResult, SecretListKeysResult, SecretSetParams, StartHandoffMonitorParams,
    StartHandoffMonitorResult, StopHandoffMonitorParams, ToastDismissParams,
    ToastShowApprovalParams, ToastShowApprovalResult, WindowMeta,
};

/// Canonical trait names advertised by `driver.capabilities`.
pub const ALL_TRAIT_NAMES: [&str; 8] = [
    "UiAutomationBackend",
    "InputBackend",
    "ScreenCaptureBackend",
    "OcrBackend",
    "ProcessSupervisor",
    "HotkeyWatchdog",
    "NotificationBackend",
    "SecretStoreBackend",
];

/// Enumerates windows, inspects accessibility trees, and invokes background-first UIA patterns.
pub trait UiAutomationBackend: Send + Sync {
    fn list_windows(&self, params: ListWindowsParams) -> DriverResult<ListWindowsResult>;
    fn get_window_meta(&self, params: GetWindowMetaParams) -> DriverResult<WindowMeta>;
    fn inspect_tree(&self, params: InspectTreeParams) -> DriverResult<InspectTreeResult>;
    fn invoke_pattern(&self, params: InvokePatternParams) -> DriverResult<OkResult>;
}

/// Gated Tier-3 foreground input injection and unconditional modifier-key reset.
pub trait InputBackend: Send + Sync {
    fn start_handoff_monitor(
        &self,
        params: StartHandoffMonitorParams,
    ) -> DriverResult<StartHandoffMonitorResult>;
    fn send_action(&self, params: InputActionParams) -> DriverResult<OkResult>;
    fn stop_handoff_monitor(&self, params: StopHandoffMonitorParams) -> DriverResult<OkResult>;
    fn handoff(&self, params: InputHandoffParams) -> DriverResult<InputHandoffResult>;
    fn abort_handoff(&self, params: InputAbortParams) -> DriverResult<InputAbortResult>;
    fn reset_modifier_keys(&self) -> DriverResult<ResetModifiersResult>;
    fn is_handoff_active(&self) -> bool {
        false
    }
}

/// On-demand window-scoped and overlap-guarded screen capture.
pub trait ScreenCaptureBackend: Send + Sync {
    fn capture_window_png_tmp(
        &self,
        params: CaptureWindowPngTmpParams,
    ) -> DriverResult<CaptureWindowPngTmpResult>;
    fn capture_screen(&self, params: ScreenCaptureParams) -> DriverResult<ScreenCaptureResult>;
}

/// Local in-process OCR returning structured text and bounding boxes.
pub trait OcrBackend: Send + Sync {
    fn available_languages(&self) -> DriverResult<Vec<String>>;
    fn capture_window_ocr(
        &self,
        params: CaptureWindowOcrParams,
    ) -> DriverResult<CaptureWindowOcrResult>;
    fn screen_ocr(&self, params: ScreenOcrParams) -> DriverResult<CaptureWindowOcrResult>;
}

/// Containment-enforced child process tree supervisor.
pub trait ProcessSupervisor: Send + Sync {
    fn spawn(&self, params: ProcSpawnParams) -> DriverResult<ProcSpawnResult>;
    fn write_stdin(&self, params: ProcWriteStdinParams) -> DriverResult<ProcWriteStdinResult>;
    fn resize_pty(&self, params: ProcResizePtyParams) -> DriverResult<OkResult>;
    fn kill_job(&self, params: ProcKillJobParams) -> DriverResult<ProcKillJobResult>;
    fn kill_all(&self, params: ProcKillAllParams) -> DriverResult<ProcKillAllResult>;
    fn active_job_count(&self) -> usize;
}

/// Global emergency kill-switch hotkey registration and lifecycle.
pub trait HotkeyWatchdog: Send + Sync {
    fn register(&self, params: HotkeyRegisterParams) -> DriverResult<HotkeyRegisterResult>;
    fn unregister(&self) -> DriverResult<OkResult>;
    fn status(&self) -> HotkeyStatus;
}

/// Native approval toast notification backend.
pub trait NotificationBackend: Send + Sync {
    fn show_approval(
        &self,
        params: ToastShowApprovalParams,
    ) -> DriverResult<ToastShowApprovalResult>;
    fn dismiss(&self, params: ToastDismissParams) -> DriverResult<OkResult>;
}

/// OS-native credential vault interface (`blackveil/*`).
pub trait SecretStoreBackend: Send + Sync {
    fn get(&self, params: SecretGetParams) -> DriverResult<SecretGetResult>;
    fn set(&self, params: SecretSetParams) -> DriverResult<OkResult>;
    fn delete(&self, params: SecretDeleteParams) -> DriverResult<SecretDeleteResult>;
    fn list_keys(&self) -> DriverResult<SecretListKeysResult>;
}
