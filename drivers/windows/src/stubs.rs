//! Phase 0 stub implementations of all 8 `drivers/common` OS abstraction traits.
//!
//! Each stub returns a structured `DriverError::NotImplemented` (`-32000`) until
//! Phase 1 (Job Objects, `RegisterHotKey`, Credential Manager, WinRT Toast) and
//! Phase 4 (UIA, WGC/OCR, `SendInput` handoff).

use blackveil_driver_common::error::{DriverError, DriverResult};
use blackveil_driver_common::rpc::{
    CaptureWindowOcrParams, CaptureWindowOcrResult, CaptureWindowPngTmpParams,
    CaptureWindowPngTmpResult, GetWindowMetaParams, HotkeyRegisterParams, HotkeyRegisterResult,
    HotkeyStatus, InputActionParams, InspectTreeParams, InspectTreeResult, InvokePatternParams,
    ListWindowsParams, ListWindowsResult, OkResult, ProcKillAllParams, ProcKillAllResult,
    ProcKillJobParams, ProcKillJobResult, ProcResizePtyParams, ProcSpawnParams, ProcSpawnResult,
    ProcWriteStdinParams, ProcWriteStdinResult, ResetModifiersResult, SecretDeleteParams,
    SecretDeleteResult, SecretGetParams, SecretGetResult, SecretListKeysResult, SecretSetParams,
    StartHandoffMonitorParams, StartHandoffMonitorResult, StopHandoffMonitorParams,
    ToastDismissParams, ToastShowApprovalParams, ToastShowApprovalResult, WindowMeta,
};
use blackveil_driver_common::traits::{
    HotkeyWatchdog, InputBackend, NotificationBackend, OcrBackend, ProcessSupervisor,
    ScreenCaptureBackend, SecretStoreBackend, UiAutomationBackend,
};

/// Default emergency kill-switch chord (`docs/ARCHITECTURE.md` §5.1).
pub const DEFAULT_HOTKEY_CHORD: &str = "Ctrl+Alt+Esc";

pub struct WindowsUiAutomationStub;

impl UiAutomationBackend for WindowsUiAutomationStub {
    fn list_windows(&self, _params: ListWindowsParams) -> DriverResult<ListWindowsResult> {
        Err(DriverError::not_implemented("uia.list_windows"))
    }

    fn get_window_meta(&self, _params: GetWindowMetaParams) -> DriverResult<WindowMeta> {
        Err(DriverError::not_implemented("uia.get_window_meta"))
    }

    fn inspect_tree(&self, _params: InspectTreeParams) -> DriverResult<InspectTreeResult> {
        Err(DriverError::not_implemented("uia.inspect_tree"))
    }

    fn invoke_pattern(&self, _params: InvokePatternParams) -> DriverResult<OkResult> {
        Err(DriverError::not_implemented("uia.invoke_pattern"))
    }
}

pub struct WindowsInputStub;

impl InputBackend for WindowsInputStub {
    fn start_handoff_monitor(
        &self,
        _params: StartHandoffMonitorParams,
    ) -> DriverResult<StartHandoffMonitorResult> {
        Err(DriverError::not_implemented("input.start_handoff_monitor"))
    }

    fn send_action(&self, _params: InputActionParams) -> DriverResult<OkResult> {
        Err(DriverError::not_implemented("input.send_action"))
    }

    fn stop_handoff_monitor(&self, _params: StopHandoffMonitorParams) -> DriverResult<OkResult> {
        Err(DriverError::not_implemented("input.stop_handoff_monitor"))
    }

    fn reset_modifier_keys(&self) -> DriverResult<ResetModifiersResult> {
        Err(DriverError::not_implemented("input.reset_modifiers"))
    }
}

pub struct WindowsScreenCaptureStub;

impl ScreenCaptureBackend for WindowsScreenCaptureStub {
    fn capture_window_png_tmp(
        &self,
        _params: CaptureWindowPngTmpParams,
    ) -> DriverResult<CaptureWindowPngTmpResult> {
        Err(DriverError::not_implemented("capture.window_png_tmp"))
    }
}

pub struct WindowsOcrStub;

impl OcrBackend for WindowsOcrStub {
    fn available_languages(&self) -> DriverResult<Vec<String>> {
        Err(DriverError::not_implemented("ocr.available_languages"))
    }

    fn capture_window_ocr(
        &self,
        _params: CaptureWindowOcrParams,
    ) -> DriverResult<CaptureWindowOcrResult> {
        Err(DriverError::not_implemented("capture.window_ocr"))
    }
}

pub struct WindowsProcessSupervisorStub;

impl ProcessSupervisor for WindowsProcessSupervisorStub {
    fn spawn(&self, _params: ProcSpawnParams) -> DriverResult<ProcSpawnResult> {
        Err(DriverError::not_implemented("proc.spawn"))
    }

    fn write_stdin(&self, _params: ProcWriteStdinParams) -> DriverResult<ProcWriteStdinResult> {
        Err(DriverError::not_implemented("proc.write_stdin"))
    }

    fn resize_pty(&self, _params: ProcResizePtyParams) -> DriverResult<OkResult> {
        Err(DriverError::not_implemented("proc.resize_pty"))
    }

    fn kill_job(&self, _params: ProcKillJobParams) -> DriverResult<ProcKillJobResult> {
        Err(DriverError::not_implemented("proc.kill_job"))
    }

    fn kill_all(&self, _params: ProcKillAllParams) -> DriverResult<ProcKillAllResult> {
        Err(DriverError::not_implemented("proc.kill_all"))
    }

    fn active_job_count(&self) -> usize {
        0
    }
}

pub struct WindowsHotkeyWatchdogStub;

impl HotkeyWatchdog for WindowsHotkeyWatchdogStub {
    fn register(&self, _params: HotkeyRegisterParams) -> DriverResult<HotkeyRegisterResult> {
        Err(DriverError::not_implemented("hotkey.register"))
    }

    fn unregister(&self) -> DriverResult<OkResult> {
        Err(DriverError::not_implemented("hotkey.unregister"))
    }

    fn status(&self) -> HotkeyStatus {
        HotkeyStatus {
            registered: false,
            chord: DEFAULT_HOTKEY_CHORD.to_owned(),
        }
    }
}

pub struct WindowsNotificationStub;

impl NotificationBackend for WindowsNotificationStub {
    fn show_approval(
        &self,
        _params: ToastShowApprovalParams,
    ) -> DriverResult<ToastShowApprovalResult> {
        Err(DriverError::not_implemented("toast.show_approval"))
    }

    fn dismiss(&self, _params: ToastDismissParams) -> DriverResult<OkResult> {
        Err(DriverError::not_implemented("toast.dismiss"))
    }
}

pub struct WindowsSecretStoreStub;

impl SecretStoreBackend for WindowsSecretStoreStub {
    fn get(&self, _params: SecretGetParams) -> DriverResult<SecretGetResult> {
        Err(DriverError::not_implemented("secret.get"))
    }

    fn set(&self, _params: SecretSetParams) -> DriverResult<OkResult> {
        Err(DriverError::not_implemented("secret.set"))
    }

    fn delete(&self, _params: SecretDeleteParams) -> DriverResult<SecretDeleteResult> {
        Err(DriverError::not_implemented("secret.delete"))
    }

    fn list_keys(&self) -> DriverResult<SecretListKeysResult> {
        Err(DriverError::not_implemented("secret.list_keys"))
    }
}
