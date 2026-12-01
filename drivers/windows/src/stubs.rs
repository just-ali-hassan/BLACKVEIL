//! Phase 4 stub implementations for UI Automation, Screen Capture, and OCR.

use blackveil_driver_common::error::{DriverError, DriverResult};
use blackveil_driver_common::rpc::{
    CaptureWindowOcrParams, CaptureWindowOcrResult, CaptureWindowPngTmpParams,
    CaptureWindowPngTmpResult, GetWindowMetaParams, InspectTreeParams, InspectTreeResult,
    InvokePatternParams, ListWindowsParams, ListWindowsResult, OkResult, ScreenCaptureParams,
    ScreenCaptureResult, ScreenOcrParams, WindowMeta,
};
use blackveil_driver_common::traits::{OcrBackend, ScreenCaptureBackend, UiAutomationBackend};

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

pub struct WindowsScreenCaptureStub;

impl ScreenCaptureBackend for WindowsScreenCaptureStub {
    fn capture_window_png_tmp(
        &self,
        _params: CaptureWindowPngTmpParams,
    ) -> DriverResult<CaptureWindowPngTmpResult> {
        Err(DriverError::not_implemented("capture.window_png_tmp"))
    }

    fn capture_screen(&self, _params: ScreenCaptureParams) -> DriverResult<ScreenCaptureResult> {
        Err(DriverError::not_implemented("screen.capture"))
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

    fn screen_ocr(&self, _params: ScreenOcrParams) -> DriverResult<CaptureWindowOcrResult> {
        Err(DriverError::not_implemented("screen.ocr"))
    }
}
