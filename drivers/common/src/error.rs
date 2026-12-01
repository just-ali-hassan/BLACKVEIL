//! Platform-neutral error types and JSON-RPC 2.0 error codes (`docs/API.md` §4.4).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Standard JSON-RPC 2.0 error codes.
pub mod rpc_code {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;

    // Driver domain error range: -32000..-32099
    pub const NOT_IMPLEMENTED: i32 = -32000;
    pub const WINDOW_STALE: i32 = -32010;
    pub const UIPI_ELEVATED_WINDOW: i32 = -32011;
    pub const ELEMENT_STALE: i32 = -32012;
    pub const PATTERN_UNSUPPORTED: i32 = -32013;
    pub const BLACKLIST_DENIED: i32 = -32014;
    pub const LOCKED_SESSION: i32 = -32015;
    pub const FEATURE_DISABLED: i32 = -32016;
    pub const WINDOW_CHANGED: i32 = -32017;
    pub const HANDOFF_NOT_ACTIVE: i32 = -32020;
    pub const PHYSICAL_OVERRIDE_ABORT: i32 = -32021;
    pub const JOB_NOT_FOUND: i32 = -32030;
    pub const SPAWN_FAILED: i32 = -32031;
    pub const OCR_UNAVAILABLE: i32 = -32040;
    pub const CAPTURE_FAILED: i32 = -32041;
    pub const HOTKEY_CONFLICT: i32 = -32050;
    pub const CREDENTIAL_STORE_ERROR: i32 = -32060;
    pub const TOAST_FAILED: i32 = -32070;
}

/// Structured JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl JsonRpcError {
    /// Creates a JSON-RPC error without extra data.
    #[must_use]
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// Creates a JSON-RPC error with structured `data`.
    #[must_use]
    pub fn with_data(code: i32, message: impl Into<String>, data: serde_json::Value) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data),
        }
    }
}

/// Platform-neutral driver error mapped to JSON-RPC 2.0 error codes (`-32000..-32099`).
#[derive(Debug, Error)]
pub enum DriverError {
    #[error("not implemented: {operation}")]
    NotImplemented { operation: String },

    #[error("window stale: {0}")]
    WindowStale(String),

    #[error("UIPI elevated window cannot be automated: {0}")]
    UipiElevatedWindow(String),

    #[error("element stale: {0}")]
    ElementStale(String),

    #[error("pattern unsupported: {0}")]
    PatternUnsupported(String),

    #[error("blacklisted sensitive target denied: {0}")]
    BlacklistDenied(String),

    #[error("desktop session locked or secure desktop active: {0}")]
    LockedSession(String),

    #[error("desktop feature disabled: {0}")]
    FeatureDisabled(String),

    #[error("target window changed or PID mismatch: {0}")]
    WindowChanged(String),

    #[error("handoff not active or aborted: {0}")]
    HandoffNotActive(String),

    #[error("physical override detected during handoff: {0}")]
    PhysicalOverrideAbort(String),

    #[error("job not found: {0}")]
    JobNotFound(String),

    #[error("process spawn failed: {0}")]
    SpawnFailed(String),

    #[error("OCR unavailable: {0}")]
    OcrUnavailable(String),

    #[error("screen capture failed: {0}")]
    CaptureFailed(String),

    #[error("hotkey conflict: {0}")]
    HotkeyConflict(String),

    #[error("credential store error: {0}")]
    CredentialStoreError(String),

    #[error("toast notification failed: {0}")]
    ToastFailed(String),

    #[error("invalid params: {0}")]
    InvalidParams(String),

    #[error("internal driver error: {0}")]
    Internal(String),
}

impl DriverError {
    /// Helper for unimplemented stub operations.
    #[must_use]
    pub fn not_implemented(operation: impl Into<String>) -> Self {
        Self::NotImplemented {
            operation: operation.into(),
        }
    }

    /// Returns the numeric JSON-RPC 2.0 error code.
    #[must_use]
    pub const fn code(&self) -> i32 {
        match self {
            Self::NotImplemented { .. } => rpc_code::NOT_IMPLEMENTED,
            Self::WindowStale(_) => rpc_code::WINDOW_STALE,
            Self::UipiElevatedWindow(_) => rpc_code::UIPI_ELEVATED_WINDOW,
            Self::ElementStale(_) => rpc_code::ELEMENT_STALE,
            Self::PatternUnsupported(_) => rpc_code::PATTERN_UNSUPPORTED,
            Self::BlacklistDenied(_) => rpc_code::BLACKLIST_DENIED,
            Self::LockedSession(_) => rpc_code::LOCKED_SESSION,
            Self::FeatureDisabled(_) => rpc_code::FEATURE_DISABLED,
            Self::WindowChanged(_) => rpc_code::WINDOW_CHANGED,
            Self::HandoffNotActive(_) => rpc_code::HANDOFF_NOT_ACTIVE,
            Self::PhysicalOverrideAbort(_) => rpc_code::PHYSICAL_OVERRIDE_ABORT,
            Self::JobNotFound(_) => rpc_code::JOB_NOT_FOUND,
            Self::SpawnFailed(_) => rpc_code::SPAWN_FAILED,
            Self::OcrUnavailable(_) => rpc_code::OCR_UNAVAILABLE,
            Self::CaptureFailed(_) => rpc_code::CAPTURE_FAILED,
            Self::HotkeyConflict(_) => rpc_code::HOTKEY_CONFLICT,
            Self::CredentialStoreError(_) => rpc_code::CREDENTIAL_STORE_ERROR,
            Self::ToastFailed(_) => rpc_code::TOAST_FAILED,
            Self::InvalidParams(_) => rpc_code::INVALID_PARAMS,
            Self::Internal(_) => rpc_code::INTERNAL_ERROR,
        }
    }

    /// Returns the canonical symbolic error name.
    #[must_use]
    pub const fn code_name(&self) -> &'static str {
        match self {
            Self::NotImplemented { .. } => "NOT_IMPLEMENTED",
            Self::WindowStale(_) => "WINDOW_STALE",
            Self::UipiElevatedWindow(_) => "UIPI_ELEVATED_WINDOW",
            Self::ElementStale(_) => "ELEMENT_STALE",
            Self::PatternUnsupported(_) => "PATTERN_UNSUPPORTED",
            Self::BlacklistDenied(_) => "BLACKLIST_DENIED",
            Self::LockedSession(_) => "LOCKED_SESSION",
            Self::FeatureDisabled(_) => "FEATURE_DISABLED",
            Self::WindowChanged(_) => "WINDOW_CHANGED",
            Self::HandoffNotActive(_) => "HANDOFF_NOT_ACTIVE",
            Self::PhysicalOverrideAbort(_) => "PHYSICAL_OVERRIDE_ABORT",
            Self::JobNotFound(_) => "JOB_NOT_FOUND",
            Self::SpawnFailed(_) => "SPAWN_FAILED",
            Self::OcrUnavailable(_) => "OCR_UNAVAILABLE",
            Self::CaptureFailed(_) => "CAPTURE_FAILED",
            Self::HotkeyConflict(_) => "HOTKEY_CONFLICT",
            Self::CredentialStoreError(_) => "CREDENTIAL_STORE_ERROR",
            Self::ToastFailed(_) => "TOAST_FAILED",
            Self::InvalidParams(_) => "INVALID_PARAMS",
            Self::Internal(_) => "INTERNAL_ERROR",
        }
    }

    /// Converts this domain error into a JSON-RPC 2.0 error payload.
    #[must_use]
    pub fn to_rpc_error(&self) -> JsonRpcError {
        JsonRpcError::with_data(
            self.code(),
            self.to_string(),
            serde_json::json!({ "error_code": self.code_name() }),
        )
    }
}

/// Convenience result alias for driver operations.
pub type DriverResult<T> = Result<T, DriverError>;
