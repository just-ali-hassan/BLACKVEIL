//! Lightweight NDJSON JSON-RPC 2.0 framing and method dispatcher.

use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::MAX_FRAME_BYTES;
use crate::error::{DriverError, DriverResult, JsonRpcError, rpc_code};
use crate::rpc::{
    CaptureWindowOcrParams, CaptureWindowPngTmpParams, DriverCapabilitiesResult, DriverPingParams,
    DriverPingResult, DriverShutdownParams, DriverShutdownResult, GetWindowMetaParams,
    HotkeyRegisterParams, InputAbortParams, InputActionParams, InputHandoffParams,
    InspectTreeParams, InvokePatternParams, JSONRPC_VERSION, JsonRpcRequest, JsonRpcResponse,
    ListWindowsParams, PriorityLane, ProcKillAllParams, ProcKillJobParams, ProcResizePtyParams,
    ProcSpawnParams, ProcWriteStdinParams, RequestId, ScreenCaptureParams, ScreenOcrParams,
    SecretDeleteParams, SecretGetParams, SecretSetParams, StartHandoffMonitorParams,
    StopHandoffMonitorParams, ToastDismissParams, ToastShowApprovalParams,
};
use crate::traits::{
    HotkeyWatchdog, InputBackend, NotificationBackend, OcrBackend, ProcessSupervisor,
    ScreenCaptureBackend, SecretStoreBackend, UiAutomationBackend,
};

/// Bundle of all 8 platform-neutral OS backend implementations.
pub struct DriverBackends {
    pub uia: Arc<dyn UiAutomationBackend>,
    pub input: Arc<dyn InputBackend>,
    pub capture: Arc<dyn ScreenCaptureBackend>,
    pub ocr: Arc<dyn OcrBackend>,
    pub process: Arc<dyn ProcessSupervisor>,
    pub hotkey: Arc<dyn HotkeyWatchdog>,
    pub notifications: Arc<dyn NotificationBackend>,
    pub secrets: Arc<dyn SecretStoreBackend>,
}

/// Runtime metadata advertised in `driver.capabilities`.
#[derive(Debug, Clone)]
pub struct DriverMetadata {
    pub protocol_version: u32,
    pub driver_version: String,
    pub pid: u32,
    pub os: String,
    pub arch: String,
    pub traits: Vec<String>,
}

/// Result of dispatching a single NDJSON line or request.
#[derive(Debug, Clone, PartialEq)]
pub struct DispatchResult {
    pub lane: PriorityLane,
    pub response: JsonRpcResponse,
    pub should_shutdown: bool,
}

/// NDJSON JSON-RPC 2.0 dispatcher routing protocol methods to the 8 OS traits.
pub struct Dispatcher {
    started_at: Instant,
    metadata: DriverMetadata,
    backends: DriverBackends,
}

impl Dispatcher {
    /// Creates a new dispatcher with the supplied metadata and backend implementations.
    #[must_use]
    pub fn new(metadata: DriverMetadata, backends: DriverBackends) -> Self {
        Self {
            started_at: Instant::now(),
            metadata,
            backends,
        }
    }

    /// Returns a reference to the underlying OS backends.
    #[must_use]
    pub fn backends(&self) -> &DriverBackends {
        &self.backends
    }

    /// Parses a single NDJSON line and dispatches the request.
    #[must_use]
    pub fn dispatch_line(&self, line: &str) -> DispatchResult {
        match parse_ndjson_request(line) {
            Ok(req) => self.dispatch_request(req),
            Err(response) => DispatchResult {
                lane: PriorityLane::Priority,
                response: *response,
                should_shutdown: false,
            },
        }
    }

    /// Dispatches a validated `JsonRpcRequest`.
    #[must_use]
    pub fn dispatch_request(&self, req: JsonRpcRequest) -> DispatchResult {
        let lane = method_priority_lane(&req.method);
        let id = req.id.clone();

        if req.method == "driver.shutdown" {
            let result = self.handle_shutdown(&req);
            let should_shutdown = result.is_ok();
            let response = match result {
                Ok(val) => JsonRpcResponse::ok(id, val),
                Err(err) => JsonRpcResponse::err(id, err),
            };
            return DispatchResult {
                lane,
                response,
                should_shutdown,
            };
        }

        let response = match self.route_method(&req) {
            Ok(val) => JsonRpcResponse::ok(id, val),
            Err(err) => JsonRpcResponse::err(id, err),
        };

        DispatchResult {
            lane,
            response,
            should_shutdown: false,
        }
    }

    fn handle_shutdown(&self, req: &JsonRpcRequest) -> Result<serde_json::Value, JsonRpcError> {
        let _params: DriverShutdownParams = parse_optional_params(&req.params)?;
        let terminated_jobs = match self.backends.process.kill_all(ProcKillAllParams {
            reason: "driver.shutdown".to_owned(),
        }) {
            Ok(res) => res.terminated_jobs,
            Err(DriverError::NotImplemented { .. }) => 0,
            Err(err) => return Err(err.to_rpc_error()),
        };

        if let Err(err) = self.backends.input.reset_modifier_keys()
            && !matches!(err, DriverError::NotImplemented { .. })
        {
            return Err(err.to_rpc_error());
        }

        if let Err(err) = self.backends.hotkey.unregister()
            && !matches!(err, DriverError::NotImplemented { .. })
        {
            return Err(err.to_rpc_error());
        }

        to_json_value(DriverShutdownResult { terminated_jobs })
    }

    fn route_method(&self, req: &JsonRpcRequest) -> Result<serde_json::Value, JsonRpcError> {
        match req.method.as_str() {
            "driver.ping" => {
                let params: DriverPingParams = parse_params(&req.params)?;
                let uptime_ms =
                    u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                to_json_value(DriverPingResult {
                    ts_ms: params.ts_ms,
                    uptime_ms,
                    active_jobs: self.backends.process.active_job_count(),
                    active_handoff: self.backends.input.is_handoff_active(),
                })
            }
            "driver.capabilities" => {
                let _empty: serde_json::Map<String, serde_json::Value> =
                    parse_optional_object_params(&req.params)?;
                let ocr_languages = match self.backends.ocr.available_languages() {
                    Ok(langs) => langs,
                    Err(DriverError::NotImplemented { .. }) => Vec::new(),
                    Err(err) => return Err(err.to_rpc_error()),
                };
                to_json_value(DriverCapabilitiesResult {
                    protocol_version: self.metadata.protocol_version,
                    driver_version: self.metadata.driver_version.clone(),
                    pid: self.metadata.pid,
                    os: self.metadata.os.clone(),
                    arch: self.metadata.arch.clone(),
                    traits: self.metadata.traits.clone(),
                    hotkey: self.backends.hotkey.status(),
                    ocr_languages,
                })
            }
            "proc.spawn" => {
                let params: ProcSpawnParams = parse_params(&req.params)?;
                map_driver_result(self.backends.process.spawn(params))
            }
            "proc.write_stdin" => {
                let params: ProcWriteStdinParams = parse_params(&req.params)?;
                map_driver_result(self.backends.process.write_stdin(params))
            }
            "proc.resize_pty" => {
                let params: ProcResizePtyParams = parse_params(&req.params)?;
                map_driver_result(self.backends.process.resize_pty(params))
            }
            "proc.kill_job" => {
                let params: ProcKillJobParams = parse_params(&req.params)?;
                map_driver_result(self.backends.process.kill_job(params))
            }
            "proc.kill_all" => {
                let params: ProcKillAllParams = parse_params(&req.params)?;
                let reason = params.reason.clone();
                let mut res = self
                    .backends
                    .process
                    .kill_all(params)
                    .map_err(|err| err.to_rpc_error())?;
                if let Ok(abort_res) = self.backends.input.abort_handoff(InputAbortParams {
                    handoff_id: None,
                    reason: Some(reason),
                }) {
                    res.active_handoff_aborted = res.active_handoff_aborted || abort_res.aborted;
                }
                to_json_value(res)
            }
            "uia.list_windows" => {
                let params: ListWindowsParams = parse_optional_params(&req.params)?;
                map_driver_result(self.backends.uia.list_windows(params))
            }
            "uia.get_window_meta" => {
                let params: GetWindowMetaParams = parse_params(&req.params)?;
                map_driver_result(self.backends.uia.get_window_meta(params))
            }
            "uia.inspect_tree" => {
                let params: InspectTreeParams = parse_params(&req.params)?;
                map_driver_result(self.backends.uia.inspect_tree(params))
            }
            "uia.invoke_pattern" => {
                let params: InvokePatternParams = parse_params(&req.params)?;
                map_driver_result(self.backends.uia.invoke_pattern(params))
            }
            "input.start_handoff_monitor" => {
                let params: StartHandoffMonitorParams = parse_params(&req.params)?;
                map_driver_result(self.backends.input.start_handoff_monitor(params))
            }
            "input.send_action" => {
                let params: InputActionParams = parse_params(&req.params)?;
                map_driver_result(self.backends.input.send_action(params))
            }
            "input.stop_handoff_monitor" => {
                let params: StopHandoffMonitorParams = parse_params(&req.params)?;
                map_driver_result(self.backends.input.stop_handoff_monitor(params))
            }
            "input.handoff" => {
                let params: InputHandoffParams = parse_params(&req.params)?;
                map_driver_result(self.backends.input.handoff(params))
            }
            "input.abort" => {
                let params: InputAbortParams = parse_optional_params(&req.params)?;
                map_driver_result(self.backends.input.abort_handoff(params))
            }
            "input.reset_modifiers" => {
                let _empty: serde_json::Map<String, serde_json::Value> =
                    parse_optional_object_params(&req.params)?;
                map_driver_result(self.backends.input.reset_modifier_keys())
            }
            "capture.window_ocr" => {
                let params: CaptureWindowOcrParams = parse_params(&req.params)?;
                map_driver_result(self.backends.ocr.capture_window_ocr(params))
            }
            "capture.window_png_tmp" => {
                let params: CaptureWindowPngTmpParams = parse_params(&req.params)?;
                map_driver_result(self.backends.capture.capture_window_png_tmp(params))
            }
            "screen.ocr" => {
                let params: ScreenOcrParams = parse_params(&req.params)?;
                map_driver_result(self.backends.ocr.screen_ocr(params))
            }
            "screen.capture" => {
                let params: ScreenCaptureParams = parse_params(&req.params)?;
                map_driver_result(self.backends.capture.capture_screen(params))
            }
            "hotkey.register" => {
                let params: HotkeyRegisterParams = parse_optional_params(&req.params)?;
                map_driver_result(self.backends.hotkey.register(params))
            }
            "hotkey.unregister" => {
                let _empty: serde_json::Map<String, serde_json::Value> =
                    parse_optional_object_params(&req.params)?;
                map_driver_result(self.backends.hotkey.unregister())
            }
            "toast.show_approval" => {
                let params: ToastShowApprovalParams = parse_params(&req.params)?;
                map_driver_result(self.backends.notifications.show_approval(params))
            }
            "toast.dismiss" => {
                let params: ToastDismissParams = parse_params(&req.params)?;
                map_driver_result(self.backends.notifications.dismiss(params))
            }
            "secret.get" => {
                let params: SecretGetParams = parse_params(&req.params)?;
                map_driver_result(self.backends.secrets.get(params))
            }
            "secret.set" => {
                let params: SecretSetParams = parse_params(&req.params)?;
                map_driver_result(self.backends.secrets.set(params))
            }
            "secret.delete" => {
                let params: SecretDeleteParams = parse_params(&req.params)?;
                map_driver_result(self.backends.secrets.delete(params))
            }
            "secret.list_keys" => {
                let _empty: serde_json::Map<String, serde_json::Value> =
                    parse_optional_object_params(&req.params)?;
                map_driver_result(self.backends.secrets.list_keys())
            }
            method => Err(JsonRpcError::new(
                rpc_code::METHOD_NOT_FOUND,
                format!("Method not found: {method}"),
            )),
        }
    }
}

/// Parses and validates an inbound NDJSON JSON-RPC 2.0 request line.
pub fn parse_ndjson_request(line: &str) -> Result<JsonRpcRequest, Box<JsonRpcResponse>> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.len() > MAX_FRAME_BYTES {
        return Err(Box::new(JsonRpcResponse::err(
            None,
            JsonRpcError::new(
                rpc_code::PARSE_ERROR,
                format!("Frame exceeds maximum size of {MAX_FRAME_BYTES} bytes"),
            ),
        )));
    }

    let raw: serde_json::Value = serde_json::from_str(trimmed).map_err(|err| {
        Box::new(JsonRpcResponse::err(
            None,
            JsonRpcError::new(rpc_code::PARSE_ERROR, format!("Parse error: {err}")),
        ))
    })?;

    let partial_id: Option<RequestId> = raw
        .as_object()
        .and_then(|obj| obj.get("id"))
        .and_then(|id_val| serde_json::from_value(id_val.clone()).ok());

    let req: JsonRpcRequest = serde_json::from_value(raw).map_err(|err| {
        Box::new(JsonRpcResponse::err(
            partial_id.clone(),
            JsonRpcError::new(rpc_code::INVALID_REQUEST, format!("Invalid Request: {err}")),
        ))
    })?;

    if req.jsonrpc != JSONRPC_VERSION || req.method.trim().is_empty() {
        return Err(Box::new(JsonRpcResponse::err(
            req.id,
            JsonRpcError::new(
                rpc_code::INVALID_REQUEST,
                "Invalid Request: expected jsonrpc=\"2.0\" and non-empty method",
            ),
        )));
    }

    Ok(req)
}

/// Serializes any outbound frame into a single `\n`-terminated NDJSON line.
pub fn encode_ndjson_line<T: Serialize>(value: &T) -> DriverResult<String> {
    let mut json =
        serde_json::to_string(value).map_err(|err| DriverError::Internal(err.to_string()))?;
    if json.len() + 1 > MAX_FRAME_BYTES {
        return Err(DriverError::Internal(format!(
            "Serialized frame exceeds {MAX_FRAME_BYTES} byte limit"
        )));
    }
    json.push('\n');
    Ok(json)
}

/// Assigns priority vs standard lane routing for JSON-RPC methods (`docs/API.md` §4.1).
#[must_use]
pub fn method_priority_lane(method: &str) -> PriorityLane {
    match method {
        "driver.ping"
        | "driver.capabilities"
        | "driver.shutdown"
        | "proc.kill_job"
        | "proc.kill_all"
        | "input.abort"
        | "input.reset_modifiers"
        | "input.stop_handoff_monitor"
        | "hotkey.register"
        | "hotkey.unregister" => PriorityLane::Priority,
        _ => PriorityLane::Standard,
    }
}

fn parse_params<T: DeserializeOwned>(value: &serde_json::Value) -> Result<T, JsonRpcError> {
    serde_json::from_value(value.clone()).map_err(|err| {
        JsonRpcError::new(rpc_code::INVALID_PARAMS, format!("Invalid params: {err}"))
    })
}

fn parse_optional_params<T: DeserializeOwned + Default>(
    value: &serde_json::Value,
) -> Result<T, JsonRpcError> {
    if value.is_null() {
        Ok(T::default())
    } else {
        parse_params(value)
    }
}

fn parse_optional_object_params(
    value: &serde_json::Value,
) -> Result<serde_json::Map<String, serde_json::Value>, JsonRpcError> {
    if value.is_null() {
        Ok(serde_json::Map::new())
    } else {
        parse_params(value)
    }
}

fn to_json_value<T: Serialize>(value: T) -> Result<serde_json::Value, JsonRpcError> {
    serde_json::to_value(value).map_err(|err| {
        JsonRpcError::new(
            rpc_code::INTERNAL_ERROR,
            format!("Failed to serialize response: {err}"),
        )
    })
}

fn map_driver_result<T: Serialize>(
    result: DriverResult<T>,
) -> Result<serde_json::Value, JsonRpcError> {
    match result {
        Ok(val) => to_json_value(val),
        Err(err) => Err(err.to_rpc_error()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PROTOCOL_VERSION;
    use crate::rpc::{
        CaptureWindowOcrResult, CaptureWindowPngTmpResult, HotkeyRegisterResult, HotkeyStatus,
        InputAbortResult, InputHandoffResult, InspectTreeResult, JsonRpcNotification,
        ListWindowsResult, OkResult, ProcKillAllResult, ProcKillJobResult, ProcSpawnResult,
        ProcWriteStdinResult, ResetModifiersResult, ScreenCaptureResult, SecretDeleteResult,
        SecretGetResult, SecretListKeysResult, StartHandoffMonitorResult, ToastShowApprovalResult,
        WindowMeta,
    };
    use crate::traits::ALL_TRAIT_NAMES;

    struct StubBackend;

    impl UiAutomationBackend for StubBackend {
        fn list_windows(&self, _: ListWindowsParams) -> DriverResult<ListWindowsResult> {
            Err(DriverError::not_implemented("uia.list_windows"))
        }
        fn get_window_meta(&self, _: GetWindowMetaParams) -> DriverResult<WindowMeta> {
            Err(DriverError::not_implemented("uia.get_window_meta"))
        }
        fn inspect_tree(&self, _: InspectTreeParams) -> DriverResult<InspectTreeResult> {
            Err(DriverError::not_implemented("uia.inspect_tree"))
        }
        fn invoke_pattern(&self, _: InvokePatternParams) -> DriverResult<OkResult> {
            Err(DriverError::not_implemented("uia.invoke_pattern"))
        }
    }

    impl InputBackend for StubBackend {
        fn start_handoff_monitor(
            &self,
            _: StartHandoffMonitorParams,
        ) -> DriverResult<StartHandoffMonitorResult> {
            Err(DriverError::not_implemented("input.start_handoff_monitor"))
        }
        fn send_action(&self, _: InputActionParams) -> DriverResult<OkResult> {
            Err(DriverError::not_implemented("input.send_action"))
        }
        fn stop_handoff_monitor(&self, _: StopHandoffMonitorParams) -> DriverResult<OkResult> {
            Err(DriverError::not_implemented("input.stop_handoff_monitor"))
        }
        fn handoff(&self, _: InputHandoffParams) -> DriverResult<InputHandoffResult> {
            Err(DriverError::not_implemented("input.handoff"))
        }
        fn abort_handoff(&self, _: InputAbortParams) -> DriverResult<InputAbortResult> {
            Err(DriverError::not_implemented("input.abort"))
        }
        fn reset_modifier_keys(&self) -> DriverResult<ResetModifiersResult> {
            Err(DriverError::not_implemented("input.reset_modifiers"))
        }
    }

    impl ScreenCaptureBackend for StubBackend {
        fn capture_window_png_tmp(
            &self,
            _: CaptureWindowPngTmpParams,
        ) -> DriverResult<CaptureWindowPngTmpResult> {
            Err(DriverError::not_implemented("capture.window_png_tmp"))
        }
        fn capture_screen(&self, _: ScreenCaptureParams) -> DriverResult<ScreenCaptureResult> {
            Err(DriverError::not_implemented("screen.capture"))
        }
    }

    impl OcrBackend for StubBackend {
        fn available_languages(&self) -> DriverResult<Vec<String>> {
            Err(DriverError::not_implemented("ocr.available_languages"))
        }
        fn capture_window_ocr(
            &self,
            _: CaptureWindowOcrParams,
        ) -> DriverResult<CaptureWindowOcrResult> {
            Err(DriverError::not_implemented("capture.window_ocr"))
        }
        fn screen_ocr(&self, _: ScreenOcrParams) -> DriverResult<CaptureWindowOcrResult> {
            Err(DriverError::not_implemented("screen.ocr"))
        }
    }

    impl ProcessSupervisor for StubBackend {
        fn spawn(&self, _: ProcSpawnParams) -> DriverResult<ProcSpawnResult> {
            Err(DriverError::not_implemented("proc.spawn"))
        }
        fn write_stdin(&self, _: ProcWriteStdinParams) -> DriverResult<ProcWriteStdinResult> {
            Err(DriverError::not_implemented("proc.write_stdin"))
        }
        fn resize_pty(&self, _: ProcResizePtyParams) -> DriverResult<OkResult> {
            Err(DriverError::not_implemented("proc.resize_pty"))
        }
        fn kill_job(&self, _: ProcKillJobParams) -> DriverResult<ProcKillJobResult> {
            Err(DriverError::not_implemented("proc.kill_job"))
        }
        fn kill_all(&self, _: ProcKillAllParams) -> DriverResult<ProcKillAllResult> {
            Err(DriverError::not_implemented("proc.kill_all"))
        }
        fn active_job_count(&self) -> usize {
            0
        }
    }

    impl HotkeyWatchdog for StubBackend {
        fn register(&self, _: HotkeyRegisterParams) -> DriverResult<HotkeyRegisterResult> {
            Err(DriverError::not_implemented("hotkey.register"))
        }
        fn unregister(&self) -> DriverResult<OkResult> {
            Err(DriverError::not_implemented("hotkey.unregister"))
        }
        fn status(&self) -> HotkeyStatus {
            HotkeyStatus {
                registered: false,
                chord: "Ctrl+Alt+Esc".to_owned(),
            }
        }
    }

    impl NotificationBackend for StubBackend {
        fn show_approval(
            &self,
            _: ToastShowApprovalParams,
        ) -> DriverResult<ToastShowApprovalResult> {
            Err(DriverError::not_implemented("toast.show_approval"))
        }
        fn dismiss(&self, _: ToastDismissParams) -> DriverResult<OkResult> {
            Err(DriverError::not_implemented("toast.dismiss"))
        }
    }

    impl SecretStoreBackend for StubBackend {
        fn get(&self, _: SecretGetParams) -> DriverResult<SecretGetResult> {
            Err(DriverError::not_implemented("secret.get"))
        }
        fn set(&self, _: SecretSetParams) -> DriverResult<OkResult> {
            Err(DriverError::not_implemented("secret.set"))
        }
        fn delete(&self, _: SecretDeleteParams) -> DriverResult<SecretDeleteResult> {
            Err(DriverError::not_implemented("secret.delete"))
        }
        fn list_keys(&self) -> DriverResult<SecretListKeysResult> {
            Err(DriverError::not_implemented("secret.list_keys"))
        }
    }

    fn make_dispatcher() -> Dispatcher {
        let stub = Arc::new(StubBackend);
        Dispatcher::new(
            DriverMetadata {
                protocol_version: PROTOCOL_VERSION,
                driver_version: "0.0.1".to_owned(),
                pid: 4242,
                os: "windows".to_owned(),
                arch: "x86_64".to_owned(),
                traits: ALL_TRAIT_NAMES.iter().map(|s| (*s).to_owned()).collect(),
            },
            DriverBackends {
                uia: stub.clone(),
                input: stub.clone(),
                capture: stub.clone(),
                ocr: stub.clone(),
                process: stub.clone(),
                hotkey: stub.clone(),
                notifications: stub.clone(),
                secrets: stub,
            },
        )
    }

    #[test]
    fn round_trip_jsonrpc_frames() {
        let req = JsonRpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: Some(RequestId::String("req_1".to_owned())),
            method: "driver.ping".to_owned(),
            params: serde_json::json!({ "ts_ms": 12345 }),
        };
        let encoded = encode_ndjson_line(&req).expect("request should encode");
        assert!(encoded.ends_with('\n'));
        let decoded = parse_ndjson_request(&encoded).expect("request should parse");
        assert_eq!(decoded, req);

        let resp = JsonRpcResponse::ok(
            Some(RequestId::Number(7)),
            serde_json::json!({ "protocol_version": 1 }),
        );
        let resp_line = encode_ndjson_line(&resp).expect("response should encode");
        let parsed_resp: JsonRpcResponse =
            serde_json::from_str(resp_line.trim_end()).expect("response should parse");
        assert_eq!(parsed_resp, resp);

        let notif = JsonRpcNotification::new(
            "driver.kill_triggered",
            serde_json::json!({ "source": "hotkey" }),
        );
        let notif_line = encode_ndjson_line(&notif).expect("notification should encode");
        let parsed_notif: JsonRpcNotification =
            serde_json::from_str(notif_line.trim_end()).expect("notification should parse");
        assert_eq!(parsed_notif, notif);
    }

    #[test]
    fn dispatch_unknown_method_returns_method_not_found() {
        let dispatcher = make_dispatcher();
        let outcome = dispatcher
            .dispatch_line(r#"{"jsonrpc":"2.0","id":9,"method":"unknown.op","params":{}}"#);
        assert!(!outcome.should_shutdown);
        assert_eq!(outcome.response.id, Some(RequestId::Number(9)));
        let err = outcome.response.error.expect("expected error");
        assert_eq!(err.code, rpc_code::METHOD_NOT_FOUND);
    }

    #[test]
    fn dispatch_parse_error_returns_minus_32700() {
        let dispatcher = make_dispatcher();
        let outcome = dispatcher.dispatch_line("{not-valid-json");
        assert!(!outcome.should_shutdown);
        assert_eq!(outcome.response.id, None);
        let err = outcome.response.error.expect("expected parse error");
        assert_eq!(err.code, rpc_code::PARSE_ERROR);
    }

    #[test]
    fn dispatch_invalid_request_returns_minus_32600() {
        let dispatcher = make_dispatcher();
        let outcome =
            dispatcher.dispatch_line(r#"{"jsonrpc":"1.0","id":"abc","method":"driver.ping"}"#);
        assert_eq!(
            outcome.response.id,
            Some(RequestId::String("abc".to_owned()))
        );
        let err = outcome
            .response
            .error
            .expect("expected invalid request error");
        assert_eq!(err.code, rpc_code::INVALID_REQUEST);
    }

    #[test]
    fn dispatch_ping_capabilities_and_shutdown() {
        let dispatcher = make_dispatcher();

        let ping = dispatcher.dispatch_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"driver.ping","params":{"ts_ms":99}}"#,
        );
        let ping_res: DriverPingResult =
            serde_json::from_value(ping.response.result.expect("ping result")).unwrap();
        assert_eq!(ping_res.ts_ms, 99);
        assert_eq!(ping_res.active_jobs, 0);
        assert!(!ping_res.active_handoff);

        let caps = dispatcher.dispatch_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"driver.capabilities","params":{}}"#,
        );
        let caps_res: DriverCapabilitiesResult =
            serde_json::from_value(caps.response.result.expect("caps result")).unwrap();
        assert_eq!(caps_res.protocol_version, 1);
        assert_eq!(caps_res.traits.len(), 8);

        let shutdown = dispatcher.dispatch_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"driver.shutdown","params":{"timeout_ms":500}}"#,
        );
        assert!(shutdown.should_shutdown);
        let shutdown_res: DriverShutdownResult =
            serde_json::from_value(shutdown.response.result.expect("shutdown result")).unwrap();
        assert_eq!(shutdown_res.terminated_jobs, 0);
    }

    #[test]
    fn dispatch_stub_trait_returns_domain_error_range() {
        let dispatcher = make_dispatcher();
        for (method, params) in [
            ("uia.list_windows", r#"{}"#),
            ("screen.capture", r#"{}"#),
            ("screen.ocr", r#"{}"#),
            ("input.abort", r#"{}"#),
            (
                "input.handoff",
                r#"{"handoff_id":"h1","hwnd":"0x1","expected_pid":1,"action_type":"click"}"#,
            ),
        ] {
            let line =
                format!(r#"{{"jsonrpc":"2.0","id":4,"method":"{method}","params":{params}}}"#);
            let outcome = dispatcher.dispatch_line(&line);
            let err = outcome.response.error.expect("expected stub error");
            assert!((-32099..=-32000).contains(&err.code));
            assert_eq!(err.code, rpc_code::NOT_IMPLEMENTED);
        }
    }

    #[test]
    fn error_codes_map_deterministically() {
        let cases = [
            (
                DriverError::UipiElevatedWindow("admin".to_owned()),
                rpc_code::UIPI_ELEVATED_WINDOW,
                "UIPI_ELEVATED_WINDOW",
            ),
            (
                DriverError::BlacklistDenied("1password".to_owned()),
                rpc_code::BLACKLIST_DENIED,
                "BLACKLIST_DENIED",
            ),
            (
                DriverError::PhysicalOverrideAbort("mouse_move".to_owned()),
                rpc_code::PHYSICAL_OVERRIDE_ABORT,
                "PHYSICAL_OVERRIDE_ABORT",
            ),
            (
                DriverError::WindowChanged("pid mismatch".to_owned()),
                rpc_code::WINDOW_CHANGED,
                "WINDOW_CHANGED",
            ),
            (
                DriverError::LockedSession("winlogon".to_owned()),
                rpc_code::LOCKED_SESSION,
                "LOCKED_SESSION",
            ),
            (
                DriverError::FeatureDisabled("desktop".to_owned()),
                rpc_code::FEATURE_DISABLED,
                "FEATURE_DISABLED",
            ),
        ];
        for (err, expected_code, expected_name) in cases {
            let rpc = err.to_rpc_error();
            assert_eq!(rpc.code, expected_code);
            assert_eq!(
                rpc.data
                    .as_ref()
                    .and_then(|d| d.get("error_code"))
                    .and_then(|v| v.as_str()),
                Some(expected_name)
            );
        }
    }
}
