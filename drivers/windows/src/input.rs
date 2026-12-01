//! Windows `InputBackend` with gated `CURSOR_HANDOFF`, physical-override abort,
//! client-rect coordinate confinement, and unconditional modifier-key reset.
//!
//! Safety invariants (`docs/ARCHITECTURE.md` §5.1, `docs/AUTHENTICATION_AND_SECURITY.md` §3.3):
//! - `arming_delay_ms` is floored at `>= 500 ms` (`MIN_HANDOFF_ARMING_DELAY_MS`) before
//!   any synthetic `SendInput` event can execute.
//! - Emits `driver.input_arming` on the priority lane when arming begins.
//! - Monitors physical mouse delta (`GetCursorPos`), physical keyboard presses
//!   (`GetAsyncKeyState`), foreground HWND/PID drift, `input.abort`, and global hotkey /
//!   `kill_all` signals — aborting immediately via `Condvar` wakeup, resetting all
//!   modifier keys, emitting `driver.handoff_user_abort`, and returning `PHYSICAL_OVERRIDE_ABORT`.
//! - Re-verifies `window_guard::verify_window(hwnd, expected_pid)` and client-rect
//!   coordinate containment immediately prior to every synthetic input step.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use blackveil_driver_common::error::{DriverError, DriverResult};
use blackveil_driver_common::rpc::{
    HandoffAbortTrigger, HandoffUserAbortNotification, InputAbortParams, InputAbortResult,
    InputActionKind, InputActionParams, InputArmingNotification, InputHandoffParams,
    InputHandoffResult, JsonRpcNotification, OkResult, OutboundFrame, ResetModifiersResult,
    StartHandoffMonitorParams, StartHandoffMonitorResult, StopHandoffMonitorParams, WindowBounds,
};
use blackveil_driver_common::traits::InputBackend;
use blackveil_driver_common::{
    DEFAULT_HANDOFF_TIMEOUT_MS, DEFAULT_MOUSE_THRESHOLD_PX, MAX_HANDOFF_TIMEOUT_MS,
    MAX_INPUT_TEXT_LEN, MIN_HANDOFF_ARMING_DELAY_MS,
};
use windows::Win32::Foundation::POINT;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEINPUT, SendInput, VIRTUAL_KEY, VK_BACK,
    VK_CONTROL, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_LBUTTON, VK_LCONTROL, VK_LEFT,
    VK_LMENU, VK_LSHIFT, VK_LWIN, VK_MBUTTON, VK_MENU, VK_NEXT, VK_PAUSE, VK_PRIOR, VK_RBUTTON,
    VK_RCONTROL, VK_RETURN, VK_RIGHT, VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SHIFT, VK_SPACE, VK_TAB,
    VK_UP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetCursorPos, GetForegroundWindow, GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SetForegroundWindow,
};

use crate::window_guard;
use crate::writer::WriterChannels;

static NEXT_EXTRA_INFO_SEQ: AtomicU64 = AtomicU64::new(1);

struct ModifierSpec {
    name: &'static str,
    vk: VIRTUAL_KEY,
    extended: bool,
}

const MODIFIER_KEYS: [ModifierSpec; 8] = [
    ModifierSpec {
        name: "LControl",
        vk: VK_LCONTROL,
        extended: false,
    },
    ModifierSpec {
        name: "RControl",
        vk: VK_RCONTROL,
        extended: true,
    },
    ModifierSpec {
        name: "LAlt",
        vk: VK_LMENU,
        extended: false,
    },
    ModifierSpec {
        name: "RAlt",
        vk: VK_RMENU,
        extended: true,
    },
    ModifierSpec {
        name: "LShift",
        vk: VK_LSHIFT,
        extended: false,
    },
    ModifierSpec {
        name: "RShift",
        vk: VK_RSHIFT,
        extended: false,
    },
    ModifierSpec {
        name: "LWin",
        vk: VK_LWIN,
        extended: true,
    },
    ModifierSpec {
        name: "RWin",
        vk: VK_RWIN,
        extended: true,
    },
];

/// Parameters for one verified synthetic input step.
pub struct SendActionStep<'a> {
    pub hwnd: &'a str,
    pub expected_pid: u32,
    pub action: InputActionKind,
    pub x: Option<i32>,
    pub y: Option<i32>,
    pub text: Option<&'a str>,
    pub keys: Option<&'a [String]>,
    pub delta_x: Option<i32>,
    pub delta_y: Option<i32>,
    pub extra_info: usize,
}

/// Abstract OS/input probe enabling deterministic headless CI testing of arming,
/// coordinate bounds, physical mouse/key overrides, and abort preemption.
pub trait HandoffEnvironment: Send + Sync {
    fn verify_target_window(&self, hwnd: &str, expected_pid: u32) -> DriverResult<WindowBounds>;
    fn activate_target_window(&self, hwnd: &str, expected_pid: u32) -> DriverResult<()>;
    fn ensure_foreground_not_sensitive(&self) -> DriverResult<()>;
    fn is_target_foreground(&self, hwnd: &str, expected_pid: u32) -> bool;
    fn cursor_pos(&self) -> Option<(i32, i32)>;
    fn pressed_keys_bitmap(&self) -> [bool; 256];
    fn send_action_step(&self, step: SendActionStep<'_>) -> DriverResult<()>;
    fn reset_modifiers(&self) -> DriverResult<ResetModifiersResult>;
}

/// Live Win32 implementation of [`HandoffEnvironment`].
pub struct Win32HandoffEnvironment;

fn activate_and_verify_win32_foreground(
    target: windows::Win32::Foundation::HWND,
    expected_pid: u32,
) -> DriverResult<()> {
    // SAFETY: `target` was verified live, non-elevated, and non-blacklisted by `window_guard`.
    let activated = unsafe { SetForegroundWindow(target) }.as_bool();
    // SAFETY: `GetForegroundWindow` returns transient foreground HWND or null.
    let fg = unsafe { GetForegroundWindow() };

    if let Err(err) = window_guard::ensure_foreground_not_sensitive() {
        return Err(match err {
            DriverError::LockedSession(_) => err,
            DriverError::BlacklistDenied(_) | DriverError::UipiElevatedWindow(_) => {
                DriverError::BlacklistDenied(format!(
                    "blacklisted/elevated window owns foreground during input activation: {err}"
                ))
            }
            other => other,
        });
    }

    if !activated || !window_guard::hwnd_matches_target_or_root(fg, target) {
        return Err(DriverError::WindowChanged(format!(
            "SetForegroundWindow failed (ok={activated}) or foreground {} does not match verified target {}",
            window_guard::format_hwnd(fg),
            window_guard::format_hwnd(target),
        )));
    }

    let _ = window_guard::verify_window(target, expected_pid)?;
    Ok(())
}

impl HandoffEnvironment for Win32HandoffEnvironment {
    fn verify_target_window(&self, hwnd: &str, expected_pid: u32) -> DriverResult<WindowBounds> {
        let parsed = window_guard::parse_hwnd(hwnd)?;
        let verified = window_guard::verify_window(parsed, expected_pid)?;
        Ok(verified.client_rect_screen)
    }

    fn activate_target_window(&self, hwnd: &str, expected_pid: u32) -> DriverResult<()> {
        let parsed = window_guard::parse_hwnd(hwnd)?;
        let verified = window_guard::verify_window(parsed, expected_pid)?;
        activate_and_verify_win32_foreground(verified.hwnd(), expected_pid)
    }

    fn ensure_foreground_not_sensitive(&self) -> DriverResult<()> {
        window_guard::ensure_foreground_not_sensitive()
    }

    fn is_target_foreground(&self, hwnd: &str, expected_pid: u32) -> bool {
        let Ok(expected_hwnd) = window_guard::parse_hwnd(hwnd) else {
            return false;
        };
        // SAFETY: `GetForegroundWindow` returns transient foreground HWND.
        let fg = unsafe { GetForegroundWindow() };
        if !window_guard::hwnd_matches_target_or_root(fg, expected_hwnd) {
            return false;
        }
        if window_guard::ensure_foreground_not_sensitive().is_err() {
            return false;
        }
        window_guard::verify_window(expected_hwnd, expected_pid).is_ok()
    }

    fn cursor_pos(&self) -> Option<(i32, i32)> {
        let mut pt = POINT::default();
        // SAFETY: Writes current cursor coordinates into valid stack `POINT`.
        if unsafe { GetCursorPos(&raw mut pt) }.is_ok() {
            Some((pt.x, pt.y))
        } else {
            None
        }
    }

    fn pressed_keys_bitmap(&self) -> [bool; 256] {
        let mut map = [false; 256];
        for (idx, slot) in map.iter_mut().enumerate() {
            if idx < 1 || idx == 0xFF {
                continue;
            }
            // SAFETY: `idx` is in `1..=254`, valid virtual-key range for `GetAsyncKeyState`.
            let state = unsafe { GetAsyncKeyState(i32::try_from(idx).unwrap_or(0)) };
            *slot = (state as u16 & 0x8000) != 0;
        }
        map
    }

    fn send_action_step(&self, step: SendActionStep<'_>) -> DriverResult<()> {
        let parsed_hwnd = window_guard::parse_hwnd(step.hwnd)?;
        let verified = window_guard::verify_window(parsed_hwnd, step.expected_pid)?;

        // Activate and verify foreground ownership immediately prior to every `SendInput` step.
        if let Err(err) = activate_and_verify_win32_foreground(verified.hwnd(), step.expected_pid) {
            let _ = self.reset_modifiers();
            return Err(err);
        }

        // Re-verify target and foreground ownership immediately before emitting `SendInput` events.
        let verified = window_guard::verify_window(parsed_hwnd, step.expected_pid)?;
        // SAFETY: `GetForegroundWindow` returns transient foreground HWND.
        let fg = unsafe { GetForegroundWindow() };
        if let Err(err) = window_guard::ensure_foreground_not_sensitive() {
            let _ = self.reset_modifiers();
            return Err(match err {
                DriverError::LockedSession(_) => err,
                DriverError::BlacklistDenied(_) | DriverError::UipiElevatedWindow(_) => {
                    DriverError::BlacklistDenied(format!(
                        "blacklisted/elevated window owns foreground before SendInput: {err}"
                    ))
                }
                other => other,
            });
        }
        if !window_guard::hwnd_matches_target_or_root(fg, verified.hwnd()) {
            let _ = self.reset_modifiers();
            return Err(DriverError::WindowChanged(format!(
                "foreground {} drifted away from target {} before SendInput",
                window_guard::format_hwnd(fg),
                window_guard::format_hwnd(verified.hwnd()),
            )));
        }

        match step.action {
            InputActionKind::Click => {
                let (cx, cy) =
                    require_point_inside_client(step.x, step.y, &verified.client_rect_screen)?;
                send_mouse_click(cx, cy, false, step.extra_info)?;
            }
            InputActionKind::DoubleClick => {
                let (cx, cy) =
                    require_point_inside_client(step.x, step.y, &verified.client_rect_screen)?;
                send_mouse_click(cx, cy, true, step.extra_info)?;
            }
            InputActionKind::Scroll => {
                let (cx, cy) =
                    require_point_inside_client(step.x, step.y, &verified.client_rect_screen)?;
                send_mouse_scroll(
                    cx,
                    cy,
                    step.delta_x.unwrap_or(0),
                    step.delta_y.unwrap_or(0),
                    step.extra_info,
                )?;
            }
            InputActionKind::Type => {
                let text_str = step.text.ok_or_else(|| {
                    DriverError::InvalidParams("type action requires 'text'".to_owned())
                })?;
                send_unicode_text(text_str, step.extra_info)?;
            }
            InputActionKind::Hotkey => {
                let key_list = step.keys.ok_or_else(|| {
                    DriverError::InvalidParams("hotkey action requires 'keys'".to_owned())
                })?;
                send_key_chord(key_list, step.extra_info)?;
            }
        }
        Ok(())
    }

    fn reset_modifiers(&self) -> DriverResult<ResetModifiersResult> {
        win32_reset_modifier_keys()
    }
}

#[derive(Debug, Clone)]
struct ActiveHandoffState {
    handoff_id: String,
    expected_hwnd: String,
    expected_pid: u32,
    mouse_threshold_px: u32,
    baseline_cursor: Option<(i32, i32)>,
    baseline_keys: [bool; 256],
    aborted: Option<HandoffAbortTrigger>,
}

/// Win32 `InputBackend` coordinating gated `CURSOR_HANDOFF` sessions and safe resets.
pub struct WindowsInputBackend {
    writer: Option<WriterChannels>,
    env: Arc<dyn HandoffEnvironment>,
    extra_info_tag: usize,
    state: Arc<(Mutex<Option<ActiveHandoffState>>, Condvar)>,
}

impl Default for WindowsInputBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsInputBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::with_components(None, Arc::new(Win32HandoffEnvironment))
    }

    #[must_use]
    pub fn with_writer(writer: WriterChannels) -> Self {
        Self::with_components(Some(writer), Arc::new(Win32HandoffEnvironment))
    }

    #[must_use]
    pub fn with_components(
        writer: Option<WriterChannels>,
        env: Arc<dyn HandoffEnvironment>,
    ) -> Self {
        let seq = NEXT_EXTRA_INFO_SEQ.fetch_add(1, Ordering::Relaxed);
        let tag = (usize::try_from(std::process::id()).unwrap_or(1) << 16)
            ^ (usize::try_from(seq).unwrap_or(1) | 0x4256_0000);
        Self {
            writer,
            env,
            extra_info_tag: if tag == 0 { 0x4256_0001 } else { tag },
            state: Arc::new((Mutex::new(None), Condvar::new())),
        }
    }

    fn emit_priority_notification(&self, method: &str, params: serde_json::Value) {
        if let Some(ref writer) = self.writer {
            let _ = writer.try_send_priority(OutboundFrame::Notification(
                JsonRpcNotification::new(method, params),
            ));
        }
    }

    fn emit_user_abort(&self, handoff_id: &str, trigger: HandoffAbortTrigger) {
        if let Ok(params) = serde_json::to_value(HandoffUserAbortNotification {
            handoff_id: handoff_id.to_owned(),
            trigger,
            ts_ms: now_epoch_ms(),
        }) {
            self.emit_priority_notification("driver.handoff_user_abort", params);
        }
    }

    fn emit_input_arming(&self, handoff_id: &str, hwnd: &str, expected_pid: u32, delay_ms: u64) {
        if let Ok(params) = serde_json::to_value(InputArmingNotification {
            handoff_id: handoff_id.to_owned(),
            hwnd: hwnd.to_owned(),
            expected_pid,
            arming_delay_ms: delay_ms,
            ts_ms: now_epoch_ms(),
        }) {
            self.emit_priority_notification("driver.input_arming", params);
        }
    }

    /// Aborts any active handoff with a concrete trigger (used by hotkey thread, `kill_all`, `input.abort`).
    pub fn trigger_abort(
        &self,
        target_id: Option<&str>,
        trigger: HandoffAbortTrigger,
    ) -> InputAbortResult {
        let mut aborted_id: Option<String> = None;
        if let Ok(mut guard) = self.state.0.lock()
            && let Some(ref mut active) = *guard
            && (target_id.is_none() || target_id == Some(active.handoff_id.as_str()))
        {
            if active.aborted.is_none() {
                active.aborted = Some(trigger);
            }
            aborted_id = Some(active.handoff_id.clone());
            self.state.1.notify_all();
        }

        let released_keys = self
            .env
            .reset_modifiers()
            .map(|r| r.released_keys)
            .unwrap_or_default();

        if let Some(ref hid) = aborted_id {
            self.emit_user_abort(hid, trigger);
        }

        InputAbortResult {
            aborted: aborted_id.is_some(),
            handoff_id: aborted_id,
            released_keys,
        }
    }

    fn clear_active_if_matches(&self, handoff_id: &str) {
        if let Ok(mut guard) = self.state.0.lock()
            && guard.as_ref().is_some_and(|s| s.handoff_id == handoff_id)
        {
            *guard = None;
            self.state.1.notify_all();
        }
    }

    fn check_physical_or_state_abort(
        &self,
        handoff_id: &str,
        enforce_foreground: bool,
    ) -> Result<(), HandoffAbortTrigger> {
        let snapshot = {
            let Ok(guard) = self.state.0.lock() else {
                return Err(HandoffAbortTrigger::ApiAbort);
            };
            let Some(ref active) = *guard else {
                return Err(HandoffAbortTrigger::ApiAbort);
            };
            if active.handoff_id != handoff_id {
                return Err(HandoffAbortTrigger::ApiAbort);
            }
            if let Some(reason) = active.aborted {
                return Err(reason);
            }
            active.clone()
        };

        // Check physical cursor displacement.
        if let (Some((bx, by)), Some((cx, cy))) = (snapshot.baseline_cursor, self.env.cursor_pos())
        {
            let dx = (cx - bx).unsigned_abs();
            let dy = (cy - by).unsigned_abs();
            if dx >= snapshot.mouse_threshold_px || dy >= snapshot.mouse_threshold_px {
                return Err(HandoffAbortTrigger::MouseMove);
            }
        }

        // Check physical key presses (newly pressed non-baseline keys).
        let current_keys = self.env.pressed_keys_bitmap();
        for idx in 1..255usize {
            if current_keys[idx] && !snapshot.baseline_keys[idx] {
                return Err(HandoffAbortTrigger::KeyPress);
            }
        }

        // Verify target window has not drifted or become elevated/blacklisted.
        if let Err(err) = self
            .env
            .verify_target_window(&snapshot.expected_hwnd, snapshot.expected_pid)
        {
            return Err(match err {
                DriverError::BlacklistDenied(_)
                | DriverError::UipiElevatedWindow(_)
                | DriverError::LockedSession(_) => HandoffAbortTrigger::BlacklistPopup,
                _ => HandoffAbortTrigger::WindowDrift,
            });
        }

        // Even during the pre-activation arming wait (`enforce_foreground == false`),
        // foreground must never belong to a newly focused blacklisted/elevated window.
        if let Err(err) = self.env.ensure_foreground_not_sensitive() {
            return Err(match err {
                DriverError::BlacklistDenied(_)
                | DriverError::UipiElevatedWindow(_)
                | DriverError::LockedSession(_) => HandoffAbortTrigger::BlacklistPopup,
                _ => HandoffAbortTrigger::WindowDrift,
            });
        }

        if enforce_foreground
            && !self
                .env
                .is_target_foreground(&snapshot.expected_hwnd, snapshot.expected_pid)
        {
            return Err(HandoffAbortTrigger::WindowDrift);
        }

        Ok(())
    }

    /// Re-bases the expected cursor baseline right after a synthetic pointer move so our own
    /// `Click`/`DoubleClick`/`Scroll` positioning is not misclassified as physical movement.
    fn update_baseline_after_synthetic_move(&self, handoff_id: &str) {
        let new_cursor = self.env.cursor_pos();
        let new_keys = self.env.pressed_keys_bitmap();
        if let Ok(mut guard) = self.state.0.lock()
            && let Some(ref mut active) = *guard
            && active.handoff_id == handoff_id
        {
            active.baseline_cursor = new_cursor;
            active.baseline_keys = new_keys;
        }
    }
}

impl InputBackend for WindowsInputBackend {
    fn start_handoff_monitor(
        &self,
        params: StartHandoffMonitorParams,
    ) -> DriverResult<StartHandoffMonitorResult> {
        if params.handoff_id.trim().is_empty() || params.handoff_id.len() > 128 {
            return Err(DriverError::InvalidParams(
                "handoff_id must be 1..=128 characters".to_owned(),
            ));
        }
        if params.expected_pid == 0 {
            return Err(DriverError::InvalidParams(
                "expected_pid must be positive".to_owned(),
            ));
        }
        let _ = window_guard::parse_hwnd(&params.expected_hwnd)?;
        let _ = self
            .env
            .verify_target_window(&params.expected_hwnd, params.expected_pid)?;

        let arming_delay_ms = effective_arming_delay_ms(params.arming_delay_ms);
        let mouse_threshold_px = effective_mouse_threshold(params.mouse_threshold_px)?;

        {
            let mut guard =
                self.state.0.lock().map_err(|_| {
                    DriverError::Internal("handoff state mutex poisoned".to_owned())
                })?;
            if let Some(ref existing) = *guard
                && existing.aborted.is_none()
            {
                return Err(DriverError::HandoffNotActive(format!(
                    "another handoff '{}' is already active",
                    existing.handoff_id
                )));
            }
            *guard = Some(ActiveHandoffState {
                handoff_id: params.handoff_id.clone(),
                expected_hwnd: params.expected_hwnd.clone(),
                expected_pid: params.expected_pid,
                mouse_threshold_px,
                baseline_cursor: self.env.cursor_pos(),
                baseline_keys: self.env.pressed_keys_bitmap(),
                aborted: None,
            });
        }

        self.emit_input_arming(
            &params.handoff_id,
            &params.expected_hwnd,
            params.expected_pid,
            arming_delay_ms,
        );

        let deadline = Instant::now() + Duration::from_millis(arming_delay_ms);
        loop {
            if let Err(trigger) = self.check_physical_or_state_abort(&params.handoff_id, false) {
                self.trigger_abort(Some(&params.handoff_id), trigger);
                self.clear_active_if_matches(&params.handoff_id);
                return Err(abort_trigger_to_error(trigger));
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait_for = (deadline - now).min(Duration::from_millis(12));
            if let Ok(guard) = self.state.0.lock() {
                let _ = self.state.1.wait_timeout(guard, wait_for);
            }
        }

        Ok(StartHandoffMonitorResult { active: true })
    }

    fn send_action(&self, params: InputActionParams) -> DriverResult<OkResult> {
        validate_action_payload(
            params.action,
            params.x,
            params.y,
            params.text.as_deref(),
            params.keys.as_deref(),
        )?;

        {
            let guard =
                self.state.0.lock().map_err(|_| {
                    DriverError::Internal("handoff state mutex poisoned".to_owned())
                })?;
            let Some(ref active) = *guard else {
                return Err(DriverError::HandoffNotActive(
                    "no active CURSOR_HANDOFF monitor session".to_owned(),
                ));
            };
            if active.handoff_id != params.handoff_id {
                return Err(DriverError::HandoffNotActive(format!(
                    "handoff_id '{}' is not the active session",
                    params.handoff_id
                )));
            }
            if active.expected_hwnd != params.expected_hwnd
                || active.expected_pid != params.expected_pid
            {
                drop(guard);
                self.trigger_abort(Some(&params.handoff_id), HandoffAbortTrigger::WindowDrift);
                self.clear_active_if_matches(&params.handoff_id);
                return Err(DriverError::WindowChanged(
                    "handoff target HWND/PID drifted".to_owned(),
                ));
            }
        }

        let client_rect = self
            .env
            .verify_target_window(&params.expected_hwnd, params.expected_pid)?;
        if matches!(
            params.action,
            InputActionKind::Click | InputActionKind::DoubleClick | InputActionKind::Scroll
        ) {
            let _ = require_point_inside_client(params.x, params.y, &client_rect)?;
        }

        if let Err(trigger) = self.check_physical_or_state_abort(&params.handoff_id, false) {
            self.trigger_abort(Some(&params.handoff_id), trigger);
            self.clear_active_if_matches(&params.handoff_id);
            return Err(abort_trigger_to_error(trigger));
        }

        self.activate_target_or_abort(
            &params.handoff_id,
            &params.expected_hwnd,
            params.expected_pid,
            true,
        )?;

        if let Err(trigger) = self.check_physical_or_state_abort(&params.handoff_id, true) {
            self.trigger_abort(Some(&params.handoff_id), trigger);
            self.clear_active_if_matches(&params.handoff_id);
            return Err(abort_trigger_to_error(trigger));
        }

        let exec_res = self.env.send_action_step(SendActionStep {
            hwnd: &params.expected_hwnd,
            expected_pid: params.expected_pid,
            action: params.action,
            x: params.x,
            y: params.y,
            text: params.text.as_deref(),
            keys: params.keys.as_deref(),
            delta_x: params.delta_x,
            delta_y: params.delta_y,
            extra_info: self.extra_info_tag,
        });

        self.update_baseline_after_synthetic_move(&params.handoff_id);

        if let Err(err) = exec_res {
            let _ = self.env.reset_modifiers();
            return Err(err);
        }

        Ok(OkResult::success())
    }

    fn stop_handoff_monitor(&self, params: StopHandoffMonitorParams) -> DriverResult<OkResult> {
        self.clear_active_if_matches(&params.handoff_id);
        let _ = self.env.reset_modifiers();
        Ok(OkResult::success())
    }

    fn handoff(&self, params: InputHandoffParams) -> DriverResult<InputHandoffResult> {
        let arming_delay_ms = effective_arming_delay_ms(params.arming_delay_ms);
        let timeout_ms = effective_handoff_timeout_ms(params.timeout_ms, arming_delay_ms)?;
        let mouse_threshold_px = effective_mouse_threshold(params.mouse_threshold_px)?;
        let _ = window_guard::parse_hwnd(&params.hwnd)?;
        if params.expected_pid == 0 {
            return Err(DriverError::InvalidParams(
                "expected_pid must be positive".to_owned(),
            ));
        }
        validate_action_payload(
            params.action_type,
            params.x,
            params.y,
            params.text.as_deref(),
            params.keys.as_deref(),
        )?;

        // Pre-verify target window and coordinate containment BEFORE entering arming wait.
        let client_rect = self
            .env
            .verify_target_window(&params.hwnd, params.expected_pid)?;
        if matches!(
            params.action_type,
            InputActionKind::Click | InputActionKind::DoubleClick | InputActionKind::Scroll
        ) {
            let _ = require_point_inside_client(params.x, params.y, &client_rect)?;
        }

        {
            let mut guard =
                self.state.0.lock().map_err(|_| {
                    DriverError::Internal("handoff state mutex poisoned".to_owned())
                })?;
            if let Some(ref existing) = *guard
                && existing.aborted.is_none()
            {
                return Err(DriverError::HandoffNotActive(format!(
                    "another handoff '{}' is already active",
                    existing.handoff_id
                )));
            }
            *guard = Some(ActiveHandoffState {
                handoff_id: params.handoff_id.clone(),
                expected_hwnd: params.hwnd.clone(),
                expected_pid: params.expected_pid,
                mouse_threshold_px,
                baseline_cursor: self.env.cursor_pos(),
                baseline_keys: self.env.pressed_keys_bitmap(),
                aborted: None,
            });
        }

        self.emit_input_arming(
            &params.handoff_id,
            &params.hwnd,
            params.expected_pid,
            arming_delay_ms,
        );

        let started_at = Instant::now();
        let arm_deadline = started_at + Duration::from_millis(arming_delay_ms);
        let overall_deadline = started_at + Duration::from_millis(timeout_ms);

        // 1. Mandatory >= 500 ms arming window polling continuously for physical override / abort.
        loop {
            if Instant::now() >= overall_deadline {
                self.trigger_abort(Some(&params.handoff_id), HandoffAbortTrigger::Timeout);
                self.clear_active_if_matches(&params.handoff_id);
                return Err(DriverError::PhysicalOverrideAbort(
                    "CURSOR_HANDOFF timed out before execution".to_owned(),
                ));
            }
            if let Err(trigger) = self.check_physical_or_state_abort(&params.handoff_id, false) {
                self.trigger_abort(Some(&params.handoff_id), trigger);
                self.clear_active_if_matches(&params.handoff_id);
                return Err(abort_trigger_to_error(trigger));
            }
            let now = Instant::now();
            if now >= arm_deadline {
                break;
            }
            let slice = (arm_deadline - now).min(Duration::from_millis(12));
            if let Ok(guard) = self.state.0.lock() {
                let _ = self.state.1.wait_timeout(guard, slice);
            }
        }

        // 2. Execute synthetic action step(s) with per-step TOCTOU + physical-override guard.
        let exec_res = if params.action_type == InputActionKind::Type {
            let text_str = params.text.as_deref().unwrap_or("");
            self.execute_chunked_type(&params, text_str, overall_deadline)
        } else {
            self.execute_single_step(&params, overall_deadline)
        };

        let _ = self.env.reset_modifiers();
        self.clear_active_if_matches(&params.handoff_id);

        exec_res?;
        Ok(InputHandoffResult {
            ok: true,
            handoff_id: params.handoff_id,
            arming_delay_ms,
            executed: true,
        })
    }

    fn abort_handoff(&self, params: InputAbortParams) -> DriverResult<InputAbortResult> {
        let trigger = match params.reason.as_deref() {
            Some("hotkey") => HandoffAbortTrigger::Hotkey,
            Some("mouse_move") => HandoffAbortTrigger::MouseMove,
            Some("key_press") => HandoffAbortTrigger::KeyPress,
            _ => HandoffAbortTrigger::ApiAbort,
        };
        Ok(self.trigger_abort(params.handoff_id.as_deref(), trigger))
    }

    fn reset_modifier_keys(&self) -> DriverResult<ResetModifiersResult> {
        self.env.reset_modifiers()
    }

    fn is_handoff_active(&self) -> bool {
        self.state
            .0
            .lock()
            .map(|g| g.as_ref().is_some_and(|s| s.aborted.is_none()))
            .unwrap_or(false)
    }
}

impl WindowsInputBackend {
    fn activate_target_or_abort(
        &self,
        handoff_id: &str,
        hwnd: &str,
        expected_pid: u32,
        clear_active: bool,
    ) -> DriverResult<()> {
        if let Err(err) = self.env.activate_target_window(hwnd, expected_pid) {
            let trigger = match err {
                DriverError::BlacklistDenied(_)
                | DriverError::UipiElevatedWindow(_)
                | DriverError::LockedSession(_) => HandoffAbortTrigger::BlacklistPopup,
                _ => HandoffAbortTrigger::WindowDrift,
            };
            self.trigger_abort(Some(handoff_id), trigger);
            if clear_active {
                self.clear_active_if_matches(handoff_id);
            }
            return Err(match err {
                DriverError::UipiElevatedWindow(msg) => DriverError::BlacklistDenied(msg),
                other => other,
            });
        }
        Ok(())
    }

    fn execute_single_step(
        &self,
        params: &InputHandoffParams,
        deadline: Instant,
    ) -> DriverResult<()> {
        if Instant::now() >= deadline {
            self.trigger_abort(Some(&params.handoff_id), HandoffAbortTrigger::Timeout);
            return Err(DriverError::PhysicalOverrideAbort(
                "CURSOR_HANDOFF deadline exceeded".to_owned(),
            ));
        }
        if let Err(trigger) = self.check_physical_or_state_abort(&params.handoff_id, false) {
            self.trigger_abort(Some(&params.handoff_id), trigger);
            return Err(abort_trigger_to_error(trigger));
        }
        self.activate_target_or_abort(
            &params.handoff_id,
            &params.hwnd,
            params.expected_pid,
            false,
        )?;
        if let Err(trigger) = self.check_physical_or_state_abort(&params.handoff_id, true) {
            self.trigger_abort(Some(&params.handoff_id), trigger);
            return Err(abort_trigger_to_error(trigger));
        }
        self.env.send_action_step(SendActionStep {
            hwnd: &params.hwnd,
            expected_pid: params.expected_pid,
            action: params.action_type,
            x: params.x,
            y: params.y,
            text: params.text.as_deref(),
            keys: params.keys.as_deref(),
            delta_x: params.delta_x,
            delta_y: params.delta_y,
            extra_info: self.extra_info_tag,
        })
    }

    fn execute_chunked_type(
        &self,
        params: &InputHandoffParams,
        full_text: &str,
        deadline: Instant,
    ) -> DriverResult<()> {
        if let Err(trigger) = self.check_physical_or_state_abort(&params.handoff_id, false) {
            self.trigger_abort(Some(&params.handoff_id), trigger);
            return Err(abort_trigger_to_error(trigger));
        }
        self.activate_target_or_abort(
            &params.handoff_id,
            &params.hwnd,
            params.expected_pid,
            false,
        )?;

        let chars: Vec<char> = full_text.chars().collect();
        for chunk in chars.chunks(32) {
            if Instant::now() >= deadline {
                self.trigger_abort(Some(&params.handoff_id), HandoffAbortTrigger::Timeout);
                return Err(DriverError::PhysicalOverrideAbort(
                    "CURSOR_HANDOFF typing deadline exceeded".to_owned(),
                ));
            }
            if let Err(trigger) = self.check_physical_or_state_abort(&params.handoff_id, true) {
                self.trigger_abort(Some(&params.handoff_id), trigger);
                return Err(abort_trigger_to_error(trigger));
            }
            let chunk_str: String = chunk.iter().collect();
            self.env.send_action_step(SendActionStep {
                hwnd: &params.hwnd,
                expected_pid: params.expected_pid,
                action: InputActionKind::Type,
                x: None,
                y: None,
                text: Some(&chunk_str),
                keys: None,
                delta_x: None,
                delta_y: None,
                extra_info: self.extra_info_tag,
            })?;
            self.update_baseline_after_synthetic_move(&params.handoff_id);
        }
        Ok(())
    }
}

/// Floors arming delay at `MIN_HANDOFF_ARMING_DELAY_MS` (`500 ms`).
#[must_use]
pub fn effective_arming_delay_ms(requested: Option<u64>) -> u64 {
    requested
        .unwrap_or(MIN_HANDOFF_ARMING_DELAY_MS)
        .max(MIN_HANDOFF_ARMING_DELAY_MS)
}

pub fn effective_handoff_timeout_ms(requested: Option<u64>, arming_ms: u64) -> DriverResult<u64> {
    let val = requested.unwrap_or(DEFAULT_HANDOFF_TIMEOUT_MS);
    if val == 0 || val > MAX_HANDOFF_TIMEOUT_MS {
        return Err(DriverError::InvalidParams(format!(
            "timeout_ms must be between 1 and {MAX_HANDOFF_TIMEOUT_MS}"
        )));
    }
    if val < arming_ms {
        return Err(DriverError::InvalidParams(format!(
            "timeout_ms ({val}) must be >= effective arming_delay_ms ({arming_ms})"
        )));
    }
    Ok(val)
}

fn effective_mouse_threshold(requested: Option<u32>) -> DriverResult<u32> {
    let val = requested.unwrap_or(DEFAULT_MOUSE_THRESHOLD_PX);
    if val == 0 || val > 200 {
        return Err(DriverError::InvalidParams(
            "mouse_threshold_px must be between 1 and 200".to_owned(),
        ));
    }
    Ok(val)
}

/// Ensures synthetic pointer coordinates fall strictly inside the verified target client rect.
pub fn require_point_inside_client(
    x: Option<i32>,
    y: Option<i32>,
    client_rect: &WindowBounds,
) -> DriverResult<(i32, i32)> {
    let px =
        x.ok_or_else(|| DriverError::InvalidParams("action requires x coordinate".to_owned()))?;
    let py =
        y.ok_or_else(|| DriverError::InvalidParams("action requires y coordinate".to_owned()))?;

    if client_rect.width <= 0 || client_rect.height <= 0 {
        return Err(DriverError::WindowStale(
            "target window client rect has zero area".to_owned(),
        ));
    }
    let right = client_rect.x.saturating_add(client_rect.width);
    let bottom = client_rect.y.saturating_add(client_rect.height);
    if px < client_rect.x || px >= right || py < client_rect.y || py >= bottom {
        return Err(DriverError::InvalidParams(format!(
            "coordinates ({px}, {py}) lie outside target window client rect ({}, {}, {}x{})",
            client_rect.x, client_rect.y, client_rect.width, client_rect.height
        )));
    }
    Ok((px, py))
}

fn validate_action_payload(
    action: InputActionKind,
    x: Option<i32>,
    y: Option<i32>,
    text: Option<&str>,
    keys: Option<&[String]>,
) -> DriverResult<()> {
    match action {
        InputActionKind::Click | InputActionKind::DoubleClick | InputActionKind::Scroll => {
            if x.is_none() || y.is_none() {
                return Err(DriverError::InvalidParams(
                    "pointer action requires x and y coordinates".to_owned(),
                ));
            }
        }
        InputActionKind::Type => {
            let t = text.ok_or_else(|| {
                DriverError::InvalidParams("type action requires non-empty text".to_owned())
            })?;
            if t.is_empty() || t.len() > MAX_INPUT_TEXT_LEN {
                return Err(DriverError::InvalidParams(format!(
                    "type text length must be between 1 and {MAX_INPUT_TEXT_LEN}"
                )));
            }
        }
        InputActionKind::Hotkey => {
            let k = keys.ok_or_else(|| {
                DriverError::InvalidParams("hotkey action requires keys array".to_owned())
            })?;
            if k.is_empty() || k.len() > 6 {
                return Err(DriverError::InvalidParams(
                    "hotkey keys count must be between 1 and 6".to_owned(),
                ));
            }
            for token in k {
                let _ = parse_virtual_key(token)?;
            }
        }
    }
    Ok(())
}

fn abort_trigger_to_error(trigger: HandoffAbortTrigger) -> DriverError {
    match trigger {
        HandoffAbortTrigger::WindowDrift => {
            DriverError::WindowChanged("target HWND/PID drifted during CURSOR_HANDOFF".to_owned())
        }
        HandoffAbortTrigger::BlacklistPopup => DriverError::BlacklistDenied(
            "sensitive/blacklisted window appeared during CURSOR_HANDOFF".to_owned(),
        ),
        _ => {
            DriverError::PhysicalOverrideAbort(format!("CURSOR_HANDOFF aborted due to {trigger:?}"))
        }
    }
}

fn now_epoch_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

fn send_mouse_click(x: i32, y: i32, double: bool, extra_info: usize) -> DriverResult<()> {
    let (nx, ny) = to_virtual_desktop_normalized(x, y)?;
    let mut inputs = Vec::with_capacity(if double { 5 } else { 3 });
    inputs.push(mouse_input(
        nx,
        ny,
        0,
        MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        extra_info,
    ));
    inputs.push(mouse_input(
        nx,
        ny,
        0,
        MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        extra_info,
    ));
    inputs.push(mouse_input(
        nx,
        ny,
        0,
        MOUSEEVENTF_LEFTUP | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        extra_info,
    ));
    if double {
        inputs.push(mouse_input(
            nx,
            ny,
            0,
            MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            extra_info,
        ));
        inputs.push(mouse_input(
            nx,
            ny,
            0,
            MOUSEEVENTF_LEFTUP | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            extra_info,
        ));
    }
    dispatch_send_input(&inputs)
}

fn send_mouse_scroll(
    x: i32,
    y: i32,
    delta_x: i32,
    delta_y: i32,
    extra_info: usize,
) -> DriverResult<()> {
    let (nx, ny) = to_virtual_desktop_normalized(x, y)?;
    let mut inputs = vec![mouse_input(
        nx,
        ny,
        0,
        MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        extra_info,
    )];
    if delta_y != 0 {
        inputs.push(mouse_input(nx, ny, delta_y, MOUSEEVENTF_WHEEL, extra_info));
    }
    if delta_x != 0 {
        inputs.push(mouse_input(nx, ny, delta_x, MOUSEEVENTF_HWHEEL, extra_info));
    }
    dispatch_send_input(&inputs)
}

fn send_unicode_text(text: &str, extra_info: usize) -> DriverResult<()> {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut inputs = Vec::with_capacity(units.len() * 2);
    for code in units {
        inputs.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: code,
                    dwFlags: KEYEVENTF_UNICODE,
                    time: 0,
                    dwExtraInfo: extra_info,
                },
            },
        });
        inputs.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: code,
                    dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: extra_info,
                },
            },
        });
    }
    dispatch_send_input(&inputs)
}

fn send_key_chord(keys: &[String], extra_info: usize) -> DriverResult<()> {
    let mut parsed = Vec::with_capacity(keys.len());
    for token in keys {
        parsed.push(parse_virtual_key(token)?);
    }

    let mut inputs = Vec::with_capacity(parsed.len() * 2);
    for (vk, ext) in &parsed {
        let mut flags = KEYBD_EVENT_FLAGS(0);
        if *ext {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        inputs.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: *vk,
                    wScan: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: extra_info,
                },
            },
        });
    }
    for (vk, ext) in parsed.iter().rev() {
        let mut flags = KEYEVENTF_KEYUP;
        if *ext {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        inputs.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: *vk,
                    wScan: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: extra_info,
                },
            },
        });
    }
    dispatch_send_input(&inputs)
}

fn dispatch_send_input(inputs: &[INPUT]) -> DriverResult<()> {
    if inputs.is_empty() {
        return Ok(());
    }
    let input_size = i32::try_from(std::mem::size_of::<INPUT>())
        .map_err(|err| DriverError::Internal(err.to_string()))?;
    // SAFETY: `inputs` is a contiguous initialized slice of Win32 `INPUT` structs with matching `cbSize`.
    let sent = unsafe { SendInput(inputs, input_size) };
    if sent == 0 {
        let err = windows::core::Error::from_thread();
        return Err(DriverError::Internal(format!("SendInput failed: {err}")));
    }
    Ok(())
}

fn mouse_input(
    dx: i32,
    dy: i32,
    mouse_data: i32,
    flags: windows::Win32::UI::Input::KeyboardAndMouse::MOUSE_EVENT_FLAGS,
    extra_info: usize,
) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: mouse_data as u32,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: extra_info,
            },
        },
    }
}

fn to_virtual_desktop_normalized(x: i32, y: i32) -> DriverResult<(i32, i32)> {
    // SAFETY: Reading virtual desktop metrics for multi-monitor absolute mouse normalization.
    let (vx, vy, vw, vh) = unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    };
    if vw <= 1 || vh <= 1 {
        return Err(DriverError::Internal(
            "virtual screen dimensions unavailable".to_owned(),
        ));
    }
    let nx = (((i64::from(x) - i64::from(vx)) * 65_535) / i64::from(vw - 1)).clamp(0, 65_535);
    let ny = (((i64::from(y) - i64::from(vy)) * 65_535) / i64::from(vh - 1)).clamp(0, 65_535);
    Ok((nx as i32, ny as i32))
}

fn parse_virtual_key(token: &str) -> DriverResult<(VIRTUAL_KEY, bool)> {
    let norm = token.trim().to_ascii_lowercase();
    if norm.len() == 1 {
        let byte = norm.as_bytes()[0];
        if byte.is_ascii_lowercase() {
            return Ok((VIRTUAL_KEY(u16::from(byte - 32)), false));
        }
        if byte.is_ascii_digit() {
            return Ok((VIRTUAL_KEY(u16::from(byte)), false));
        }
    }
    match norm.as_str() {
        "ctrl" | "control" => Ok((VK_CONTROL, false)),
        "lctrl" | "lcontrol" => Ok((VK_LCONTROL, false)),
        "rctrl" | "rcontrol" => Ok((VK_RCONTROL, true)),
        "alt" | "menu" => Ok((VK_MENU, false)),
        "lalt" => Ok((VK_LMENU, false)),
        "ralt" => Ok((VK_RMENU, true)),
        "shift" => Ok((VK_SHIFT, false)),
        "lshift" => Ok((VK_LSHIFT, false)),
        "rshift" => Ok((VK_RSHIFT, false)),
        "win" | "lwin" | "super" => Ok((VK_LWIN, true)),
        "rwin" => Ok((VK_RWIN, true)),
        "enter" | "return" => Ok((VK_RETURN, false)),
        "tab" => Ok((VK_TAB, false)),
        "space" => Ok((VK_SPACE, false)),
        "esc" | "escape" => Ok((VK_ESCAPE, false)),
        "backspace" | "back" => Ok((VK_BACK, false)),
        "delete" | "del" => Ok((VK_DELETE, true)),
        "home" => Ok((VK_HOME, true)),
        "end" => Ok((VK_END, true)),
        "pageup" | "pgup" => Ok((VK_PRIOR, true)),
        "pagedown" | "pgdn" => Ok((VK_NEXT, true)),
        "up" => Ok((VK_UP, true)),
        "down" => Ok((VK_DOWN, true)),
        "left" => Ok((VK_LEFT, true)),
        "right" => Ok((VK_RIGHT, true)),
        "pause" => Ok((VK_PAUSE, false)),
        _ => {
            if let Some(num) = norm.strip_prefix('f').and_then(|s| s.parse::<u16>().ok())
                && (1..=12).contains(&num)
            {
                return Ok((VIRTUAL_KEY(0x6F + num), false));
            }
            Err(DriverError::InvalidParams(format!(
                "unsupported virtual key token '{token}'"
            )))
        }
    }
}

/// Resets any held Win32 modifier keys and emits `KEYEVENTF_KEYUP` for all 8 modifier keys.
pub fn win32_reset_modifier_keys() -> DriverResult<ResetModifiersResult> {
    let mut released_keys = Vec::new();
    let mut inputs = Vec::with_capacity(MODIFIER_KEYS.len());

    for spec in &MODIFIER_KEYS {
        // SAFETY: `GetAsyncKeyState` takes a valid Win32 `VIRTUAL_KEY` code.
        let state = unsafe { GetAsyncKeyState(i32::from(spec.vk.0)) };
        if (state as u16 & 0x8000) != 0 {
            released_keys.push(spec.name.to_owned());
        }

        let mut flags = KEYEVENTF_KEYUP;
        if spec.extended {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }

        inputs.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: spec.vk,
                    wScan: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }

    let input_size = i32::try_from(std::mem::size_of::<INPUT>())
        .map_err(|err| DriverError::Internal(err.to_string()))?;

    // SAFETY: `inputs` is a contiguous initialized slice of `INPUT` structs.
    let sent = unsafe { SendInput(&inputs, input_size) };
    if sent == 0 && !released_keys.is_empty() {
        let err = windows::core::Error::from_thread();
        tracing::warn!(error = %err, "SendInput did not inject modifier key-up events");
    }

    // Keep unused mouse button constants referenced safely if refactored cleanly.
    let _ = (VK_LBUTTON, VK_RBUTTON, VK_MBUTTON);
    Ok(ResetModifiersResult { released_keys })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    struct MockEnv {
        client_rect: WindowBounds,
        cursor: Mutex<(i32, i32)>,
        keys: Mutex<[bool; 256]>,
        executed_count: AtomicU64,
        reset_called: AtomicU64,
        fail_verify: AtomicBool,
        allow_set_foreground: AtomicBool,
        foreground_matches: AtomicBool,
        foreground_sensitive: AtomicBool,
    }

    impl MockEnv {
        fn new() -> Self {
            Self {
                client_rect: WindowBounds {
                    x: 100,
                    y: 100,
                    width: 400,
                    height: 300,
                },
                cursor: Mutex::new((200, 200)),
                keys: Mutex::new([false; 256]),
                executed_count: AtomicU64::new(0),
                reset_called: AtomicU64::new(0),
                fail_verify: AtomicBool::new(false),
                allow_set_foreground: AtomicBool::new(true),
                foreground_matches: AtomicBool::new(true),
                foreground_sensitive: AtomicBool::new(false),
            }
        }
    }

    impl HandoffEnvironment for MockEnv {
        fn verify_target_window(
            &self,
            _hwnd: &str,
            _expected_pid: u32,
        ) -> DriverResult<WindowBounds> {
            if self.fail_verify.load(Ordering::SeqCst) {
                return Err(DriverError::WindowChanged("mock drift".to_owned()));
            }
            Ok(self.client_rect.clone())
        }

        fn activate_target_window(&self, _hwnd: &str, _expected_pid: u32) -> DriverResult<()> {
            if self.foreground_sensitive.load(Ordering::SeqCst) {
                return Err(DriverError::BlacklistDenied(
                    "mock sensitive foreground".to_owned(),
                ));
            }
            if !self.allow_set_foreground.load(Ordering::SeqCst)
                || !self.foreground_matches.load(Ordering::SeqCst)
            {
                return Err(DriverError::WindowChanged(
                    "mock SetForegroundWindow failed or foreground drifted".to_owned(),
                ));
            }
            Ok(())
        }

        fn ensure_foreground_not_sensitive(&self) -> DriverResult<()> {
            if self.foreground_sensitive.load(Ordering::SeqCst) {
                return Err(DriverError::BlacklistDenied(
                    "mock sensitive foreground appeared".to_owned(),
                ));
            }
            Ok(())
        }

        fn is_target_foreground(&self, _hwnd: &str, _expected_pid: u32) -> bool {
            !self.fail_verify.load(Ordering::SeqCst)
                && self.foreground_matches.load(Ordering::SeqCst)
                && !self.foreground_sensitive.load(Ordering::SeqCst)
        }

        fn cursor_pos(&self) -> Option<(i32, i32)> {
            Some(*self.cursor.lock().unwrap())
        }

        fn pressed_keys_bitmap(&self) -> [bool; 256] {
            *self.keys.lock().unwrap()
        }

        fn send_action_step(&self, step: SendActionStep<'_>) -> DriverResult<()> {
            assert_ne!(step.extra_info, 0);
            self.executed_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn reset_modifiers(&self) -> DriverResult<ResetModifiersResult> {
            self.reset_called.fetch_add(1, Ordering::SeqCst);
            Ok(ResetModifiersResult {
                released_keys: vec!["LShift".to_owned()],
            })
        }
    }

    #[test]
    fn reset_modifier_keys_succeeds() {
        let backend = WindowsInputBackend::new();
        let res = backend
            .reset_modifier_keys()
            .expect("reset_modifier_keys should succeed");
        let _ = res.released_keys;
    }

    #[test]
    fn arming_delay_enforces_500ms_floor_and_timeout_bounds() {
        assert_eq!(effective_arming_delay_ms(None), 500);
        assert_eq!(effective_arming_delay_ms(Some(0)), 500);
        assert_eq!(effective_arming_delay_ms(Some(250)), 500);
        assert_eq!(effective_arming_delay_ms(Some(750)), 750);

        assert!(matches!(
            effective_handoff_timeout_ms(Some(100), 500),
            Err(DriverError::InvalidParams(_))
        ));
        assert!(matches!(
            effective_handoff_timeout_ms(Some(MAX_HANDOFF_TIMEOUT_MS + 1), 500),
            Err(DriverError::InvalidParams(_))
        ));
    }

    #[test]
    fn client_rect_rejects_out_of_bounds_clicks() {
        let rect = WindowBounds {
            x: 100,
            y: 100,
            width: 400,
            height: 300,
        };
        assert_eq!(
            require_point_inside_client(Some(100), Some(100), &rect).unwrap(),
            (100, 100)
        );
        assert!(require_point_inside_client(Some(99), Some(150), &rect).is_err());
        assert!(require_point_inside_client(Some(500), Some(150), &rect).is_err());
        assert!(require_point_inside_client(Some(200), Some(400), &rect).is_err());
    }

    #[test]
    fn handoff_aborts_immediately_on_physical_mouse_override_and_resets_modifiers() {
        let mock = Arc::new(MockEnv::new());
        let backend = Arc::new(WindowsInputBackend::with_components(None, mock.clone()));
        let mock_thread = Arc::clone(&mock);

        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            *mock_thread.cursor.lock().unwrap() = (240, 200); // > 12 px physical delta
        });

        let err = backend
            .handoff(InputHandoffParams {
                handoff_id: "h-mouse".to_owned(),
                hwnd: "0x1234".to_owned(),
                expected_pid: 4242,
                action_type: InputActionKind::Click,
                arming_delay_ms: Some(10), // floored to 500 ms
                timeout_ms: Some(2_000),
                mouse_threshold_px: Some(12),
                x: Some(200),
                y: Some(200),
                text: None,
                keys: None,
                delta_x: None,
                delta_y: None,
            })
            .expect_err("physical mouse move must abort");

        assert!(matches!(err, DriverError::PhysicalOverrideAbort(_)));
        assert_eq!(mock.executed_count.load(Ordering::SeqCst), 0);
        assert!(mock.reset_called.load(Ordering::SeqCst) >= 1);
        assert!(!backend.is_handoff_active());
    }

    #[test]
    fn handoff_aborts_immediately_on_physical_key_and_api_abort() {
        let mock = Arc::new(MockEnv::new());
        let backend = Arc::new(WindowsInputBackend::with_components(None, mock.clone()));

        let b2 = Arc::clone(&backend);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            let res = b2
                .abort_handoff(InputAbortParams {
                    handoff_id: Some("h-abort".to_owned()),
                    reason: Some("api_abort".to_owned()),
                })
                .expect("abort succeeds");
            assert!(res.aborted);
        });

        let t0 = Instant::now();
        let err = backend
            .handoff(InputHandoffParams {
                handoff_id: "h-abort".to_owned(),
                hwnd: "0x1234".to_owned(),
                expected_pid: 4242,
                action_type: InputActionKind::Type,
                arming_delay_ms: Some(800),
                timeout_ms: Some(3_000),
                mouse_threshold_px: None,
                x: None,
                y: None,
                text: Some("hello".to_owned()),
                keys: None,
                delta_x: None,
                delta_y: None,
            })
            .expect_err("input.abort must preempt arming");
        assert!(matches!(err, DriverError::PhysicalOverrideAbort(_)));
        assert!(t0.elapsed() < Duration::from_millis(450));
        assert_eq!(mock.executed_count.load(Ordering::SeqCst), 0);

        // Also test physical key press abort.
        let mock2 = Arc::new(MockEnv::new());
        let backend2 = Arc::new(WindowsInputBackend::with_components(None, mock2.clone()));
        let mock2_thread = Arc::clone(&mock2);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            mock2_thread.keys.lock().unwrap()[0x41] = true; // 'A' pressed physically
        });

        let err2 = backend2
            .handoff(InputHandoffParams {
                handoff_id: "h-key".to_owned(),
                hwnd: "0x1234".to_owned(),
                expected_pid: 4242,
                action_type: InputActionKind::Click,
                arming_delay_ms: None,
                timeout_ms: Some(2_000),
                mouse_threshold_px: None,
                x: Some(200),
                y: Some(200),
                text: None,
                keys: None,
                delta_x: None,
                delta_y: None,
            })
            .expect_err("physical keypress must abort");
        assert!(matches!(err2, DriverError::PhysicalOverrideAbort(_)));
        assert!(mock2.reset_called.load(Ordering::SeqCst) >= 1);
    }

    #[test]
    fn handoff_completes_cleanly_after_500ms_arming_when_uninterrupted() {
        let mock = Arc::new(MockEnv::new());
        let backend = WindowsInputBackend::with_components(None, mock.clone());
        let t0 = Instant::now();
        let res = backend
            .handoff(InputHandoffParams {
                handoff_id: "h-ok".to_owned(),
                hwnd: "0x1234".to_owned(),
                expected_pid: 4242,
                action_type: InputActionKind::Click,
                arming_delay_ms: Some(100), // must be clamped up to 500ms
                timeout_ms: Some(3_000),
                mouse_threshold_px: None,
                x: Some(200),
                y: Some(200),
                text: None,
                keys: None,
                delta_x: None,
                delta_y: None,
            })
            .expect("uninterrupted handoff succeeds");

        assert!(res.ok);
        assert!(res.executed);
        assert_eq!(res.arming_delay_ms, 500);
        assert!(t0.elapsed() >= Duration::from_millis(450));
        assert_eq!(mock.executed_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn handoff_aborts_on_set_foreground_failure_or_foreground_drift_and_resets_modifiers() {
        // Case 1: SetForegroundWindow fails -> WINDOW_CHANGED, modifiers reset, 0 SendInput steps.
        let mock_set_fail = Arc::new(MockEnv::new());
        mock_set_fail
            .allow_set_foreground
            .store(false, Ordering::SeqCst);
        let backend_set_fail = WindowsInputBackend::with_components(None, mock_set_fail.clone());

        let err1 = backend_set_fail
            .handoff(InputHandoffParams {
                handoff_id: "h-fg-fail".to_owned(),
                hwnd: "0x1234".to_owned(),
                expected_pid: 4242,
                action_type: InputActionKind::Click,
                arming_delay_ms: Some(500),
                timeout_ms: Some(3_000),
                mouse_threshold_px: None,
                x: Some(200),
                y: Some(200),
                text: None,
                keys: None,
                delta_x: None,
                delta_y: None,
            })
            .expect_err("SetForegroundWindow failure must abort");
        assert!(matches!(err1, DriverError::WindowChanged(_)));
        assert_eq!(mock_set_fail.executed_count.load(Ordering::SeqCst), 0);
        assert!(mock_set_fail.reset_called.load(Ordering::SeqCst) >= 1);

        // Case 2: GetForegroundWindow drifts away from target -> WINDOW_CHANGED, 0 steps.
        let mock_drift = Arc::new(MockEnv::new());
        mock_drift.foreground_matches.store(false, Ordering::SeqCst);
        let backend_drift = WindowsInputBackend::with_components(None, mock_drift.clone());

        let err2 = backend_drift
            .handoff(InputHandoffParams {
                handoff_id: "h-fg-drift".to_owned(),
                hwnd: "0x1234".to_owned(),
                expected_pid: 4242,
                action_type: InputActionKind::Hotkey,
                arming_delay_ms: Some(500),
                timeout_ms: Some(3_000),
                mouse_threshold_px: None,
                x: None,
                y: None,
                text: None,
                keys: Some(vec!["ctrl".to_owned(), "c".to_owned()]),
                delta_x: None,
                delta_y: None,
            })
            .expect_err("foreground drift must abort");
        assert!(matches!(err2, DriverError::WindowChanged(_)));
        assert_eq!(mock_drift.executed_count.load(Ordering::SeqCst), 0);
        assert!(mock_drift.reset_called.load(Ordering::SeqCst) >= 1);

        // Case 3: Sensitive/blacklisted window takes foreground during arming -> BLACKLIST_DENIED.
        let mock_sens = Arc::new(MockEnv::new());
        let mock_sens_thread = Arc::clone(&mock_sens);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            mock_sens_thread
                .foreground_sensitive
                .store(true, Ordering::SeqCst);
        });
        let backend_sens = WindowsInputBackend::with_components(None, mock_sens.clone());

        let err3 = backend_sens
            .handoff(InputHandoffParams {
                handoff_id: "h-fg-sens".to_owned(),
                hwnd: "0x1234".to_owned(),
                expected_pid: 4242,
                action_type: InputActionKind::Type,
                arming_delay_ms: Some(500),
                timeout_ms: Some(3_000),
                mouse_threshold_px: None,
                x: None,
                y: None,
                text: Some("hello".to_owned()),
                keys: None,
                delta_x: None,
                delta_y: None,
            })
            .expect_err("sensitive foreground during arming must abort");
        assert!(matches!(err3, DriverError::BlacklistDenied(_)));
        assert_eq!(mock_sens.executed_count.load(Ordering::SeqCst), 0);
        assert!(mock_sens.reset_called.load(Ordering::SeqCst) >= 1);
    }
}
