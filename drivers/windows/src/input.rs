//! Windows `InputBackend` implementation.
//!
//! Phase 1 implements `reset_modifier_keys` via Win32 `SendInput` +
//! `GetAsyncKeyState` so kill-switch / crash recovery never leaves stuck
//! modifier keys. Foreground `CURSOR_HANDOFF` (`start_handoff_monitor`,
//! `send_action`, `stop_handoff_monitor`) remains stubbed until Phase 4.

use blackveil_driver_common::error::{DriverError, DriverResult};
use blackveil_driver_common::rpc::{
    InputActionParams, OkResult, ResetModifiersResult, StartHandoffMonitorParams,
    StartHandoffMonitorResult, StopHandoffMonitorParams,
};
use blackveil_driver_common::traits::InputBackend;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBD_EVENT_FLAGS, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, SendInput, VIRTUAL_KEY, VK_LCONTROL, VK_LMENU,
    VK_LSHIFT, VK_LWIN, VK_RCONTROL, VK_RMENU, VK_RSHIFT, VK_RWIN,
};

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

/// Win32 `InputBackend` for modifier-key release (Phase 1) and future Phase 4 handoff.
#[derive(Default)]
pub struct WindowsInputBackend;

impl WindowsInputBackend {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl InputBackend for WindowsInputBackend {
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
        let mut released_keys = Vec::new();
        let mut inputs = Vec::with_capacity(MODIFIER_KEYS.len());

        for spec in &MODIFIER_KEYS {
            // SAFETY: `GetAsyncKeyState` takes a valid Win32 `VIRTUAL_KEY` code and has
            // no pointer or lifetime preconditions.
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

        // SAFETY: `inputs` is a contiguous initialized slice of `INPUT` structs with
        // `cbsize == size_of::<INPUT>()`.
        let sent = unsafe { SendInput(&inputs, input_size) };
        if sent == 0 && !released_keys.is_empty() {
            // In non-interactive / Session-0 environments, `SendInput` may be blocked
            // by UIPI/desktop isolation; only report if keys were actually held.
            let err = windows::core::Error::from_thread();
            tracing::warn!(error = %err, "SendInput did not inject modifier key-up events");
        }

        // Ensure unused `KEYBD_EVENT_FLAGS` import isn't flagged if flags are refactored.
        let _ = KEYBD_EVENT_FLAGS(0);

        Ok(ResetModifiersResult { released_keys })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_modifier_keys_succeeds() {
        let backend = WindowsInputBackend::new();
        let res = backend
            .reset_modifier_keys()
            .expect("reset_modifier_keys should succeed");
        // Verify shape; released_keys may be empty when no modifier is physically held.
        let _ = res.released_keys;
    }
}
