//! Dedicated Win32 `GetMessageW` Emergency Kill-Switch Thread (`HotkeyWatchdog`).
//!
//! Architecture invariants (`docs/ARCHITECTURE.md` §5.2):
//! - Runs its own `std::thread` owning `RegisterHotKey` + `GetMessageW`.
//! - Holds direct `Arc` references to `WindowsProcessSupervisor` and `InputBackend`.
//! - Executes `kill_all` + `reset_modifier_keys` directly inside `WM_HOTKEY`
//!   (bypassing worker queues for `< 250 ms` kill latency) and emits `driver.kill_triggered`.

use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use blackveil_driver_common::error::{DriverError, DriverResult};
use blackveil_driver_common::rpc::JobKilledBy;
use blackveil_driver_common::rpc::{
    HotkeyRegisterParams, HotkeyRegisterResult, HotkeyStatus, InputAbortParams,
    JsonRpcNotification, KillTriggeredNotification, OkResult, OutboundFrame,
};
use blackveil_driver_common::traits::HotkeyWatchdog;
use blackveil_driver_common::traits::InputBackend;
use crossbeam_channel::{Sender, bounded};
use tracing::{info, warn};
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, MOD_WIN, RegisterHotKey,
    UnregisterHotKey, VK_ESCAPE, VK_PAUSE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetMessageW, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW, WM_APP, WM_HOTKEY, WM_QUIT,
};

use crate::process::WindowsProcessSupervisor;
use crate::writer::WriterChannels;

pub const DEFAULT_HOTKEY_CHORD: &str = "Ctrl+Alt+Esc";
const DEFAULT_FALLBACK_CHORD: &str = "Ctrl+Alt+Pause";
const HOTKEY_ID: i32 = 1;
const WM_BLACKVEIL_CMD: u32 = WM_APP + 1;

enum HotkeyCommand {
    Register {
        chords: Vec<String>,
        reply: Sender<DriverResult<HotkeyRegisterResult>>,
    },
    Unregister {
        reply: Sender<DriverResult<OkResult>>,
    },
}

/// Dedicated Win32 `RegisterHotKey` watchdog thread.
pub struct WindowsHotkeyWatchdog {
    thread_id: u32,
    cmd_tx: Sender<HotkeyCommand>,
    status: Arc<Mutex<HotkeyStatus>>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl WindowsHotkeyWatchdog {
    /// Spawns the dedicated `bv-hotkey-pump` message-loop thread.
    pub fn start(
        process: Arc<WindowsProcessSupervisor>,
        input: Arc<dyn InputBackend>,
        writer: WriterChannels,
    ) -> DriverResult<Self> {
        let (cmd_tx, cmd_rx) = bounded::<HotkeyCommand>(16);
        let (ready_tx, ready_rx) = bounded::<u32>(1);
        let status = Arc::new(Mutex::new(HotkeyStatus {
            registered: false,
            chord: DEFAULT_HOTKEY_CHORD.to_owned(),
        }));
        let status_for_thread = Arc::clone(&status);

        let handle = thread::Builder::new()
            .name("bv-hotkey-pump".to_owned())
            .spawn(move || {
                // Ensure the thread message queue exists before advertising `thread_id`.
                let mut msg = MSG::default();
                // SAFETY: `PeekMessageW` initializes the Win32 thread message queue for `GetCurrentThreadId`.
                unsafe {
                    let _ = PeekMessageW(&raw mut msg, None, 0, 0, PM_NOREMOVE);
                }

                // SAFETY: `GetCurrentThreadId` returns the OS thread identifier for this thread.
                let tid = unsafe { GetCurrentThreadId() };
                let _ = ready_tx.send(tid);

                let mut is_registered = false;
                let mut active_chord = DEFAULT_HOTKEY_CHORD.to_owned();

                loop {
                    // Drain any pending control commands first.
                    while let Ok(cmd) = cmd_rx.try_recv() {
                        handle_command(
                            cmd,
                            &mut is_registered,
                            &mut active_chord,
                            &status_for_thread,
                        );
                    }

                    // SAFETY: `msg` is a valid stack `MSG`; `GetMessageW(.., None, 0, 0)` blocks
                    // until a thread message (`WM_HOTKEY`, `WM_BLACKVEIL_CMD`, `WM_QUIT`) arrives.
                    let ret = unsafe { GetMessageW(&raw mut msg, None, 0, 0) };
                    if ret.0 <= 0 {
                        break;
                    }

                    if msg.message == WM_HOTKEY && msg.wParam.0 == HOTKEY_ID as usize {
                        let terminated_jobs = process
                            .kill_all_with_kind(JobKilledBy::Hotkey, "hotkey")
                            .unwrap_or(0);
                        let active_handoff_aborted = input
                            .abort_handoff(InputAbortParams {
                                handoff_id: None,
                                reason: Some("hotkey".to_owned()),
                            })
                            .map(|r| r.aborted)
                            .unwrap_or(false);
                        let _ = input.reset_modifier_keys();
                        let ts_ms = u64::try_from(
                            SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis(),
                        )
                        .unwrap_or(u64::MAX);

                        if let Ok(params) = serde_json::to_value(KillTriggeredNotification {
                            source: "hotkey".to_owned(),
                            chord: active_chord.clone(),
                            terminated_jobs,
                            active_handoff_aborted,
                            ts_ms,
                        }) {
                            let _ = writer.try_send_priority(OutboundFrame::Notification(
                                JsonRpcNotification::new("driver.kill_triggered", params),
                            ));
                        }
                    } else if msg.message == WM_BLACKVEIL_CMD {
                        while let Ok(cmd) = cmd_rx.try_recv() {
                            handle_command(
                                cmd,
                                &mut is_registered,
                                &mut active_chord,
                                &status_for_thread,
                            );
                        }
                    }
                }

                if is_registered {
                    // SAFETY: Cleaning up thread-owned hotkey before thread exits.
                    unsafe {
                        let _ = UnregisterHotKey(None, HOTKEY_ID);
                    }
                }
            })
            .map_err(|err| {
                DriverError::Internal(format!("failed to spawn hotkey thread: {err}"))
            })?;

        let thread_id = ready_rx
            .recv()
            .map_err(|err| DriverError::Internal(format!("hotkey thread failed startup: {err}")))?;

        Ok(Self {
            thread_id,
            cmd_tx,
            status,
            handle: Mutex::new(Some(handle)),
        })
    }

    fn wake_thread(&self) {
        // SAFETY: `self.thread_id` belongs to the live `bv-hotkey-pump` Win32 thread.
        let _ =
            unsafe { PostThreadMessageW(self.thread_id, WM_BLACKVEIL_CMD, WPARAM(0), LPARAM(0)) };
    }

    /// Signals `WM_QUIT` and joins the hotkey thread cleanly.
    pub fn shutdown(&self) {
        // SAFETY: `self.thread_id` belongs to `bv-hotkey-pump`; `WM_QUIT` breaks `GetMessageW`.
        let _ = unsafe { PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0)) };
        if let Ok(mut guard) = self.handle.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for WindowsHotkeyWatchdog {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl HotkeyWatchdog for WindowsHotkeyWatchdog {
    fn register(&self, params: HotkeyRegisterParams) -> DriverResult<HotkeyRegisterResult> {
        let mut chords = Vec::new();
        chords.push(
            params
                .chord
                .unwrap_or_else(|| DEFAULT_HOTKEY_CHORD.to_owned()),
        );
        match params.fallbacks {
            Some(fb) => chords.extend(fb),
            None => chords.push(DEFAULT_FALLBACK_CHORD.to_owned()),
        }

        let (reply_tx, reply_rx) = bounded(1);
        self.cmd_tx
            .send(HotkeyCommand::Register {
                chords,
                reply: reply_tx,
            })
            .map_err(|_| DriverError::Internal("hotkey command channel closed".to_owned()))?;
        self.wake_thread();

        reply_rx
            .recv()
            .map_err(|_| DriverError::Internal("hotkey reply channel closed".to_owned()))?
    }

    fn unregister(&self) -> DriverResult<OkResult> {
        let (reply_tx, reply_rx) = bounded(1);
        if self
            .cmd_tx
            .send(HotkeyCommand::Unregister { reply: reply_tx })
            .is_err()
        {
            return Ok(OkResult::success());
        }
        self.wake_thread();

        reply_rx.recv().unwrap_or_else(|_| Ok(OkResult::success()))
    }

    fn status(&self) -> HotkeyStatus {
        self.status
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| HotkeyStatus {
                registered: false,
                chord: DEFAULT_HOTKEY_CHORD.to_owned(),
            })
    }
}

fn handle_command(
    cmd: HotkeyCommand,
    is_registered: &mut bool,
    active_chord: &mut String,
    status: &Arc<Mutex<HotkeyStatus>>,
) {
    match cmd {
        HotkeyCommand::Register { chords, reply } => {
            if *is_registered {
                // SAFETY: Unregistering prior hotkey owned by this thread before re-registering.
                unsafe {
                    let _ = UnregisterHotKey(None, HOTKEY_ID);
                }
                *is_registered = false;
            }

            let mut last_err = String::new();
            for chord in &chords {
                let parsed = match parse_chord(chord) {
                    Ok(v) => v,
                    Err(err) => {
                        let _ = reply.send(Err(err));
                        return;
                    }
                };

                // SAFETY: Registering a thread-scoped hotkey (`hwnd = None`) on the `GetMessageW` thread.
                match unsafe { RegisterHotKey(None, HOTKEY_ID, parsed.0 | MOD_NOREPEAT, parsed.1) }
                {
                    Ok(()) => {
                        *is_registered = true;
                        *active_chord = chord.clone();
                        if let Ok(mut st) = status.lock() {
                            st.registered = true;
                            st.chord = chord.clone();
                        }
                        info!(chord = %chord, "registered emergency kill-switch hotkey");
                        let _ = reply.send(Ok(HotkeyRegisterResult {
                            registered: true,
                            active_chord: chord.clone(),
                        }));
                        return;
                    }
                    Err(err) => {
                        warn!(chord = %chord, error = %err, "RegisterHotKey conflict");
                        last_err = format!("{chord}: {err}");
                    }
                }
            }

            if let Ok(mut st) = status.lock() {
                st.registered = false;
            }
            let _ = reply.send(Err(DriverError::HotkeyConflict(format!(
                "all hotkey chords conflicted: {last_err}"
            ))));
        }
        HotkeyCommand::Unregister { reply } => {
            if *is_registered {
                // SAFETY: Unregistering hotkey owned by this thread.
                unsafe {
                    let _ = UnregisterHotKey(None, HOTKEY_ID);
                }
                *is_registered = false;
                if let Ok(mut st) = status.lock() {
                    st.registered = false;
                }
                info!("unregistered emergency kill-switch hotkey");
            }
            let _ = reply.send(Ok(OkResult::success()));
        }
    }
}

fn parse_chord(chord: &str) -> DriverResult<(HOT_KEY_MODIFIERS, u32)> {
    let parts: Vec<&str> = chord
        .split('+')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() < 2 {
        return Err(DriverError::InvalidParams(format!(
            "invalid hotkey chord '{chord}'"
        )));
    }

    let mut mods = HOT_KEY_MODIFIERS(0);
    for token in &parts[..parts.len() - 1] {
        match token.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => mods |= MOD_CONTROL,
            "alt" | "menu" => mods |= MOD_ALT,
            "shift" => mods |= MOD_SHIFT,
            "win" | "super" | "meta" => mods |= MOD_WIN,
            other => {
                return Err(DriverError::InvalidParams(format!(
                    "unsupported hotkey modifier '{other}' in '{chord}'"
                )));
            }
        }
    }

    let key_token = parts[parts.len() - 1];
    let vk: u32 = match key_token.to_ascii_lowercase().as_str() {
        "esc" | "escape" => u32::from(VK_ESCAPE.0),
        "pause" | "break" => u32::from(VK_PAUSE.0),
        "f12" => 0x7B,
        "f11" => 0x7A,
        "f10" => 0x79,
        "f9" => 0x78,
        "space" => 0x20,
        single if single.len() == 1 && single.as_bytes()[0].is_ascii_alphanumeric() => {
            u32::from(single.as_bytes()[0].to_ascii_uppercase())
        }
        other => {
            return Err(DriverError::InvalidParams(format!(
                "unsupported hotkey key '{other}' in '{chord}'"
            )));
        }
    };

    Ok((mods, vk))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::WindowsInputBackend;

    #[test]
    fn parse_hotkey_chords() {
        let (mods, vk) = parse_chord("Ctrl+Alt+Esc").unwrap();
        assert_eq!(mods, MOD_CONTROL | MOD_ALT);
        assert_eq!(vk, u32::from(VK_ESCAPE.0));

        let (mods2, vk2) = parse_chord("Ctrl+Alt+Pause").unwrap();
        assert_eq!(mods2, MOD_CONTROL | MOD_ALT);
        assert_eq!(vk2, u32::from(VK_PAUSE.0));

        assert!(parse_chord("Esc").is_err());
    }

    #[test]
    #[ignore = "requires interactive Windows desktop session (RegisterHotKey)"]
    fn live_hotkey_register_and_unregister() {
        let (p_tx, _) = bounded(16);
        let (s_tx, _) = bounded(16);
        let writer = WriterChannels {
            priority_tx: p_tx,
            standard_tx: s_tx,
        };
        let process = Arc::new(WindowsProcessSupervisor::new(writer.clone()));
        let input = Arc::new(WindowsInputBackend::new());
        let watchdog = WindowsHotkeyWatchdog::start(process, input, writer).unwrap();

        let res = watchdog
            .register(HotkeyRegisterParams {
                chord: Some("Ctrl+Alt+F12".to_owned()),
                fallbacks: Some(vec!["Ctrl+Alt+Pause".to_owned()]),
            })
            .expect("live hotkey.register should succeed");
        assert!(res.registered);

        watchdog
            .unregister()
            .expect("live hotkey.unregister should succeed");
    }
}
