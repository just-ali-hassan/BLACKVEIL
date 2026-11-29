//! Dedicated COM MTA Worker Thread for WinRT Toast Approvals (`NotificationBackend`).
//!
//! Security & UX invariants (`docs/ARCHITECTURE.md` §5.2, `docs/DESIGN.md` §6.2):
//! - Toast XML carries strictly the opaque `approval_id` (plus agent/risk/summary) — never tokens.
//! - User `Deny` / `Inspect & Approve` activations emit `driver.toast_action` on the priority lane.
//! - Fails cleanly with `DriverError::ToastFailed` (`-32070`) when Toast APIs are unavailable in headless sessions.

use std::sync::Mutex;
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use blackveil_driver_common::error::{DriverError, DriverResult};
use blackveil_driver_common::rpc::{
    JsonRpcNotification, OkResult, OutboundFrame, ToastActionKind, ToastActionNotification,
    ToastDismissParams, ToastShowApprovalParams, ToastShowApprovalResult,
};
use blackveil_driver_common::traits::NotificationBackend;
use crossbeam_channel::{Sender, bounded};
use tracing::warn;
use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{
    ToastActivatedEventArgs, ToastNotification, ToastNotificationManager,
};
use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
use windows::core::{HSTRING, IInspectable, Interface};

use crate::writer::WriterChannels;

const TOAST_APP_ID: &str = "Blackveil.OS.ControlCenter";
const TOAST_GROUP: &str = "blackveil-approvals";

enum ToastCommand {
    Show {
        params: ToastShowApprovalParams,
        reply: Sender<DriverResult<ToastShowApprovalResult>>,
    },
    Dismiss {
        approval_id: String,
        reply: Sender<DriverResult<OkResult>>,
    },
    Shutdown,
}

/// Dedicated COM MTA WinRT Toast worker backend.
pub struct WindowsNotificationBackend {
    cmd_tx: Sender<ToastCommand>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl WindowsNotificationBackend {
    /// Spawns the `bv-toast-worker` thread initialized in a COM MTA apartment.
    pub fn start(writer: WriterChannels) -> DriverResult<Self> {
        let (cmd_tx, cmd_rx) = bounded::<ToastCommand>(32);

        let handle = thread::Builder::new()
            .name("bv-toast-worker".to_owned())
            .spawn(move || {
                // SAFETY: Initializing COM MTA once on this dedicated worker thread;
                // balanced with `CoUninitialize` only when `CoInitializeEx` succeeded.
                let com_hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
                let should_uninit = com_hr.is_ok();
                if com_hr.is_err() && com_hr != RPC_E_CHANGED_MODE {
                    warn!(hr = ?com_hr, "CoInitializeEx failed in toast worker");
                }

                while let Ok(cmd) = cmd_rx.recv() {
                    match cmd {
                        ToastCommand::Show { params, reply } => {
                            let res = show_toast_in_mta(&params, &writer);
                            let _ = reply.send(res);
                        }
                        ToastCommand::Dismiss { approval_id, reply } => {
                            let res = dismiss_toast_in_mta(&approval_id);
                            let _ = reply.send(res);
                        }
                        ToastCommand::Shutdown => break,
                    }
                }

                if should_uninit {
                    // SAFETY: Matches successful `CoInitializeEx` on this same thread.
                    unsafe { CoUninitialize() };
                }
            })
            .map_err(|err| DriverError::Internal(format!("failed to spawn toast thread: {err}")))?;

        Ok(Self {
            cmd_tx,
            handle: Mutex::new(Some(handle)),
        })
    }

    /// Signals the Toast worker thread to exit and joins it.
    pub fn shutdown(&self) {
        let _ = self.cmd_tx.send(ToastCommand::Shutdown);
        if let Ok(mut guard) = self.handle.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for WindowsNotificationBackend {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl NotificationBackend for WindowsNotificationBackend {
    fn show_approval(
        &self,
        params: ToastShowApprovalParams,
    ) -> DriverResult<ToastShowApprovalResult> {
        let (reply_tx, reply_rx) = bounded(1);
        self.cmd_tx
            .send(ToastCommand::Show {
                params,
                reply: reply_tx,
            })
            .map_err(|_| DriverError::ToastFailed("toast worker unavailable".to_owned()))?;

        reply_rx
            .recv()
            .map_err(|_| DriverError::ToastFailed("toast worker dropped reply".to_owned()))?
    }

    fn dismiss(&self, params: ToastDismissParams) -> DriverResult<OkResult> {
        let (reply_tx, reply_rx) = bounded(1);
        self.cmd_tx
            .send(ToastCommand::Dismiss {
                approval_id: params.approval_id,
                reply: reply_tx,
            })
            .map_err(|_| DriverError::ToastFailed("toast worker unavailable".to_owned()))?;

        reply_rx
            .recv()
            .map_err(|_| DriverError::ToastFailed("toast worker dropped reply".to_owned()))?
    }
}

fn show_toast_in_mta(
    params: &ToastShowApprovalParams,
    writer: &WriterChannels,
) -> DriverResult<ToastShowApprovalResult> {
    let xml = build_approval_toast_xml(params);
    let doc = XmlDocument::new().map_err(|err| DriverError::ToastFailed(err.to_string()))?;
    doc.LoadXml(&HSTRING::from(xml))
        .map_err(|err| DriverError::ToastFailed(err.to_string()))?;

    let toast = ToastNotification::CreateToastNotification(&doc)
        .map_err(|err| DriverError::ToastFailed(err.to_string()))?;

    let tag = toast_tag(&params.approval_id);
    let _ = toast.SetTag(&HSTRING::from(tag));
    let _ = toast.SetGroup(&HSTRING::from(TOAST_GROUP));

    let approval_id = params.approval_id.clone();
    let writer_clone = writer.clone();
    let handler =
        TypedEventHandler::<ToastNotification, IInspectable>::new(move |_sender, args| {
            let arg_str = args
                .as_ref()
                .and_then(|insp| insp.cast::<ToastActivatedEventArgs>().ok())
                .and_then(|toast_args| toast_args.Arguments().ok())
                .map(|h| h.to_string())
                .unwrap_or_default();

            let (action, parsed_id) = parse_activation_args(&arg_str, &approval_id);
            let ts_ms = u64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis(),
            )
            .unwrap_or(u64::MAX);

            if let Ok(payload) = serde_json::to_value(ToastActionNotification {
                approval_id: parsed_id,
                action,
                ts_ms,
            }) {
                let _ = writer_clone.try_send_priority(OutboundFrame::Notification(
                    JsonRpcNotification::new("driver.toast_action", payload),
                ));
            }
            Ok(())
        });

    toast
        .Activated(&handler)
        .map_err(|err| DriverError::ToastFailed(err.to_string()))?;

    let notifier =
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(TOAST_APP_ID))
            .or_else(|_| ToastNotificationManager::CreateToastNotifier())
            .map_err(|err| DriverError::ToastFailed(format!("ToastNotifier unavailable: {err}")))?;

    notifier
        .Show(&toast)
        .map_err(|err| DriverError::ToastFailed(format!("Toast Show failed: {err}")))?;

    Ok(ToastShowApprovalResult { shown: true })
}

fn dismiss_toast_in_mta(approval_id: &str) -> DriverResult<OkResult> {
    let history = ToastNotificationManager::History()
        .map_err(|err| DriverError::ToastFailed(format!("Toast history unavailable: {err}")))?;
    let tag = toast_tag(approval_id);

    history
        .RemoveGroupedTagWithId(
            &HSTRING::from(tag),
            &HSTRING::from(TOAST_GROUP),
            &HSTRING::from(TOAST_APP_ID),
        )
        .map_err(|err| DriverError::ToastFailed(format!("Toast dismiss failed: {err}")))?;

    Ok(OkResult::success())
}

fn build_approval_toast_xml(params: &ToastShowApprovalParams) -> String {
    let title = xml_escape(&format!(
        "Tier-3 Approval · {} ({})",
        params.agent_name, params.risk_trigger
    ));
    let body = xml_escape(&params.summary);
    let meta = xml_escape(&format!(
        "Reversibility: {} · ID: {}",
        params.reversibility, params.approval_id
    ));
    let deny_args = xml_escape(&format!("deny:{}", params.approval_id));
    let inspect_args = xml_escape(&format!("inspect:{}", params.approval_id));

    format!(
        "<toast scenario=\"urgent\" launch=\"{inspect_args}\">\
            <visual>\
                <binding template=\"ToastGeneric\">\
                    <text>{title}</text>\
                    <text>{body}</text>\
                    <text>{meta}</text>\
                </binding>\
            </visual>\
            <actions>\
                <action content=\"Deny\" arguments=\"{deny_args}\" activationType=\"foreground\"/>\
                <action content=\"Inspect &amp; Approve\" arguments=\"{inspect_args}\" activationType=\"foreground\"/>\
            </actions>\
        </toast>"
    )
}

fn parse_activation_args(raw: &str, fallback_id: &str) -> (ToastActionKind, String) {
    if let Some(id) = raw.strip_prefix("deny:") {
        (ToastActionKind::Deny, id.to_owned())
    } else if let Some(id) = raw.strip_prefix("inspect:") {
        (ToastActionKind::Inspect, id.to_owned())
    } else {
        (ToastActionKind::Inspect, fallback_id.to_owned())
    }
}

fn toast_tag(approval_id: &str) -> String {
    // WinRT Toast Tag is capped at 64 UTF-16 code units.
    approval_id.chars().take(64).collect()
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toast_xml_escapes_and_contains_only_opaque_id() {
        let xml = build_approval_toast_xml(&ToastShowApprovalParams {
            approval_id: "apr_01JZX".to_owned(),
            agent_name: "Claude <Code>".to_owned(),
            risk_trigger: "SHELL_INSTALL".to_owned(),
            reversibility: "Reversible".to_owned(),
            summary: "npm install & build".to_owned(),
            expires_at_ms: 99999,
        });
        assert!(xml.contains("apr_01JZX"));
        assert!(xml.contains("Claude &lt;Code&gt;"));
        assert!(xml.contains("npm install &amp; build"));
        assert!(xml.contains("deny:apr_01JZX"));
        assert!(xml.contains("inspect:apr_01JZX"));
    }

    #[test]
    #[ignore = "requires interactive Windows desktop notification center"]
    fn live_toast_show_and_dismiss() {
        let (p_tx, _) = bounded(16);
        let (s_tx, _) = bounded(16);
        let backend = WindowsNotificationBackend::start(WriterChannels {
            priority_tx: p_tx,
            standard_tx: s_tx,
        })
        .unwrap();

        let shown = backend
            .show_approval(ToastShowApprovalParams {
                approval_id: "apr_desktop_smoke".to_owned(),
                agent_name: "BLACKVEIL Test".to_owned(),
                risk_trigger: "SMOKE_TEST".to_owned(),
                reversibility: "Reversible".to_owned(),
                summary: "Phase 1 desktop smoke notification".to_owned(),
                expires_at_ms: 60_000,
            })
            .expect("live toast.show_approval should succeed");
        assert!(shown.shown);

        backend
            .dismiss(ToastDismissParams {
                approval_id: "apr_desktop_smoke".to_owned(),
            })
            .expect("live toast.dismiss should succeed");
    }
}
