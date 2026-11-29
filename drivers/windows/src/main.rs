//! `blackveil-driver` — Windows native sidecar entrypoint (Phase 1 Core Spine).
//!
//! Architecture invariants (`docs/ARCHITECTURE.md` §5.2):
//! - Zero `tokio` runtime: uses dedicated `std::thread` OS threads + `crossbeam-channel`.
//! - `stdout` is strictly NDJSON JSON-RPC 2.0 frames (zero `println!`).
//! - `stderr` receives structured JSONL `tracing` logs (never logs secret values).
//! - `stdin` EOF or `driver.shutdown` unconditionally runs `kill_all` + `reset_modifiers`
//!   + `hotkey.unregister` before exiting `0`.

use std::io::{self, BufRead, BufReader};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use blackveil_driver::hotkey::WindowsHotkeyWatchdog;
use blackveil_driver::input::WindowsInputBackend;
use blackveil_driver::process::WindowsProcessSupervisor;
use blackveil_driver::secrets::WindowsSecretStore;
use blackveil_driver::stubs::{WindowsOcrStub, WindowsScreenCaptureStub, WindowsUiAutomationStub};
use blackveil_driver::toast::WindowsNotificationBackend;
use blackveil_driver::writer::{
    PRIORITY_CHANNEL_CAPACITY, STANDARD_CHANNEL_CAPACITY, WriterChannels, run_writer_loop,
};
use blackveil_driver_common::PROTOCOL_VERSION;
use blackveil_driver_common::dispatcher::{Dispatcher, DriverBackends, DriverMetadata};
use blackveil_driver_common::error::DriverError;
use blackveil_driver_common::rpc::{OutboundFrame, PriorityLane, ProcKillAllParams};
use crossbeam_channel::bounded;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

const PHASE_1_TRAITS: [&str; 5] = [
    "InputBackend",
    "ProcessSupervisor",
    "HotkeyWatchdog",
    "NotificationBackend",
    "SecretStoreBackend",
];

fn init_logging() {
    let filter = EnvFilter::try_from_env("BLACKVEIL_LOG_LEVEL")
        .or_else(|_| EnvFilter::try_from_default_env())
        .unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_current_span(false)
        .init();
}

fn build_backends(writer: WriterChannels) -> DriverResultBundle {
    let process = Arc::new(WindowsProcessSupervisor::new(writer.clone()));
    let input = Arc::new(WindowsInputBackend::new());
    let hotkey = Arc::new(
        WindowsHotkeyWatchdog::start(Arc::clone(&process), input.clone(), writer.clone())
            .expect("hotkey watchdog thread should start"),
    );
    let notifications = Arc::new(
        WindowsNotificationBackend::start(writer).expect("toast worker thread should start"),
    );
    let secrets = Arc::new(WindowsSecretStore::new());

    let backends = DriverBackends {
        uia: Arc::new(WindowsUiAutomationStub),
        input,
        capture: Arc::new(WindowsScreenCaptureStub),
        ocr: Arc::new(WindowsOcrStub),
        process,
        hotkey: hotkey.clone(),
        notifications: notifications.clone(),
        secrets,
    };

    DriverResultBundle {
        backends,
        hotkey,
        notifications,
    }
}

struct DriverResultBundle {
    backends: DriverBackends,
    hotkey: Arc<WindowsHotkeyWatchdog>,
    notifications: Arc<WindowsNotificationBackend>,
}

fn cleanup_on_exit(dispatcher: &Dispatcher, reason: &str) {
    let backends = dispatcher.backends();

    if let Err(err) = backends.process.kill_all(ProcKillAllParams {
        reason: reason.to_owned(),
    }) && !matches!(err, DriverError::NotImplemented { .. })
    {
        warn!(error = %err, reason, "process kill_all cleanup returned error");
    }

    if let Err(err) = backends.input.reset_modifier_keys()
        && !matches!(err, DriverError::NotImplemented { .. })
    {
        warn!(error = %err, reason, "modifier reset cleanup returned error");
    }

    if let Err(err) = backends.hotkey.unregister()
        && !matches!(err, DriverError::NotImplemented { .. })
    {
        warn!(error = %err, reason, "hotkey unregister cleanup returned error");
    }
}

fn run_stdin_loop(dispatcher: &Dispatcher, channels: &WriterChannels) -> io::Result<()> {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut line = String::new();

    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line)?;
        if bytes_read == 0 {
            info!("stdin EOF received; running cleanup and exiting");
            cleanup_on_exit(dispatcher, "stdin_eof");
            break;
        }

        if line.trim().is_empty() {
            continue;
        }

        let outcome = dispatcher.dispatch_line(&line);
        let should_shutdown = outcome.should_shutdown;
        // All RPC responses travel on the priority channel ahead of `driver.proc_output`.
        if !channels.send(
            PriorityLane::Priority,
            OutboundFrame::Response(outcome.response),
        ) {
            warn!("stdout writer channel closed unexpectedly");
            cleanup_on_exit(dispatcher, "writer_closed");
            break;
        }

        if should_shutdown {
            info!("driver.shutdown completed; exiting");
            break;
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    init_logging();

    let metadata = DriverMetadata {
        protocol_version: PROTOCOL_VERSION,
        driver_version: env!("CARGO_PKG_VERSION").to_owned(),
        pid: std::process::id(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        traits: PHASE_1_TRAITS.iter().map(|s| (*s).to_owned()).collect(),
    };

    info!(
        protocol_version = metadata.protocol_version,
        driver_version = %metadata.driver_version,
        pid = metadata.pid,
        os = %metadata.os,
        arch = %metadata.arch,
        "blackveil-driver starting"
    );

    let (priority_tx, priority_rx) = bounded::<OutboundFrame>(PRIORITY_CHANNEL_CAPACITY);
    let (standard_tx, standard_rx) = bounded::<OutboundFrame>(STANDARD_CHANNEL_CAPACITY);

    let writer_handle = match thread::Builder::new()
        .name("bv-stdout-writer".to_owned())
        .spawn(move || run_writer_loop(priority_rx, standard_rx, io::stdout().lock()))
    {
        Ok(handle) => handle,
        Err(err) => {
            error!(error = %err, "failed to spawn stdout writer thread");
            return ExitCode::FAILURE;
        }
    };

    let channels = WriterChannels {
        priority_tx,
        standard_tx,
    };

    let bundle = build_backends(channels.clone());
    let dispatcher = Arc::new(Dispatcher::new(metadata, bundle.backends));

    let dispatcher_for_stdin = Arc::clone(&dispatcher);
    let channels_for_stdin = channels.clone();
    let stdin_handle = match thread::Builder::new()
        .name("bv-stdin-reader".to_owned())
        .spawn(move || run_stdin_loop(&dispatcher_for_stdin, &channels_for_stdin))
    {
        Ok(handle) => handle,
        Err(err) => {
            error!(error = %err, "failed to spawn stdin reader thread");
            return ExitCode::FAILURE;
        }
    };

    let stdin_ok = match stdin_handle.join() {
        Ok(Ok(())) => true,
        Ok(Err(err)) => {
            error!(error = %err, "stdin reader loop failed");
            false
        }
        Err(_) => {
            error!("stdin reader thread panicked");
            false
        }
    };

    // Drop the main thread's channel handles and dispatcher background references
    // so the stdout writer exits cleanly once all remaining frames are flushed.
    bundle.hotkey.shutdown();
    bundle.notifications.shutdown();
    drop(channels);
    drop(dispatcher);

    let writer_ok = match writer_handle.join() {
        Ok(Ok(())) => true,
        Ok(Err(err)) => {
            error!(error = %err, "stdout writer loop failed");
            false
        }
        Err(_) => {
            error!("stdout writer thread panicked");
            false
        }
    };

    if stdin_ok && writer_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
