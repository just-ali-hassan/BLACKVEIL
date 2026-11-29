//! `blackveil-driver` — Windows native sidecar entrypoint (Phase 0 skeleton).
//!
//! Architecture invariants (`docs/ARCHITECTURE.md` §5.2):
//! - Zero `tokio` runtime: uses dedicated `std::thread` OS threads + `crossbeam-channel`.
//! - `stdout` is strictly NDJSON JSON-RPC 2.0 frames (zero `println!`).
//! - `stderr` receives structured JSONL `tracing` logs.
//! - `stdin` EOF triggers cleanup (`kill_all` + `reset_modifiers`) and exits `0`.

mod stubs;

use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use blackveil_driver_common::PROTOCOL_VERSION;
use blackveil_driver_common::dispatcher::{
    Dispatcher, DriverBackends, DriverMetadata, encode_ndjson_line,
};
use blackveil_driver_common::error::DriverError;
use blackveil_driver_common::rpc::{OutboundFrame, PriorityLane, ProcKillAllParams};
use crossbeam_channel::{Receiver, Sender, bounded, select};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::stubs::{
    WindowsHotkeyWatchdogStub, WindowsInputStub, WindowsNotificationStub, WindowsOcrStub,
    WindowsProcessSupervisorStub, WindowsScreenCaptureStub, WindowsSecretStoreStub,
    WindowsUiAutomationStub,
};

const PRIORITY_CHANNEL_CAPACITY: usize = 64;
const STANDARD_CHANNEL_CAPACITY: usize = 256;

struct WriterChannels {
    priority_tx: Sender<OutboundFrame>,
    standard_tx: Sender<OutboundFrame>,
}

impl WriterChannels {
    fn send(&self, lane: PriorityLane, frame: OutboundFrame) -> bool {
        match lane {
            PriorityLane::Priority => self.priority_tx.send(frame).is_ok(),
            PriorityLane::Standard => self.standard_tx.send(frame).is_ok(),
        }
    }
}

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

fn build_backends() -> DriverBackends {
    DriverBackends {
        uia: Arc::new(WindowsUiAutomationStub),
        input: Arc::new(WindowsInputStub),
        capture: Arc::new(WindowsScreenCaptureStub),
        ocr: Arc::new(WindowsOcrStub),
        process: Arc::new(WindowsProcessSupervisorStub),
        hotkey: Arc::new(WindowsHotkeyWatchdogStub),
        notifications: Arc::new(WindowsNotificationStub),
        secrets: Arc::new(WindowsSecretStoreStub),
    }
}

fn run_stdout_writer(
    priority_rx: Receiver<OutboundFrame>,
    standard_rx: Receiver<OutboundFrame>,
) -> io::Result<()> {
    let stdout = io::stdout();
    let mut writer = BufWriter::new(stdout.lock());

    loop {
        // Always drain priority safety/control frames ahead of standard output.
        let frame = match priority_rx.try_recv() {
            Ok(frame) => frame,
            Err(_) => select! {
                recv(priority_rx) -> msg => match msg {
                    Ok(frame) => frame,
                    Err(_) => break,
                },
                recv(standard_rx) -> msg => match msg {
                    Ok(frame) => frame,
                    Err(_) => break,
                },
            },
        };

        write_frame(&mut writer, &frame)?;
        writer.flush()?;
    }

    // Drain any remaining buffered priority/standard frames before exiting.
    while let Ok(frame) = priority_rx.try_recv() {
        write_frame(&mut writer, &frame)?;
    }
    while let Ok(frame) = standard_rx.try_recv() {
        write_frame(&mut writer, &frame)?;
    }
    writer.flush()?;
    Ok(())
}

fn write_frame(writer: &mut impl Write, frame: &OutboundFrame) -> io::Result<()> {
    match encode_ndjson_line(frame) {
        Ok(line) => writer.write_all(line.as_bytes()),
        Err(err) => {
            error!(error = %err, "failed to encode outbound NDJSON frame");
            Ok(())
        }
    }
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
        if !channels.send(outcome.lane, OutboundFrame::Response(outcome.response)) {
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
    };

    info!(
        protocol_version = metadata.protocol_version,
        driver_version = %metadata.driver_version,
        pid = metadata.pid,
        os = %metadata.os,
        arch = %metadata.arch,
        "blackveil-driver starting"
    );

    let dispatcher = Arc::new(Dispatcher::new(metadata, build_backends()));
    let (priority_tx, priority_rx) = bounded::<OutboundFrame>(PRIORITY_CHANNEL_CAPACITY);
    let (standard_tx, standard_rx) = bounded::<OutboundFrame>(STANDARD_CHANNEL_CAPACITY);

    let writer_handle = match thread::Builder::new()
        .name("bv-stdout-writer".to_owned())
        .spawn(move || run_stdout_writer(priority_rx, standard_rx))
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

    let dispatcher_for_stdin = Arc::clone(&dispatcher);
    let stdin_handle = match thread::Builder::new()
        .name("bv-stdin-reader".to_owned())
        .spawn(move || run_stdin_loop(&dispatcher_for_stdin, &channels))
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
