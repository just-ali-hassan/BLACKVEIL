//! Priority-lane NDJSON `stdout` writer (`docs/API.md` §4.1).
//!
//! Safety/control frames (`driver.kill_triggered`, `driver.toast_action`,
//! `driver.ping`, and RPC responses) always drain before `driver.proc_output`.

use std::io::{self, BufWriter, Write};

use blackveil_driver_common::dispatcher::encode_ndjson_line;
use blackveil_driver_common::rpc::{OutboundFrame, PriorityLane};
use crossbeam_channel::{Receiver, Sender, select};
use tracing::error;

pub const PRIORITY_CHANNEL_CAPACITY: usize = 128;
pub const STANDARD_CHANNEL_CAPACITY: usize = 512;

/// Cloneable handle to the sole `stdout` writer thread's priority and standard lanes.
#[derive(Clone)]
pub struct WriterChannels {
    pub priority_tx: Sender<OutboundFrame>,
    pub standard_tx: Sender<OutboundFrame>,
}

impl WriterChannels {
    /// Enqueues an outbound frame onto the requested lane.
    #[must_use]
    pub fn send(&self, lane: PriorityLane, frame: OutboundFrame) -> bool {
        match lane {
            PriorityLane::Priority => self.priority_tx.send(frame).is_ok(),
            PriorityLane::Standard => self.standard_tx.send(frame).is_ok(),
        }
    }

    /// Attempts a non-blocking send on the priority lane (used by the hotkey thread).
    #[must_use]
    pub fn try_send_priority(&self, frame: OutboundFrame) -> bool {
        self.priority_tx.try_send(frame).is_ok()
    }
}

/// Runs the priority-biased NDJSON writer loop until both channels disconnect.
pub fn run_writer_loop(
    priority_rx: Receiver<OutboundFrame>,
    standard_rx: Receiver<OutboundFrame>,
    output: impl Write,
) -> io::Result<()> {
    let mut writer = BufWriter::new(output);
    let mut priority_open = true;
    let mut standard_open = true;

    while priority_open || standard_open {
        // Always drain priority safety/control frames ahead of standard output.
        if priority_open {
            match priority_rx.try_recv() {
                Ok(frame) => {
                    write_frame(&mut writer, &frame)?;
                    writer.flush()?;
                    continue;
                }
                Err(crossbeam_channel::TryRecvError::Empty) => {}
                Err(crossbeam_channel::TryRecvError::Disconnected) => {
                    priority_open = false;
                }
            }
        }

        if !priority_open && !standard_open {
            break;
        }

        if priority_open && standard_open {
            select! {
                recv(priority_rx) -> msg => match msg {
                    Ok(frame) => {
                        write_frame(&mut writer, &frame)?;
                        writer.flush()?;
                    }
                    Err(_) => priority_open = false,
                },
                recv(standard_rx) -> msg => match msg {
                    Ok(frame) => {
                        write_frame(&mut writer, &frame)?;
                        writer.flush()?;
                    }
                    Err(_) => standard_open = false,
                },
            }
        } else if priority_open {
            match priority_rx.recv() {
                Ok(frame) => {
                    write_frame(&mut writer, &frame)?;
                    writer.flush()?;
                }
                Err(_) => priority_open = false,
            }
        } else {
            match standard_rx.recv() {
                Ok(frame) => {
                    write_frame(&mut writer, &frame)?;
                    writer.flush()?;
                }
                Err(_) => standard_open = false,
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use blackveil_driver_common::rpc::{
        JsonRpcNotification, JsonRpcResponse, ProcOutputNotification, ProcOutputStream, RequestId,
        StdinEncoding,
    };
    use crossbeam_channel::bounded;

    #[test]
    fn priority_frames_overtake_queued_proc_output() {
        let (priority_tx, priority_rx) = bounded(16);
        let (standard_tx, standard_rx) = bounded(64);

        for seq in 0..10_u64 {
            let notif = JsonRpcNotification::new(
                "driver.proc_output",
                serde_json::to_value(ProcOutputNotification {
                    job_id: "job_1".to_owned(),
                    span_id: "spn_1".to_owned(),
                    stream: ProcOutputStream::Stdout,
                    seq,
                    encoding: StdinEncoding::Utf8,
                    chunk: format!("line-{seq}\n"),
                    truncated: None,
                })
                .unwrap(),
            );
            standard_tx
                .send(OutboundFrame::Notification(notif))
                .unwrap();
        }

        let kill_notif = JsonRpcNotification::new(
            "driver.kill_triggered",
            serde_json::json!({
                "source": "hotkey",
                "chord": "Ctrl+Alt+Esc",
                "terminated_jobs": 1,
                "active_handoff_aborted": false,
                "ts_ms": 1_u64
            }),
        );
        priority_tx
            .send(OutboundFrame::Notification(kill_notif))
            .unwrap();

        let ping_resp = JsonRpcResponse::ok(
            Some(RequestId::Number(42)),
            serde_json::json!({ "ts_ms": 1, "uptime_ms": 2, "active_jobs": 0, "active_handoff": false }),
        );
        priority_tx
            .send(OutboundFrame::Response(ping_resp))
            .unwrap();

        drop(priority_tx);
        drop(standard_tx);

        let mut buf = Vec::new();
        run_writer_loop(priority_rx, standard_rx, &mut buf).unwrap();

        let output = String::from_utf8(buf).unwrap();
        let lines: Vec<serde_json::Value> = output
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        assert_eq!(lines.len(), 12);
        assert_eq!(lines[0]["method"], "driver.kill_triggered");
        assert_eq!(lines[1]["id"], 42);
        for line in &lines[2..12] {
            assert_eq!(line["method"], "driver.proc_output");
        }
    }
}
