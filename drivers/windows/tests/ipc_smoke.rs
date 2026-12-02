use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use windows::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

const RPC_TIMEOUT: Duration = Duration::from_secs(25);

struct DriverHarness {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout_rx: Receiver<Result<Value, String>>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_buf: Arc<Mutex<String>>,
    stderr_thread: Option<JoinHandle<()>>,
    pending_frames: VecDeque<Value>,
    observed_frames: Vec<Value>,
}

impl DriverHarness {
    fn spawn() -> Self {
        let bin = env!("CARGO_BIN_EXE_blackveil-driver");
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("blackveil-driver.exe should spawn");

        let stdin = child.stdin.take().expect("stdin piped");
        let stdout = BufReader::new(child.stdout.take().expect("stdout piped"));
        let mut stderr = child.stderr.take().expect("stderr piped");

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_buf_clone = Arc::clone(&stderr_buf);
        let stderr_thread = thread::Builder::new()
            .name("bv-smoke-stderr".to_owned())
            .spawn(move || {
                let mut chunk = [0u8; 4096];
                while let Ok(n) = stderr.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    let text = String::from_utf8_lossy(&chunk[..n]);
                    if let Ok(mut guard) = stderr_buf_clone.lock() {
                        guard.push_str(&text);
                    }
                }
            })
            .expect("spawn stderr reader");

        let (stdout_tx, stdout_rx) = mpsc::channel();
        let stdout_thread = thread::Builder::new()
            .name("bv-smoke-stdout".to_owned())
            .spawn(move || {
                let mut reader = stdout;
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let parsed = serde_json::from_str::<Value>(trimmed)
                                .map_err(|err| format!("invalid JSON frame {trimmed:?}: {err}"));
                            if stdout_tx.send(parsed).is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            let _ = stdout_tx.send(Err(format!("stdout read error: {err}")));
                            break;
                        }
                    }
                }
            })
            .expect("spawn stdout reader");

        Self {
            child,
            stdin: Some(stdin),
            stdout_rx,
            stdout_thread: Some(stdout_thread),
            stderr_buf,
            stderr_thread: Some(stderr_thread),
            pending_frames: VecDeque::new(),
            observed_frames: Vec::new(),
        }
    }

    fn stderr_snapshot(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "<stderr mutex poisoned>".to_owned())
    }

    fn diagnostic_context(&self, reason: &str) -> String {
        format!(
            "{reason}\n--- observed NDJSON frames ({}) ---\n{:?}\n--- driver stderr ---\n{}",
            self.observed_frames.len(),
            self.observed_frames,
            self.stderr_snapshot()
        )
    }

    fn send(&mut self, frame: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin still open");
        let line = serde_json::to_string(frame).unwrap();
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    fn next_frame(&mut self, timeout: Duration) -> Result<Value, String> {
        if let Some(frame) = self.pending_frames.pop_front() {
            return Ok(frame);
        }
        match self.stdout_rx.recv_timeout(timeout) {
            Ok(Ok(frame)) => {
                self.observed_frames.push(frame.clone());
                Ok(frame)
            }
            Ok(Err(err)) => Err(err),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(format!(
                "timed out after {timeout:?} waiting for stdout NDJSON frame"
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err("unexpected EOF reading stdout NDJSON frame (driver exited)".to_owned())
            }
        }
    }

    fn read_until_response(&mut self, id: u64) -> (Value, Vec<Value>) {
        let mut notifications = Vec::new();
        let deadline = Instant::now() + RPC_TIMEOUT;
        loop {
            let now = Instant::now();
            if now >= deadline {
                panic!(
                    "{}",
                    self.diagnostic_context(&format!(
                        "timed out waiting for JSON-RPC response id={id}"
                    ))
                );
            }
            let frame = match self.next_frame(deadline - now) {
                Ok(frame) => frame,
                Err(err) => panic!(
                    "{}",
                    self.diagnostic_context(&format!(
                        "failed waiting for JSON-RPC response id={id}: {err}"
                    ))
                ),
            };
            if frame.get("id").and_then(Value::as_u64) == Some(id) {
                return (frame, notifications);
            }
            notifications.push(frame);
        }
    }

    fn wait_for_frames(
        &mut self,
        pre_frames: Vec<Value>,
        timeout: Duration,
        description: &str,
        mut on_frame: impl FnMut(&Value) -> bool,
    ) {
        for frame in pre_frames {
            if on_frame(&frame) {
                return;
            }
        }

        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                panic!(
                    "{}",
                    self.diagnostic_context(&format!(
                        "timed out after {timeout:?} waiting for: {description}"
                    ))
                );
            }
            match self.next_frame(deadline - now) {
                Ok(frame) => {
                    if on_frame(&frame) {
                        return;
                    }
                }
                Err(err) => panic!(
                    "{}",
                    self.diagnostic_context(&format!(
                        "failed while waiting for {description}: {err}"
                    ))
                ),
            }
        }
    }

    fn close_stdin_and_wait(&mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        let status = self.child.wait().expect("wait for driver exit");
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
        status
    }
}

impl Drop for DriverHarness {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

fn is_process_alive(pid: u32) -> bool {
    // SAFETY: Querying process liveness with minimal read/sync access rights;
    // the returned handle is closed unconditionally before returning.
    unsafe {
        let Ok(handle) = OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        ) else {
            return false;
        };
        let wait = WaitForSingleObject(handle, 0);
        let _ = CloseHandle(handle);
        wait == WAIT_TIMEOUT
    }
}

fn base_allowlist() -> Value {
    json!([
        "PATH",
        "SystemRoot",
        "SystemDrive",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP"
    ])
}

#[test]
fn ndjson_ping_capabilities_and_clean_eof_exit() {
    let mut driver = DriverHarness::spawn();

    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "driver.ping",
        "params": { "ts_ms": 1_700_000_000_000_u64 }
    }));
    let (ping_json, _) = driver.read_until_response(1);
    assert_eq!(ping_json["jsonrpc"], "2.0");
    assert_eq!(ping_json["result"]["ts_ms"], 1_700_000_000_000_u64);
    assert_eq!(ping_json["result"]["active_jobs"], 0);
    assert_eq!(ping_json["result"]["active_handoff"], false);
    assert!(ping_json["result"]["uptime_ms"].is_u64());

    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "driver.capabilities",
        "params": {}
    }));
    let (caps_json, _) = driver.read_until_response(2);
    assert_eq!(caps_json["result"]["protocol_version"], 1);
    assert_eq!(
        caps_json["result"]["driver_version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(caps_json["result"]["os"], std::env::consts::OS);
    assert_eq!(caps_json["result"]["arch"], std::env::consts::ARCH);
    assert!(caps_json["result"]["pid"].is_u64());

    let traits: Vec<String> =
        serde_json::from_value(caps_json["result"]["traits"].clone()).unwrap();
    for expected in [
        "UiAutomationBackend",
        "InputBackend",
        "ScreenCaptureBackend",
        "OcrBackend",
        "ProcessSupervisor",
        "HotkeyWatchdog",
        "NotificationBackend",
        "SecretStoreBackend",
    ] {
        assert!(
            traits.iter().any(|t| t == expected),
            "missing driver trait {expected} in {traits:?}"
        );
    }
    assert_eq!(caps_json["result"]["hotkey"]["registered"], false);
    assert!(caps_json["result"]["ocr_languages"].is_array());

    let status = driver.close_stdin_and_wait();
    assert!(
        status.success(),
        "expected exit code 0 on stdin EOF, got: {status}"
    );
}

#[test]
fn nested_child_tree_job_object_kill_leaves_zero_orphans() {
    let mut driver = DriverHarness::spawn();
    let cwd = std::env::temp_dir().to_string_lossy().into_owned();

    // Parent PowerShell spawns a long-running grandchild PowerShell via pure .NET (avoiding
    // module auto-loading delays) and prints GRANDCHILD:<pid>.
    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "proc.spawn",
        "params": {
            "span_id": "spn_nested_kill",
            "cmd": "powershell.exe",
            "args": [
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-InputFormat",
                "Text",
                "-Command",
                "$psi = [System.Diagnostics.ProcessStartInfo]::new('powershell.exe', '-NoLogo -NoProfile -NonInteractive -Command [System.Threading.Thread]::Sleep(60000)'); $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $c = [System.Diagnostics.Process]::Start($psi); [Console]::Out.WriteLine('GRANDCHILD:' + $c.Id); [Console]::Out.Flush(); [System.Threading.Thread]::Sleep(60000)"
            ],
            "cwd": cwd,
            "env_allowlist": base_allowlist(),
            "pty": false
        }
    }));

    let (spawn_resp, pre_frames) = driver.read_until_response(10);
    let job_id = spawn_resp["result"]["job_id"]
        .as_str()
        .expect("job_id")
        .to_owned();
    let parent_pid = spawn_resp["result"]["pid"].as_u64().expect("pid") as u32;

    let mut grandchild_pid: Option<u32> = None;
    let mut proc_output = String::new();
    driver.wait_for_frames(
        pre_frames,
        RPC_TIMEOUT,
        "GRANDCHILD:<pid> in driver.proc_output",
        |frame| {
            if frame["method"] == "driver.proc_output"
                && let Some(chunk) = frame["params"]["chunk"].as_str()
            {
                proc_output.push_str(chunk);
                if let Some(idx) = proc_output.find("GRANDCHILD:") {
                    let rest = &proc_output[idx + "GRANDCHILD:".len()..];
                    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                    if let Ok(parsed) = digits.parse::<u32>() {
                        grandchild_pid = Some(parsed);
                        return true;
                    }
                }
            }
            false
        },
    );

    let gc_pid = grandchild_pid.expect("grandchild PID should be reported");
    assert!(is_process_alive(parent_pid), "parent should be running");
    assert!(is_process_alive(gc_pid), "grandchild should be running");

    let kill_start = Instant::now();
    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "proc.kill_job",
        "params": {
            "job_id": job_id,
            "reason": "test_nested_kill"
        }
    }));
    let (kill_resp, _) = driver.read_until_response(11);
    let kill_elapsed = kill_start.elapsed();

    assert_eq!(kill_resp["result"]["terminated"], true);
    assert!(
        kill_elapsed < Duration::from_millis(500),
        "Job Object kill took {:?} (expected < 500 ms)",
        kill_elapsed
    );
    assert!(
        !is_process_alive(parent_pid),
        "parent PID {parent_pid} survived proc.kill_job"
    );
    assert!(
        !is_process_alive(gc_pid),
        "grandchild PID {gc_pid} survived proc.kill_job"
    );

    let status = driver.close_stdin_and_wait();
    assert!(status.success());
}

#[test]
fn stdin_eof_kills_running_children_and_exits_zero() {
    let mut driver = DriverHarness::spawn();
    let cwd = std::env::temp_dir().to_string_lossy().into_owned();

    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "proc.spawn",
        "params": {
            "span_id": "spn_eof_recovery",
            "cmd": "powershell.exe",
            "args": [
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-InputFormat",
                "Text",
                "-Command",
                "[Console]::Out.WriteLine('READY'); [Console]::Out.Flush(); [System.Threading.Thread]::Sleep(60000)"
            ],
            "cwd": cwd,
            "env_allowlist": base_allowlist(),
            "pty": false
        }
    }));
    let (spawn_resp, pre_frames) = driver.read_until_response(20);
    let child_pid = spawn_resp["result"]["pid"].as_u64().unwrap() as u32;

    let mut stdout_collected = String::new();
    let mut ready = false;
    driver.wait_for_frames(
        pre_frames,
        RPC_TIMEOUT,
        "READY in driver.proc_output",
        |frame| {
            if frame["method"] == "driver.proc_output"
                && let Some(chunk) = frame["params"]["chunk"].as_str()
            {
                stdout_collected.push_str(chunk);
                if stdout_collected.contains("READY") {
                    ready = true;
                    return true;
                }
            }
            false
        },
    );
    assert!(
        ready,
        "{}",
        driver.diagnostic_context(&format!(
            "child should emit READY (collected={stdout_collected:?})"
        ))
    );
    assert!(is_process_alive(child_pid));

    // Drop stdin immediately -> simulates blackveild crash.
    let status = driver.close_stdin_and_wait();
    assert!(
        status.success(),
        "driver must exit 0 on stdin EOF, got {status}"
    );

    // Give OS a brief grace window if handle teardown is finishing, then assert 0 orphans.
    let wait_dead = Instant::now() + Duration::from_millis(500);
    while is_process_alive(child_pid) && Instant::now() < wait_dead {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !is_process_alive(child_pid),
        "child PID {child_pid} survived driver stdin EOF"
    );
}

#[test]
fn write_stdin_close_eof_streams_output_and_job_exited() {
    let mut driver = DriverHarness::spawn();
    let cwd = std::env::temp_dir().to_string_lossy().into_owned();

    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 30,
        "method": "proc.spawn",
        "params": {
            "span_id": "spn_stdin_roundtrip",
            "cmd": "powershell.exe",
            "args": [
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-InputFormat",
                "Text",
                "-Command",
                "$txt = [Console]::In.ReadToEnd(); [Console]::Out.WriteLine(\"ECHO:$txt\")"
            ],
            "cwd": cwd,
            "env_allowlist": base_allowlist(),
            "pty": false
        }
    }));
    let (spawn_resp, _) = driver.read_until_response(30);
    let job_id = spawn_resp["result"]["job_id"].as_str().unwrap().to_owned();

    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 31,
        "method": "proc.write_stdin",
        "params": {
            "job_id": job_id,
            "data": "ipc-eof-payload",
            "encoding": "utf8",
            "close_stdin": true
        }
    }));
    let (write_resp, pre_frames) = driver.read_until_response(31);
    assert_eq!(write_resp["result"]["bytes_written"], 15);

    let mut saw_output = String::new();
    let mut saw_exited = false;
    driver.wait_for_frames(
        pre_frames,
        RPC_TIMEOUT,
        "ECHO:ipc-eof-payload and driver.job_exited",
        |frame| {
            if frame["method"] == "driver.proc_output" {
                if let Some(chunk) = frame["params"]["chunk"].as_str() {
                    saw_output.push_str(chunk);
                }
            } else if frame["method"] == "driver.job_exited" && frame["params"]["job_id"] == job_id
            {
                assert_eq!(frame["params"]["exit_code"], 0);
                assert_eq!(frame["params"]["killed_by"], "normal");
                saw_exited = true;
            }
            saw_exited && saw_output.contains("ECHO:ipc-eof-payload")
        },
    );

    assert!(
        saw_output.contains("ECHO:ipc-eof-payload"),
        "{}",
        driver.diagnostic_context(&format!(
            "expected ECHO:ipc-eof-payload in stdout, got {saw_output:?}"
        ))
    );
    assert!(
        saw_exited,
        "{}",
        driver.diagnostic_context("expected driver.job_exited notification")
    );

    let status = driver.close_stdin_and_wait();
    assert!(status.success());
}

#[test]
fn secret_rpc_round_trip_and_cleanup() {
    let mut driver = DriverHarness::spawn();
    let pid = std::process::id();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let key = format!("__bv_test_{pid}_{nonce}");
    let value = "bv_rpc_secret_token_987";

    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 40,
        "method": "secret.set",
        "params": { "key": key, "value": value }
    }));
    let (set_resp, _) = driver.read_until_response(40);
    assert_eq!(set_resp["result"]["ok"], true);

    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 41,
        "method": "secret.get",
        "params": { "key": key }
    }));
    let (get_resp, _) = driver.read_until_response(41);
    assert_eq!(get_resp["result"]["found"], true);
    assert_eq!(get_resp["result"]["value"], value);

    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "secret.list_keys",
        "params": {}
    }));
    let (list_resp, _) = driver.read_until_response(42);
    let keys: Vec<String> = serde_json::from_value(list_resp["result"]["keys"].clone()).unwrap();
    assert!(keys.contains(&key));

    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 43,
        "method": "secret.delete",
        "params": { "key": key }
    }));
    let (del_resp, _) = driver.read_until_response(43);
    assert_eq!(del_resp["result"]["deleted"], true);

    let status = driver.close_stdin_and_wait();
    assert!(status.success());
}

#[test]
fn desktop_primitives_fail_closed_and_abort_cleanly() {
    let mut driver = DriverHarness::spawn();

    // 1. uia.list_windows runs cleanly without hanging in headless sessions
    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 50,
        "method": "uia.list_windows",
        "params": { "visible_only": true }
    }));
    let (list_resp, _) = driver.read_until_response(50);
    assert!(
        list_resp["result"]["windows"].is_array(),
        "expected windows array, got {list_resp:?}"
    );

    // 2. uia.inspect_tree rejects out-of-bounds depth/nodes fail-closed (-32602)
    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 51,
        "method": "uia.inspect_tree",
        "params": { "hwnd": "0x7fffffff", "expected_pid": 999_999, "max_depth": 99 }
    }));
    let (bounds_err, _) = driver.read_until_response(51);
    assert_eq!(bounds_err["error"]["code"], -32602);

    // 3. uia.inspect_tree, uia.invoke_pattern, screen.capture, screen.ocr fail closed on stale HWND
    for (id, method, params) in [
        (
            52u64,
            "uia.inspect_tree",
            json!({ "hwnd": "0x7fffffff", "expected_pid": 999_999 }),
        ),
        (
            53u64,
            "uia.invoke_pattern",
            json!({ "hwnd": "0x7fffffff", "expected_pid": 999_999, "runtime_id": [42, 1], "pattern": "Invoke" }),
        ),
        (
            54u64,
            "screen.capture",
            json!({ "hwnd": "0x7fffffff", "expected_pid": 999_999, "output": "inline_base64" }),
        ),
        (
            55u64,
            "screen.ocr",
            json!({ "hwnd": "0x7fffffff", "expected_pid": 999_999 }),
        ),
        (
            56u64,
            "input.handoff",
            json!({
                "handoff_id": "h-stale",
                "hwnd": "0x7fffffff",
                "expected_pid": 999_999,
                "action_type": "click",
                "arming_delay_ms": 500,
                "x": 10,
                "y": 10
            }),
        ),
    ] {
        driver.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }));
        let (resp, _) = driver.read_until_response(id);
        let code = resp["error"]["code"].as_i64().unwrap_or(0);
        assert!(
            code == -32017 || code == -32015 || code == -32010,
            "expected WINDOW_CHANGED/LOCKED_SESSION/WINDOW_STALE for {method}, got {resp:?}"
        );
    }

    // 4. input.abort works cleanly even when idle
    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 57,
        "method": "input.abort",
        "params": { "reason": "smoke_check" }
    }));
    let (abort_resp, _) = driver.read_until_response(57);
    assert_eq!(abort_resp["result"]["aborted"], false);
    assert!(abort_resp["result"]["released_keys"].is_array());

    let status = driver.close_stdin_and_wait();
    assert!(status.success());
}
