use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use windows::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

struct DriverHarness {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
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
        Self {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    fn send(&mut self, frame: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin still open");
        let line = serde_json::to_string(frame).unwrap();
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    fn read_frame(&mut self) -> Value {
        let mut line = String::new();
        let bytes = self.stdout.read_line(&mut line).unwrap();
        assert!(bytes > 0, "unexpected EOF reading stdout NDJSON frame");
        serde_json::from_str(line.trim_end()).expect("stdout frame must be valid JSON")
    }

    fn read_until_response(&mut self, id: u64) -> (Value, Vec<Value>) {
        let mut notifications = Vec::new();
        loop {
            let frame = self.read_frame();
            if frame.get("id").and_then(Value::as_u64) == Some(id) {
                return (frame, notifications);
            }
            notifications.push(frame);
        }
    }

    fn close_stdin_and_wait(&mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        self.child.wait().expect("wait for driver exit")
    }
}

impl Drop for DriverHarness {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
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
    json!(["PATH", "SystemRoot", "COMSPEC", "TEMP", "TMP"])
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
    assert_eq!(caps_json["result"]["driver_version"], "0.0.1");
    assert_eq!(caps_json["result"]["os"], std::env::consts::OS);
    assert_eq!(caps_json["result"]["arch"], std::env::consts::ARCH);
    assert!(caps_json["result"]["pid"].is_u64());

    let traits: Vec<String> =
        serde_json::from_value(caps_json["result"]["traits"].clone()).unwrap();
    for expected in [
        "InputBackend",
        "ProcessSupervisor",
        "HotkeyWatchdog",
        "NotificationBackend",
        "SecretStoreBackend",
    ] {
        assert!(
            traits.iter().any(|t| t == expected),
            "missing Phase 1 trait {expected} in {traits:?}"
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

    // Parent PowerShell spawns a long-running grandchild PowerShell and prints GRANDCHILD:<pid>.
    driver.send(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "proc.spawn",
        "params": {
            "span_id": "spn_nested_kill",
            "cmd": "powershell.exe",
            "args": [
                "-NoProfile",
                "-Command",
                "$c = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 60' -WindowStyle Hidden -PassThru; Write-Output ('GRANDCHILD:' + $c.Id); Start-Sleep -Seconds 60"
            ],
            "cwd": cwd,
            "env_allowlist": base_allowlist(),
            "pty": false
        }
    }));

    let (spawn_resp, mut pre_frames) = driver.read_until_response(10);
    let job_id = spawn_resp["result"]["job_id"]
        .as_str()
        .expect("job_id")
        .to_owned();
    let parent_pid = spawn_resp["result"]["pid"].as_u64().expect("pid") as u32;

    let mut grandchild_pid: Option<u32> = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while grandchild_pid.is_none() && Instant::now() < deadline {
        for frame in pre_frames.drain(..) {
            if frame["method"] == "driver.proc_output"
                && let Some(chunk) = frame["params"]["chunk"].as_str()
                && let Some(idx) = chunk.find("GRANDCHILD:")
            {
                let rest = &chunk[idx + "GRANDCHILD:".len()..];
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(parsed) = digits.parse::<u32>() {
                    grandchild_pid = Some(parsed);
                }
            }
        }
        if grandchild_pid.is_none() {
            pre_frames.push(driver.read_frame());
        }
    }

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
            "args": ["-NoProfile", "-Command", "Write-Output 'READY'; Start-Sleep -Seconds 60"],
            "cwd": cwd,
            "env_allowlist": base_allowlist(),
            "pty": false
        }
    }));
    let (spawn_resp, mut pre_frames) = driver.read_until_response(20);
    let child_pid = spawn_resp["result"]["pid"].as_u64().unwrap() as u32;

    let mut ready = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready && Instant::now() < deadline {
        for frame in pre_frames.drain(..) {
            if frame["method"] == "driver.proc_output"
                && frame["params"]["chunk"]
                    .as_str()
                    .is_some_and(|c| c.contains("READY"))
            {
                ready = true;
            }
        }
        if !ready {
            pre_frames.push(driver.read_frame());
        }
    }
    assert!(ready, "child should emit READY");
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
                "-NoProfile",
                "-Command",
                "$txt = [Console]::In.ReadToEnd(); Write-Output \"ECHO:$txt\""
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
    let (write_resp, mut pre_frames) = driver.read_until_response(31);
    assert_eq!(write_resp["result"]["bytes_written"], 15);

    let mut saw_output = String::new();
    let mut saw_exited = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while (!saw_exited || !saw_output.contains("ECHO:ipc-eof-payload")) && Instant::now() < deadline
    {
        for frame in pre_frames.drain(..) {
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
        }
        if !saw_exited || !saw_output.contains("ECHO:ipc-eof-payload") {
            pre_frames.push(driver.read_frame());
        }
    }

    assert!(saw_output.contains("ECHO:ipc-eof-payload"));
    assert!(saw_exited, "expected driver.job_exited notification");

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
