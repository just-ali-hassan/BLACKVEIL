use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::Value;

#[test]
fn ndjson_ping_capabilities_and_clean_eof_exit() {
    let bin = env!("CARGO_BIN_EXE_blackveil-driver");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("blackveil-driver.exe should spawn");

    let mut stdin = child.stdin.take().expect("stdin piped");
    let stdout = child.stdout.take().expect("stdout piped");
    let mut stdout_reader = BufReader::new(stdout);

    // 1. Send driver.ping
    stdin
        .write_all(
            br#"{"jsonrpc":"2.0","id":1,"method":"driver.ping","params":{"ts_ms":1700000000000}}"#,
        )
        .unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();

    let mut ping_line = String::new();
    let bytes = stdout_reader.read_line(&mut ping_line).unwrap();
    assert!(bytes > 0, "expected NDJSON ping reply on stdout");
    let ping_json: Value = serde_json::from_str(ping_line.trim_end()).expect("valid JSON");
    assert_eq!(ping_json["jsonrpc"], "2.0");
    assert_eq!(ping_json["id"], 1);
    assert_eq!(ping_json["result"]["ts_ms"], 1700000000000_u64);
    assert_eq!(ping_json["result"]["active_jobs"], 0);
    assert_eq!(ping_json["result"]["active_handoff"], false);
    assert!(ping_json["result"]["uptime_ms"].is_u64());

    // 2. Send driver.capabilities
    stdin
        .write_all(br#"{"jsonrpc":"2.0","id":2,"method":"driver.capabilities","params":{}}"#)
        .unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();

    let mut caps_line = String::new();
    let bytes = stdout_reader.read_line(&mut caps_line).unwrap();
    assert!(bytes > 0, "expected NDJSON capabilities reply on stdout");
    let caps_json: Value = serde_json::from_str(caps_line.trim_end()).expect("valid JSON");
    assert_eq!(caps_json["jsonrpc"], "2.0");
    assert_eq!(caps_json["id"], 2);
    assert_eq!(caps_json["result"]["protocol_version"], 1);
    assert_eq!(caps_json["result"]["driver_version"], "0.0.1");
    assert_eq!(caps_json["result"]["os"], std::env::consts::OS);
    assert_eq!(caps_json["result"]["arch"], std::env::consts::ARCH);
    assert!(caps_json["result"]["pid"].is_u64());
    assert_eq!(
        caps_json["result"]["traits"].as_array().map(Vec::len),
        Some(8)
    );
    assert_eq!(caps_json["result"]["hotkey"]["registered"], false);
    assert!(caps_json["result"]["ocr_languages"].is_array());

    // 3. Close stdin -> assert clean exit 0
    drop(stdin);
    let status = child.wait().expect("wait for driver exit");
    assert!(
        status.success(),
        "expected exit code 0 on stdin EOF, got: {status}"
    );
}
