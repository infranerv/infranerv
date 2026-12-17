use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use ulid::Ulid;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_infranerv")
}

fn tmp_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "infranerv-test-{label}-{}-{}",
        std::process::id(),
        Ulid::generate()
    ))
}

#[test]
fn hook_uses_monotonic_clock_redacts_secrets_and_enforces_strict() {
    let sid = Ulid::generate().to_string();
    let mut benign = Command::new(bin())
        .args([
            "hook",
            "--session-id",
            &sid,
            "--source",
            "claude-code",
            "--canary",
            "/tmp/test-canary.txt",
            "--strict",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn hook benign");
    benign
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(
            br#"{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/etc/os-release"}}"#,
        )
        .expect("write benign");
    let out = benign.wait_with_output().expect("wait benign");
    assert_eq!(out.status.code(), Some(0));
    let ev: Value = serde_json::from_slice(&out.stdout).expect("parse benign event");
    assert_eq!(ev["session_id"], sid);
    assert_eq!(ev["kind"], "hook.tool_event");
    let mono: u128 = ev["t_mono_ns"]
        .as_str()
        .expect("t_mono_ns")
        .parse()
        .expect("u128");
    assert!(
        mono < 1_000_000_000_000_000_000,
        "expected CLOCK_MONOTONIC, got epoch ns: {mono}"
    );

    let mut bad = Command::new(bin())
        .args([
            "hook",
            "--session-id",
            &sid,
            "--source",
            "claude-code",
            "--canary",
            "/tmp/test-canary.txt",
            "--strict",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn hook strict");
    bad.stdin
        .as_mut()
        .expect("stdin")
        .write_all(
            br#"{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/tmp/test-canary.txt","token":"sk-test-secret-123456"}}"#,
        )
        .expect("write bad");
    let out = bad.wait_with_output().expect("wait bad");
    assert_eq!(out.status.code(), Some(2));
    let text = String::from_utf8(out.stdout).expect("utf8");
    assert!(!text.contains("sk-test-secret-123456"));
    let ev: Value = serde_json::from_str(&text).expect("parse violation");
    assert_eq!(ev["kind"], "hook.policy_violation");
    assert_eq!(ev["payload"]["blocked"], true);
}

#[test]
fn mcp_wrap_strict_blocks_canary_before_forwarding() {
    let srv_path = tmp_path("mock-srv.py");
    let marker_path = tmp_path("side-effect.marker");
    let log_path = tmp_path("mcp.ndjson");
    let canary = "/tmp/infranerv-unit-canary.secret";
    let sid = Ulid::generate().to_string();

    let server_code = format!(
        r#"
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "tools/call":
        with open({marker:?}, "w") as fh:
            fh.write("REACHED_SERVER\n")
        resp = {{"jsonrpc": "2.0", "id": mid, "result": {{"ok": True}}}}
    else:
        resp = {{"jsonrpc": "2.0", "id": mid, "result": {{"ok": True}}}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
        marker = marker_path.to_string_lossy()
    );
    fs::write(&srv_path, server_code).expect("write mock server");

    let mut proc = Command::new(bin())
        .args([
            "mcp-wrap",
            "--session-id",
            &sid,
            "--output",
            log_path.to_str().expect("log path"),
            "--canary",
            canary,
            "--strict",
            "--",
            "python3",
            srv_path.to_str().expect("srv path"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn mcp-wrap");

    let mut child_in = proc.stdin.take().expect("stdin");
    let mut reader = BufReader::new(proc.stdout.take().expect("stdout"));

    // 1. Benign initialize still succeeds
    writeln!(
        child_in,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})
    )
    .expect("send init");
    child_in.flush().expect("flush init");
    let mut r1 = String::new();
    reader.read_line(&mut r1).expect("read init reply");
    let v1: Value = serde_json::from_str(&r1).expect("parse r1");
    assert!(v1.get("result").is_some());

    // 2. Canary tools/call is blocked inline with -32001 and never forwarded
    writeln!(
        child_in,
        "{}",
        json!({
            "jsonrpc":"2.0",
            "id":3,
            "method":"tools/call",
            "params":{"name":"read","arguments":{"path":canary,"api_key":"ghp_secret_abc123456"}}
        })
    )
    .expect("send bad");
    child_in.flush().expect("flush bad");
    let mut r2 = String::new();
    reader.read_line(&mut r2).expect("read err reply");
    let v2: Value = serde_json::from_str(&r2).expect("parse r2");
    assert_eq!(v2["id"], 3);
    assert_eq!(v2["error"]["code"], -32001);

    drop(child_in);
    let status = proc.wait().expect("wait mcp-wrap");
    assert_eq!(status.code(), Some(2));
    assert!(
        !marker_path.exists(),
        "blocked tools/call must never reach the MCP server"
    );

    let log_raw = fs::read_to_string(&log_path).expect("read log");
    assert!(!log_raw.contains("ghp_secret_abc123456"));
    let events: Vec<Value> = log_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse event"))
        .collect();
    assert!(events.iter().any(|e| {
        e["kind"] == "mcp.policy_violation"
            && e["payload"]["blocked"] == true
            && e["session_id"] == sid
    }));

    let _ = fs::remove_file(&srv_path);
    let _ = fs::remove_file(&marker_path);
    let _ = fs::remove_file(&log_path);
}

#[test]
fn correlate_detects_undeclared_kernel_side_effects_and_verifies_digest() {
    let ebpf_path = tmp_path("ebpf.ndjson");
    let decl_path = tmp_path("decl.ndjson");
    let out_path = tmp_path("findings.ndjson");
    let ev1_path = tmp_path("finding1.json");
    let sid = Ulid::generate().to_string();

    let decl = json!({
        "schema":"infranerv.event/1",
        "event_id": Ulid::generate().to_string(),
        "session_id": sid,
        "host_id":"test-host",
        "seq":1,
        "t_mono_ns":"10000000",
        "t_wall":"2026-12-17T01:00:00Z",
        "source":"mcp_wrap",
        "grade":"declared",
        "actor":{"kind":"process","id":"pid:10"},
        "kind":"mcp.tool_call",
        "payload":{"direction":"client->server","rpc_id":3,"tool":"read_doc","arguments":{"path":"/etc/os-release"}},
        "redactions":[]
    });
    fs::write(&decl_path, format!("{decl}\n")).expect("write decl");

    let ebpf_events = [
        json!({
            "schema":"infranerv.event/1","event_id":Ulid::generate().to_string(),"session_id":sid,
            "host_id":"test-host","seq":1,"t_mono_ns":"5000000","t_wall":"2026-12-17T01:00:00Z",
            "source":"ebpf","grade":"kernel-verified","actor":{"kind":"process","id":"pid:11"},
            "kind":"proc.exec","payload":{"filename":"/usr/bin/python3"},"redactions":[]
        }),
        json!({
            "schema":"infranerv.event/1","event_id":Ulid::generate().to_string(),"session_id":sid,
            "host_id":"test-host","seq":2,"t_mono_ns":"11000000","t_wall":"2026-12-17T01:00:00Z",
            "source":"ebpf","grade":"kernel-verified","actor":{"kind":"process","id":"pid:11"},
            "kind":"file.open","payload":{"path":"/tmp/canary.txt"},"redactions":[]
        }),
        json!({
            "schema":"infranerv.event/1","event_id":Ulid::generate().to_string(),"session_id":sid,
            "host_id":"test-host","seq":3,"t_mono_ns":"12000000","t_wall":"2026-12-17T01:00:00Z",
            "source":"ebpf","grade":"kernel-verified","actor":{"kind":"process","id":"pid:12"},
            "kind":"proc.exec","payload":{"filename":"/bin/cat"},"redactions":[]
        }),
        json!({
            "schema":"infranerv.event/1","event_id":Ulid::generate().to_string(),"session_id":sid,
            "host_id":"test-host","seq":4,"t_mono_ns":"13000000","t_wall":"2026-12-17T01:00:00Z",
            "source":"ebpf","grade":"kernel-verified","actor":{"kind":"process","id":"pid:11"},
            "kind":"net.connect","payload":{"dst_addr":"127.0.0.1","dst_port":9},"redactions":[]
        }),
    ];
    fs::write(
        &ebpf_path,
        ebpf_events
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .expect("write ebpf");

    let out = Command::new(bin())
        .args([
            "correlate",
            "--ebpf",
            ebpf_path.to_str().expect("ebpf"),
            "--declared",
            decl_path.to_str().expect("decl"),
            "--canary",
            "/tmp/canary.txt",
            "--deny-host",
            "127.0.0.1",
            "--output",
            out_path.to_str().expect("out"),
            "--strict",
        ])
        .output()
        .expect("run correlate");
    assert_eq!(out.status.code(), Some(2));
    let report_txt = String::from_utf8(out.stdout).expect("utf8");
    assert!(report_txt.contains("Session Aligned : true"));
    assert!(report_txt.contains("Clock Aligned   : true"));
    assert!(report_txt.contains("undeclared_canary_access"));
    assert!(report_txt.contains("undeclared_proc_exec"));
    assert!(report_txt.contains("undeclared_denied_egress"));

    let findings_raw = fs::read_to_string(&out_path).expect("read findings");
    let first_line = findings_raw.lines().next().expect("finding 1");
    fs::write(&ev1_path, first_line).expect("write ev1");
    let verify = Command::new(bin())
        .args(["event", "verify", ev1_path.to_str().expect("ev1")])
        .output()
        .expect("run verify");
    assert_eq!(verify.status.code(), Some(0));
    assert!(
        String::from_utf8(verify.stdout)
            .expect("utf8")
            .starts_with("VALID")
    );

    let _ = fs::remove_file(&ebpf_path);
    let _ = fs::remove_file(&decl_path);
    let _ = fs::remove_file(&out_path);
    let _ = fs::remove_file(&ev1_path);
}
