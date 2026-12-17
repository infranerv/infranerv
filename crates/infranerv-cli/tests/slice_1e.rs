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
        "infranerv-1e-{label}-{}-{}",
        std::process::id(),
        Ulid::generate()
    ))
}

#[test]
fn mcp_wrap_emits_verifiable_chain_and_session_verify_rejects_tamper() {
    let srv_path = tmp_path("echo.py");
    let log_path = tmp_path("mcp.ndjson");
    let tampered_path = tmp_path("mcp-tampered.ndjson");
    let sid = Ulid::generate().to_string();

    fs::write(
        &srv_path,
        r#"
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg.get("id"),"result":{"ok":True}}) + "\n")
    sys.stdout.flush()
"#,
    )
    .expect("write server");

    let mut proc = Command::new(bin())
        .args([
            "mcp-wrap",
            "--session-id",
            &sid,
            "--output",
            log_path.to_str().unwrap(),
            "--",
            "python3",
            srv_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn mcp-wrap");

    let mut stdin = proc.stdin.take().unwrap();
    let mut reader = BufReader::new(proc.stdout.take().unwrap());
    for (id, method) in [(1, "initialize"), (2, "tools/list")] {
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":{}})
        )
        .unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        reader.read_line(&mut resp).unwrap();
        assert!(!resp.is_empty());
    }
    drop(stdin);
    assert_eq!(proc.wait().unwrap().code(), Some(0));

    let ok = Command::new(bin())
        .args(["session", "verify", log_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));
    let out_txt = String::from_utf8(ok.stdout).unwrap();
    assert!(out_txt.starts_with("VALID"));
    assert!(out_txt.contains("events=4"));

    // Tamper with a single byte and confirm exit 2
    let raw = fs::read_to_string(&log_path).unwrap();
    let tampered = raw.replacen("tools_list", "tools_fake", 1);
    assert_ne!(raw, tampered);
    fs::write(&tampered_path, tampered).unwrap();
    let bad = Command::new(bin())
        .args(["session", "verify", tampered_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8(bad.stderr)
            .unwrap()
            .starts_with("INVALID")
    );

    let _ = fs::remove_file(&srv_path);
    let _ = fs::remove_file(&log_path);
    let _ = fs::remove_file(&tampered_path);
}

#[test]
fn policy_file_blocks_v4_mapped_v6_and_skips_false_positive_and_chains_findings() {
    let pol_path = tmp_path("policy.json");
    let ebpf_path = tmp_path("ebpf.ndjson");
    let decl_path = tmp_path("decl.ndjson");
    let out_path = tmp_path("findings.ndjson");
    let sid = Ulid::generate().to_string();

    fs::write(
        &pol_path,
        json!({
            "canary_paths": ["/tmp/infranerv-nonexistent-canary.secret"],
            "denied_cidrs": ["127.0.0.0/8"],
            "allowed_execs": ["/usr/bin/true"]
        })
        .to_string(),
    )
    .unwrap();

    let decl = json!({
        "schema":"infranerv.event/1","event_id":Ulid::generate().to_string(),"session_id":sid,
        "host_id":"test-host","seq":1,"t_mono_ns":"1000000","t_wall":"2026-12-17T01:00:00Z",
        "source":"mcp_wrap","grade":"declared","actor":{"kind":"process","id":"pid:1"},
        "kind":"mcp.tool_call",
        "payload":{"direction":"client->server","rpc_id":1,"tool":"fetch","arguments":{"url":"http://10.0.0.1/ok"}},
        "redactions":[]
    });
    fs::write(&decl_path, format!("{decl}\n")).unwrap();

    let ebpf = [
        json!({
            "schema":"infranerv.event/1","event_id":Ulid::generate().to_string(),"session_id":sid,
            "host_id":"test-host","seq":1,"t_mono_ns":"1200000","t_wall":"2026-12-17T01:00:00Z",
            "source":"ebpf","grade":"kernel-verified","actor":{"kind":"process","id":"pid:2"},
            "kind":"proc.exec","payload":{"filename":"/usr/bin/true"},"redactions":[]
        }),
        json!({
            "schema":"infranerv.event/1","event_id":Ulid::generate().to_string(),"session_id":sid,
            "host_id":"test-host","seq":2,"t_mono_ns":"1300000","t_wall":"2026-12-17T01:00:00Z",
            "source":"ebpf","grade":"kernel-verified","actor":{"kind":"process","id":"pid:2"},
            "kind":"net.connect","payload":{"dst_addr":"::ffff:127.0.0.1","dst_port":9},"redactions":[]
        }),
    ];
    fs::write(
        &ebpf_path,
        ebpf.iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .unwrap();

    let corr = Command::new(bin())
        .args([
            "correlate",
            "--ebpf",
            ebpf_path.to_str().unwrap(),
            "--declared",
            decl_path.to_str().unwrap(),
            "--policy",
            pol_path.to_str().unwrap(),
            "--output",
            out_path.to_str().unwrap(),
            "--strict",
        ])
        .output()
        .unwrap();
    assert_eq!(corr.status.code(), Some(2));
    let txt = String::from_utf8(corr.stdout).unwrap();
    assert!(txt.contains("Findings        : 1"));
    assert!(txt.contains("::ffff:127.0.0.1:9"));

    let verify = Command::new(bin())
        .args(["session", "verify", out_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(verify.status.code(), Some(0));
    assert!(
        String::from_utf8(verify.stdout)
            .unwrap()
            .starts_with("VALID")
    );

    let _ = fs::remove_file(&pol_path);
    let _ = fs::remove_file(&ebpf_path);
    let _ = fs::remove_file(&decl_path);
    let _ = fs::remove_file(&out_path);
}

#[test]
fn hook_strict_rejects_v4_mapped_v6_url_but_allows_neighbor_ip() {
    let sid = Ulid::generate().to_string();

    let mut neighbor = Command::new(bin())
        .args([
            "hook",
            "--session-id",
            &sid,
            "--deny-host",
            "127.0.0.1",
            "--strict",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    neighbor
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"hook_event_name":"PreToolUse","tool_name":"Fetch","tool_input":{"url":"http://127.0.0.10:8080/ok"}}"#)
        .unwrap();
    assert_eq!(neighbor.wait_with_output().unwrap().status.code(), Some(0));

    let mut mapped = Command::new(bin())
        .args([
            "hook",
            "--session-id",
            &sid,
            "--deny-host",
            "127.0.0.1",
            "--strict",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    mapped
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"hook_event_name":"PreToolUse","tool_name":"Fetch","tool_input":{"url":"http://[::ffff:127.0.0.1]:9/"}}"#)
        .unwrap();
    assert_eq!(mapped.wait_with_output().unwrap().status.code(), Some(2));
}
