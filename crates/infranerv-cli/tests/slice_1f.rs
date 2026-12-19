use std::process::Command;

use infranerv_protocol::policy::PolicySpec;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_infranerv")
}

#[test]
fn policy_spec_accepts_landlock_and_tcp_allowlists_and_rejects_typos() {
    let parsed: PolicySpec = serde_json::from_str(
        r#"{
            "canary_paths": ["/tmp/c"],
            "allow_read": ["/etc/hosts"],
            "allow_write": ["/tmp/out"],
            "allow_tcp_ports": [443, 8443],
            "allow_bind_ports": [8080]
        }"#,
    )
    .expect("valid policy");
    assert_eq!(parsed.allow_tcp_ports, vec![443, 8443]);
    assert_eq!(parsed.allow_bind_ports, vec![8080]);

    let bad: Result<PolicySpec, _> = serde_json::from_str(r#"{"allow_tcp_port":[443]}"#);
    assert!(bad.is_err());
}

#[test]
fn trace_help_exposes_containment_flags() {
    let out = Command::new(bin())
        .args(["trace", "--help"])
        .output()
        .expect("trace --help");
    assert_eq!(out.status.code(), Some(0));
    let txt = String::from_utf8(out.stdout).unwrap();
    for flag in [
        "--landlock",
        "--landlock-block-tcp",
        "--allow-read",
        "--allow-write",
        "--allow-tcp-port",
        "--freeze-on-policy",
    ] {
        assert!(txt.contains(flag), "missing flag {flag} in trace --help");
    }
}
