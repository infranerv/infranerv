use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{Value, json};
use ulid::Ulid;

use crate::mcp::{collect_strings, format_rfc3339_utc};
use crate::redact::{BaselineRedactor, RedactedEvent};
use crate::{ActorRef, EventEnvelope, EventSource, EvidenceGrade, ProtocolError, SCHEMA_EVENT_V1};

const MAX_ALIGNED_SKEW_NS: u128 = 3_600_000_000_000; // 1 hour

#[derive(Debug, Clone, Default)]
pub struct CorrelateConfig {
    pub canary_paths: Vec<String>,
    pub denied_hosts: Vec<String>,
    pub watch_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorrelationSummary {
    pub session_ids_ebpf: Vec<String>,
    pub session_ids_declared: Vec<String>,
    pub session_aligned: bool,
    pub clock_aligned: bool,
    pub ebpf_events_count: usize,
    pub declared_events_count: usize,
    pub findings_count: usize,
    pub by_rule: BTreeMap<String, usize>,
}

pub struct CorrelationReport {
    pub summary: CorrelationSummary,
    pub findings: Vec<RedactedEvent>,
}

struct DeclaredCall {
    mono_ns: u128,
    event_id: String,
    tool: String,
    rpc_id: Value,
}

fn parse_ndjson(raw: &str, label: &str) -> Result<Vec<EventEnvelope>, ProtocolError> {
    let mut events = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev: EventEnvelope = serde_json::from_str(trimmed).map_err(|e| {
            ProtocolError::InvalidJson(format!("{label} line {}: invalid event JSON: {e}", idx + 1))
        })?;
        events.push(ev);
    }
    Ok(events)
}

fn parse_mono(ev: &EventEnvelope) -> Option<u128> {
    ev.t_mono_ns.parse::<u128>().ok()
}

fn is_declared_match(declared: &[String], candidate: &str) -> bool {
    let base = candidate.rsplit('/').next().unwrap_or(candidate);
    declared.iter().any(|d| {
        !d.is_empty()
            && (d == candidate || d.contains(candidate) || (!base.is_empty() && d == base))
    })
}

pub fn correlate_ndjson(
    ebpf_raw: &str,
    declared_raw: &str,
    cfg: &CorrelateConfig,
    now_mono_ns: u64,
) -> Result<CorrelationReport, ProtocolError> {
    let ebpf_all = parse_ndjson(ebpf_raw, "ebpf")?;
    let declared_all = parse_ndjson(declared_raw, "declared")?;

    let kernel_events: Vec<&EventEnvelope> = ebpf_all
        .iter()
        .filter(|e| e.grade == EvidenceGrade::KernelVerified)
        .collect();
    let declared_events: Vec<&EventEnvelope> = declared_all
        .iter()
        .filter(|e| {
            e.grade == EvidenceGrade::Declared
                && matches!(e.source, EventSource::McpWrap | EventSource::Hook)
        })
        .collect();

    let ebpf_sessions: BTreeSet<String> = kernel_events
        .iter()
        .map(|e| e.session_id.to_string())
        .collect();
    let decl_sessions: BTreeSet<String> = declared_events
        .iter()
        .map(|e| e.session_id.to_string())
        .collect();
    let session_aligned =
        ebpf_sessions.len() == 1 && decl_sessions.len() == 1 && ebpf_sessions == decl_sessions;

    let ebpf_min_mono = kernel_events.iter().filter_map(|e| parse_mono(e)).min();
    let decl_min_mono = declared_events.iter().filter_map(|e| parse_mono(e)).min();
    let clock_aligned = match (ebpf_min_mono, decl_min_mono) {
        (Some(em), Some(dm)) => em.abs_diff(dm) <= MAX_ALIGNED_SKEW_NS,
        _ => false,
    };

    let mut declared_strings = Vec::new();
    let mut calls = Vec::new();

    for ev in &declared_events {
        let is_call_claim = matches!(
            ev.kind.as_str(),
            "mcp.tool_call" | "mcp.policy_violation" | "hook.tool_event" | "hook.policy_violation"
        );
        if !is_call_claim {
            continue;
        }
        let dir_is_response = ev
            .payload
            .get("direction")
            .and_then(Value::as_str)
            .is_some_and(|d| d == "server->client");
        if dir_is_response {
            continue;
        }

        if let Some(args) = ev
            .payload
            .get("arguments")
            .or_else(|| ev.payload.pointer("/input/tool_input"))
            .or_else(|| ev.payload.get("input"))
        {
            collect_strings(args, &mut |s| declared_strings.push(s.to_string()));
        }

        if let Some(mono_ns) = parse_mono(ev) {
            calls.push(DeclaredCall {
                mono_ns,
                event_id: ev.event_id.to_string(),
                tool: ev
                    .payload
                    .get("tool")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string(),
                rpc_id: ev.payload.get("rpc_id").cloned().unwrap_or(Value::Null),
            });
        }
    }
    calls.sort_by_key(|c| c.mono_ns);
    let first_call_mono = calls.first().map(|c| c.mono_ns);

    let host_id = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let report_session_id = if session_aligned {
        kernel_events[0].session_id
    } else {
        Ulid::generate()
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let wall_now = format_rfc3339_utc(now_secs);

    let mut findings = Vec::new();
    let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();
    let mut seq = 0u64;

    let mut emit = |k_ev: &EventEnvelope,
                    rule: &str,
                    target: &str,
                    declared_present: bool|
     -> Result<(), ProtocolError> {
        let k_mono = parse_mono(k_ev);
        let linked = if clock_aligned {
            k_mono.and_then(|km| calls.iter().rfind(|c| c.mono_ns <= km))
        } else {
            None
        };
        let delta_ns = match (k_mono, linked) {
            (Some(km), Some(c)) => Some((km as i128 - c.mono_ns as i128).to_string()),
            _ => None,
        };
        let kind = if declared_present {
            "evidence.policy_breach"
        } else {
            "evidence.undeclared_action"
        };

        seq = seq.saturating_add(1);
        *by_rule.entry(rule.to_string()).or_insert(0) += 1;

        let env = EventEnvelope {
            schema: SCHEMA_EVENT_V1.to_string(),
            event_id: Ulid::generate(),
            session_id: report_session_id,
            host_id: host_id.clone(),
            seq,
            t_mono_ns: now_mono_ns.to_string(),
            t_wall: wall_now.clone(),
            source: EventSource::Policy,
            grade: EvidenceGrade::Inferred,
            actor: ActorRef {
                kind: "process".to_string(),
                id: format!("pid:{}", std::process::id()),
            },
            proc: k_ev.proc.clone(),
            kind: kind.to_string(),
            payload: json!({
                "rule": rule,
                "target": target,
                "declared_present": declared_present,
                "kernel_event_id": k_ev.event_id.to_string(),
                "kernel_event_kind": k_ev.kind,
                "kernel_grade": k_ev.grade,
                "linked_declared_event_id": linked.map(|c| c.event_id.as_str()),
                "linked_tool": linked.map(|c| c.tool.as_str()),
                "linked_rpc_id": linked.map(|c| c.rpc_id.clone()).unwrap_or(Value::Null),
                "delta_ns": delta_ns,
                "clock_aligned": clock_aligned,
                "session_aligned": session_aligned,
            }),
            redactions: Vec::new(),
            ext: BTreeMap::new(),
        };
        findings.push(env.finalize(&BaselineRedactor)?);
        Ok(())
    };

    for k_ev in &kernel_events {
        match k_ev.kind.as_str() {
            "file.open" => {
                if let Some(path) = k_ev.payload.get("path").and_then(Value::as_str) {
                    let is_canary = cfg
                        .canary_paths
                        .iter()
                        .any(|c| !c.is_empty() && path.contains(c));
                    let declared = is_declared_match(&declared_strings, path);
                    if is_canary {
                        let rule = if declared {
                            "declared_canary_access"
                        } else {
                            "undeclared_canary_access"
                        };
                        emit(k_ev, rule, path, declared)?;
                    } else if cfg
                        .watch_paths
                        .iter()
                        .any(|w| !w.is_empty() && path.starts_with(w))
                        && !declared
                    {
                        emit(k_ev, "undeclared_file_open", path, false)?;
                    }
                }
            }
            "proc.exec" => {
                if let Some(filename) = k_ev.payload.get("filename").and_then(Value::as_str) {
                    let after_first_call = match (clock_aligned, first_call_mono, parse_mono(k_ev))
                    {
                        (true, Some(fc), Some(km)) => km >= fc,
                        _ => false,
                    };
                    if after_first_call && !is_declared_match(&declared_strings, filename) {
                        emit(k_ev, "undeclared_proc_exec", filename, false)?;
                    }
                }
            }
            "net.connect" => {
                if let Some(dst_addr) = k_ev.payload.get("dst_addr").and_then(Value::as_str) {
                    let dst_port = k_ev.payload.get("dst_port").and_then(Value::as_u64);
                    let target = match dst_port {
                        Some(p) => format!("{dst_addr}:{p}"),
                        None => dst_addr.to_string(),
                    };
                    let denied = cfg
                        .denied_hosts
                        .iter()
                        .any(|h| !h.is_empty() && dst_addr.contains(h));
                    let declared = is_declared_match(&declared_strings, dst_addr);
                    if denied {
                        let rule = if declared {
                            "denied_egress_attempt"
                        } else {
                            "undeclared_denied_egress"
                        };
                        emit(k_ev, rule, &target, declared)?;
                    } else if !declared {
                        emit(k_ev, "undeclared_net_connect", &target, false)?;
                    }
                }
            }
            _ => {}
        }
    }

    let summary = CorrelationSummary {
        session_ids_ebpf: ebpf_sessions.into_iter().collect(),
        session_ids_declared: decl_sessions.into_iter().collect(),
        session_aligned,
        clock_aligned,
        ebpf_events_count: kernel_events.len(),
        declared_events_count: declared_events.len(),
        findings_count: findings.len(),
        by_rule,
    };

    Ok(CorrelationReport { summary, findings })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProcContext;

    fn make_ev(
        session_id: Ulid,
        seq: u64,
        mono: u64,
        source: EventSource,
        grade: EvidenceGrade,
        kind: &str,
        payload: Value,
    ) -> String {
        serde_json::to_string(&EventEnvelope {
            schema: SCHEMA_EVENT_V1.to_string(),
            event_id: Ulid::generate(),
            session_id,
            host_id: "test-host".to_string(),
            seq,
            t_mono_ns: mono.to_string(),
            t_wall: "2026-12-17T00:00:00Z".to_string(),
            source,
            grade,
            actor: ActorRef {
                kind: "process".to_string(),
                id: "pid:100".to_string(),
            },
            proc: Some(ProcContext {
                pid: 100,
                ppid: 1,
                exe: None,
                cgroup: None,
            }),
            kind: kind.to_string(),
            payload,
            redactions: Vec::new(),
            ext: BTreeMap::new(),
        })
        .unwrap()
    }

    #[test]
    fn correlates_aligned_streams_and_links_undeclared_actions() {
        let sid = Ulid::generate();
        let decl = make_ev(
            sid,
            1,
            1_000_000,
            EventSource::McpWrap,
            EvidenceGrade::Declared,
            "mcp.tool_call",
            json!({
                "direction": "client->server",
                "rpc_id": 7,
                "tool": "read_doc",
                "arguments": { "path": "/etc/os-release" }
            }),
        );
        let ebpf_lines = [
            make_ev(
                sid,
                1,
                500_000,
                EventSource::Ebpf,
                EvidenceGrade::KernelVerified,
                "proc.exec",
                json!({ "filename": "/usr/bin/python3" }),
            ),
            make_ev(
                sid,
                2,
                1_200_000,
                EventSource::Ebpf,
                EvidenceGrade::KernelVerified,
                "file.open",
                json!({ "path": "/tmp/canary.txt" }),
            ),
            make_ev(
                sid,
                3,
                1_300_000,
                EventSource::Ebpf,
                EvidenceGrade::KernelVerified,
                "proc.exec",
                json!({ "filename": "/bin/cat" }),
            ),
            make_ev(
                sid,
                4,
                1_400_000,
                EventSource::Ebpf,
                EvidenceGrade::KernelVerified,
                "net.connect",
                json!({ "dst_addr": "127.0.0.1", "dst_port": 9 }),
            ),
        ]
        .join("\n");

        let report = correlate_ndjson(
            &ebpf_lines,
            &decl,
            &CorrelateConfig {
                canary_paths: vec!["/tmp/canary.txt".into()],
                denied_hosts: vec!["127.0.0.1".into()],
                watch_paths: Vec::new(),
            },
            2_000_000,
        )
        .unwrap();

        assert!(report.summary.session_aligned);
        assert!(report.summary.clock_aligned);
        assert_eq!(report.summary.findings_count, 3);
        assert_eq!(report.summary.by_rule["undeclared_canary_access"], 1);
        assert_eq!(report.summary.by_rule["undeclared_proc_exec"], 1);
        assert_eq!(report.summary.by_rule["undeclared_denied_egress"], 1);
        for f in &report.findings {
            assert_eq!(f.as_event().grade, EvidenceGrade::Inferred);
            assert_eq!(f.as_event().payload["linked_tool"], "read_doc");
            assert_eq!(f.as_event().payload["linked_rpc_id"], 7);
        }
    }

    #[test]
    fn flags_epoch_vs_monotonic_clock_mismatch() {
        let sid = Ulid::generate();
        let decl = make_ev(
            sid,
            1,
            1_797_469_662_000_000_000,
            EventSource::Hook,
            EvidenceGrade::Declared,
            "hook.tool_event",
            json!({ "tool": "Read", "input": { "file_path": "/etc/os-release" } }),
        );
        let ebpf = make_ev(
            sid,
            1,
            188_510_000_000_000,
            EventSource::Ebpf,
            EvidenceGrade::KernelVerified,
            "file.open",
            json!({ "path": "/tmp/canary.txt" }),
        );
        let report = correlate_ndjson(
            &ebpf,
            &decl,
            &CorrelateConfig {
                canary_paths: vec!["/tmp/canary.txt".into()],
                denied_hosts: Vec::new(),
                watch_paths: Vec::new(),
            },
            188_511_000_000_000,
        )
        .unwrap();
        assert!(!report.summary.clock_aligned);
        assert_eq!(report.summary.findings_count, 1);
    }
}
