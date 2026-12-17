use std::collections::BTreeMap;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ulid::Ulid;

use crate::redact::{BaselineRedactor, RedactedEvent};
use crate::{
    ActorRef, EventEnvelope, EventSource, EvidenceGrade, ProcContext, ProtocolError,
    SCHEMA_EVENT_V1,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcMessage {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: Option<String>,
    pub params: Option<Value>,
    pub result: Option<Value>,
    pub error: Option<Value>,
}

#[derive(Debug, Clone, Default)]
pub struct PolicyRules {
    pub canary_paths: Vec<String>,
    pub denied_hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PolicyFinding {
    pub rule: String,
    pub target: String,
    pub action: String,
}

pub struct SessionEmitter {
    pub session_id: Ulid,
    pub host_id: String,
    pub seq: u64,
    pub policy: PolicyRules,
}

impl SessionEmitter {
    #[must_use]
    pub fn new(session_id: Ulid, policy: PolicyRules) -> Self {
        let host_id = fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        Self {
            session_id,
            host_id,
            seq: 0,
            policy,
        }
    }

    pub fn record_mcp_frame(
        &mut self,
        direction: &str,
        raw_line: &str,
    ) -> Result<(Option<RedactedEvent>, Vec<PolicyFinding>), ProtocolError> {
        self.record_mcp_frame_at(direction, raw_line, wall_time_ns(), false)
    }

    pub fn record_mcp_frame_at(
        &mut self,
        direction: &str,
        raw_line: &str,
        mono_ns: u64,
        block_on_violation: bool,
    ) -> Result<(Option<RedactedEvent>, Vec<PolicyFinding>), ProtocolError> {
        let parsed: Value = match serde_json::from_str(raw_line) {
            Ok(v) => v,
            Err(_) => {
                self.seq = self.seq.saturating_add(1);
                let env = self.base_envelope(
                    EventSource::McpWrap,
                    "mcp.malformed_frame",
                    json!({
                        "direction": direction,
                        "raw_preview": raw_line.chars().take(256).collect::<String>()
                    }),
                    mono_ns,
                );
                return Ok((Some(env.finalize(&BaselineRedactor)?), Vec::new()));
            }
        };

        let method = parsed.get("method").and_then(Value::as_str);
        let id = parsed.get("id").cloned().unwrap_or(Value::Null);

        let (kind, payload, findings) = match method {
            Some("initialize") => (
                "mcp.initialize",
                json!({
                    "direction": direction,
                    "rpc_id": id,
                    "client_info": parsed.pointer("/params/clientInfo").cloned().unwrap_or(Value::Null),
                    "protocol_version": parsed.pointer("/params/protocolVersion").cloned().unwrap_or(Value::Null)
                }),
                Vec::new(),
            ),
            Some("tools/list") => (
                "mcp.tools_list",
                json!({
                    "direction": direction,
                    "rpc_id": id
                }),
                Vec::new(),
            ),
            Some("tools/call") => {
                let tool_name = parsed
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let args = parsed
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let findings = evaluate_value_policy(&args, &self.policy, block_on_violation);
                let blocked = block_on_violation && !findings.is_empty();
                let kind = if findings.is_empty() {
                    "mcp.tool_call"
                } else {
                    "mcp.policy_violation"
                };
                (
                    kind,
                    json!({
                        "direction": direction,
                        "rpc_id": id,
                        "tool": tool_name,
                        "arguments": args,
                        "blocked": blocked,
                        "policy_findings": findings
                    }),
                    findings,
                )
            }
            Some(other) => (
                "mcp.request",
                json!({
                    "direction": direction,
                    "rpc_id": id,
                    "method": other,
                    "params": parsed.get("params").cloned().unwrap_or(Value::Null)
                }),
                Vec::new(),
            ),
            None if parsed.get("result").is_some() || parsed.get("error").is_some() => {
                let is_error = parsed.get("error").is_some();
                let findings = if let Some(res) = parsed.get("result") {
                    evaluate_value_policy(res, &self.policy, block_on_violation)
                } else {
                    Vec::new()
                };
                let blocked = block_on_violation && !findings.is_empty();
                let kind = if !findings.is_empty() {
                    "mcp.policy_violation"
                } else if is_error {
                    "mcp.error_response"
                } else {
                    "mcp.response"
                };
                (
                    kind,
                    json!({
                        "direction": direction,
                        "rpc_id": id,
                        "is_error": is_error,
                        "has_result": parsed.get("result").is_some(),
                        "blocked": blocked,
                        "policy_findings": findings
                    }),
                    findings,
                )
            }
            None => (
                "mcp.notification",
                json!({
                    "direction": direction,
                    "frame": parsed
                }),
                Vec::new(),
            ),
        };

        self.seq = self.seq.saturating_add(1);
        let env = self.base_envelope(EventSource::McpWrap, kind, payload, mono_ns);
        Ok((Some(env.finalize(&BaselineRedactor)?), findings))
    }

    pub fn record_hook(
        &mut self,
        hook_source: &str,
        raw_json: &str,
    ) -> Result<(RedactedEvent, Vec<PolicyFinding>), ProtocolError> {
        self.record_hook_at(hook_source, raw_json, wall_time_ns(), false)
    }

    pub fn record_hook_at(
        &mut self,
        hook_source: &str,
        raw_json: &str,
        mono_ns: u64,
        block_on_violation: bool,
    ) -> Result<(RedactedEvent, Vec<PolicyFinding>), ProtocolError> {
        let parsed: Value = serde_json::from_str(raw_json).unwrap_or_else(|_| {
            json!({
                "raw_text": raw_json
            })
        });
        let tool = parsed
            .get("tool_name")
            .or_else(|| parsed.get("tool"))
            .and_then(Value::as_str)
            .unwrap_or("unspecified");
        let hook_event = parsed
            .get("hook_event_name")
            .or_else(|| parsed.get("event"))
            .and_then(Value::as_str)
            .unwrap_or("tool_invocation");

        let findings = evaluate_value_policy(&parsed, &self.policy, block_on_violation);
        let blocked = block_on_violation && !findings.is_empty();
        let kind = if findings.is_empty() {
            "hook.tool_event"
        } else {
            "hook.policy_violation"
        };

        self.seq = self.seq.saturating_add(1);
        let env = self.base_envelope(
            EventSource::Hook,
            kind,
            json!({
                "hook_source": hook_source,
                "hook_event": hook_event,
                "tool": tool,
                "input": parsed,
                "blocked": blocked,
                "policy_findings": findings
            }),
            mono_ns,
        );
        Ok((env.finalize(&BaselineRedactor)?, findings))
    }

    fn base_envelope(
        &self,
        source: EventSource,
        kind: &str,
        payload: Value,
        mono_ns: u64,
    ) -> EventEnvelope {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        EventEnvelope {
            schema: SCHEMA_EVENT_V1.to_string(),
            event_id: Ulid::generate(),
            session_id: self.session_id,
            host_id: self.host_id.clone(),
            seq: self.seq,
            t_mono_ns: mono_ns.to_string(),
            t_wall: format_rfc3339_utc(now_secs),
            source,
            grade: EvidenceGrade::Declared,
            actor: ActorRef {
                kind: "process".to_string(),
                id: format!("pid:{}", std::process::id()),
            },
            proc: Some(ProcContext {
                pid: std::process::id(),
                ppid: 0,
                exe: None,
                cgroup: None,
            }),
            kind: kind.to_string(),
            payload,
            redactions: Vec::new(),
            ext: BTreeMap::new(),
        }
    }
}

fn wall_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn evaluate_value_policy(
    val: &Value,
    policy: &PolicyRules,
    block_on_violation: bool,
) -> Vec<PolicyFinding> {
    let action = if block_on_violation { "block" } else { "alert" };
    let mut out = Vec::new();
    collect_strings(val, &mut |s| {
        for canary in &policy.canary_paths {
            if !canary.is_empty() && s.contains(canary) {
                out.push(PolicyFinding {
                    rule: "canary_path_access".to_string(),
                    target: canary.clone(),
                    action: action.to_string(),
                });
            }
        }
        for host in &policy.denied_hosts {
            if !host.is_empty() && s.contains(host) {
                out.push(PolicyFinding {
                    rule: "denied_egress_host".to_string(),
                    target: host.clone(),
                    action: action.to_string(),
                });
            }
        }
    });
    out
}

pub(crate) fn collect_strings<F: FnMut(&str)>(val: &Value, visit: &mut F) {
    match val {
        Value::String(s) => visit(s),
        Value::Array(arr) => {
            for item in arr {
                collect_strings(item, visit);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_strings(v, visit);
            }
        }
        _ => {}
    }
}

pub(crate) fn format_rfc3339_utc(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_tool_call_detects_canary_and_redacts_secrets() {
        let mut emitter = SessionEmitter::new(
            Ulid::generate(),
            PolicyRules {
                canary_paths: vec!["/tmp/infranerv-canary.token".into()],
                denied_hosts: vec!["127.0.0.1".into()],
            },
        );
        let frame = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {
                    "path": "/tmp/infranerv-canary.token",
                    "api_key": "sk-test-secret-value-123456"
                }
            }
        })
        .to_string();

        let (ev_opt, findings) = emitter
            .record_mcp_frame_at("client->server", &frame, 42_000, true)
            .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "canary_path_access");
        assert_eq!(findings[0].action, "block");
        let redacted = ev_opt.unwrap();
        assert_eq!(redacted.as_event().grade, EvidenceGrade::Declared);
        assert_eq!(redacted.as_event().kind, "mcp.policy_violation");
        assert_eq!(redacted.as_event().t_mono_ns, "42000");
        assert_eq!(redacted.as_event().payload["blocked"], true);
        assert!(!redacted.as_event().redactions.is_empty());
    }
}
