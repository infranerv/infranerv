use serde_json::Value;

use crate::{EventEnvelope, ProtocolError, RedactionMode, RedactionRecord};

/// Trait implemented by edge redaction pipelines before any event hits disk or network.
pub trait Redactor {
    fn redact(&self, env: &mut EventEnvelope) -> Result<(), ProtocolError>;
}

/// Wrapper proving an `EventEnvelope` has passed through a `Redactor` gate.
#[derive(Debug, Clone)]
pub struct RedactedEvent(EventEnvelope);

impl RedactedEvent {
    pub(crate) const fn new_unchecked(env: EventEnvelope) -> Self {
        Self(env)
    }

    #[must_use]
    pub const fn as_event(&self) -> &EventEnvelope {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> EventEnvelope {
        self.0
    }
}

/// Sprint 0 baseline secret redactor masking common credential patterns in string leaves.
#[derive(Debug, Default, Clone, Copy)]
pub struct BaselineRedactor;

impl BaselineRedactor {
    fn contains_secret_pattern(s: &str) -> bool {
        const PREFIXES: &[&str] = &[
            "AKIA",
            "ASIA",
            "sk-",
            "ghp_",
            "gho_",
            "github_pat_",
            "xoxb-",
            "xoxp-",
            "-----BEGIN ",
            "AWS_SECRET_ACCESS_KEY=",
        ];
        PREFIXES.iter().any(|pat| s.contains(pat))
    }

    fn redact_value(val: &mut Value, path: &str, records: &mut Vec<RedactionRecord>) {
        match val {
            Value::String(s) => {
                if Self::contains_secret_pattern(s) {
                    *s = "[REDACTED:secret]".to_string();
                    records.push(RedactionRecord {
                        field: path.to_string(),
                        rule_id: "baseline.secret.v1".to_string(),
                        mode: RedactionMode::Mask,
                    });
                }
            }
            Value::Array(items) => {
                for (idx, item) in items.iter_mut().enumerate() {
                    let child_path = format!("{path}[{idx}]");
                    Self::redact_value(item, &child_path, records);
                }
            }
            Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    let child_path = format!("{path}.{k}");
                    Self::redact_value(v, &child_path, records);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

impl Redactor for BaselineRedactor {
    fn redact(&self, env: &mut EventEnvelope) -> Result<(), ProtocolError> {
        Self::redact_value(&mut env.payload, "payload", &mut env.redactions);
        for (k, v) in env.ext.iter_mut() {
            let path = format!("ext.{k}");
            Self::redact_value(v, &path, &mut env.redactions);
        }
        Ok(())
    }
}
