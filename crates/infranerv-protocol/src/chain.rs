use std::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;
use ulid::Ulid;

use crate::canonical::{admit_and_canonicalize_raw, canonicalize_value, hash_chain_next};
use crate::{EventEnvelope, ProtocolError};

pub const GENESIS_HASH: [u8; 32] = [0u8; 32];
pub const EXT_CHAIN_PREV: &str = "chain_prev";
pub const EXT_CHAIN_HASH: &str = "chain_hash";

/// Maintains a rolling SHA-256 hash chain over canonicalized `infranerv.event/1` envelopes.
pub struct SessionChainer {
    prev_hash: [u8; 32],
    count: usize,
}

impl Default for SessionChainer {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionChainer {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            prev_hash: GENESIS_HASH,
            count: 0,
        }
    }

    /// Clones `env` and stamps additive `chain_prev` and `chain_hash` fields into `ext`.
    /// `chain_hash = SHA256(prev_hash || RFC8785(event_without_chain_hash))`.
    pub fn stamp_envelope(&mut self, env: &EventEnvelope) -> Result<EventEnvelope, ProtocolError> {
        let mut stamped = env.clone();
        stamped.ext.remove(EXT_CHAIN_HASH);
        stamped.ext.insert(
            EXT_CHAIN_PREV.to_string(),
            Value::String(hex::encode(self.prev_hash)),
        );

        let value = serde_json::to_value(&stamped)
            .map_err(|e| ProtocolError::Canonicalization(e.to_string()))?;
        let canonical = canonicalize_value(&value)?;
        let next_hash = hash_chain_next(&self.prev_hash, &canonical);

        stamped.ext.insert(
            EXT_CHAIN_HASH.to_string(),
            Value::String(hex::encode(next_hash)),
        );
        self.prev_hash = next_hash;
        self.count = self.count.saturating_add(1);
        Ok(stamped)
    }

    #[must_use]
    pub const fn head_hash(&self) -> [u8; 32] {
        self.prev_hash
    }

    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SessionVerifySummary {
    pub events_verified: usize,
    pub session_id: String,
    pub head_sha256: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SessionVerifyError {
    pub line: usize,
    pub reason: String,
}

impl std::fmt::Display for SessionVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = String::new();
        let _ = write!(s, "line {}: {}", self.line, self.reason);
        f.write_str(&s)
    }
}

fn is_lower_hex_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Verifies an NDJSON session log fail-closed: non-empty, RFC 8785 compliant,
/// single `session_id`, strictly increasing `seq`, and unbroken SHA-256 hash chain.
pub fn verify_session_ndjson(raw: &str) -> Result<SessionVerifySummary, SessionVerifyError> {
    let mut prev_hash = GENESIS_HASH;
    let mut expected_session: Option<Ulid> = None;
    let mut prev_seq: Option<u64> = None;
    let mut count = 0usize;

    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        admit_and_canonicalize_raw(trimmed.as_bytes()).map_err(|e| SessionVerifyError {
            line: line_no,
            reason: format!("RFC 8785 admission failed: {e}"),
        })?;

        let mut value: Value = serde_json::from_str(trimmed).map_err(|e| SessionVerifyError {
            line: line_no,
            reason: format!("invalid JSON: {e}"),
        })?;
        let env: EventEnvelope =
            serde_json::from_value(value.clone()).map_err(|e| SessionVerifyError {
                line: line_no,
                reason: format!("invalid infranerv.event/1 envelope: {e}"),
            })?;
        env.validate().map_err(|e| SessionVerifyError {
            line: line_no,
            reason: format!("schema validation failed: {e}"),
        })?;

        match expected_session {
            None => expected_session = Some(env.session_id),
            Some(sid) if sid != env.session_id => {
                return Err(SessionVerifyError {
                    line: line_no,
                    reason: format!(
                        "session_id mismatch: got {}, expected {sid}",
                        env.session_id
                    ),
                });
            }
            Some(_) => {}
        }

        if let Some(pseq) = prev_seq
            && env.seq <= pseq
        {
            return Err(SessionVerifyError {
                line: line_no,
                reason: format!("non-monotonic seq: got {} after {pseq}", env.seq),
            });
        }
        prev_seq = Some(env.seq);

        let obj = value.as_object_mut().ok_or_else(|| SessionVerifyError {
            line: line_no,
            reason: "event must be a JSON object".to_string(),
        })?;

        let chain_prev = obj
            .get(EXT_CHAIN_PREV)
            .and_then(Value::as_str)
            .ok_or_else(|| SessionVerifyError {
                line: line_no,
                reason: format!("missing '{EXT_CHAIN_PREV}' field"),
            })?
            .to_string();
        if !is_lower_hex_sha256(&chain_prev) {
            return Err(SessionVerifyError {
                line: line_no,
                reason: format!("malformed '{EXT_CHAIN_PREV}' digest"),
            });
        }
        let expected_prev_hex = hex::encode(prev_hash);
        if chain_prev != expected_prev_hex {
            return Err(SessionVerifyError {
                line: line_no,
                reason: format!(
                    "chain broken at '{EXT_CHAIN_PREV}': got {chain_prev}, expected {expected_prev_hex}"
                ),
            });
        }

        let chain_hash = obj
            .remove(EXT_CHAIN_HASH)
            .and_then(|v| v.as_str().map(str::to_string))
            .ok_or_else(|| SessionVerifyError {
                line: line_no,
                reason: format!("missing '{EXT_CHAIN_HASH}' field"),
            })?;
        if !is_lower_hex_sha256(&chain_hash) {
            return Err(SessionVerifyError {
                line: line_no,
                reason: format!("malformed '{EXT_CHAIN_HASH}' digest"),
            });
        }

        let canonical = canonicalize_value(&value).map_err(|e| SessionVerifyError {
            line: line_no,
            reason: format!("canonicalization failed: {e}"),
        })?;
        let computed = hash_chain_next(&prev_hash, &canonical);
        let computed_hex = hex::encode(computed);
        if chain_hash != computed_hex {
            return Err(SessionVerifyError {
                line: line_no,
                reason: format!(
                    "hash mismatch at '{EXT_CHAIN_HASH}': got {chain_hash}, computed {computed_hex}"
                ),
            });
        }

        prev_hash = computed;
        count = count.saturating_add(1);
    }

    if count == 0 {
        return Err(SessionVerifyError {
            line: 0,
            reason: "empty session log (fail-closed)".to_string(),
        });
    }

    Ok(SessionVerifySummary {
        events_verified: count,
        session_id: expected_session.map(|s| s.to_string()).unwrap_or_default(),
        head_sha256: hex::encode(prev_hash),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;
    use crate::{ActorRef, EventSource, EvidenceGrade, SCHEMA_EVENT_V1};

    fn base(sid: Ulid, seq: u64, kind: &str, payload: Value) -> EventEnvelope {
        EventEnvelope {
            schema: SCHEMA_EVENT_V1.to_string(),
            event_id: Ulid::generate(),
            session_id: sid,
            host_id: "test-host".to_string(),
            seq,
            t_mono_ns: (seq * 1000).to_string(),
            t_wall: "2026-12-17T01:00:00Z".to_string(),
            source: EventSource::Ebpf,
            grade: EvidenceGrade::KernelVerified,
            actor: ActorRef {
                kind: "process".to_string(),
                id: "pid:42".to_string(),
            },
            proc: None,
            kind: kind.to_string(),
            payload,
            redactions: Vec::new(),
            ext: BTreeMap::new(),
        }
    }

    #[test]
    fn stamps_and_verifies_chain_and_rejects_tampering() {
        let sid = Ulid::generate();
        let mut chainer = SessionChainer::new();
        let e1 = chainer
            .stamp_envelope(&base(sid, 1, "proc.exec", json!({"filename": "/bin/sh"})))
            .unwrap();
        let e2 = chainer
            .stamp_envelope(&base(sid, 2, "file.open", json!({"path": "/etc/hosts"})))
            .unwrap();
        let e3 = chainer
            .stamp_envelope(&base(
                sid,
                3,
                "net.connect",
                json!({"dst_addr": "127.0.0.1"}),
            ))
            .unwrap();

        let l1 = serde_json::to_string(&e1).unwrap();
        let l2 = serde_json::to_string(&e2).unwrap();
        let l3 = serde_json::to_string(&e3).unwrap();
        let ok_log = format!("{l1}\n{l2}\n{l3}\n");

        let summary = verify_session_ndjson(&ok_log).unwrap();
        assert_eq!(summary.events_verified, 3);
        assert_eq!(summary.head_sha256, hex::encode(chainer.head_hash()));

        // Payload edit
        let tampered = ok_log.replace("/etc/hosts", "/etc/passw");
        assert_eq!(verify_session_ndjson(&tampered).unwrap_err().line, 2);

        // Deleted middle line
        let deleted = format!("{l1}\n{l3}\n");
        assert_eq!(verify_session_ndjson(&deleted).unwrap_err().line, 2);

        // Reordered lines
        let reordered = format!("{l2}\n{l1}\n{l3}\n");
        assert_eq!(verify_session_ndjson(&reordered).unwrap_err().line, 1);

        // Grade upgrade attempt
        let upgraded = ok_log.replace("\"kernel-verified\"", "\"declared\"");
        assert!(verify_session_ndjson(&upgraded).is_err());

        // Empty log fails closed
        assert!(verify_session_ndjson("   \n\n").is_err());
    }
}
