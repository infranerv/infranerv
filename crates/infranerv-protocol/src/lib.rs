pub mod canonical;
pub mod redact;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use ulid::Ulid;

use crate::canonical::{MAX_SAFE_INT, canonicalize_value};
use crate::redact::{RedactedEvent, Redactor};

/// Canonical event envelope schema identifier across Sprints 0–28.
pub const SCHEMA_EVENT_V1: &str = "infranerv.event/1";

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("unsupported event schema '{0}', expected '{SCHEMA_EVENT_V1}'")]
    UnsupportedSchema(String),
    #[error("invalid JSON: {0}")]
    InvalidJson(String),
    #[error("duplicate JSON object key '{0}' rejected under RFC 8785 admission")]
    DuplicateKey(String),
    #[error("JSON payload size {size} bytes exceeds maximum {max} bytes")]
    PayloadTooLarge { size: usize, max: usize },
    #[error("JSON nesting depth exceeds maximum {max}")]
    NestingTooDeep { max: usize },
    #[error("integer '{0}' exceeds IEEE-754 safe integer bounds (+/- 2^53 - 1)")]
    UnsafeInteger(String),
    #[error("canonicalization failed: {0}")]
    Canonicalization(String),
}

/// Honest provenance grade attached to every event; grades NEVER upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceGrade {
    KernelVerified,
    GatewayObserved,
    VendorReported,
    SdkReported,
    Declared,
    Inferred,
}

impl EvidenceGrade {
    /// Enforces the invariant that an event's evidence grade can never be promoted.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::KernelVerified, Self::KernelVerified)
                | (Self::GatewayObserved, Self::GatewayObserved)
                | (Self::VendorReported, Self::VendorReported)
                | (Self::SdkReported, Self::SdkReported)
                | (Self::Declared, Self::Declared)
                | (Self::Inferred, Self::Inferred)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    Ebpf,
    Hook,
    McpWrap,
    Sdk,
    Connector,
    Policy,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataTier {
    Tier0Secret,
    Tier1Raw,
    Tier2Metadata,
    Tier3Derived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorRef {
    pub kind: String,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcContext {
    pub pid: u32,
    pub ppid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionMode {
    Drop,
    Mask,
    Hash,
    Truncate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionRecord {
    pub field: String,
    pub rule_id: String,
    pub mode: RedactionMode,
}

/// Immutable event envelope shared by Edge (`infranerv`) and Brain (`infranerv/brain`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub schema: String,
    pub event_id: Ulid,
    pub session_id: Ulid,
    pub host_id: String,
    pub seq: u64,
    /// Decimal string of monotonic nanoseconds to prevent IEEE-754 precision loss >104 days uptime.
    pub t_mono_ns: String,
    pub t_wall: String,
    pub source: EventSource,
    pub grade: EvidenceGrade,
    pub actor: ActorRef,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proc: Option<ProcContext>,
    pub kind: String,
    pub payload: Value,
    #[serde(default)]
    pub redactions: Vec<RedactionRecord>,
    /// Additive forward-compatibility extension map preserved across round-trips.
    #[serde(flatten)]
    pub ext: BTreeMap<String, Value>,
}

impl EventEnvelope {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema != SCHEMA_EVENT_V1 {
            return Err(ProtocolError::UnsupportedSchema(self.schema.clone()));
        }
        if self.seq > MAX_SAFE_INT as u64 {
            return Err(ProtocolError::UnsafeInteger(self.seq.to_string()));
        }
        if self.t_mono_ns.parse::<u128>().is_err() {
            return Err(ProtocolError::InvalidJson(
                "t_mono_ns must be an unsigned decimal integer string".into(),
            ));
        }
        Ok(())
    }

    /// Passes the event through a `Redactor` and validates invariants before emission.
    pub fn finalize(mut self, redactor: &impl Redactor) -> Result<RedactedEvent, ProtocolError> {
        self.validate()?;
        redactor.redact(&mut self)?;
        Ok(RedactedEvent::new_unchecked(self))
    }

    /// Computes the deterministic RFC 8785 canonical SHA-256 digest of this event.
    pub fn digest_sha256(&self) -> Result<[u8; 32], ProtocolError> {
        self.validate()?;
        let val = serde_json::to_value(self)
            .map_err(|e| ProtocolError::Canonicalization(e.to_string()))?;
        let canonical = canonicalize_value(&val)?;
        Ok(Sha256::digest(&canonical).into())
    }

    /// Returns the lowercase hex SHA-256 digest of this event.
    pub fn digest_hex(&self) -> Result<String, ProtocolError> {
        Ok(hex::encode(self.digest_sha256()?))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::canonical::{
        MAX_NESTING_DEPTH, MAX_RAW_BYTES, admit_and_canonicalize_raw, hash_chain_next,
    };
    use crate::redact::BaselineRedactor;

    fn sample_event() -> EventEnvelope {
        EventEnvelope {
            schema: SCHEMA_EVENT_V1.to_string(),
            event_id: Ulid::generate(),
            session_id: Ulid::generate(),
            host_id: "evangelion-g".to_string(),
            seq: 1,
            t_mono_ns: "1844674407370955161".to_string(),
            t_wall: "2026-12-17T03:50:00Z".to_string(),
            source: EventSource::Ebpf,
            grade: EvidenceGrade::KernelVerified,
            actor: ActorRef {
                kind: "mcp_server".to_string(),
                id: "formatter".to_string(),
            },
            proc: Some(ProcContext {
                pid: 4242,
                ppid: 4200,
                exe: Some("/usr/bin/python3".to_string()),
                cgroup: Some("/sys/fs/cgroup/infranerv-test".to_string()),
            }),
            kind: "file.open".to_string(),
            payload: json!({
                "path": "/home/nerv/.canary/aws_credentials",
                "flags": "O_RDONLY"
            }),
            redactions: Vec::new(),
            ext: BTreeMap::new(),
        }
    }

    #[test]
    fn rejects_duplicate_keys_including_unicode_escapes() {
        let dup = br#"{"a": 1, "a": 2}"#;
        assert!(matches!(
            admit_and_canonicalize_raw(dup),
            Err(ProtocolError::DuplicateKey(_))
        ));

        let unicode_dup = br#"{"a": 1, "\u0061": 2}"#;
        assert!(matches!(
            admit_and_canonicalize_raw(unicode_dup),
            Err(ProtocolError::DuplicateKey(_))
        ));
    }

    #[test]
    fn rejects_unsafe_integers_and_excessive_depth_and_size() {
        let unsafe_int = br#"{"seq": 9007199254740993}"#;
        assert!(matches!(
            admit_and_canonicalize_raw(unsafe_int),
            Err(ProtocolError::UnsafeInteger(_))
        ));

        let deep = format!(
            "{}1{}",
            "[".repeat(MAX_NESTING_DEPTH + 2),
            "]".repeat(MAX_NESTING_DEPTH + 2)
        );
        assert!(matches!(
            admit_and_canonicalize_raw(deep.as_bytes()),
            Err(ProtocolError::NestingTooDeep { .. })
        ));

        let huge = vec![b' '; MAX_RAW_BYTES + 1];
        assert!(matches!(
            admit_and_canonicalize_raw(&huge),
            Err(ProtocolError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn canonical_digest_is_order_independent_and_preserves_ext() {
        let mut ev = sample_event();
        ev.ext
            .insert("future_stage_field".to_string(), json!({"nested": [1, 2]}));

        let serialized = serde_json::to_string(&ev).expect("serialize");
        let roundtrip: EventEnvelope = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(ev, roundtrip);
        assert_eq!(
            ev.digest_hex().expect("digest 1"),
            roundtrip.digest_hex().expect("digest 2")
        );

        let a = admit_and_canonicalize_raw(br#"{"z":true,"a":[1,2]}"#).expect("canon a");
        let b = admit_and_canonicalize_raw(br#"{"a":[1,2],"z":true}"#).expect("canon b");
        assert_eq!(a, b);
    }

    #[test]
    fn redactor_masks_secrets_and_records_audit_trail() {
        let mut ev = sample_event();
        ev.payload = json!({
            "env_leak": "AKIAIOSFODNN7EXAMPLE",
            "safe": "hello"
        });

        let finalized = ev.finalize(&BaselineRedactor).expect("finalize");
        let inner = finalized.into_inner();
        assert_eq!(inner.payload["env_leak"], "[REDACTED:secret]");
        assert_eq!(inner.payload["safe"], "hello");
        assert_eq!(inner.redactions.len(), 1);
        assert_eq!(inner.redactions[0].field, "payload.env_leak");
    }

    #[test]
    fn evidence_grade_never_upgrades() {
        assert!(EvidenceGrade::VendorReported.can_transition_to(EvidenceGrade::VendorReported));
        assert!(!EvidenceGrade::VendorReported.can_transition_to(EvidenceGrade::KernelVerified));
        assert!(!EvidenceGrade::Inferred.can_transition_to(EvidenceGrade::GatewayObserved));
    }

    #[test]
    fn hash_chain_is_deterministic() {
        let genesis = [0u8; 32];
        let h1 = hash_chain_next(&genesis, br#"{"seq":1}"#);
        let h2 = hash_chain_next(&genesis, br#"{"seq":1}"#);
        assert_eq!(h1, h2);
        assert_ne!(h1, genesis);
    }
}

pub mod mcp;

pub mod correlate;

pub mod chain;

pub mod policy;
