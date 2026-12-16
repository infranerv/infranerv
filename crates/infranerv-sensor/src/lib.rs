pub mod trace;

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aya::Ebpf;
use aya::maps::{Array, HashMap, RingBuf};
use aya::programs::TracePoint;
use infranerv_ebpf_common::{
    AF_INET, AF_INET6, AF_UNIX, CONFIG_IDX_MODE, CONFIG_IDX_SELF_PID, EVENT_KIND_EXEC,
    EVENT_KIND_FILE_OPEN, EVENT_KIND_NET_CONNECT, FILTER_MODE_ALL, FILTER_MODE_CGROUP_ALLOWLIST,
    RawEbpfEvent,
};
use infranerv_protocol::redact::{BaselineRedactor, RedactedEvent};
use infranerv_protocol::{
    ActorRef, EventEnvelope, EventSource, EvidenceGrade, ProcContext, SCHEMA_EVENT_V1,
};
use serde_json::{Value, json};
use thiserror::Error;
use ulid::Ulid;

#[derive(Debug, Error)]
pub enum SensorError {
    #[error("failed to load eBPF object '{path}': {source}")]
    LoadObject {
        path: String,
        #[source]
        source: Box<aya::EbpfError>,
    },
    #[error("missing eBPF program '{0}'")]
    MissingProgram(&'static str),
    #[error("missing eBPF map '{0}'")]
    MissingMap(&'static str),
    #[error("eBPF program error on '{name}': {source}")]
    Program {
        name: &'static str,
        #[source]
        source: Box<aya::programs::ProgramError>,
    },
    #[error("eBPF map error on '{name}': {source}")]
    Map {
        name: &'static str,
        #[source]
        source: Box<aya::maps::MapError>,
    },
    #[error("protocol error: {0}")]
    Protocol(#[from] infranerv_protocol::ProtocolError),
    #[error("session callback error: {0}")]
    Callback(String),
}

pub struct ProbeConfig {
    pub ebpf_object: PathBuf,
    pub all_cgroups: bool,
    pub cgroup_ids: Vec<u64>,
    pub max_events: usize,
    pub ignore_self_pid: bool,
    pub session_id: Option<Ulid>,
}

/// Loads and attaches the InfraNerv eBPF tracepoints and streams redacted `kernel-verified` events.
pub fn run_probe<F>(cfg: &ProbeConfig, mut on_event: F) -> Result<usize, SensorError>
where
    F: FnMut(&RedactedEvent) -> bool,
{
    run_probe_session(cfg, || Ok(()), |ev| on_event(ev), || false)
}

/// Attaches probes and configures filters first, invokes `on_ready`, then drains the ring buffer
/// until `max_events` is reached, `on_event` returns `false`, or `should_stop` returns `true`
/// while no buffered events remain.
pub fn run_probe_session<R, F, S>(
    cfg: &ProbeConfig,
    on_ready: R,
    mut on_event: F,
    mut should_stop: S,
) -> Result<usize, SensorError>
where
    R: FnOnce() -> Result<(), SensorError>,
    F: FnMut(&RedactedEvent) -> bool,
    S: FnMut() -> bool,
{
    let mut ebpf = Ebpf::load_file(&cfg.ebpf_object).map_err(|source| SensorError::LoadObject {
        path: cfg.ebpf_object.display().to_string(),
        source: Box::new(source),
    })?;

    {
        let map = ebpf
            .map_mut("CONFIG")
            .ok_or(SensorError::MissingMap("CONFIG"))?;
        let mut config_map: Array<_, u32> =
            Array::try_from(map).map_err(|source| SensorError::Map {
                name: "CONFIG",
                source: Box::new(source),
            })?;
        let mode = if cfg.all_cgroups {
            FILTER_MODE_ALL
        } else {
            FILTER_MODE_CGROUP_ALLOWLIST
        };
        config_map
            .set(CONFIG_IDX_MODE, &mode, 0)
            .map_err(|source| SensorError::Map {
                name: "CONFIG",
                source: Box::new(source),
            })?;
        let self_pid = if cfg.ignore_self_pid {
            std::process::id()
        } else {
            0
        };
        config_map
            .set(CONFIG_IDX_SELF_PID, &self_pid, 0)
            .map_err(|source| SensorError::Map {
                name: "CONFIG",
                source: Box::new(source),
            })?;
    }

    if !cfg.cgroup_ids.is_empty() {
        let map = ebpf
            .map_mut("TARGET_CGROUPS")
            .ok_or(SensorError::MissingMap("TARGET_CGROUPS"))?;
        let mut cgroups: HashMap<_, u64, u8> =
            HashMap::try_from(map).map_err(|source| SensorError::Map {
                name: "TARGET_CGROUPS",
                source: Box::new(source),
            })?;
        for &cg in &cfg.cgroup_ids {
            cgroups
                .insert(&cg, &1, 0)
                .map_err(|source| SensorError::Map {
                    name: "TARGET_CGROUPS",
                    source: Box::new(source),
                })?;
        }
    }

    let hooks: &[(&'static str, &'static str, &'static str)] = &[
        ("sched_process_exec", "sched", "sched_process_exec"),
        ("sys_enter_openat", "syscalls", "sys_enter_openat"),
        ("sys_enter_openat2", "syscalls", "sys_enter_openat2"),
        ("sys_enter_connect", "syscalls", "sys_enter_connect"),
    ];

    for &(prog_name, category, tp_name) in hooks {
        let prog = ebpf
            .program_mut(prog_name)
            .ok_or(SensorError::MissingProgram(prog_name))?;
        let tp: &mut TracePoint = prog.try_into().map_err(|source| SensorError::Program {
            name: prog_name,
            source: Box::new(source),
        })?;
        tp.load().map_err(|source| SensorError::Program {
            name: prog_name,
            source: Box::new(source),
        })?;
        tp.attach(category, tp_name)
            .map_err(|source| SensorError::Program {
                name: prog_name,
                source: Box::new(source),
            })?;
    }

    let events_map = ebpf
        .take_map("EVENTS")
        .ok_or(SensorError::MissingMap("EVENTS"))?;
    let mut ring_buf = RingBuf::try_from(events_map).map_err(|source| SensorError::Map {
        name: "EVENTS",
        source: Box::new(source),
    })?;

    on_ready()?;

    let session_id = cfg.session_id.unwrap_or_else(Ulid::generate);
    let host_id = read_host_id();
    let mut seq: u64 = 0;
    let mut emitted: usize = 0;
    let event_size = std::mem::size_of::<RawEbpfEvent>();

    loop {
        let mut saw_event = false;
        while let Some(item) = ring_buf.next() {
            if item.len() < event_size {
                continue;
            }
            // SAFETY: `item.len() >= size_of::<RawEbpfEvent>()` and `read_unaligned` handles arbitrary alignment.
            let raw = unsafe { std::ptr::read_unaligned(item.as_ptr().cast::<RawEbpfEvent>()) };
            seq = seq.saturating_add(1);
            let envelope = raw_to_envelope(&raw, session_id, &host_id, seq);
            let redacted = envelope.finalize(&BaselineRedactor)?;
            emitted += 1;
            saw_event = true;

            if !on_event(&redacted) {
                return Ok(emitted);
            }
            if cfg.max_events > 0 && emitted >= cfg.max_events {
                return Ok(emitted);
            }
        }
        if !saw_event {
            if should_stop() {
                return Ok(emitted);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

fn raw_to_envelope(raw: &RawEbpfEvent, session_id: Ulid, host_id: &str, seq: u64) -> EventEnvelope {
    let comm = cstr_prefix_lossy(&raw.comm);
    let path_len = usize::min(raw.path_len as usize, raw.path.len());
    let path_str = String::from_utf8_lossy(&raw.path[..path_len]).into_owned();

    let (kind, payload): (&str, Value) = match raw.kind {
        EVENT_KIND_EXEC => (
            "proc.exec",
            json!({
                "comm": comm,
                "filename": path_str,
                "old_pid": raw.fd_or_old_pid,
                "uid": raw.uid,
                "truncated": raw.path_truncated != 0,
                "read_err": raw.read_err != 0
            }),
        ),
        EVENT_KIND_FILE_OPEN => (
            "file.open",
            json!({
                "comm": comm,
                "dfd": raw.fd_or_old_pid,
                "path": path_str,
                "flags_hex": format!("0x{:x}", raw.flags),
                "uid": raw.uid,
                "truncated": raw.path_truncated != 0,
                "read_err": raw.read_err != 0
            }),
        ),
        EVENT_KIND_NET_CONNECT => {
            let (family, dst_addr) = match raw.addr_family {
                AF_INET => (
                    "AF_INET",
                    Ipv4Addr::new(raw.dst_ip[0], raw.dst_ip[1], raw.dst_ip[2], raw.dst_ip[3])
                        .to_string(),
                ),
                AF_INET6 => ("AF_INET6", Ipv6Addr::from(raw.dst_ip).to_string()),
                AF_UNIX => ("AF_UNIX", path_str.clone()),
                other => ("OTHER", format!("family:{other}")),
            };
            (
                "net.connect",
                json!({
                    "comm": comm,
                    "fd": raw.fd_or_old_pid,
                    "family": family,
                    "dst_addr": dst_addr,
                    "dst_port": raw.dst_port,
                    "uid": raw.uid,
                    "read_err": raw.read_err != 0
                }),
            )
        }
        _ => (
            "unknown",
            json!({
                "raw_kind": raw.kind,
                "comm": comm
            }),
        ),
    };

    EventEnvelope {
        schema: SCHEMA_EVENT_V1.to_string(),
        event_id: Ulid::generate(),
        session_id,
        host_id: host_id.to_string(),
        seq,
        t_mono_ns: raw.t_mono_ns.to_string(),
        t_wall: now_rfc3339_utc(),
        source: EventSource::Ebpf,
        grade: EvidenceGrade::KernelVerified,
        actor: ActorRef {
            kind: "process".to_string(),
            id: format!("pid:{}", raw.pid),
        },
        proc: Some(ProcContext {
            pid: raw.pid,
            ppid: 0,
            exe: if raw.kind == EVENT_KIND_EXEC && !path_str.is_empty() {
                Some(path_str)
            } else {
                None
            },
            cgroup: Some(format!("cgroup_id:{}", raw.cgroup_id)),
        }),
        kind: kind.to_string(),
        payload,
        redactions: Vec::new(),
        ext: BTreeMap::new(),
    }
}

fn cstr_prefix_lossy(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn read_host_id() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn now_rfc3339_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_rfc3339_utc(secs)
}

/// Converts Unix epoch seconds to RFC 3339 UTC using Howard Hinnant's civil-from-days algorithm.
#[must_use]
pub fn format_rfc3339_utc(epoch_secs: u64) -> String {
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
    fn raw_ebpf_event_abi_size_is_280_bytes() {
        assert_eq!(std::mem::size_of::<RawEbpfEvent>(), 280);
        assert_eq!(std::mem::align_of::<RawEbpfEvent>(), 8);
    }

    #[test]
    fn rfc3339_utc_formats_known_timestamps() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_797_465_600), "2026-12-17T00:00:00Z");
    }
}
