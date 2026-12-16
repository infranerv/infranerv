use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use infranerv_doctor::{CoverageTier, run_diagnostics};
use infranerv_protocol::canonical::admit_and_canonicalize_raw;
use infranerv_protocol::{EventEnvelope, SCHEMA_EVENT_V1};
use infranerv_sensor::{ProbeConfig, run_probe};
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "infranerv",
    version,
    about = "Open-source kernel-verified observability, policy, and containment for AI agents."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Probe host kernel, BTF, cgroup v2, BPF ringbuf, Landlock ABI, and local agent configs.
    Doctor {
        /// Output deterministic JSON instead of a human-readable table.
        #[arg(long)]
        json: bool,
    },
    /// Stream kernel-verified exec, openat/openat2, and connect events via aya eBPF.
    Probe {
        /// Path to the compiled infranerv-ebpf ELF object.
        #[arg(
            long,
            default_value = "target/bpfel-unknown-none/release/infranerv-ebpf"
        )]
        ebpf_object: PathBuf,
        /// Trace all cgroups (opt-in smoke test; default fails closed to --cgroup-id).
        #[arg(long)]
        all_cgroups: bool,
        /// Specific cgroup v2 inode ID(s) to trace.
        #[arg(long = "cgroup-id")]
        cgroup_ids: Vec<u64>,
        /// Stop after emitting N events (0 = stream continuously).
        #[arg(long, default_value_t = 25)]
        max_events: usize,
        /// Output redacted infranerv.event/1 envelopes as NDJSON.
        #[arg(long)]
        json: bool,
    },
    /// Print build, schema, and license metadata.
    Version {
        /// Output JSON metadata.
        #[arg(long)]
        json: bool,
    },
    /// Inspect and verify `infranerv.event/1` canonical envelopes.
    Event {
        #[command(subcommand)]
        action: EventAction,
    },
}

#[derive(Subcommand)]
enum EventAction {
    /// Verify RFC 8785 admission rules and compute the canonical SHA-256 digest of an event file.
    Verify {
        /// Path to a JSON file containing an `infranerv.event/1` envelope.
        file: PathBuf,
    },
}

#[derive(Serialize)]
struct VersionInfo {
    name: &'static str,
    version: &'static str,
    event_schema: &'static str,
    license: &'static str,
    repository: &'static str,
}

fn main() -> ExitCode {
    match try_main() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn try_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor { json } => {
            let report = run_diagnostics();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_doctor_table(&report);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Probe {
            ebpf_object,
            all_cgroups,
            cgroup_ids,
            max_events,
            json,
        } => {
            if !all_cgroups && cgroup_ids.is_empty() {
                bail!(
                    "no filter specified (fail-closed): pass --cgroup-id <ID> or explicit --all-cgroups for smoke testing"
                );
            }
            let cfg = ProbeConfig {
                ebpf_object,
                all_cgroups,
                cgroup_ids,
                max_events,
                ignore_self_pid: true,
            };
            let count = run_probe(&cfg, |redacted| {
                let ev = redacted.as_event();
                if json {
                    if let Ok(line) = serde_json::to_string(ev) {
                        println!("{line}");
                    }
                } else {
                    let pid = ev.proc.as_ref().map(|p| p.pid).unwrap_or(0);
                    let digest = ev.digest_hex().unwrap_or_default();
                    let short = &digest[..digest.len().min(12)];
                    println!(
                        "[{:>4}] {:<12} grade=kernel-verified pid={:<6} sha256={}.. payload={}",
                        ev.seq, ev.kind, pid, short, ev.payload
                    );
                }
            })
            .context("eBPF probe failed")?;
            eprintln!("captured {count} kernel-verified events");
            Ok(ExitCode::SUCCESS)
        }
        Commands::Version { json } => {
            let info = VersionInfo {
                name: "infranerv",
                version: env!("CARGO_PKG_VERSION"),
                event_schema: SCHEMA_EVENT_V1,
                license: "Apache-2.0",
                repository: "https://github.com/infranerv/infranerv",
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!(
                    "{} {} (schema: {}, license: {})",
                    info.name, info.version, info.event_schema, info.license
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Event { action } => match action {
            EventAction::Verify { file } => {
                let raw = fs::read(&file)
                    .with_context(|| format!("failed to read event file '{}'", file.display()))?;
                let _canonical = admit_and_canonicalize_raw(&raw)
                    .context("RFC 8785 JCS admission check failed")?;
                let envelope: EventEnvelope = serde_json::from_slice(&raw)
                    .context("failed to deserialize infranerv.event/1 envelope")?;
                let digest = envelope.digest_hex()?;
                println!(
                    "VALID  schema={}  event_id={}  sha256={}",
                    envelope.schema, envelope.event_id, digest
                );
                Ok(ExitCode::SUCCESS)
            }
        },
    }
}

fn print_doctor_table(report: &infranerv_doctor::DoctorReport) {
    let tier_label = match &report.coverage_tier {
        CoverageTier::Full => "FULL (kernel-verified + containment ready)".to_string(),
        CoverageTier::Degraded { reasons } => format!("DEGRADED ({})", reasons.join(", ")),
        CoverageTier::InventoryOnly { reasons } => {
            format!("INVENTORY-ONLY ({})", reasons.join(", "))
        }
    };

    println!("InfraNerv Host Diagnostics");
    println!("===========================");
    println!("Coverage Tier   : {tier_label}");
    println!(
        "Kernel / Arch   : {} ({}.{}.{}) / {}",
        report.os.release,
        report.os.kernel_major,
        report.os.kernel_minor,
        report.os.kernel_patch,
        report.os.machine
    );
    println!(
        "BTF vmlinux     : {} (readable={}, bytes={})",
        report.btf.path,
        report.btf.readable,
        report.btf.size_bytes.unwrap_or(0)
    );
    println!(
        "cgroup v2       : mounted={} (freeze={}, kill={})",
        report.cgroup_v2.mounted,
        report.cgroup_v2.freeze_supported,
        report.cgroup_v2.kill_supported
    );
    println!(
        "BPF Capabilities: ringbuf={}, CAP_BPF={}, CAP_PERFMON={}, CAP_SYS_ADMIN={}",
        report.ebpf.ringbuf_supported,
        report.ebpf.cap_bpf,
        report.ebpf.cap_perfmon,
        report.ebpf.cap_sys_admin
    );
    println!(
        "Landlock LSM    : supported={} (ABI v{})",
        report.landlock.supported, report.landlock.abi_version
    );
    println!(
        "Local Agents    : claude_code={}, .mcp.json={}, cursor={}, codex={}",
        report.local_agents.claude_code_detected,
        report.local_agents.mcp_project_config_detected,
        report.local_agents.cursor_detected,
        report.local_agents.codex_detected
    );

    if !report.remediation_hints.is_empty() {
        println!("\nNext Steps:");
        for hint in &report.remediation_hints {
            println!("  - {hint}");
        }
    }
}
