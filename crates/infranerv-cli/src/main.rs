use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use infranerv_doctor::{CoverageTier, run_diagnostics};
use infranerv_protocol::canonical::admit_and_canonicalize_raw;
use infranerv_protocol::mcp::{PolicyRules, SessionEmitter};
use infranerv_protocol::redact::RedactedEvent;
use infranerv_protocol::{EventEnvelope, SCHEMA_EVENT_V1};
use infranerv_sensor::trace::{TraceConfig, run_trace};
use infranerv_sensor::{ProbeConfig, run_probe};
use serde::Serialize;
use ulid::Ulid;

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
    /// Launch a command inside a fresh leaf cgroup v2 with pipe-ordered eBPF tracing.
    Trace {
        /// Path to the compiled infranerv-ebpf ELF object.
        #[arg(
            long,
            default_value = "target/bpfel-unknown-none/release/infranerv-ebpf"
        )]
        ebpf_object: PathBuf,
        /// Write redacted infranerv.event/1 NDJSON events to this file.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Emit NDJSON to stdout when --output is not specified (child stdout routes to stderr).
        #[arg(long)]
        json: bool,
        /// Milliseconds to keep draining ringbuf after the root command exits.
        #[arg(long, default_value_t = 120)]
        settle_ms: u64,
        /// Kill lingering processes in the session cgroup via cgroup.kill after root exits.
        #[arg(long)]
        kill_on_exit: bool,
        /// Command and arguments to trace.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Wrap a stdio MCP server, forwarding JSON-RPC transparently while recording redacted events.
    McpWrap {
        /// Write redacted infranerv.event/1 NDJSON events to this file.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Canary file path substring that triggers a policy alert event.
        #[arg(long = "canary")]
        canaries: Vec<String>,
        /// Denied host/IP substring that triggers a policy alert event.
        #[arg(long = "deny-host")]
        denied_hosts: Vec<String>,
        /// Fail (exit 1) if any policy violation is detected during the session.
        #[arg(long)]
        strict: bool,
        /// MCP server command and arguments.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        server_cmd: Vec<String>,
    },
    /// Normalize an agent hook payload from stdin into a redacted infranerv.event/1 envelope.
    Hook {
        /// Label identifying the hook origin (e.g. claude-code, custom-harness).
        #[arg(long, default_value = "agent-hook")]
        source: String,
        /// Write redacted infranerv.event/1 NDJSON event to this file (otherwise stdout).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Canary file path substring that triggers a policy alert event.
        #[arg(long = "canary")]
        canaries: Vec<String>,
        /// Denied host/IP substring that triggers a policy alert event.
        #[arg(long = "deny-host")]
        denied_hosts: Vec<String>,
        /// Exit non-zero if a policy violation is detected.
        #[arg(long)]
        strict: bool,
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
                session_id: None,
            };
            let stdout = io::stdout();
            let count = run_probe(&cfg, |redacted| {
                write_event_line(&mut stdout.lock(), redacted, json)
            })
            .context("eBPF probe failed")?;
            eprintln!("captured {count} kernel-verified events");
            Ok(ExitCode::SUCCESS)
        }
        Commands::Trace {
            ebpf_object,
            output,
            json,
            settle_ms,
            kill_on_exit,
            command,
        } => {
            let mut file_writer = match &output {
                Some(path) => {
                    let file = File::create(path).with_context(|| {
                        format!("failed to create event output '{}'", path.display())
                    })?;
                    Some(BufWriter::new(file))
                }
                None => None,
            };
            let stdout = io::stdout();
            let cfg = TraceConfig {
                ebpf_object,
                command,
                settle_ms,
                kill_on_exit,
                child_stdout_to_stderr: output.is_none() && json,
            };

            let summary = run_trace(&cfg, |redacted| {
                if let Some(writer) = file_writer.as_mut() {
                    write_event_line(writer, redacted, true)
                } else {
                    write_event_line(&mut stdout.lock(), redacted, json)
                }
            })
            .context("trace session failed")?;

            if let Some(mut writer) = file_writer {
                writer.flush().context("failed to flush trace output")?;
            }

            let counts = summary
                .by_kind
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ");
            eprintln!(
                "trace complete: session={} cgroup_id={} root_pid={} exit={} events={} ({counts})",
                summary.session_id,
                summary.cgroup_id,
                summary.root_pid,
                summary.exit_code,
                summary.events_captured
            );
            if let Some(path) = output {
                eprintln!("events written to: {}", path.display());
            }
            if let Some(warn) = summary.cleanup_warning {
                eprintln!("warning: {warn}");
            }

            let code = u8::try_from(summary.exit_code.clamp(0, 255)).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        Commands::McpWrap {
            output,
            canaries,
            denied_hosts,
            strict,
            server_cmd,
        } => run_mcp_wrap(output, canaries, denied_hosts, strict, server_cmd),
        Commands::Hook {
            source,
            output,
            canaries,
            denied_hosts,
            strict,
        } => run_hook(source, output, canaries, denied_hosts, strict),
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

fn run_mcp_wrap(
    output: Option<PathBuf>,
    canaries: Vec<String>,
    denied_hosts: Vec<String>,
    strict: bool,
    server_cmd: Vec<String>,
) -> Result<ExitCode> {
    let mut child: Child = Command::new(&server_cmd[0])
        .args(&server_cmd[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to spawn MCP server '{}'", server_cmd[0]))?;

    let mut child_stdin = child.stdin.take().context("child stdin unavailable")?;
    let child_stdout = child.stdout.take().context("child stdout unavailable")?;

    let event_sink: Arc<Mutex<Box<dyn Write + Send>>> = match output {
        Some(path) => {
            let f = File::create(&path)
                .with_context(|| format!("failed to create event log '{}'", path.display()))?;
            Arc::new(Mutex::new(Box::new(BufWriter::new(f))))
        }
        None => Arc::new(Mutex::new(Box::new(BufWriter::new(io::stderr())))),
    };

    let emitter = Arc::new(Mutex::new(SessionEmitter::new(
        Ulid::new(),
        PolicyRules {
            canary_paths: canaries,
            denied_hosts,
        },
    )));
    let violations = Arc::new(Mutex::new(0usize));

    let sink_out = Arc::clone(&event_sink);
    let emitter_out = Arc::clone(&emitter);
    let violations_out = Arc::clone(&violations);

    let reader_thread = thread::spawn(move || -> Result<()> {
        let mut reader = BufReader::new(child_stdout);
        let mut stdout = io::BufWriter::new(io::stdout());
        let mut line = String::new();
        while reader.read_line(&mut line)? > 0 {
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            if !trimmed.is_empty() {
                let mut em = emitter_out.lock().unwrap();
                let (ev_opt, findings) = em.record_mcp_frame("server->client", trimmed)?;
                if !findings.is_empty() {
                    *violations_out.lock().unwrap() += findings.len();
                }
                if let Some(redacted) = ev_opt {
                    let mut sink = sink_out.lock().unwrap();
                    let _ = write_event_line(&mut *sink, &redacted, true);
                }
            }
            stdout.write_all(line.as_bytes())?;
            stdout.flush()?;
            line.clear();
        }
        Ok(())
    });

    let stdin = io::stdin();
    let mut line = String::new();
    for res in stdin.lock().lines() {
        let l = res?;
        if l.trim().is_empty() {
            continue;
        }
        {
            let mut em = emitter.lock().unwrap();
            let (ev_opt, findings) = em.record_mcp_frame("client->server", &l)?;
            if !findings.is_empty() {
                *violations.lock().unwrap() += findings.len();
            }
            if let Some(redacted) = ev_opt {
                let mut sink = event_sink.lock().unwrap();
                let _ = write_event_line(&mut *sink, &redacted, true);
            }
        }
        writeln!(child_stdin, "{l}")?;
        child_stdin.flush()?;
        line.clear();
    }
    drop(child_stdin);

    let status = child.wait().context("failed waiting for MCP server")?;
    reader_thread
        .join()
        .unwrap_or_else(|_| Err(anyhow::anyhow!("MCP stdout reader thread panicked")))?;

    if let Ok(mut sink) = event_sink.lock() {
        let _ = sink.flush();
    }

    let v_count = *violations.lock().unwrap();
    if strict && v_count > 0 {
        eprintln!("mcp-wrap policy violation count={v_count} (strict mode)");
        return Ok(ExitCode::from(2));
    }

    let code = status.code().unwrap_or(1);
    Ok(ExitCode::from(
        u8::try_from(code.clamp(0, 255)).unwrap_or(1),
    ))
}

fn run_hook(
    source: String,
    output: Option<PathBuf>,
    canaries: Vec<String>,
    denied_hosts: Vec<String>,
    strict: bool,
) -> Result<ExitCode> {
    let raw_input = io::read_to_string(io::stdin()).context("failed reading hook payload")?;
    let mut emitter = SessionEmitter::new(
        Ulid::new(),
        PolicyRules {
            canary_paths: canaries,
            denied_hosts,
        },
    );
    let (redacted, findings) = emitter.record_hook(&source, &raw_input)?;
    match output {
        Some(path) => {
            let mut f = File::create(&path)
                .with_context(|| format!("failed to write hook event '{}'", path.display()))?;
            write_event_line(&mut f, &redacted, true);
            f.flush()?;
        }
        None => {
            let stdout = io::stdout();
            write_event_line(&mut stdout.lock(), &redacted, true);
        }
    }
    if strict && !findings.is_empty() {
        return Ok(ExitCode::from(2));
    }
    Ok(ExitCode::SUCCESS)
}

fn write_event_line(out: &mut impl Write, redacted: &RedactedEvent, json: bool) -> bool {
    let ev = redacted.as_event();
    let res = if json {
        match serde_json::to_string(ev) {
            Ok(line) => writeln!(out, "{line}").and_then(|()| out.flush()),
            Err(_) => return true,
        }
    } else {
        let pid = ev.proc.as_ref().map(|p| p.pid).unwrap_or(0);
        let digest = ev.digest_hex().unwrap_or_default();
        let short = &digest[..digest.len().min(12)];
        writeln!(
            out,
            "[{:>4}] {:<12} grade={:?} pid={:<6} sha256={}.. payload={}",
            ev.seq, ev.kind, ev.grade, pid, short, ev.payload
        )
    };
    res.is_ok()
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
