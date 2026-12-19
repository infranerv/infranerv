# InfraNerv

**Open-source kernel-verified observability, policy correlation, and active containment for AI agents.**

InfraNerv joins what an AI agent *claims* it is doing (MCP stdio proxies and agent hooks) with what its child processes *actually* execute at the Linux kernel boundary (`aya` eBPF, cgroups v2, Landlock LSM), recording tamper-evident SHA-256 hash-chained `infranerv.event/1` logs.

## Status (`v0.1.0`)

Sprint 1 is complete across the full observe -> correlate -> verify -> enforce loop:

- **Host diagnostics (`infranerv doctor`)**: Probes kernel release, BTF, cgroup v2 (`freeze`/`kill`), BPF ringbuf, Landlock ABI version, and local agent configs.
- **Kernel telemetry (`infranerv probe`, `infranerv trace`)**: Attaches `aya` eBPF tracepoints (`exec`, `openat/openat2`, `connect`) to a fresh leaf cgroup v2 using pipe-ordered `fork`/`execve` gating with fail-closed `SUDO_UID:SUDO_GID` privilege dropping and user-owned output files.
- **Declared boundary (`infranerv mcp-wrap`, `infranerv hook`)**: Transparent stdio MCP JSON-RPC wrapper and stdin hook normalizer with redaction-before-write, canary/CIDR policy matching (`::ffff:` IPv4-mapped IPv6 aware), and `--strict` inline blocking.
- **Correlation (`infranerv correlate`)**: Joins session-aligned monotonic kernel logs against declared MCP/hook logs to catch undeclared canary reads, unexpected `proc.exec`, and denied egress attempts.
- **Tamper-evident logs (`infranerv session verify`, `infranerv event`)**: Validates RFC 8785 JCS canonical admission, single `session_id`, monotonic `seq`, and SHA-256 `chain_prev`/`chain_hash` links.
- **Active containment (`trace --landlock`, `--landlock-block-tcp`, `--freeze-on-policy`)**: Preventive Landlock LSM filesystem and ABI v4+ TCP port allowlists applied after privilege drop and before `execve`, plus reactive `cgroup.freeze` on policy breaches.

## Open-Source Guarantee

- **Userspace crates (`Apache-2.0`):** `infranerv-protocol`, `infranerv-doctor`, `infranerv-ebpf-common`, `infranerv-sensor`, and `infranerv-cli`.
- **Kernel probe (`GPL-2.0-only OR BSD-2-Clause`):** `infranerv-ebpf` (built separately via `scripts/build-ebpf.sh`).
- **Zero hidden telemetry:** No closed binaries, no phone-home, and redaction happens before events leave memory.

## Repository Layout

| Crate / Path | Purpose |
| :--- | :--- |
| `crates/infranerv-protocol` | `infranerv.event/1` schema, RFC 8785 JCS canonicalization, redaction, SHA-256 hash chain, `PolicySpec`, and correlation |
| `crates/infranerv-doctor` | Host capability and environment probes |
| `crates/infranerv-ebpf-common` | Shared kernel/userspace ABI structs (`RawEbpfEvent`, 280 bytes) |
| `crates/infranerv-ebpf` | Kernel-space `aya-ebpf` tracepoint probes (excluded from root workspace) |
| `crates/infranerv-sensor` | Userspace eBPF loader, ringbuf bridge, pipe-ordered cgroup v2 tracer, and Landlock ruleset builder |
| `crates/infranerv-cli` | `infranerv` CLI binary |
| `scripts/build-ebpf.sh` | Builds `target/bpfel-unknown-none/release/infranerv-ebpf` (`+nightly`, `bpf-linker`) |
| `scripts/verify_sprint1.sh` | Reproducible Sprint 1 checks (`--skip-live` skips `sudo` tests) |

## Requirements

- Linux with BTF, cgroup v2 (`cgroup.freeze` / `cgroup.kill` for reactive containment), and Landlock LSM (ABI v4+ required for `--landlock-block-tcp`).
- Rust toolchain pinned via `rust-toolchain.toml` (`1.100.1`), plus `nightly` with `rust-src` and `bpf-linker` to build `infranerv-ebpf`.
- Elevated privileges (`sudo`, `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`) for `probe` and `trace`. Traced child commands drop to `SUDO_UID:SUDO_GID` unless `--keep-root` is passed.

## Quick Start

```bash
# Unprivileged build, lint, tests, and host probe
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p infranerv-cli -- doctor
cargo run -p infranerv-cli -- version

# Build kernel eBPF probes (requires nightly + rust-src + bpf-linker)
./scripts/build-ebpf.sh
cargo build -p infranerv-cli
```

## Verify Sprint 1 End-to-End

Run the full automated verification (includes `sudo` deception, Landlock `EACCES`, reactive `cgroup.freeze`, hash-chain tamper rejection, ownership, and cgroup cleanup checks):

```bash
./scripts/verify_sprint1.sh
```

On unprivileged runners without `sudo`/BPF access:

```bash
./scripts/verify_sprint1.sh --skip-live
```

## Example Usage

**Preventive Landlock FS + TCP containment around an MCP server:**

```bash
sudo ./target/debug/infranerv trace \
  --landlock --landlock-block-tcp \
  --allow-read /path/to/server.py \
  --allow-write /tmp/agent-out \
  --canary /tmp/canary-secret.txt \
  --deny-cidr 127.0.0.0/8 \
  --output /tmp/agent-out/ebpf.ndjson \
  -- \
  ./target/debug/infranerv mcp-wrap \
  --output /tmp/agent-out/mcp.ndjson \
  --canary /tmp/canary-secret.txt \
  --deny-cidr 127.0.0.0/8 \
  -- \
  python3 /path/to/server.py
```

**Correlate kernel vs. declared logs and verify chains:**

```bash
./target/debug/infranerv correlate \
  --ebpf /tmp/agent-out/ebpf.ndjson \
  --declared /tmp/agent-out/mcp.ndjson \
  --canary /tmp/canary-secret.txt \
  --deny-cidr 127.0.0.0/8 \
  --output /tmp/agent-out/findings.ndjson \
  --strict

./target/debug/infranerv session verify /tmp/agent-out/ebpf.ndjson
./target/debug/infranerv session verify /tmp/agent-out/mcp.ndjson
./target/debug/infranerv session verify /tmp/agent-out/findings.ndjson
```

**Reactive `cgroup.freeze` on policy breach (exits `2` on containment trigger):**

```bash
sudo ./target/debug/infranerv trace \
  --freeze-on-policy \
  --canary /tmp/canary-secret.txt \
  --output /tmp/agent-out/ebpf-freeze.ndjson \
  -- \
  python3 -c "open('/tmp/canary-secret.txt').read()"
```

## Known `v0.1.0` Boundaries

- `infranerv-ebpf-common` relies on ABI layout tests inside `infranerv-sensor` rather than standalone crate unit tests.
- Live eBPF, Landlock, and `cgroup.freeze` tests run locally via `scripts/verify_sprint1.sh` rather than on unprivileged GitHub Actions runners.
- Landlock ABI v5 `IOCTL_DEV` is intentionally omitted from `handled_access_fs` so pipe/tty `ioctl` calls remain functional.
