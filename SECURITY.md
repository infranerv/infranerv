# Security Policy

InfraNerv's edge sensor (`probe` and `trace`) requires elevated Linux privileges (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN` or `sudo`). We treat security vulnerabilities in the sensor, policy evaluator, containment code, and verification tools with highest priority.

## Reporting a Vulnerability

- **Email:** security@infranerv.com
- **Do not** open public GitHub issues for unpatched vulnerabilities.
- Include reproduction steps, kernel and Landlock info (`infranerv doctor --json`), `infranerv version`, and impact assessment.

## Scope

All crates inside `infranerv/infranerv`:

- `crates/infranerv-protocol`
- `crates/infranerv-doctor`
- `crates/infranerv-ebpf-common`
- `crates/infranerv-ebpf`
- `crates/infranerv-sensor`
- `crates/infranerv-cli`

## Security Model & Known Boundaries (`v0.1.0`)

### Privilege Separation
- When `infranerv trace` runs under `sudo`, the traced child process drops supplementary groups, GID, and UID to `SUDO_UID:SUDO_GID` after entering the leaf cgroup v2 and before `execve` (unless `--keep-root` is explicitly passed).
- Output files created via `--output` under `sudo` are `fchown`ed to `SUDO_UID:SUDO_GID` so log artifacts stay owned by the invoking user rather than `root`.

### Containment Semantics
- **Landlock LSM (preventive, synchronous):** Rulesets are built in the parent before `fork()` and applied in the child via `PR_SET_NO_NEW_PRIVS` + `landlock_restrict_self` right after privilege drop and before `execve`. Enforcement is strictly allowlist-based; ABI v5 `IOCTL_DEV` is intentionally omitted so pipe/tty `ioctl` calls keep working. TCP port rules (`--landlock-block-tcp`) require Landlock ABI v4 or newer.
- **`cgroup.freeze` (reactive, post-syscall):** Freezing triggers asynchronously after the ring buffer observes a matching `kernel-verified` breach. Do not rely on `--freeze-on-policy` alone to prevent the first triggering syscall from completing - pair it with `--landlock` for synchronous denial. On teardown, `cgroup.kill` runs before blocking `waitpid` so frozen groups terminate cleanly.

### Telemetry & Integrity
- **Redaction before write:** Secret redaction runs inside the protocol pipeline before events are written to disk or stdout.
- **Hash-chain scope:** RFC 8785 JCS canonicalization and SHA-256 `chain_prev`/`chain_hash` links detect post-hoc edits, reorderings, or deletions within a session NDJSON file (`infranerv session verify`). Hash chains do **not** protect against an attacker with root control over the host during capture unless anchored externally.
- **No phone-home:** `v0.1.0` sends zero outbound network telemetry.
