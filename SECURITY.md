# Security Policy

InfraNerv's open-source edge sensor runs with elevated Linux capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`). We treat security vulnerabilities with highest priority.

## Reporting a Vulnerability
- **Email:** security@infranerv.com
- **Do not** open public GitHub issues for unpatched vulnerabilities.
- Include reproduction steps, kernel version (`infranerv doctor --json`), and impact assessment.

## Scope
All crates inside `infranerv/infranerv` (`infranerv-protocol`, `infranerv-doctor`, `infranerv-cli`, and future eBPF/containment crates).
