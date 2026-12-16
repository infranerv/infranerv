# InfraNerv

**Open-source kernel-verified observability, policy, and containment for AI agents.**

InfraNerv joins what an AI agent claims it is doing (hooks, MCP wrappers, SDKs) with what its child processes actually execute at the Linux kernel boundary (`aya` eBPF, cgroups v2, Landlock, seccomp), tagging every event with an immutable provenance grade (`infranerv.event/1`).

## Open-Source Guarantee
- **100% Open Sensor (`MIT OR Apache-2.0`):** Every probe, wrapper, policy evaluator, and offline evidence verifier that touches your machine is public and auditable in this repository.
- **Zero Hidden Telemetry:** No closed binaries, no silent phone-home, and strict redaction-before-write at the edge.

## Quick Start (Sprint 0)
```bash
cargo test --workspace
cargo run -p infranerv-cli -- doctor
```
