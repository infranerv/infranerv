#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT/crates/infranerv-ebpf"

cargo +nightly build \
  --release \
  --target bpfel-unknown-none \
  -Z build-std=core \
  --target-dir "$REPO_ROOT/target"

echo "Built: $REPO_ROOT/target/bpfel-unknown-none/release/infranerv-ebpf"
