#!/usr/bin/env bash
# Run the provider-aware bounded tenant-isolation reference model.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
cargo test --locked -p proxima-engine --test formal_isolation_model
