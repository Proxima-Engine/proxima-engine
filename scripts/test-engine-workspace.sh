#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
cargo fmt --all -- --check
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo check --workspace --all-targets
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo test --workspace --all-targets
