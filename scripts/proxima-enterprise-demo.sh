#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
command -v python3 >/dev/null 2>&1 || { echo "Python 3 is required." >&2; exit 2; }
exec python3 scripts/proxima-enterprise-demo.py "$@"
