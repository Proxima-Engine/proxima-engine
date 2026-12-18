#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
command -v docker >/dev/null || { echo "Docker is required." >&2; exit 2; }
docker info >/dev/null 2>&1 || { echo "Docker daemon is not available." >&2; exit 2; }
command -v cargo >/dev/null || { echo "Cargo is required." >&2; exit 2; }
command -v openssl >/dev/null || { echo "OpenSSL is required." >&2; exit 2; }
command -v python3 >/dev/null || { echo "Python 3 is required." >&2; exit 2; }
PORT="${PROXIMA_TEST_DATABASE_PORT:-$(python3 - <<'PY'
import socket
s=socket.socket()
s.bind(("127.0.0.1",0))
print(s.getsockname()[1])
s.close()
PY
)}"
PASSWORD="$(openssl rand -hex 24)"
RUN_ID="$(date -u +%Y%m%d%H%M%S)-$$"
CONTAINER="proxima-postgres-isolation-$RUN_ID"
cleanup() { docker rm -f "$CONTAINER" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM
docker run -d --name "$CONTAINER" -p "127.0.0.1:$PORT:5432" \
  -e POSTGRES_USER=proxima -e POSTGRES_PASSWORD="$PASSWORD" -e POSTGRES_DB=proxima_dev postgres:17 >/dev/null
ready=0
for attempt in $(seq 1 60); do
  if docker exec "$CONTAINER" pg_isready -U proxima -d proxima_dev >/dev/null 2>&1; then ready=1; break; fi
  sleep 2
done
if (( ready == 0 )); then docker logs "$CONTAINER" >&2 || true; echo "Disposable PostgreSQL did not become ready." >&2; exit 1; fi
export PROXIMA_TEST_DATABASE_HOST=127.0.0.1
export PROXIMA_TEST_DATABASE_PORT="$PORT"
export PROXIMA_TEST_DATABASE_USER=proxima
export PROXIMA_TEST_DATABASE_PASSWORD="$PASSWORD"
export PROXIMA_TEST_DATABASE_NAME=proxima_dev
export PROXIMA_TEST_DATABASE_ALLOW_DESTRUCTIVE=YES
export PROXIMA_UPSTREAM_USER=proxima
export PROXIMA_UPSTREAM_PASSWORD="$PASSWORD"
export PROXIMA_UPSTREAM_DATABASE=proxima_dev
export PROXIMA_DATABASE_URL="postgres://proxima:${PASSWORD}@127.0.0.1:${PORT}/proxima_dev"
cargo test -p proxima-engine --test postgres_integration -- --ignored --nocapture
