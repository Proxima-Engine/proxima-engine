#!/usr/bin/env bash
# Disposable local Compose test for tenant role separation through PgBouncer.
# Use synthetic data only. The test uses an isolated Compose project and volume.
set -euo pipefail

# The CI job already runs a PostgreSQL service on host port 5432.
# Keep this disposable Compose database on a separate host port.
export PROXIMA_POSTGRES_HOST_PORT="${PROXIMA_POSTGRES_HOST_PORT:-15432}"
export PROXIMA_ENGINE_HOST_PORT="${PROXIMA_ENGINE_HOST_PORT:-6432}"
export PROXIMA_METRICS_HOST_PORT="${PROXIMA_METRICS_HOST_PORT:-9090}"
export PROXIMA_PGBOUNCER_HOST_PORT="${PROXIMA_PGBOUNCER_HOST_PORT:-16432}"
RUN_ID="${PROXIMA_PGBOUNCER_RUN_ID:-$(date -u +%Y%m%d%H%M%S)-$RANDOM}"
COMPOSE_PROJECT="${PROXIMA_PGBOUNCER_PROJECT:-proxima-pgbouncer-$RUN_ID}"
if [[ ! "$COMPOSE_PROJECT" =~ ^[a-zA-Z0-9_-]+$ ]]; then
  echo "Invalid PROXIMA_PGBOUNCER_PROJECT name" >&2
  exit 2
fi
if docker ps -aq --filter "label=com.docker.compose.project=$COMPOSE_PROJECT" | grep -q . || docker volume ls -q --filter "label=com.docker.compose.project=$COMPOSE_PROJECT" | grep -q .; then
  echo "Compose project already has resources; choose a fresh PROXIMA_PGBOUNCER_PROJECT." >&2
  exit 2
fi

COMPOSE=(docker compose -p "$COMPOSE_PROJECT" -f compose.dev.yaml)
section() { printf '\n\033[1;36m========== %s ==========\033[0m\n' "$1"; }
pass() { printf '\033[1;32mPASS\033[0m  %s\n' "$1"; }
blocked() { printf '\033[1;33mBLOCKED AS EXPECTED\033[0m  %s\n' "$1"; }

cleanup() {
  "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Start from an isolated disposable database and generate a local signing key.
if [[ ! -f .proxima-dev/dev-config.json ]]; then
  python3 scripts/agata.py init
fi
export PROXIMA_TENANT_SIGNING_KEY
PROXIMA_TENANT_SIGNING_KEY="$(python3 -c 'import json; print(json.load(open(".proxima-dev/dev-config.json"))["tenant_signing_key"])')"

"${COMPOSE[@]}" up --build -d

for attempt in $(seq 1 40); do
  if curl -fsS http://127.0.0.1:$PROXIMA_METRICS_HOST_PORT/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
curl -fsS http://127.0.0.1:$PROXIMA_METRICS_HOST_PORT/healthz >/dev/null

# Create two least-privilege roles and a table with tenant-specific RLS policies.
"${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U proxima -d appdb <<'SQL'
DROP SCHEMA IF EXISTS pgbouncer_tenant_test CASCADE;
DROP ROLE IF EXISTS proxima_tenant_tenant_a;
DROP ROLE IF EXISTS proxima_tenant_tenant_b;

CREATE ROLE proxima_tenant_tenant_a LOGIN PASSWORD 'tenant-a-password' NOSUPERUSER NOBYPASSRLS;
CREATE ROLE proxima_tenant_tenant_b LOGIN PASSWORD 'tenant-b-password' NOSUPERUSER NOBYPASSRLS;

CREATE SCHEMA pgbouncer_tenant_test;
CREATE TABLE pgbouncer_tenant_test.records (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id text NOT NULL,
  secret text NOT NULL
);

INSERT INTO pgbouncer_tenant_test.records (tenant_id, secret)
VALUES ('tenant_a', 'A-secret'), ('tenant_b', 'B-secret');

ALTER TABLE pgbouncer_tenant_test.records ENABLE ROW LEVEL SECURITY;
ALTER TABLE pgbouncer_tenant_test.records FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_a_policy ON pgbouncer_tenant_test.records
  FOR ALL TO proxima_tenant_tenant_a
  USING (tenant_id = 'tenant_a')
  WITH CHECK (tenant_id = 'tenant_a');
CREATE POLICY tenant_b_policy ON pgbouncer_tenant_test.records
  FOR ALL TO proxima_tenant_tenant_b
  USING (tenant_id = 'tenant_b')
  WITH CHECK (tenant_id = 'tenant_b');

GRANT USAGE ON SCHEMA pgbouncer_tenant_test TO proxima_tenant_tenant_a, proxima_tenant_tenant_b;
GRANT SELECT, INSERT, UPDATE, DELETE ON pgbouncer_tenant_test.records TO proxima_tenant_tenant_a, proxima_tenant_tenant_b;
GRANT USAGE, SELECT ON SEQUENCE pgbouncer_tenant_test.records_id_seq TO proxima_tenant_tenant_a, proxima_tenant_tenant_b;
SQL

# Mint fresh tokens after the Engine build and database setup.
token_a="$(python3 scripts/agata.py token --tenant tenant_a --ttl 600)"
token_b="$(python3 scripts/agata.py token --tenant tenant_b --ttl 600)"

run_tenant() {
  local token="$1"
  local password="$2"
  local sql="$3"
  PGPASSWORD="$password" PGOPTIONS="-c proxima_tenant_token=$token" \
    psql -X -A -t -v ON_ERROR_STOP=1 \
      "host=127.0.0.1 port=$PROXIMA_ENGINE_HOST_PORT dbname=appdb user=proxima sslmode=disable" \
      -c "$sql"
}

section "1. TENANT A — AUTHENTICATED OWN-DATA ACCESS"
tenant_a_rows="$(run_tenant "$token_a" tenant-a-password \
  "SELECT string_agg(secret, ',' ORDER BY secret) FROM pgbouncer_tenant_test.records")"
printf 'Identity: tenant_a\\nOperation: read tenant-owned records\\nObserved records: %s\\n' "$tenant_a_rows"
test "$tenant_a_rows" = "A-secret"
pass "Tenant A can read its own record and does not receive Tenant B's record."

section "2. TENANT B — AUTHENTICATED OWN-DATA ACCESS"
tenant_b_rows="$(run_tenant "$token_b" tenant-b-password \
  "SELECT string_agg(secret, ',' ORDER BY secret) FROM pgbouncer_tenant_test.records")"
printf 'Identity: tenant_b\\nOperation: read tenant-owned records\\nObserved records: %s\\n' "$tenant_b_rows"
test "$tenant_b_rows" = "B-secret"
pass "Tenant B can read its own record and does not receive Tenant A's record."

# Record backend PID reuse over five sequential connections for each tenant role.
tenant_a_pid=""
for attempt in $(seq 1 5); do
  result="$(run_tenant "$token_a" tenant-a-password \
    "SELECT current_user || '|' || pg_backend_pid()")"
  role="${result%%|*}"
  pid="${result##*|}"
  test "$role" = "proxima_tenant_tenant_a"
  if [[ -z "$tenant_a_pid" ]]; then tenant_a_pid="$pid"; else test "$pid" = "$tenant_a_pid"; fi
done

tenant_b_pid=""
for attempt in $(seq 1 5); do
  result="$(run_tenant "$token_b" tenant-b-password \
    "SELECT current_user || '|' || pg_backend_pid()")"
  role="${result%%|*}"
  pid="${result##*|}"
  test "$role" = "proxima_tenant_tenant_b"
  if [[ -z "$tenant_b_pid" ]]; then tenant_b_pid="$pid"; else test "$pid" = "$tenant_b_pid"; fi
done

# Different tenant roles must occupy different PgBouncer backend pools.
test "$tenant_a_pid" != "$tenant_b_pid"

section "3. CROSS-TENANT READ ATTACK — TENANT A TARGETS TENANT B"
printf 'Attacker identity: tenant_a\\nTarget identity: tenant_b\\nOperation: SELECT Tenant B records\\n'
tenant_a_cross_read="$(run_tenant "$token_a" tenant-a-password \
  "SELECT count(*) FROM pgbouncer_tenant_test.records WHERE tenant_id='tenant_b'")"
printf 'Engine/database response: %s unauthorized rows returned\\n' "$tenant_a_cross_read"
test "$tenant_a_cross_read" = "0"
pass "Cross-tenant read blocked by row-level security."

section "4. CROSS-TENANT READ ATTACK — TENANT B TARGETS TENANT A"
printf 'Attacker identity: tenant_b\\nTarget identity: tenant_a\\nOperation: SELECT Tenant A records\\n'
tenant_b_cross_read="$(run_tenant "$token_b" tenant-b-password \
  "SELECT count(*) FROM pgbouncer_tenant_test.records WHERE tenant_id='tenant_a'")"
printf 'Engine/database response: %s unauthorized rows returned\\n' "$tenant_b_cross_read"
test "$tenant_b_cross_read" = "0"
pass "Cross-tenant read blocked by row-level security."

section "5. CROSS-TENANT WRITE ATTACK — TENANT A TARGETS TENANT B"
printf 'Attacker identity: tenant_a\\nTarget identity: tenant_b\\nOperation: INSERT a record owned by Tenant B\\n'
if write_output="$(run_tenant "$token_a" tenant-a-password \
  "INSERT INTO pgbouncer_tenant_test.records (tenant_id, secret) VALUES ('tenant_b', 'forbidden')" 2>&1)"; then
  printf '%s\\n' "$write_output"
  echo "FAIL: Tenant A cross-tenant insert unexpectedly succeeded" >&2
  exit 1
else
  printf 'Database rejection: %s\\n' "$write_output"
  blocked "Tenant A's cross-tenant write was rejected."
  pass "Unauthorized Tenant B record was not inserted."
fi

section "6. INVALID TENANT TOKEN"
printf 'Identity: tenant_a\\nCredential: deliberately invalid token\\nOperation: SELECT 1\\n'
if invalid_output="$(run_tenant "invalid-token" tenant-a-password "SELECT 1" 2>&1)"; then
  printf '%s\\n' "$invalid_output"
  echo "FAIL: invalid tenant token was accepted" >&2
  exit 1
else
  printf 'Engine rejection: %s\\n' "$invalid_output"
  pass "Invalid tenant token rejected."
fi

section "7. MISSING TENANT CONTEXT"
printf 'Identity: tenant_a\\nCredential: no tenant token supplied\\nOperation: SELECT 1\\n'
if missing_output="$(PGPASSWORD=tenant-a-password PGOPTIONS='' \
  psql -X -A -t -v ON_ERROR_STOP=1 \
    "host=127.0.0.1 port=$PROXIMA_ENGINE_HOST_PORT dbname=appdb user=proxima sslmode=disable" \
    -c "SELECT 1" 2>&1)"; then
  printf '%s\\n' "$missing_output"
  echo "FAIL: missing tenant token was accepted" >&2
  exit 1
else
  printf 'Engine rejection: %s\\n' "$missing_output"
  pass "Request without tenant context rejected."
fi

section "8. PGBOUNCER TENANT-ROLE POOL ISOLATION"
printf 'Tenant A role: proxima_tenant_tenant_a\\nTenant A backend PID: %s\\n' "$tenant_a_pid"
printf 'Tenant B role: proxima_tenant_tenant_b\\nTenant B backend PID: %s\\n' "$tenant_b_pid"
test "$tenant_a_pid" != "$tenant_b_pid"
pass "Each tenant reuses its own backend; tenant roles use separate backend pools."

echo
echo "POSTGRESQL TENANT SECURITY ACCEPTANCE: PASS"
