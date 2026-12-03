#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TENANTS="$(printenv PROXIMA_LAB_TENANTS 2>/dev/null || true)"; [[ -n "$TENANTS" ]] || TENANTS=50000
CONCURRENCY="$(printenv PROXIMA_LAB_CONCURRENCY 2>/dev/null || true)"; [[ -n "$CONCURRENCY" ]] || CONCURRENCY=25000
ENGINE_PORT="$(printenv PROXIMA_ENGINE_HOST_PORT 2>/dev/null || true)"; [[ -n "$ENGINE_PORT" ]] || ENGINE_PORT=6432
POSTGRES_PORT="$(printenv PROXIMA_POSTGRES_HOST_PORT 2>/dev/null || true)"; [[ -n "$POSTGRES_PORT" ]] || POSTGRES_PORT=15432
PGBOUNCER_PORT="$(printenv PROXIMA_PGBOUNCER_HOST_PORT 2>/dev/null || true)"; [[ -n "$PGBOUNCER_PORT" ]] || PGBOUNCER_PORT=16432
METRICS_PORT="$(printenv PROXIMA_METRICS_HOST_PORT 2>/dev/null || true)"; [[ -n "$METRICS_PORT" ]] || METRICS_PORT=19090
DASHBOARD_PORT="$(printenv PROXIMA_DASHBOARD_HOST_PORT 2>/dev/null || true)"; [[ -n "$DASHBOARD_PORT" ]] || DASHBOARD_PORT=19080
RUN_ID="$(date -u +%Y%m%d%H%M%S)-$RANDOM"
PROJECT="proxima-postgres-profile-$RUN_ID"
OUTPUT_ROOT="$(printenv PROXIMA_LAB_OUTPUT_DIR 2>/dev/null || true)"; [[ -n "$OUTPUT_ROOT" ]] || OUTPUT_ROOT="$ROOT/verification-results"
RUN_DIR="$OUTPUT_ROOT/postgres-profile-$RUN_ID"
TMP_BASE="$(printenv TMPDIR 2>/dev/null || true)"; [[ -n "$TMP_BASE" ]] || TMP_BASE=/tmp
PRIVATE_DIR="$(mktemp -d "$TMP_BASE/proxima-postgres-profile.XXXXXX")"
USERLIST="$PRIVATE_DIR/pgbouncer-userlist.txt"
mkdir -p "$RUN_DIR"; chmod 700 "$RUN_DIR" "$PRIVATE_DIR" 2>/dev/null || true
cleanup() {
  if [[ "${PROXIMA_LAB_KEEP_RESOURCES:-0}" == "1" ]]; then
    echo "PRESERVED: Compose project $PROJECT"
    echo "PRESERVED: private fixture directory $PRIVATE_DIR (contains disposable credentials)"
    echo "Stop and remove only this profile with:"
    echo "  docker compose -p '$PROJECT' -f compose.dev.yaml -f '$PRIVATE_DIR/compose.live.yaml' down -v"
  else
    docker compose -p "$PROJECT" -f compose.dev.yaml -f "$PRIVATE_DIR/compose.live.yaml" down -v >/dev/null 2>&1 || true
    rm -rf "$PRIVATE_DIR"
  fi
}
trap cleanup EXIT INT TERM

[[ "$TENANTS" =~ ^[0-9]+$ ]] && ((TENANTS>=2)) || { echo "PROXIMA_LAB_TENANTS must be at least 2." >&2; exit 2; }
[[ "$CONCURRENCY" =~ ^[0-9]+$ ]] && ((CONCURRENCY>=1 && CONCURRENCY<=50000)) || { echo "PROXIMA_LAB_CONCURRENCY must be 1..50000." >&2; exit 2; }
for port in "$ENGINE_PORT" "$POSTGRES_PORT" "$PGBOUNCER_PORT" "$METRICS_PORT" "$DASHBOARD_PORT"; do
  [[ "$port" =~ ^[0-9]+$ ]] && ((port>=1 && port<=65535)) || { echo "Invalid configured port: $port" >&2; exit 2; }
done
command -v docker >/dev/null && docker compose version >/dev/null
command -v python3 >/dev/null && command -v cargo >/dev/null && command -v curl >/dev/null
docker info >/dev/null 2>&1 || { echo "Docker daemon is unavailable." >&2; exit 2; }
python3 - "$ENGINE_PORT" "$POSTGRES_PORT" "$PGBOUNCER_PORT" "$METRICS_PORT" "$DASHBOARD_PORT" <<'PY'
import socket,sys
ports=[int(value) for value in sys.argv[1:]]
if len(ports) != len(set(ports)):
    print("Configured Engine, PostgreSQL, PgBouncer, metrics and dashboard host ports must be distinct.",file=sys.stderr)
    raise SystemExit(2)
for port in ports:
    s=socket.socket()
    try: s.bind(("127.0.0.1",port))
    except OSError: print("Port already in use: "+str(port),file=sys.stderr); raise SystemExit(1)
    finally: s.close()
PY
if [[ "$(ulimit -n)" =~ ^[0-9]+$ ]] && (( $(ulimit -n) < CONCURRENCY + 128 )); then
 target_limit=$((CONCURRENCY + 128))
 if ! ulimit -n "$target_limit" 2>/dev/null; then
  echo "File descriptor limit $(ulimit -n) is too low for $CONCURRENCY live client sessions." >&2
  echo "Raise the hard limit for your WSL/Linux user, then run: ulimit -n 65536" >&2
  exit 2
 fi
fi
# Use a fresh, run-scoped signing key. Do not read or modify a developer's
# persistent .proxima-dev configuration for a disposable security demonstration.
SIGNING_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export PROXIMA_TENANT_SIGNING_KEY="$SIGNING_KEY"
python3 scripts/generate-live-tenant-fixture.py --tenants "$TENANTS" --run-id "$RUN_ID" --output "$PRIVATE_DIR"
NODE_ID="proxima-live-$RUN_ID"
NODE_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
cat > "$PRIVATE_DIR/compose.live.yaml" <<YAML
services:
  engine:
    environment:
      PROXIMA_NODE_ID: "$NODE_ID"
      PROXIMA_NODE_SIGNING_KEY_HEX: "$NODE_KEY"
YAML
export PROXIMA_ENGINE_HOST_PORT="$ENGINE_PORT" PROXIMA_POSTGRES_HOST_PORT="$POSTGRES_PORT"
export PROXIMA_PGBOUNCER_HOST_PORT="$PGBOUNCER_PORT" PROXIMA_METRICS_HOST_PORT="$METRICS_PORT"
export PROXIMA_DASHBOARD_HOST_PORT="$DASHBOARD_PORT" PROXIMA_PGBOUNCER_CONFIG=pgbouncer.scale.ini
export PROXIMA_PGBOUNCER_USERLIST="$USERLIST"
export PROXIMA_BREAK_GLASS_REPLAY_DIR=/var/lib/proxima/replays
export PROXIMA_BREAK_GLASS_OUTBOX_DIR=/var/lib/proxima/break-glass-outbox
PROXIMA_MAX_CONNECTIONS="$(printenv PROXIMA_LAB_ENGINE_MAX_CONNECTIONS 2>/dev/null || true)"; [[ -n "$PROXIMA_MAX_CONNECTIONS" ]] || PROXIMA_MAX_CONNECTIONS=50000
export PROXIMA_MAX_CONNECTIONS
[[ "$PROXIMA_MAX_CONNECTIONS" =~ ^[0-9]+$ ]] && ((PROXIMA_MAX_CONNECTIONS>=CONCURRENCY)) || { echo "PROXIMA_MAX_CONNECTIONS must be numeric and at least the requested concurrency ($CONCURRENCY)." >&2; exit 2; }
export PROXIMA_LAB_TENANTS="$TENANTS" PROXIMA_LAB_CONCURRENCY="$CONCURRENCY"
export PROXIMA_LAB_RUN_ID="$RUN_ID"
export PROXIMA_LAB_META_FILE="$PRIVATE_DIR/lab-meta.json"
export PROXIMA_LAB_TENANT_FILE="$PRIVATE_DIR/tenants.jsonl"
export PROXIMA_LAB_EVENTS_FILE="$RUN_DIR/events.jsonl" PROXIMA_LAB_METRICS_FILE="$RUN_DIR/metrics.json"

echo "PROXIMA ENGINE — POSTGRESQL LIVE TENANT PROFILE"
echo "Run: $RUN_ID | tenants: $TENANTS | concurrent client sessions: $CONCURRENCY"
echo "Engine: 127.0.0.1:$ENGINE_PORT | PostgreSQL 17 | PgBouncer upstream cap: 64"
echo "Private credentials and generated 50k-user auth file stay outside the repository."
NO_BUILD="$(printenv PROXIMA_LAB_NO_BUILD 2>/dev/null || true)"
if [[ "$NO_BUILD" == 1 ]]; then
 docker compose -p "$PROJECT" -f compose.dev.yaml -f "$PRIVATE_DIR/compose.live.yaml" up -d
else
 docker compose -p "$PROJECT" -f compose.dev.yaml -f "$PRIVATE_DIR/compose.live.yaml" up --build -d
fi
ready=0
for attempt in $(seq 1 90); do
 if curl -fsS "http://127.0.0.1:$METRICS_PORT/healthz" >/dev/null 2>&1; then ready=1; break; fi
 sleep 2
done
if ((ready==0)); then docker compose -p "$PROJECT" -f compose.dev.yaml -f "$PRIVATE_DIR/compose.live.yaml" logs --tail=100 >&2; echo "Engine did not become healthy." >&2; exit 1; fi

echo "Provisioning $TENANTS tenant database roles and protected records..."
docker compose -p "$PROJECT" -f compose.dev.yaml -f "$PRIVATE_DIR/compose.live.yaml" exec -T postgres psql -v ON_ERROR_STOP=1 -U proxima -d appdb < "$PRIVATE_DIR/create-tenant-roles.sql"
docker compose -p "$PROJECT" -f compose.dev.yaml -f "$PRIVATE_DIR/compose.live.yaml" exec -T postgres psql -v ON_ERROR_STOP=1 -U proxima -d appdb <<'SQL'
DROP SCHEMA IF EXISTS proxima_lab CASCADE;
CREATE SCHEMA proxima_lab;
CREATE TABLE proxima_lab.records (id bigint PRIMARY KEY, tenant_id text NOT NULL UNIQUE, secret text NOT NULL);
ALTER TABLE proxima_lab.records ENABLE ROW LEVEL SECURITY;
ALTER TABLE proxima_lab.records FORCE ROW LEVEL SECURITY;
CREATE POLICY proxima_lab_tenant_boundary ON proxima_lab.records
 FOR ALL TO PUBLIC
 USING (tenant_id = substring(current_user FROM 16))
 WITH CHECK (tenant_id = substring(current_user FROM 16));
GRANT USAGE ON SCHEMA proxima_lab TO PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON proxima_lab.records TO PUBLIC;
SQL
docker compose -p "$PROJECT" -f compose.dev.yaml -f "$PRIVATE_DIR/compose.live.yaml" exec -T postgres psql -v ON_ERROR_STOP=1 -U proxima -d appdb \
 -c "INSERT INTO proxima_lab.records (id,tenant_id,secret) SELECT i, 'tenant_' || lpad(i::text,5,'0'), 'secret-tenant_' || lpad(i::text,5,'0') FROM generate_series(1,$TENANTS) AS i;"

python3 scripts/refresh-live-tenant-emergency-tokens.py --meta "$PRIVATE_DIR/lab-meta.json" --run-id "$RUN_ID"

echo "Running real PostgreSQL wire attacks and load through Proxima Engine..."
container_ids="$(docker compose -p "$PROJECT" -f compose.dev.yaml -f "$PRIVATE_DIR/compose.live.yaml" ps -q | tr '\n' ' ')"
printf 'timestamp_utc,container,cpu_percent,memory_usage,network_io,block_io\n' > "$RUN_DIR/resource-samples.csv"
(set -o pipefail; cargo test -p proxima-engine --test postgres_live_tenant_profile -- --ignored --nocapture 2>&1 | tee "$RUN_DIR/live-test.log") &
test_pid=$!
(
  while [[ ! -f "$RUN_DIR/test-finished" ]]; do
    sample_time="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    while IFS= read -r row; do
      printf '%s,%s\n' "$sample_time" "$row" >> "$RUN_DIR/resource-samples.csv"
    done < <(docker stats --no-stream --format '{{.Name}},{{.CPUPerc}},{{.MemUsage}},{{.NetIO}},{{.BlockIO}}' $container_ids 2>/dev/null || true)
    sleep 1
  done
) &
stats_pid=$!
set +e
wait "$test_pid"
test_rc=$?
touch "$RUN_DIR/test-finished"
wait "$stats_pid" || true
set -e
mkdir -p "$RUN_DIR/break-glass-audit"
docker compose -p "$PROJECT" -f compose.dev.yaml -f "$PRIVATE_DIR/compose.live.yaml" cp engine:/var/lib/proxima/break-glass-outbox/. "$RUN_DIR/break-glass-audit/" >/dev/null 2>&1 || true
audit_count="$(grep -lF security.break_glass.used "$RUN_DIR"/break-glass-audit/event-*.json 2>/dev/null | wc -l | tr -d '[:space:]')"
[[ -n "$audit_count" ]] || audit_count=0
echo "$audit_count" > "$RUN_DIR/break-glass-audit-count.txt"
require_audit="$(printenv PROXIMA_LAB_REQUIRE_BREAK_GLASS_AUDIT 2>/dev/null || true)"; [[ -n "$require_audit" ]] || require_audit=1
if [[ "$require_audit" == 1 ]] && ((audit_count<2)); then
 echo "FAIL: expected two durable break-glass audit events (tenant A and tenant B) in Engine outbox." | tee -a "$RUN_DIR/live-test.log"
 test_rc=1
fi
python3 - "$RUN_DIR" "$RUN_ID" "$TENANTS" "$CONCURRENCY" "$ENGINE_PORT" "$audit_count" "$test_rc" <<'PY'
import json,pathlib,sys,datetime
out=pathlib.Path(sys.argv[1])
metrics=json.loads((out/"metrics.json").read_text()) if (out/"metrics.json").exists() else {}
report={"run_id":sys.argv[2],"provider":"PostgreSQL","tenant_population":int(sys.argv[3]),"concurrent_client_session_limit":int(sys.argv[4]),"engine_port":int(sys.argv[5]),"break_glass_audit_events":int(sys.argv[6] or 0),"exit_code":int(sys.argv[7]),"finished_at_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"metrics":metrics}
(out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
lines=["# PostgreSQL Live Tenant Profile","",f"- Run: {report['run_id']}",f"- Tenant identities provisioned: {report['tenant_population']:,}",f"- Maximum concurrent client sessions configured: {report['concurrent_client_session_limit']:,}",f"- Peak concurrent sessions observed: {metrics.get('peak_concurrent_sessions')}",f"- Proxima Engine port: {report['engine_port']}",f"- Durable break-glass audit events observed: {report['break_glass_audit_events']}",f"- Test exit code: {report['exit_code']}","","## Measured scenario latency"]
for name,dist in metrics.get("security_event_distributions",{}).items():
 lines.append(f"- {name}: n={dist.get('samples')} · p50={dist.get('p50_ms')} ms · p95={dist.get('p95_ms')} ms · p99={dist.get('p99_ms')} ms")
lines += ["","## Evidence","- events.jsonl: actual PostgreSQL request events and outcomes.","- metrics.json: per-scenario latency distributions.","- live-test.log: live test output.\n- resource-samples.csv: one-second Docker CPU, memory, network and block-I/O samples.","- break-glass-audit/: copied durable Engine audit event records.\n- break-glass-audit-count.txt: durable Engine outbox event count.","","Tenant identities are provisioned as roles in one PostgreSQL service, not as 50,000 database servers. PgBouncer limits upstream PostgreSQL sessions independently from client concurrency."]
(out/"report.md").write_text("\n".join(lines)+"\n")
PY
echo "Evidence: $RUN_DIR/report.md | events: $RUN_DIR/events.jsonl | metrics: $RUN_DIR/metrics.json"
if ((test_rc!=0)); then echo "PostgreSQL live lab failed; inspect the evidence directory." >&2; exit "$test_rc"; fi
echo "POSTGRESQL LIVE TENANT PROFILE: PASS"
