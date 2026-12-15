#!/usr/bin/env bash
# Unified tenant-security acceptance orchestrator. Use disposable test resources only.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$"
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
OUTPUT_DIR="${PROXIMA_VERIFY_OUTPUT_DIR:-$ROOT/verification-results}"
mkdir -p "$OUTPUT_DIR"; chmod 700 "$OUTPUT_DIR" 2>/dev/null || true
RUN_DIR="$OUTPUT_DIR/tenant-security-$RUN_ID"
mkdir -p "$RUN_DIR"; chmod 700 "$RUN_DIR" 2>/dev/null || true
RESULTS="$RUN_DIR/results.tsv"; : > "$RESULTS"
OWNED_CONTAINERS=()
cleanup_owned(){ for container in "${OWNED_CONTAINERS[@]}"; do docker rm -f "$container" >/dev/null 2>&1 || true; done; }
trap cleanup_owned EXIT
DATABASE=all; NO_BUILD=0; ALLOW_SKIPS=0
usage(){ cat <<'EOF'
Proxima Engine tenant-security acceptance
Usage: bash scripts/verify-tenant-security.sh [--database all|postgres|mysql|mariadb|cockroach|mongodb|redis|sqlserver|sqlite|oracle|dynamodb|cassandra|elasticsearch|opensearch] [--output-dir PATH] [--no-build] [--allow-skips]
Examples:
  bash scripts/verify-tenant-security.sh
  bash scripts/verify-tenant-security.sh --database postgres
  bash scripts/verify-tenant-security.sh --database dynamodb
EOF
}
while (($#)); do
 case "$1" in
  --database) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; DATABASE="$2"; shift 2 ;;
  --output-dir) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; OUTPUT_DIR="$2"; RUN_DIR="$OUTPUT_DIR/tenant-security-$RUN_ID"; mkdir -p "$RUN_DIR"; chmod 700 "$RUN_DIR" 2>/dev/null || true; RESULTS="$RUN_DIR/results.tsv"; : > "$RESULTS"; shift 2 ;;
  --no-build) NO_BUILD=1; shift ;;
  --allow-skips) ALLOW_SKIPS=1; shift ;;
  --help|-h) usage; exit 0 ;;
  *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
 esac
done
ALL=(postgres mysql mariadb cockroach mongodb redis sqlserver sqlite oracle dynamodb cassandra elasticsearch opensearch)
if [[ "$DATABASE" == all ]]; then SELECTED=("${ALL[@]}"); else SELECTED=("$DATABASE"); fi
for db in "${SELECTED[@]}"; do
 case " ${ALL[*]} " in *" $db "*) ;; *) echo "Unsupported database: $db" >&2; usage >&2; exit 2 ;; esac
done
selected(){ [[ "$DATABASE" == all || "$DATABASE" == "$1" ]]; }
has(){ command -v "$1" >/dev/null 2>&1; }
record(){ printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$RESULTS"; }
skip(){ record "$1" SKIP "$2" "$3"; printf 'SKIP  %-18s %s\n' "$1" "$2"; }
need(){ local label="$1"; shift; local missing=(); for x in "$@"; do has "$x" || missing+=("$x"); done; if (("${#missing[@]}")); then printf "Missing prerequisites for %s: %s\\n" "$label" "${missing[*]}" >&2; return 1; fi; return 0; }
docker_ready(){ has docker && docker info >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; }
port_free(){ python3 - "$1" <<'PY'
import socket,sys
s=socket.socket()
try: s.bind(("127.0.0.1",int(sys.argv[1])))
except OSError: raise SystemExit(1)
finally: s.close()
PY
}
port_check(){ local label="$1"; shift; local busy=(); for p in "$@"; do port_free "$p" || busy+=("$p"); done; if (("${#busy[@]}")); then skip "$label" "Host port(s) already in use: ${busy[*]}" "Stop only the conflicting disposable test service or run another provider."; return 1; fi; }
run_case(){
 local name="$1" summary="$2"; shift 2; local log="$RUN_DIR/$name.log" started rc
 started="$(date +%s)"; printf 'RUN   %-18s %s\n' "$name" "$summary"
 set +e
 "$@" 2>&1 | tee "$log"
 local pipeline_status=( "${PIPESTATUS[@]}" )
 rc="${pipeline_status[0]}"
 set -e
 local elapsed=$(( $(date +%s)-started ))
 if ((rc==0)); then record "$name" PASS "$elapsed" "$log"; printf 'PASS  %-18s %ss\n' "$name" "$elapsed"
 else record "$name" FAIL "$elapsed" "$log"; printf 'FAIL  %-18s exit=%s; log=%s\n' "$name" "$rc" "$log"; tail -n 30 "$log" >&2 || true; fi
}
build_engine_binaries(){ cargo build --workspace --bins && cargo build --workspace --bins --release; }
echo "Proxima Engine tenant-security acceptance | $RUN_ID | selection=$DATABASE"
echo "Reports and private suite logs: $RUN_DIR"
echo "This local command does not trigger GitHub Actions."
if ((NO_BUILD==0)); then
 if need engine_build cargo; then run_case engine_build "Build debug and release workspace binaries" build_engine_binaries; else skip engine_build "Cargo is not installed." "Install the stable Rust toolchain and Cargo."; fi
fi
if need formal_model cargo; then
 run_case formal_model "Bounded tenant identity, binding revocation and provider-mismatch invariants across all twelve database families" bash scripts/verify-formal-isolation-model.sh
else
 skip formal_model "Cargo is not installed." "Install stable Rust and Cargo."
fi
if need universal_policy cargo; then
 run_case universal_policy "Fail-closed universal policy compilation across twelve database provider profiles" cargo test -p proxima-engine universal_policy::tests -- --nocapture
 run_case isolation_assurance "Deterministic evidence scoring; critical skips/failures block release" cargo test -p proxima-engine isolation_assurance::tests -- --nocapture
 run_case threat_detection "Rule-based cross-tenant, revoked credential and identity anomaly escalation" cargo test -p proxima-engine threat_detection::tests -- --nocapture
 run_case workload_identity "Signed workload binding registry, exact OIDC claims, JWKS verification and token stripping" cargo test -p proxima-engine workload_identity::tests -- --nocapture
 run_case workload_identity_session "PostgreSQL startup token extraction, duplicate rejection and tenant-bound workload identity" cargo test -p proxima-engine session::tests -- --nocapture
 run_case aws_sts_identity "AWS STS assumed-role ARN normalization and exact IAM principal binding" cargo test -p proxima-engine workload_identity_arn_tests -- --nocapture
else
 skip universal_policy "Cargo is not installed." "Install stable Rust and Cargo."
 skip isolation_assurance "Cargo is not installed." "Install stable Rust and Cargo."
 skip threat_detection "Cargo is not installed." "Install stable Rust and Cargo."
 skip workload_identity "Cargo is not installed." "Install stable Rust and Cargo."
 skip workload_identity_session "Cargo is not installed." "Install stable Rust and Cargo."
 skip aws_sts_identity "Cargo is not installed." "Install stable Rust and Cargo."
fi
if need chaos_manifest python3; then
 run_case chaos_manifest "Run deterministic tenant isolation fault scenarios against the reference model" python3 scripts/run-isolation-chaos.py
else
 skip chaos_manifest "Python 3 is not installed." "Install Python 3."
fi

if need attestation cargo; then
 run_case attestation_v2 "Ed25519 v2 attestation generation, legacy HMAC v1 verification and tamper detection" cargo test -p proxima-engine attestation::tests -- --nocapture
 run_case attestation_identity "Ed25519 key persistence, signature verification and node-bound registration proof" cargo test -p proxima-engine attestation_identity::tests -- --nocapture
else
 skip attestation_v2 "Cargo is not installed." "Install stable Rust and Cargo."
 skip attestation_identity "Cargo is not installed." "Install stable Rust and Cargo."
fi

if need break_glass cargo; then
 echo
 echo "========== BREAK-GLASS TOKEN CONTROLS =========="
 echo "The Rust test harness will print each named scenario and its individual result."
 run_case break_glass_tokens "Signed tenant context, tamper rejection, expiry, emergency tenant binding, lifetime limit and replay rejection" cargo test -p proxima-engine tenant::tests -- --nocapture
 echo
 echo "========== BREAK-GLASS AUDIT OUTBOX =========="
 run_case break_glass_audit "Emergency-access audit event persistence and acknowledgement" cargo test -p proxima-engine break_glass::tests -- --nocapture
else
 skip break_glass_tokens "Cargo is not installed." "Install stable Rust and Cargo."
 skip break_glass_audit "Cargo is not installed." "Install stable Rust and Cargo."
fi

if selected postgres; then
 if docker_ready && need postgres curl python3 cargo; then
  if port_check postgres "${PROXIMA_ENGINE_HOST_PORT:-6432}" "${PROXIMA_DASHBOARD_HOST_PORT:-9080}" "${PROXIMA_METRICS_HOST_PORT:-9090}" "${PROXIMA_POSTGRES_HOST_PORT:-15432}" "${PROXIMA_PGBOUNCER_HOST_PORT:-16432}"; then run_case postgres "Disposable PostgreSQL/PgBouncer A/B isolation, cross-tenant write and invalid-token tests" bash scripts/test-pgbouncer-pooling.sh; fi
 else skip postgres "Docker Compose v2, curl, Python 3 and Cargo are required." "Install Docker Desktop/Engine and Compose v2."; fi
fi
run_mysql_provider_fixture(){
 local provider="$1" container port root_password ready=0
 MYSQL_ROOT_PASSWORD="${MYSQL_ROOT_PASSWORD:-proxima-mysql-ci}"
 MARIADB_ROOT_PASSWORD="${MARIADB_ROOT_PASSWORD:-proxima-mariadb-ci}"
 export MYSQL_ROOT_PASSWORD MARIADB_ROOT_PASSWORD
 if [[ "$provider" == mysql ]]; then
  container="proxima-verify-mysql-$RUN_ID"; port=3306; root_password="$MYSQL_ROOT_PASSWORD"
  docker run -d --name "$container" -p 127.0.0.1:3306:3306 -e MYSQL_ROOT_PASSWORD="$MYSQL_ROOT_PASSWORD" mysql:8.0 >/dev/null || return 1
 else
  container="proxima-verify-mariadb-$RUN_ID"; port=3308; root_password="$MARIADB_ROOT_PASSWORD"
  docker run -d --name "$container" -p 127.0.0.1:3308:3306 -e MARIADB_ROOT_PASSWORD="$MARIADB_ROOT_PASSWORD" mariadb:11.4 >/dev/null || return 1
 fi
 OWNED_CONTAINERS+=("$container")
 for attempt in $(seq 1 90); do
  if mysqladmin --protocol=TCP -h 127.0.0.1 -P "$port" -uroot -p"$root_password" ping --silent >/dev/null 2>&1; then ready=1; break; fi
  sleep 2
 done
 if ((ready==0)); then docker logs "$container" >&2 || true; return 1; fi
 if [[ "$provider" == mysql ]]; then PROXIMA_MYSQL_GATEWAY_SELECTION=mysql bash scripts/test-mysql-gateways-ci.sh
 else PROXIMA_MYSQL_GATEWAY_SELECTION=mariadb bash scripts/test-mysql-gateways-ci.sh
 fi
}
if selected mysql || selected mariadb; then
 if docker_ready && need mysql_mariadb_fixtures mysql mysqladmin openssl cargo python3; then
  if selected mysql; then
   if port_free 3306 && port_free 3307; then run_case mysql "Disposable MySQL 8 gateway tenant isolation" run_mysql_provider_fixture mysql
   else skip mysql "Host port 3306 or 3307 is already in use." "Stop only the conflicting disposable test service."; fi
  fi
  if selected mariadb; then
   if port_free 3308 && port_free 3307; then run_case mariadb "Disposable MariaDB 11.4 gateway tenant isolation" run_mysql_provider_fixture mariadb
   else skip mariadb "Host port 3307 or 3308 is already in use." "Stop only the conflicting disposable test service."; fi
  fi
 else
  if selected mysql; then skip mysql "Docker, mysql, mysqladmin, OpenSSL, Cargo and Python 3 are required." "Install the local provider tools."; fi
  if selected mariadb; then skip mariadb "Docker, mysql, mysqladmin, OpenSSL, Cargo and Python 3 are required." "Install the local provider tools."; fi
 fi
fi
if selected cockroach; then
 if docker_ready && need cockroach psql timeout openssl python3 cargo; then
  if port_check cockroach 26257 16433 19091; then run_case cockroach "Disposable CockroachDB 25.2 tenant isolation" bash scripts/test-cockroachdb-tenant-isolation-ci.sh; fi
 else skip cockroach "Docker Compose, psql, timeout, OpenSSL, Python 3 and Cargo are required." "Install the local prerequisites."; fi
fi
run_mongodb_fixture(){
 local mongo_id="proxima-verify-mongodb-$RUN_ID" ready=0
 docker run -d --name "$mongo_id" -p 127.0.0.1:27017:27017 -e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD=proxima-mongo-ci mongo:8 --bind_ip_all >/dev/null || return 1
 OWNED_CONTAINERS+=("$mongo_id")
 for attempt in $(seq 1 90); do
  if docker exec "$mongo_id" mongosh --quiet -u root -p proxima-mongo-ci --authenticationDatabase admin --eval 'db.adminCommand({ping:1})' >/dev/null 2>&1; then ready=1; break; fi
  sleep 2
 done
 if ((ready==0)); then docker logs "$mongo_id" >&2 || true; return 1; fi
 export PROXIMA_MONGODB_TEST_URI="mongodb://root:proxima-mongo-ci@127.0.0.1:27017/admin?authSource=admin&directConnection=true"
 bash scripts/test-mongodb-tenant-isolation-ci.sh
}
if selected mongodb; then
 if docker_ready && need mongodb openssl nc cargo python3; then
  if port_check mongodb 27017 27018; then run_case mongodb "Disposable MongoDB 8 gateway tenant isolation" run_mongodb_fixture; fi
 else skip mongodb "Docker Compose, OpenSSL, nc and Cargo are required." "Install Docker and the local provider tools."; fi
fi
if selected redis; then
 if docker_ready && need redis openssl redis-cli cargo python3; then
  if port_check redis 6380 6389; then run_case redis "Disposable Redis TLS/ACL gateway tenant isolation" bash scripts/test-redis-tenant-gateway-ci.sh; fi
 else skip redis "Docker Compose, OpenSSL, redis-cli and Cargo are required." "Install the local prerequisites."; fi
fi
if selected sqlserver; then
 if docker_ready && need sqlserver openssl python3; then
  if [[ -n "${MSSQL_SA_PASSWORD:-}" ]] && { has sqlcmd || [[ -x /opt/mssql-tools18/bin/sqlcmd ]]; }; then
   if port_check sqlserver 1433; then run_case sqlserver "Disposable SQL Server 2022 tenant database/login isolation" bash scripts/test-sqlserver-tenant-isolation-ci.sh; fi
  else skip sqlserver "Set MSSQL_SA_PASSWORD and install sqlcmd 18." "Use a disposable local SQL Server test."; fi
 else skip sqlserver "Docker Compose and OpenSSL are required." "Install Docker Desktop/Engine and OpenSSL."; fi
fi
if selected sqlite; then if need sqlite cargo; then run_case sqlite "SQLite tenant file/path/symlink boundary tests" cargo test -p proxima-engine sqlite_tenant; else skip sqlite "Cargo is not installed." "Install stable Rust and Cargo."; fi; fi
if selected oracle; then
 if docker_ready && need oracle openssl python3; then
  if [[ -n "${ORACLE_PASSWORD:-}" ]]; then if port_check oracle 1521; then run_case oracle "Disposable Oracle Free 23 schema-per-tenant isolation" bash scripts/test-oracle-tenant-isolation-ci.sh; fi
  else skip oracle "ORACLE_PASSWORD is not set." "Set a strong disposable test password."; fi
 else skip oracle "Docker Compose and OpenSSL are required." "Install Docker Desktop/Engine and OpenSSL."; fi
fi
if selected dynamodb; then
 if [[ -n "${AWS_REGION:-}" && -n "${AWS_PROFILE_TENANT_A:-}" && -n "${AWS_PROFILE_TENANT_B:-}" && -n "${DYNAMODB_TEST_TABLE:-}" && -n "${DYNAMODB_SORT_KEY:-}" ]] && need dynamodb aws jq; then
  run_case dynamodb "Real AWS IAM LeadingKeys tenant-partition denial tests" bash scripts/test-dynamodb-leading-keys-aws.sh
 else skip dynamodb "Requires AWS CLI v2, jq, AWS_REGION, two tenant profiles, DYNAMODB_TEST_TABLE and DYNAMODB_SORT_KEY." "DynamoDB Local cannot validate IAM LeadingKeys."; fi
fi
if selected cassandra; then
 if docker_ready && need cassandra openssl python3; then if port_check cassandra 19042; then run_case cassandra "Disposable Cassandra 5 keyspace/role isolation" bash scripts/test-cassandra-tenant-isolation-ci.sh; fi
 else skip cassandra "Docker Compose and OpenSSL are required." "Install Docker Desktop/Engine and OpenSSL."; fi
fi
if selected elasticsearch; then
 if [[ -n "${ELASTICSEARCH_URL:-}" && -n "${ELASTICSEARCH_ADMIN_USER:-}" && -n "${ELASTICSEARCH_ADMIN_PASSWORD:-}" ]] && need elasticsearch curl jq; then run_case elasticsearch "Elasticsearch native roles, DLS/FLS and tenant denial" bash scripts/test-elasticsearch-tenant-isolation.sh
 else skip elasticsearch "Requires disposable HTTPS cluster and ELASTICSEARCH_URL, ELASTICSEARCH_ADMIN_USER, ELASTICSEARCH_ADMIN_PASSWORD, curl and jq." "Use the required security feature entitlement."; fi
fi
if selected opensearch; then
 if [[ -n "${OPENSEARCH_URL:-}" && -n "${OPENSEARCH_ADMIN_USER:-}" && -n "${OPENSEARCH_ADMIN_PASSWORD:-}" ]] && need opensearch curl jq openssl; then run_case opensearch "OpenSearch Security roles, DLS/FLS and tenant denial" bash scripts/test-opensearch-tenant-isolation.sh
 else skip opensearch "Requires disposable HTTPS cluster and OPENSEARCH_URL, OPENSEARCH_ADMIN_USER, OPENSEARCH_ADMIN_PASSWORD, curl, jq and OpenSSL." "Use a cluster with the Security plugin enabled."; fi
fi

FINISHED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
export RESULTS RUN_DIR RUN_ID DATABASE STARTED_AT FINISHED_AT ALLOW_SKIPS
python3 <<'PY'
import csv,json,os,pathlib,platform,subprocess
rows=[]
with open(os.environ["RESULTS"],newline="") as f:
 for r in csv.reader(f,delimiter="\t"):
  if r: rows.append({"suite":r[0],"status":r[1],"duration_seconds":int(r[2]) if r[2].isdigit() else None,"detail":r[3]})
try: commit=subprocess.check_output(["git","rev-parse","HEAD"],text=True,stderr=subprocess.DEVNULL).strip()
except Exception: commit=None
def ver(args):
 try:return subprocess.check_output(args,text=True,stderr=subprocess.STDOUT,timeout=5).strip().splitlines()[0]
 except Exception:return None
summary={s:sum(x["status"]==s for x in rows) for s in ("PASS","FAIL","SKIP")}
gate=("FAILED" if summary["FAIL"] else ("BLOCKED_BY_SKIPS" if summary["SKIP"] and os.environ.get("ALLOW_SKIPS") != "1" else ("EXPLORATORY_WITH_SKIPS" if summary["SKIP"] else ("PASS" if os.environ["DATABASE"] == "all" else "PASS_SELECTED_SCOPE"))))
report={"schema_version":1,"run_id":os.environ["RUN_ID"],"database_selection":os.environ["DATABASE"],"started_at_utc":os.environ["STARTED_AT"],"finished_at_utc":os.environ["FINISHED_AT"],"repository_commit":commit,"platform":platform.platform(),"docker":ver(["docker","--version"]),"cargo":ver(["cargo","--version"]),"results":rows,"summary":summary,"acceptance_gate":gate}
out=pathlib.Path(os.environ["RUN_DIR"])
(out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
lines=["# Proxima Engine tenant-security acceptance report","",f"- Run: {report['run_id']}",f"- Selection: {report['database_selection']}",f"- Commit: {commit or 'unavailable'}",f"- Platform: {report['platform']}",f"- Docker: {report['docker'] or 'unavailable'}",f"- Cargo: {report['cargo'] or 'unavailable'}","",f"**Summary:** {summary['PASS']} PASS · {summary['FAIL']} FAIL · {summary['SKIP']} SKIP","","| Suite | Status | Duration | Detail |","|---|---|---:|---|"]
for x in rows:
 d=x["detail"].replace("|","\\|")
 if d.endswith(".log"): d=pathlib.Path(d).name
 lines.append(f"| {x['suite']} | **{x['status']}** | {x['duration_seconds'] if x['duration_seconds'] is not None else '—'} | {d} |")
lines += ["","**Acceptance gate:** " + report["acceptance_gate"],"","Provider rows retain their emitted status and log reference. Review the provider log and run manifest before publishing evidence; redact secrets and customer data.",""]
(out/"report.md").write_text("\n".join(lines))
print(f"Reports: {out/'report.md'} and {out/'report.json'}")
PY
FAILS="$(awk -F '\t' '$2=="FAIL"{n++} END{print n+0}' "$RESULTS")"
PASSES="$(awk -F '\t' '$2=="PASS"{n++} END{print n+0}' "$RESULTS")"
SKIPS="$(awk -F '\t' '$2=="SKIP"{n++} END{print n+0}' "$RESULTS")"
echo "Completed: $PASSES PASS, $FAILS FAIL, $SKIPS SKIP."
if (( FAILS > 0 )); then exit 1; fi
if (( SKIPS > 0 && ALLOW_SKIPS == 0 )); then
  echo "BLOCKED: required provider suites were skipped. Re-run with prerequisites installed; --allow-skips is for exploratory diagnostics only." >&2
  exit 2
fi
exit 0
