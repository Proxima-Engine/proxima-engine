# Multi-Database Tenant Security Lab

This guide describes exactly what the local lab starts, which checks it runs, which ports it uses, what each provider needs, and where its evidence is saved.

The lab is intended for a developer's disposable local/test resources. Do not point it at production databases, production AWS accounts, or customer data.

## 1. What the lab runs

The entry point is `scripts/verify-tenant-security.sh`. With `--lab`, it starts the Python evidence wrapper in `scripts/proxima-security-lab.py`. The wrapper runs these stages:

1. **Build:** unless `--no-build` is supplied, Cargo builds all workspace binaries in debug and release mode.
2. **Shared Engine security tests:** signed emergency-token tenant binding, expiry, assignment and replay-rejection tests, followed by durable break-glass audit persistence and acknowledgement tests.
3. **Selected provider acceptance suites:** starts disposable local database containers where the suite supports them, provisions two test tenants, exercises that provider's isolation controls, and records each suite's PASS, FAIL or SKIP result.
4. **PostgreSQL live workload:** when the selection is `all` or `postgres`, starts a separate disposable PostgreSQL 17 + PgBouncer + Proxima Engine stack, provisions the configured tenant population, and runs the ignored Rust live-tenant integration test through the Engine wire-protocol listener.
5. **Evidence generation:** writes Markdown, HTML and JSON reports plus timestamped process output.

**Important execution detail:** `--database all` runs all 13 provider acceptance selections, then the PostgreSQL high-scale live workload. The 50,000-tenant / 25,000-client-session settings currently apply to that PostgreSQL workload only. Other providers run their provider-specific acceptance checks described below; they do not receive that same high-scale workload.

The runner is local. It does not invoke GitHub Actions.

## 2. Host prerequisites

Recommended environment:

- Windows 11 with WSL 2 + Ubuntu, or native Linux/Ubuntu.
- Docker Desktop with WSL integration enabled, or Docker Engine.
- Docker Compose v2 (`docker compose`, not the legacy `docker-compose` command).
- Rust stable toolchain and Cargo.
- Python 3.
- Bash.
- OpenSSL, curl, jq and the provider client utilities listed in the provider table.
- Internet access for pulling the disposable container images and Rust dependencies on the first run.

Start Docker before running the lab. Check the core tools:

```bash
docker --version
docker compose version
docker info
rustc --version
cargo --version
python3 --version
openssl version
curl --version
jq --version
```

Install the Rust toolchain with rustup if Cargo is missing. Install missing provider clients using your Linux distribution's package manager. For SQL Server, install Microsoft `sqlcmd` 18. For AWS tests, install AWS CLI v2.

## 3. Clone and start

Run these commands inside Ubuntu/WSL or Linux:

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine

# Run every provider acceptance suite and the PostgreSQL live workload.
bash scripts/verify-tenant-security.sh --lab --database all
```

The first run can take longer because Cargo compiles the workspace and Docker downloads database images. The runner prints each suite as RUN, PASS, FAIL or SKIP and prints the evidence directory at the end.

To see supported arguments without starting tests:

```bash
python3 scripts/proxima-security-lab.py --help
bash scripts/verify-tenant-security.sh --help
```

## 4. What each database test does

| Selection | What is started / contacted | Tenant-security checks |
|---|---|---|
| `postgres` | Disposable PostgreSQL and PgBouncer containers; Engine listener | Tenant A/B routing, own-tenant access, cross-tenant read/write denial and invalid-token behavior. In lab mode, also runs the separate PostgreSQL live workload. |
| `mysql` | MySQL 8.0 container | TLS MySQL gateway identity mapping to tenant databases; tenant A/B access boundaries. |
| `mariadb` | MariaDB 11.4 container | Same gateway acceptance script against MariaDB. The MySQL and MariaDB fixtures are provisioned together by the current runner. |
| `cockroach` | Secure single-node CockroachDB 25.2 container | Tenant roles, row-level security and Engine traffic / isolation checks. |
| `mongodb` | MongoDB 8 container | Gateway tenant identity and database isolation integration tests. |
| `redis` | Disposable Redis TLS/ACL fixture | TLS gateway, tenant key separation and command restrictions. |
| `sqlserver` | SQL Server 2022 fixture | Separate tenant databases/logins, cross-database access and impersonation boundaries. |
| `sqlite` | No database container | Local SQLite tenant file, path and symlink boundary tests through Cargo. |
| `oracle` | Oracle Database Free 23 container | Schema-per-tenant isolation checks. |
| `dynamodb` | Real AWS DynamoDB table and two distinct IAM tenant principals | IAM `dynamodb:LeadingKeys` enforcement for own-partition access and cross-tenant GetItem/Query/Scan denial. DynamoDB Local is not used because it cannot verify IAM LeadingKeys. |
| `cassandra` | Cassandra 5 container | Keyspace-per-tenant roles, own-keyspace access and cross-keyspace / unauthorized DDL denial. |
| `elasticsearch` | Configured external HTTPS Elasticsearch cluster | Tenant API-key roles, document-level security (DLS), field-level security (FLS), index boundaries and cluster privilege denial. |
| `opensearch` | Configured external HTTPS OpenSearch cluster | Security roles, DLS, FLS, index boundaries and cluster privilege denial. |

The provider scripts create disposable tenant records, users, roles, indices, keys or schemas as required by that provider. They clean up their temporary containers and test resources on exit. For AWS, Elasticsearch and OpenSearch, the script also removes the canary records and security objects it creates.

## 5. Ports and local services

The runner checks required host ports before starting a provider. If a required port is already occupied, that provider is marked SKIP and the report records the conflict. Stop the conflicting local service or change the supported PostgreSQL lab port overrides before retrying.

### PostgreSQL live workload ports

These are the default host-side ports for the separate high-scale PostgreSQL stack:

| Host address | Service | Purpose |
|---|---|---|
| `127.0.0.1:6432` | Proxima Engine | PostgreSQL-compatible client entry point used by the live test. |
| `127.0.0.1:15432` | PostgreSQL 17 | Direct database service for fixture provisioning and inspection. |
| `127.0.0.1:16432` | PgBouncer | Connection pool between Engine and PostgreSQL. Upstream cap is 64. |
| `127.0.0.1:19090` | Engine metrics / health | `/healthz` readiness check and `/metrics` endpoint. |
| `127.0.0.1:19080` | Engine dashboard | Local dashboard HTTP endpoint. |

The Engine, PostgreSQL, PgBouncer, metrics and dashboard host ports must be distinct and free before startup. The lab creates a uniquely named Compose project and its own PostgreSQL and Engine volumes. It does not reuse the ordinary Compose project name.

### Provider acceptance ports

| Provider | Host ports checked or used by the acceptance runner |
|---|---|
| MySQL 8 | `3306` |
| MariaDB 11.4 | `3308` |
| MySQL gateway | `3307` |
| CockroachDB | `26257` (database), `16433` (Engine listener), `19091` (metrics) |
| MongoDB 8 | `27017` (database); `27018` is also checked for a conflict |
| Redis | `6380`, `6389` |
| SQL Server 2022 | `1433` |
| Oracle Free 23 | `1521` |
| Cassandra 5 | `19042` |
| SQLite, DynamoDB, Elasticsearch, OpenSearch | No fixed local port is allocated by this runner; DynamoDB and search clusters are external/configured resources. |

Provider acceptance ports are separate from the PostgreSQL live workload ports. The provider scripts may start short-lived gateway processes and containers during their own test stage.

## 6. Run one provider or a subset

Use one selection to isolate a provider while debugging:

```bash
bash scripts/verify-tenant-security.sh --lab --database postgres
bash scripts/verify-tenant-security.sh --lab --database mysql
bash scripts/verify-tenant-security.sh --lab --database mariadb
bash scripts/verify-tenant-security.sh --lab --database cockroach
bash scripts/verify-tenant-security.sh --lab --database mongodb
bash scripts/verify-tenant-security.sh --lab --database redis
bash scripts/verify-tenant-security.sh --lab --database sqlserver
bash scripts/verify-tenant-security.sh --lab --database sqlite
bash scripts/verify-tenant-security.sh --lab --database oracle
bash scripts/verify-tenant-security.sh --lab --database dynamodb
bash scripts/verify-tenant-security.sh --lab --database cassandra
bash scripts/verify-tenant-security.sh --lab --database elasticsearch
bash scripts/verify-tenant-security.sh --lab --database opensearch
```

Available values: `all`, `postgres`, `mysql`, `mariadb`, `cockroach`, `mongodb`, `redis`, `sqlserver`, `sqlite`, `oracle`, `dynamodb`, `cassandra`, `elasticsearch`, `opensearch`.

The shared Engine build and break-glass tests run for every selection. Selecting `mysql` or `mariadb` currently provisions and checks both MySQL and MariaDB fixtures because they share one acceptance script.

## 7. PostgreSQL live workload sizing

The PostgreSQL live workload defaults to 50,000 tenant identities and up to 25,000 concurrent client sessions. It provisions tenant identities as roles and tenant records in one PostgreSQL service; it does not create 50,000 database servers or containers. PgBouncer pools upstream database connections independently from the client-session limit.

Start smaller while checking your machine:

```bash
bash scripts/verify-tenant-security.sh --lab --database postgres --tenants 5000 --concurrency 500
```

Available workload controls:

| Argument | Default | Meaning |
|---|---:|---|
| `--tenants` | `50000` | PostgreSQL tenant identities provisioned for the live workload; minimum 2. |
| `--concurrency` | `25000` | Maximum PostgreSQL live client sessions; allowed range 1–50,000. |
| `--ramp-interval-ms` | `1000` | Delay between staged client-session launch batches; set 0 to disable the delay. |
| `--port` | `6432` | Proxima Engine host listener port. |
| `--jobs` | CPU count | Worker count for the optional pgbench benchmark. |
| `--duration` | `60` | Optional pgbench benchmark duration in seconds. |
| `--benchmark` | off | Runs pgbench against the configured benchmark DSN and one supplied tenant token. |
| `--keep-resources` | off | Retains the PostgreSQL lab Compose project and its private fixture directory for inspection. |
| `--no-build` | off | Skips the workspace debug/release build stage. |

The live test checks that the Engine becomes healthy, provisions tenant roles and protected records, then executes the Rust `tenant_security_live` integration test against the Engine listener. It samples Docker CPU, memory, network and block I/O while the test runs and copies durable break-glass audit records into the report directory.

To run the optional pgbench transaction benchmark, set `PROXIMA_LAB_BENCH_DSN` and `PROXIMA_LAB_BENCH_TENANT_TOKEN`, then run:

```bash
export PROXIMA_LAB_BENCH_DSN='postgresql://USER:PASSWORD@127.0.0.1:6432/DATABASE'
export PROXIMA_LAB_BENCH_TENANT_TOKEN='YOUR_DISPOSABLE_SIGNED_TENANT_TOKEN'
bash scripts/verify-tenant-security.sh --lab --database postgres --benchmark --concurrency 100
```

The benchmark uses the one configured tenant identity for its connections. It is separate from the 50,000-tenant live security workload.

## 8. External provider configuration

The following variables are read from the environment of the shell running the lab. Use dedicated disposable test resources and least-privilege credentials.

### SQL Server

```bash
export MSSQL_SA_PASSWORD='A-strong-disposable-password'
```

Install `sqlcmd` 18. The runner starts its SQL Server 2022 fixture on port 1433.

### Oracle

```bash
export ORACLE_PASSWORD='A-strong-disposable-password'
# Optional, if the test script is configured for a non-default user:
export ORACLE_USER='system'
```

The runner starts Oracle Free 23 on port 1521.

### DynamoDB

Configure AWS CLI v2 profiles for two distinct tenant IAM principals in the same dedicated test AWS account. The table must use the configured tenant partition key and a sort key:

```bash
export AWS_REGION='your-aws-region'
export AWS_PROFILE_TENANT_A='proxima-tenant-a'
export AWS_PROFILE_TENANT_B='proxima-tenant-b'
export DYNAMODB_TEST_TABLE='your-disposable-test-table'
export DYNAMODB_PARTITION_KEY='tenant_id' # default
export DYNAMODB_SORT_KEY='your-sort-key-attribute'
```

Both IAM policies must enforce tenant partition access with `dynamodb:LeadingKeys`. The test creates and removes run-specific canary items. It checks that each principal can access its own partition and is denied access to the other tenant's partition and Scan.

### Elasticsearch

```bash
export ELASTICSEARCH_URL='https://your-disposable-elasticsearch:9200'
export ELASTICSEARCH_ADMIN_USER='your-test-admin'
export ELASTICSEARCH_ADMIN_PASSWORD='your-test-admin-password'
```

Use a secured HTTPS cluster with the required security feature entitlement. The test creates temporary indices and API keys, verifies DLS/FLS and index/cluster boundaries, then invalidates the keys and deletes the indices.

### OpenSearch

```bash
export OPENSEARCH_URL='https://your-disposable-opensearch:9200'
export OPENSEARCH_ADMIN_USER='your-test-admin'
export OPENSEARCH_ADMIN_PASSWORD='your-test-admin-password'
```

Use a cluster with the OpenSearch Security plugin enabled. The test creates temporary roles, users, role mappings and indices, checks DLS/FLS and access boundaries, then removes those resources.

### Credentials and local fixtures

MySQL/MariaDB and MongoDB acceptance fixtures use disposable test credentials generated or defined by their scripts. Do not reuse these values outside the disposable test environment. CockroachDB, Redis and Cassandra create temporary certificates, users or roles inside their test fixtures.

## 9. Windows 11 / PowerShell

The PowerShell launcher prefers WSL 2 and invokes the same Bash/Python lab implementation inside Ubuntu:

```powershell
git clone https://github.com/Proxima-Engine/proxima-engine.git
Set-Location proxima-engine
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/proxima-security-lab.ps1 -Database all
```

To configure a smaller PostgreSQL live workload:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/proxima-security-lab.ps1 -Database postgres -Tenants 5000 -Concurrency 500
```

If WSL is installed, run the commands from the Ubuntu environment for the most predictable Docker and filesystem behavior. The PowerShell launcher forwards the supported provider credential and `PROXIMA_*` environment variables into WSL.

## 10. Results and cleanup

Each run creates a private timestamped directory:

```text
verification-results/
└── live-tenant-security-<run-id>/
    ├── report.md
    ├── report.html
    ├── report.json
    ├── events.jsonl
    ├── acceptance-live.log
    ├── acceptance/
    │   └── tenant-security-<run-id>/
    │       ├── report.md
    │       ├── report.json
    │       └── <provider>.log
    └── postgres-live.log                 # when PostgreSQL live workload runs
        postgres-live/
            └── postgres-live-<run-id>/
                ├── report.md
                ├── report.json
                ├── live-test.log
                ├── metrics.json
                ├── events.jsonl
                ├── resource-samples.csv
                └── break-glass-audit/
```

- `report.md`: readable run summary and provider results.
- `report.html`: shareable browser report.
- `report.json`: machine-readable run metadata and results.
- `events.jsonl`: timestamped observed process output and live PostgreSQL request events when available.
- `acceptance-live.log`: complete output from the provider acceptance runner.
- `acceptance/<run>/`: provider-specific logs and acceptance report.
- `postgres-live/<run>/`: PostgreSQL live-test logs, measured metrics, resource samples and durable audit evidence.

Provider PASS/FAIL/SKIP statuses are recorded with their log paths. A SKIP identifies a provider that the runner could not execute because a prerequisite, credential or required port was unavailable. Review the report and provider log before sharing results.

By default, the PostgreSQL live lab removes its uniquely named Compose project, volumes and private generated credential fixture when it exits. Provider acceptance containers are also removed by their cleanup handlers. The external AWS/search resources created by their scripts are cleaned up on exit.

If you pass `--keep-resources`, only the PostgreSQL live lab Compose project and private fixture directory are retained. The live script prints the exact `docker compose down -v` command for that run. The private fixture contains disposable credentials; keep it private and remove it when finished.

## 11. Common troubleshooting

- **Docker daemon unavailable:** start Docker Desktop / Docker Engine and verify `docker info`.
- **Compose command missing:** install Docker Compose v2 and verify `docker compose version`.
- **Port already in use:** inspect the process using the reported port; stop only the conflicting disposable service, then rerun.
- **Cargo build failure:** install Rust stable and check network access to fetch dependencies.
- **Provider reported SKIP:** read the reason in `report.md` and the provider runner output; install the named client, set the required environment variables, or free the required port.
- **DynamoDB denied unexpectedly:** confirm the two profiles resolve to distinct IAM principals in the same test account and that their policies use the table's actual partition-key attribute in `dynamodb:LeadingKeys`.
- **Search cluster returns 401/403:** verify the HTTPS URL, admin credentials, security feature/plugin and role-management privileges.
- **PostgreSQL live test cannot start:** check the five PostgreSQL lab ports, Docker health, WSL file-descriptor limit and available memory. For large concurrency, Linux/WSL may require `ulimit -n 65536` before launch.

