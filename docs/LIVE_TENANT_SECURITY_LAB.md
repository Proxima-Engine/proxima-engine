# Multi-Database Tenant Security Lab

Run the tenant-security acceptance tests for every supported database from one command. The runner executes provider-specific tests against real database services or provider APIs, records PASS, FAIL and SKIP separately, and creates one report.

## Run every database

Requirements: Windows 11 with WSL 2 or Linux/Ubuntu, Docker Engine and Compose v2, Rust stable/Cargo, Python 3, Bash, OpenSSL, curl, and the provider-specific tools listed below. Start Docker before running.

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
bash scripts/verify-tenant-security.sh --demo --database all
```

This runs the full provider acceptance selection. It does not treat SKIP as PASS. Some providers need external credentials or a secured service; those are reported with the reason they could not run.

## Supported databases and test profiles

| Database | Test profile | Requirements |
|---|---|---|
| PostgreSQL | Proxima Engine/PgBouncer live tenant boundary tests; additionally the optional high-scale profile described below. | Docker, PostgreSQL client, curl. |
| MySQL 8 | MySQL gateway integration with separate tenant identities and databases. | Docker, mysql client and mysqladmin, OpenSSL. |
| MariaDB | MariaDB gateway integration with separate tenant identities and databases. | Docker, mysql client and mysqladmin, OpenSSL. |
| CockroachDB | Secure CockroachDB cluster with tenant roles, row-level security and Engine traffic. | Docker, psql, timeout, OpenSSL. |
| MongoDB | MongoDB gateway tenant identity and database isolation integration. | Docker, mongosh in the container, nc, OpenSSL. |
| Redis | Redis TLS/ACL gateway tests, tenant key separation, command restrictions and invalid credentials. | Docker, redis-cli, OpenSSL. |
| Microsoft SQL Server | Separate tenant databases/logins; own-tenant operations, cross-database access, impersonation and privilege checks. | Docker, sqlcmd 18, OpenSSL, `MSSQL_SA_PASSWORD`. |
| SQLite | Tenant file, path and symlink boundary tests. | Rust/Cargo. |
| Oracle Database | Schema-per-tenant isolation tests. | Docker, OpenSSL, `ORACLE_PASSWORD`. |
| Amazon DynamoDB | Real AWS IAM `LeadingKeys` partition-boundary tests using two distinct tenant principals. | AWS CLI v2, jq, AWS region, two AWS profiles, disposable table and sort-key configuration. |
| Apache Cassandra | Disposable Cassandra keyspace and role isolation tests. | Docker, OpenSSL. |
| Elasticsearch | Native security roles, document-level security, field-level security and tenant-denial tests. | Secured HTTPS cluster, curl, jq, admin URL/user/password. |
| OpenSearch | Security plugin roles, document-level security, field-level security and tenant-denial tests. | Secured HTTPS cluster, curl, jq, OpenSSL, admin URL/user/password. |

The provider profiles use each database's own security model. They are not all implemented as PostgreSQL-style row-level-security tests. A result applies only to the provider, version, configuration and scenarios actually exercised in that run.

## Run one provider

```bash
bash scripts/verify-tenant-security.sh --demo --database mysql
bash scripts/verify-tenant-security.sh --demo --database mongodb
bash scripts/verify-tenant-security.sh --demo --database redis
bash scripts/verify-tenant-security.sh --demo --database dynamodb
```

Accepted values: `all`, `postgres`, `mysql`, `mariadb`, `cockroach`, `mongodb`, `redis`, `sqlserver`, `sqlite`, `oracle`, `dynamodb`, `cassandra`, `elasticsearch`, `opensearch`.

## PostgreSQL high-scale profile

The 50,000-tenant / up-to-25,000-concurrent-session workload is currently a PostgreSQL-specific load profile. It is an additional workload, not a substitute for the other provider suites and not evidence that the other databases have been tested at those same scale figures.

```bash
bash scripts/verify-tenant-security.sh --demo --database postgres --tenants 5000 --concurrency 500
```

For the full PostgreSQL profile, omit the smaller tenant/concurrency options. It provisions tenant roles in one disposable PostgreSQL service; it does not start one database container per tenant.

## Windows

Run from the WSL 2 Ubuntu shell in the cloned repository:

```bash
bash scripts/verify-tenant-security.sh --demo --database all
```

The PowerShell wrapper is also available from the repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/proxima-security-lab.ps1 -Database all
```

## Configuration

| Option | Default | Description |
|---|---:|---|
| `--database` | `all` | Run every provider suite or select one provider. |
| `--tenants` | `50000` | PostgreSQL high-scale profile tenant identities only. |
| `--concurrency` | `25000` | PostgreSQL high-scale profile client sessions only. |
| `--ramp-interval-ms` | `1000` | PostgreSQL session launch batch delay; 0 disables it. |
| `--port` | `6432` | PostgreSQL Proxima listener host port. |
| `--output-dir` | `verification-results` | Report and log directory. |
| `--no-build` | Off | Reuse binaries already built from this checkout. |
| `--keep-resources` | Off | Preserve the PostgreSQL lab Compose project and private fixtures. |

PostgreSQL service ports can be changed with `PROXIMA_ENGINE_HOST_PORT` (6432), `PROXIMA_POSTGRES_HOST_PORT` (15432), `PROXIMA_PGBOUNCER_HOST_PORT` (16432), `PROXIMA_METRICS_HOST_PORT` (19090) and `PROXIMA_DASHBOARD_HOST_PORT` (19080). Provider-specific scripts may use their own documented ports and environment variables.

## Reports

Each run writes a timestamped directory under `verification-results/`:

- `report.md` — provider-by-provider PASS, FAIL and SKIP summary.
- `report.html` — browser-readable provider results and PostgreSQL live metrics, when selected.
- `report.json` — machine-readable results and run metadata.
- `events.jsonl` — timestamped observed process output and measured summaries.
- `acceptance-live.log` — complete provider acceptance output.
- PostgreSQL-specific logs, event stream, metrics and resource samples when the PostgreSQL live profile runs.

A skipped provider is not a passing provider. Review the report and the provider log for every SKIP or FAIL. The lab uses disposable test data and does not trigger GitHub Actions.
