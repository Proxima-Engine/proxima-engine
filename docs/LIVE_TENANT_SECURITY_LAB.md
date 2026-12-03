# Multi-Database Tenant Security

Clone Proxima Engine, install the required tools, and run the security suites for all supported databases.

## 1. Install prerequisites

- Windows 11 with WSL 2 and Ubuntu, or Linux/Ubuntu.
- Docker Engine and Docker Compose v2.
- Rust stable and Cargo.
- Python 3, Bash, OpenSSL, curl, jq.
- Database client tools required by the providers you intend to test.

Start Docker before running the tests.

## 2. Clone and run

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
bash scripts/verify-tenant-security.sh --lab --database all
```

The command builds the required Engine binaries, starts the disposable provider services, runs the selected database suites, and writes a combined report under `verification-results/`.

## 3. Databases covered

| Database | Tenant-security test |
|---|---|
| PostgreSQL | Engine/PgBouncer tenant isolation and cross-tenant request tests. |
| MySQL 8 | Gateway identity and separate tenant database tests. |
| MariaDB | Gateway identity and separate tenant database tests. |
| CockroachDB | Tenant roles, row-level security and Engine traffic tests. |
| MongoDB | Gateway tenant identity and database isolation tests. |
| Redis | TLS/ACL gateway, tenant key separation and command restriction tests. |
| Microsoft SQL Server | Separate tenant databases/logins, cross-database access and impersonation tests. |
| SQLite | Tenant file, path and symlink boundary tests. |
| Oracle Database | Schema-per-tenant isolation tests. |
| Amazon DynamoDB | AWS IAM `LeadingKeys` partition-boundary tests. |
| Apache Cassandra | Keyspace and role isolation tests. |
| Elasticsearch | Native roles, document-level and field-level security tests. |
| OpenSearch | Security roles, document-level and field-level security tests. |

## 4. Run a selected database

```bash
bash scripts/verify-tenant-security.sh --lab --database postgres
bash scripts/verify-tenant-security.sh --lab --database mysql
bash scripts/verify-tenant-security.sh --lab --database mongodb
bash scripts/verify-tenant-security.sh --lab --database redis
bash scripts/verify-tenant-security.sh --lab --database dynamodb
```

Available values: `all`, `postgres`, `mysql`, `mariadb`, `cockroach`, `mongodb`, `redis`, `sqlserver`, `sqlite`, `oracle`, `dynamodb`, `cassandra`, `elasticsearch`, `opensearch`.

## 5. Scale configuration

The PostgreSQL live workload defaults to 50,000 tenant identities and up to 25,000 concurrent sessions. Set smaller values when testing on a machine with fewer resources:

```bash
bash scripts/verify-tenant-security.sh --lab --database postgres --tenants 5000 --concurrency 500
```

The tenant and concurrency options configure this PostgreSQL workload. Provider suites use their own database-native test fixtures and configuration.

## 6. Windows

Open Ubuntu in WSL 2, clone the repository inside the Linux filesystem, and run the command in section 2. The PowerShell launcher is also available:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/proxima-security-lab.ps1 -Database all
```

## 7. Provider configuration

Some providers need additional tools, local services or credentials:

- MySQL/MariaDB: `mysql`, `mysqladmin`, Docker.
- CockroachDB: `psql`, Docker.
- MongoDB: `nc`, Docker; the test uses `mongosh` inside its container.
- Redis: `redis-cli`, Docker.
- SQL Server: `sqlcmd`, Docker and `MSSQL_SA_PASSWORD`.
- Oracle: Docker and `ORACLE_PASSWORD`.
- DynamoDB: AWS CLI v2, `jq`, `AWS_REGION`, `AWS_PROFILE_TENANT_A`, `AWS_PROFILE_TENANT_B`, `DYNAMODB_TEST_TABLE` and `DYNAMODB_SORT_KEY`.
- Elasticsearch: `ELASTICSEARCH_URL`, `ELASTICSEARCH_ADMIN_USER`, `ELASTICSEARCH_ADMIN_PASSWORD`, curl and jq.
- OpenSearch: `OPENSEARCH_URL`, `OPENSEARCH_ADMIN_USER`, `OPENSEARCH_ADMIN_PASSWORD`, curl, jq and OpenSSL.

Use disposable databases, AWS resources and credentials for testing.

## 8. Results

The run creates a timestamped directory under `verification-results/` containing:

- `report.md` and `report.html`: provider results.
- `report.json`: machine-readable run summary.
- `events.jsonl`: timestamped execution output.
- `acceptance-live.log`: full provider-suite output.
- PostgreSQL workload logs, metrics and resource samples when that workload runs.

Each provider is reported as PASS, FAIL or SKIP, with its log location. Review the provider report after the run.
