# Tenant Security Acceptance

One developer entry point for running Proxima Engine's tenant-isolation acceptance suites across the supported database integrations. The workflow covers tenant-local access, adversarial cross-tenant requests, authentication failures, emergency-token controls and provider-native authorization boundaries.

The orchestrator coordinates provider-specific suites. It does not replace provider authorization, create cloud accounts, or count an unexecuted suite as passing. Every result applies only to the tested provider version, configuration and scenarios.

## Quick start

### Linux and Ubuntu

Install Git, Docker Engine, Docker Compose v2, Rust stable/Cargo, Python 3, OpenSSL, curl and the provider-specific client tools described below. Start Docker and verify that your user can run Docker commands.

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
bash scripts/verify-tenant-security.sh
```

The default command selects all providers, builds the debug and release workspace binaries required by the existing provider fixtures, runs available suites sequentially, records unavailable suites as SKIP with an explanation, and generates a consolidated report.

### Windows 10/11

Use WSL 2 with Ubuntu. Enable Docker Desktop's WSL integration for the Ubuntu distribution and install the Linux prerequisites inside Ubuntu. Clone the repository inside the WSL filesystem and run the same Bash command:

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
bash scripts/verify-tenant-security.sh
```

The runner is a Bash workflow, not a native PowerShell implementation. From PowerShell, enter the Ubuntu distribution with `wsl -d Ubuntu`, change to the cloned repository directory and run the command above. SQL Server's sqlcmd and other provider CLIs must be installed in the same Linux/WSL environment executing the runner.

## Select a database

| Provider | Command |
|---|---|
| All providers | `bash scripts/verify-tenant-security.sh` |
| PostgreSQL | `bash scripts/verify-tenant-security.sh --database postgres` |
| MySQL | `bash scripts/verify-tenant-security.sh --database mysql` |
| MariaDB | `bash scripts/verify-tenant-security.sh --database mariadb` |
| CockroachDB | `bash scripts/verify-tenant-security.sh --database cockroach` |
| MongoDB | `bash scripts/verify-tenant-security.sh --database mongodb` |
| Redis | `bash scripts/verify-tenant-security.sh --database redis` |
| Microsoft SQL Server | `bash scripts/verify-tenant-security.sh --database sqlserver` |
| SQLite | `bash scripts/verify-tenant-security.sh --database sqlite` |
| Oracle Database | `bash scripts/verify-tenant-security.sh --database oracle` |
| Amazon DynamoDB | `bash scripts/verify-tenant-security.sh --database dynamodb` |
| Apache Cassandra | `bash scripts/verify-tenant-security.sh --database cassandra` |
| Elasticsearch | `bash scripts/verify-tenant-security.sh --database elasticsearch` |
| OpenSearch | `bash scripts/verify-tenant-security.sh --database opensearch` |

Options:

```bash
bash scripts/verify-tenant-security.sh --help
bash scripts/verify-tenant-security.sh --no-build
PROXIMA_VERIFY_OUTPUT_DIR="$HOME/proxima-security-results" bash scripts/verify-tenant-security.sh
PROXIMA_ENGINE_HOST_PORT=16432 PROXIMA_METRICS_HOST_PORT=19090 PROXIMA_PGBOUNCER_HOST_PORT=16433 bash scripts/verify-tenant-security.sh --database postgres
```

Use --no-build only when the required binaries have already been built from the same checkout. PROXIMA_VERIFY_OUTPUT_DIR changes the report and log destination.

## Security scenarios

The shared tenant-module tests cover signed tenant context, tampered and expired token rejection, tenant identifier validation, assigned-tenant enforcement, break-glass tenant binding, the emergency-token lifetime limit and one-time nonce/replay protection. A separate audit-outbox unit suite verifies that emergency-use events are durably written and remain pending until acknowledged. The runtime rejects an emergency session if the durable local audit write fails.

The PostgreSQL acceptance suite exercises tenant-local reads, cross-tenant read filtering, cross-tenant write rejection and invalid tenant-token rejection through the Engine/PgBouncer path.

Provider suites then exercise the relevant native boundary: row-level security, database-per-tenant, schema-per-tenant, keyspace-per-tenant, tenant ACLs, IAM partition-key conditions, native search roles or isolated SQLite files.

## Live terminal demonstration output

The acceptance runner streams each suite's output to the terminal while retaining the same output in its private per-suite log. The PostgreSQL PgBouncer fixture labels the Tenant A and Tenant B own-data checks, both directions of cross-tenant read attempts, the cross-tenant write attempt, invalid-token rejection, missing-tenant-context rejection and backend-pool separation. It prints the observed query result or rejection message before reporting the assertion result.

The shared Engine break-glass token tests are printed by the Rust test harness with individual test names and outcomes. The audit-outbox test reports its individual test result. A PASS means the corresponding assertion completed successfully; an attempted attack being blocked is an expected security success. A FAIL means the expected control did not hold. A SKIP means the scenario did not execute and must not be presented as verified.

The PostgreSQL output describes the scenarios and responses actually exercised by the fixture; it is not a simulated attack transcript. Use disposable test resources only.

## Provider acceptance matrix

| Provider | Existing suite invoked | Fixture and prerequisites |
|---|---|---|
| PostgreSQL | scripts/test-pgbouncer-pooling.sh | Starts isolated PostgreSQL/PgBouncer/Engine Compose stack. Uses configurable host ports PROXIMA_ENGINE_HOST_PORT (6432), PROXIMA_METRICS_HOST_PORT (9090), PROXIMA_DASHBOARD_HOST_PORT (9080), PROXIMA_PGBOUNCER_HOST_PORT (16432) and PROXIMA_POSTGRES_HOST_PORT (15432) by default. The Compose project name is unique per run; set PROXIMA_PGBOUNCER_PROJECT to override it. |
| MySQL and MariaDB | scripts/test-mysql-gateways-ci.sh | Starts disposable MySQL 8 and MariaDB 11.4 containers on 127.0.0.1:3306 and :3308, waits for database readiness, then runs the gateway suites. Requires Docker, mysql client tools, OpenSSL and built gateway binaries. |
| CockroachDB | scripts/test-cockroachdb-tenant-isolation-ci.sh | Starts CockroachDB 25.2; uses host networking and ports 26257, 16433 and 19091. Requires Docker, psql, timeout, OpenSSL and built Engine binary. |
| MongoDB | scripts/test-mongodb-tenant-isolation-ci.sh | Starts a disposable MongoDB 8 container with test-only root credentials on 127.0.0.1:27017, waits for readiness, and runs the gateway suite on 27018. Requires Docker, mongosh in the container, nc and OpenSSL. |
| Redis | scripts/test-redis-tenant-gateway-ci.sh | Starts Redis 7.4 with TLS and ACLs. Uses ports 6380 and 6389. Requires Docker, redis-cli and OpenSSL. |
| SQL Server | scripts/test-sqlserver-tenant-isolation-ci.sh | Starts SQL Server 2022 on 1433. Requires MSSQL_SA_PASSWORD, Docker, OpenSSL and sqlcmd 18. The TDS gateway compatibility suite is separate. |
| SQLite | cargo test -p proxima-engine sqlite_tenant | Runs embedded tenant-file, path traversal and symlink boundary tests. |
| Oracle | scripts/test-oracle-tenant-isolation-ci.sh | Starts Oracle Free 23 on port 1521. Requires ORACLE_PASSWORD, Docker and OpenSSL. |
| DynamoDB | scripts/test-dynamodb-leading-keys-aws.sh | Requires real AWS IAM, AWS CLI v2, jq, two distinct least-privilege profiles and a dedicated table. DynamoDB Local is not IAM evidence. |
| Cassandra | scripts/test-cassandra-tenant-isolation-ci.sh | Starts Cassandra 5 on port 19042. Requires Docker and OpenSSL. |
| Elasticsearch | scripts/test-elasticsearch-tenant-isolation.sh | Requires a disposable HTTPS cluster, security feature entitlement and administrator credentials. |
| OpenSearch | scripts/test-opensearch-tenant-isolation.sh | Requires a disposable HTTPS cluster, Security plugin and administrator credentials. |

The runner checks known fixed ports before starting the affected suites. If a required port is occupied, that suite is SKIP rather than stopping or reconfiguring an unrelated service. Some existing fixtures require a developer-supplied test service or credentials. Their status remains SKIP until the prerequisites are supplied.

## Provider configuration

Set only the variables required for the provider being tested. Use isolated resources and test-only credentials.

### MySQL and MariaDB

```bash
export MYSQL_ROOT_PASSWORD='disposable-mysql-root-password'
export MARIADB_ROOT_PASSWORD='disposable-mariadb-root-password'
```

Start disposable MySQL 8 and MariaDB 11.4 services bound to loopback ports 3306 and 3308. The existing gateway script provisions test schemas and principals in these instances. Do not point it at production or shared developer databases.

### MongoDB

The runner starts its own disposable MongoDB 8 container with test-only credentials and removes it after the run. No external MongoDB URI is required. The fixture binds only to loopback on port 27017.


### SQL Server

```bash
export MSSQL_SA_PASSWORD='<strong-disposable-password>'
```

The runner starts its own SQL Server container. Install sqlcmd 18 in the same Linux/WSL environment. The native database-per-tenant test and TDS gateway compatibility test are distinct suites; consult QUICKSTART-SQLSERVER.md for TDS registry and connection settings.

### Oracle

```bash
export ORACLE_PASSWORD='<strong-disposable-password>'
```

The runner starts Oracle Free 23 and removes the test container after execution. Initial image download and database startup may take several minutes.

### Amazon DynamoDB

```bash
export AWS_REGION='us-east-1'
export AWS_PROFILE_TENANT_A='proxima-tenant-a-test'
export AWS_PROFILE_TENANT_B='proxima-tenant-b-test'
export DYNAMODB_TEST_TABLE='proxima-tenant-acceptance'
export DYNAMODB_PARTITION_KEY='tenant_id'
export DYNAMODB_SORT_KEY='record_id'
```

Both profiles must resolve to distinct least-privilege IAM principals in the same dedicated test account. The table must have the configured partition and sort keys, and policies must enforce dynamodb:LeadingKeys. The suite creates uniquely named canary items and attempts cleanup. Review the IAM policies and test script before execution.

### Elasticsearch

```bash
export ELASTICSEARCH_URL='https://<disposable-cluster>:9200'
export ELASTICSEARCH_ADMIN_USER='<test-admin>'
export ELASTICSEARCH_ADMIN_PASSWORD='<test-admin-password>'
```

Use a dedicated HTTPS cluster with the security features required by the acceptance script. Keep certificate verification enabled.

### OpenSearch

```bash
export OPENSEARCH_URL='https://<disposable-cluster>:9200'
export OPENSEARCH_ADMIN_USER='<test-admin>'
export OPENSEARCH_ADMIN_PASSWORD='<test-admin-password>'
```

Use a dedicated HTTPS cluster with the OpenSearch Security plugin enabled.

## Ports and configuration boundaries

The orchestrator does not reserve ports globally or silently rewrite provider configuration. It checks known fixed ports before starting suites that bind them. The PostgreSQL Compose fixture supports PROXIMA_POSTGRES_HOST_PORT, PROXIMA_ENGINE_HOST_PORT, PROXIMA_METRICS_HOST_PORT, PROXIMA_DASHBOARD_HOST_PORT and PROXIMA_PGBOUNCER_HOST_PORT. Its Compose project name is unique per run and can be overridden with PROXIMA_PGBOUNCER_PROJECT. Other existing provider scripts currently declare their own ports; see the matrix before running concurrent stacks. Run one provider suite at a time and do not stop services you do not own.

## Reports and evidence

Each run creates a private timestamped directory under verification-results/tenant-security-<run-id>/ (or PROXIMA_VERIFY_OUTPUT_DIR):

- report.md — human-readable summary.
- report.json — machine-readable run metadata and suite results.
- <suite>.log — captured output for each executed suite.

PASS means the invoked suite completed successfully. FAIL means it returned a non-zero exit code. SKIP means it did not execute because a prerequisite, credential, service or port was unavailable. NOT_IMPLEMENTED is reserved for a provider without an executable acceptance suite; the runner never turns SKIP into PASS.

The runner exits non-zero if an executed suite fails. Inspect SKIP counts before interpreting a run as complete. Logs may contain environment-specific output; keep them private and redact secrets before sharing. Never publish passwords, tokens, cloud credentials, customer records or credential-bearing connection strings.

## Safety and cleanup

Use synthetic tenant data and disposable services only. Existing provider fixtures may create or remove named resources and use fixed local ports. Read the linked provider guide before supplying an external service or credential. The orchestrator does not stop unrelated containers or services. If a process is forcibly terminated, inspect its test containers and temporary resources before rerunning.

Never run these suites against production databases, production cloud accounts, shared clusters or customer data.

## Related documentation

- [Verification guide](VERIFICATION.md)
- [Database production verification matrix](DATABASE_PRODUCTION_VERIFICATION.md)
- [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)
- [Security architecture](SECURITY.md)
- [Configuration reference](CONFIGURATION.md)
- [PostgreSQL quickstart](QUICKSTART.md)
- [Provider quickstarts](README.md#provider-guides)
