# Proxima Engine Enterprise Demo

A reproducible, provider-by-provider demonstration of Proxima Engine tenant security, provider-native authorization, emergency access controls and measured workload behavior.

This is the primary guide for recording and sharing an engineering demonstration with CTOs, platform teams, security engineers and database developers.

## 1. What the demonstration is designed to prove

The demonstration follows an application request through Proxima Engine to the selected database provider. It uses disposable test data and provider-specific security controls. The intended viewer should be able to inspect the commands, observe the requests, see the authorization outcomes and reproduce the run from a clean clone.

The demonstration covers:

- The complete supported database catalog.
- Tenant A and Tenant B identity and data separation.
- Provider-native authorization and Proxima gateway enforcement where implemented.
- Cross-tenant read and write attempts.
- Invalid identity and privilege-escalation attempts covered by each provider suite.
- Shared Engine break-glass token and audit tests.
- An independent live workload profile for every supported provider, with provider-native request latency, throughput, achieved concurrency and request counts.
- A consolidated report containing provider results and run metadata.

## 2. Supported database catalog

| Provider | Test implementation | Main boundary exercised |
|---|---|---|
| PostgreSQL | Disposable PostgreSQL, PgBouncer and Proxima Engine integration | Signed tenant identity, PostgreSQL roles and RLS |
| MySQL 8 | Disposable MySQL and Proxima MySQL gateway integration | Tenant identity mapping and least-privilege upstream accounts |
| MariaDB | Disposable MariaDB and Proxima MySQL-compatible gateway integration | Tenant identity mapping and MariaDB permissions |
| CockroachDB | Disposable secure CockroachDB cluster and Proxima Engine | Tenant roles and row-level policies |
| MongoDB | Disposable MongoDB and Proxima MongoDB gateway integration | SCRAM identity and tenant database mapping |
| Redis | Disposable Redis TLS/ACL service and Proxima Redis gateway | Tenant key namespace, TLS and ACL identity |
| Microsoft SQL Server | Disposable SQL Server 2022 | Database/login separation and least privilege |
| SQLite | Local Rust provider tests | Tenant file, path and symlink boundaries |
| Oracle Database | Disposable Oracle Free 23 | Schema ownership and least-privilege grants |
| Amazon DynamoDB | Real AWS IAM principals and disposable table | IAM LeadingKeys partition isolation |
| Apache Cassandra | Disposable Cassandra 5 | Keyspace-per-tenant roles and grants |
| Elasticsearch | Secured HTTPS Elasticsearch cluster | Native roles, document-level and field-level security |
| OpenSearch | Secured HTTPS OpenSearch cluster | Security plugin roles, document-level and field-level security |

Each provider keeps its native security model. A PostgreSQL RLS result is not reused as a MongoDB, Redis, DynamoDB or search-cluster result.

## 3. Clone and run

### Linux, Ubuntu and WSL 2

Install Git, Python 3, Rust stable with Cargo, Docker Engine or Docker Desktop with Compose v2, and the native client tools required by the provider acceptance suites.

~~~bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r scripts/requirements-provider-bench.txt
bash scripts/proxima-enterprise-demo.sh
~~~

The default selection is all 13 providers. The runner builds the workspace, runs each provider's acceptance suite, then runs a provider-native live workload for every selected database. Each provider has its own report under provider-workloads/; the consolidated HTML, Markdown and JSON reports present the same measurement fields for every provider.

### Windows 11

Use WSL 2 with Ubuntu and Docker Desktop WSL integration enabled. Install the Python benchmark dependencies inside Ubuntu, not only in Windows:

~~~powershell
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
.\scripts\proxima-enterprise-demo.ps1
~~~

The PowerShell entry point delegates to the same Bash/Python runner through WSL when available. It passes provider selection, tenant count, concurrency, worker cap, warm-up, measurement duration and ramp-up settings to the shared runner.

### Select one provider

~~~bash
bash scripts/proxima-enterprise-demo.sh --database postgres
bash scripts/proxima-enterprise-demo.sh --database mysql
bash scripts/proxima-enterprise-demo.sh --database mariadb
bash scripts/proxima-enterprise-demo.sh --database cockroach
bash scripts/proxima-enterprise-demo.sh --database mongodb
bash scripts/proxima-enterprise-demo.sh --database redis
bash scripts/proxima-enterprise-demo.sh --database sqlserver
bash scripts/proxima-enterprise-demo.sh --database sqlite
bash scripts/proxima-enterprise-demo.sh --database oracle
bash scripts/proxima-enterprise-demo.sh --database dynamodb
bash scripts/proxima-enterprise-demo.sh --database cassandra
bash scripts/proxima-enterprise-demo.sh --database elasticsearch
bash scripts/proxima-enterprise-demo.sh --database opensearch
~~~

Supported selectors: all, postgres, mysql, mariadb, cockroach, mongodb, redis, sqlserver, sqlite, oracle, dynamodb, cassandra, elasticsearch, opensearch.

### Workload controls

Every selected provider receives the same tenant-identity target, concurrency target, warm-up, measurement duration and ramp-up interval. Provider workloads execute sequentially so that one local host does not have to run all database clusters at once.

~~~bash
bash scripts/proxima-enterprise-demo.sh \
  --database all \
  --config "$HOME/.config/proxima/provider-bench-config.json" \
  --tenants 2 \
  --concurrency 64 \
  --max-workers 64 \
  --duration-seconds 60 \
  --warmup-seconds 10 \
  --ramp-interval-ms 5000
~~~

For a larger test, prepare the requested number of real tenant connection profiles for every provider selected, then run:

~~~bash
bash scripts/proxima-enterprise-demo.sh \
  --database all \
  --config "$HOME/.config/proxima/provider-bench-config.json" \
  --tenants 50000 \
  --concurrency 25000 \
  --max-workers 25000 \
  --duration-seconds 60 \
  --warmup-seconds 10 \
  --ramp-interval-ms 5000
~~~

The 50,000-tenant run requires at least 50,000 distinct tenant connection entries for each provider selected. The 25,000 concurrency target requests 25,000 simultaneous workers per provider. Set max-workers to the concurrency target when the host can sustain that many live database client workers. A lower worker cap is recorded and the provider result becomes INCOMPLETE if the requested concurrency is not achieved. The report always records requested and observed concurrency separately.

| Option | Default | Meaning |
|---|---:|---|
| --database | all | Run all 13 providers or one named provider |
| --config | scripts/provider-bench-config.example.json | Provider-specific tenant connection profile JSON |
| --tenants | 2 | Number of real tenant identities to exercise independently for each provider |
| --concurrency | 64 | Target simultaneous live query workers for each provider |
| --max-workers | 512 | Maximum worker threads allowed on the local host |
| --duration-seconds | 30 | Measured workload window for each provider |
| --warmup-seconds | 5 | Per-worker warm-up before measurement |
| --ramp-interval-ms | 1,000 | Total worker ramp-up interval for each provider; 0 starts all workers together |
| --no-build | off | Reuse existing build artifacts |
| --output-dir | verification-results | Evidence parent directory |

The workload flags are not tied to a single database. The same values are passed to every selected provider. Each provider uses its own native connection profiles and credentials from the configuration file.

## 4. Provider prerequisites and configuration

The runner checks local tools, credentials and ports before executing each profile. Install the clients required by the selected providers.

| Provider | Local tools / services | Configuration |
|---|---|---|
| PostgreSQL | Docker Compose v2, curl, Python 3, Cargo | Uses disposable local PostgreSQL/PgBouncer fixture |
| MySQL and MariaDB | Docker, mysql, mysqladmin, OpenSSL, Cargo, Python 3 | Disposable MySQL 8 and MariaDB 11.4 fixtures |
| CockroachDB | Docker, psql, timeout, OpenSSL, Python 3, Cargo | Disposable CockroachDB 25.2 secure cluster |
| MongoDB | Docker, OpenSSL, nc, Cargo, Python 3 | Disposable MongoDB 8 fixture |
| Redis | Docker, OpenSSL, redis-cli, Cargo, Python 3 | Disposable Redis TLS/ACL fixture |
| SQL Server | Docker, OpenSSL, Python 3, sqlcmd 18 | Set `MSSQL_SA_PASSWORD` to a strong disposable test password |
| SQLite | Cargo | Runs the SQLite tenant file/path/symlink test suite |
| Oracle | Docker, OpenSSL, Python 3 | Set `ORACLE_PASSWORD` to a strong disposable test password |
| DynamoDB | AWS CLI v2, jq | Set `AWS_REGION`, `AWS_PROFILE_TENANT_A`, `AWS_PROFILE_TENANT_B`, `DYNAMODB_TEST_TABLE`, and `DYNAMODB_SORT_KEY`; optionally set `DYNAMODB_PARTITION_KEY` (default `tenant_id`) |
| Cassandra | Docker, OpenSSL, Python 3 | Disposable Cassandra 5 fixture |
| Elasticsearch | curl, jq, secured HTTPS cluster | Set `ELASTICSEARCH_URL`, `ELASTICSEARCH_ADMIN_USER`, `ELASTICSEARCH_ADMIN_PASSWORD` |
| OpenSearch | curl, jq, OpenSSL, secured HTTPS cluster with Security plugin | Set `OPENSEARCH_URL`, `OPENSEARCH_ADMIN_USER`, `OPENSEARCH_ADMIN_PASSWORD` |

### DynamoDB IAM setup

DynamoDB verification uses AWS IAM authorization, not DynamoDB Local. Configure two distinct least-privilege IAM principals in the same dedicated test account. Their policies must constrain the table's partition key through `dynamodb:LeadingKeys`. The selected disposable table must use the configured partition key and a sort key. The test checks each principal's identity, own-partition access, cross-partition GetItem/Query denial and Scan denial. The script creates run-scoped canary records and removes them on exit.

### Elasticsearch and OpenSearch setup

Use disposable HTTPS clusters with authentication and their provider security features enabled. The scripts create run-scoped test indices, users or API keys, tenant roles, document-level filters and field-level restrictions. Administrator credentials are used only for fixture setup and cleanup. Do not point these tests at production clusters.

### Prepare a clean Ubuntu / WSL 2 machine

For Ubuntu running directly on Linux, install the operating-system tools used by the local provider fixtures:

```bash
sudo apt-get update
sudo apt-get install -y \
  git curl jq openssl ca-certificates gnupg lsb-release \
  python3 python3-venv python3-pip \
  build-essential pkg-config libssl-dev \
  netcat-openbsd postgresql-client default-mysql-client
```

Install stable Rust and Cargo using rustup:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
rustup toolchain install stable
rustup default stable
```

Install Docker Engine with the Docker Compose v2 plugin using Docker's official Ubuntu installation instructions, or use Docker Desktop with WSL integration. Start the Docker service where applicable, then verify that the current user can access the daemon:

```bash
docker --version
docker compose version
docker info
cargo --version
rustc --version
python3 --version
git --version
```

For Windows 11 with Docker Desktop:

1. Install WSL 2 and an Ubuntu distribution.
2. In Docker Desktop, enable the WSL 2 engine and integration for that Ubuntu distribution.
3. Open Ubuntu and run `docker info`. It must show the Docker server, not only the client.
4. Install Rust, Python 3 and the provider command-line tools inside Ubuntu.
5. Clone the repository inside the Ubuntu filesystem and run the Bash entry point there.

### Run preflight checks before the full demonstration

```bash
git status --short
docker info
docker compose version
cargo --version
python3 --version
openssl version
curl --version
bash scripts/proxima-enterprise-demo.sh --help
```

Install the client for each selected provider in the same environment that runs the command. A client installed in Windows is not automatically available inside WSL Ubuntu.

### Provider port allocation

The local fixtures bind to loopback interfaces. Check the ports before the run:

```bash
for port in 6432 15432 16432 19090 19080 3306 3308 26257 16433 19091 27017 27018 6380 6389 1433 1521 19042; do
  if timeout 1 bash -c "</dev/tcp/127.0.0.1/$port" 2>/dev/null; then
    printf 'IN USE  %s\n' "$port"
  else
    printf 'FREE    %s\n' "$port"
  fi
done
```

| Provider / service | Host port | Purpose |
|---|---:|---|
| PostgreSQL live profile — Proxima Engine | 6432 | PostgreSQL wire-protocol entry point |
| PostgreSQL live profile — PostgreSQL | 15432 | Disposable database service |
| PostgreSQL live profile — PgBouncer | 16432 | Transaction-pooling upstream |
| PostgreSQL live profile — metrics | 19090 | Metrics and health endpoint |
| PostgreSQL live profile — dashboard | 19080 | Local dashboard endpoint |
| PostgreSQL acceptance fixture — dashboard | 9080 | Acceptance Compose dashboard mapping |
| PostgreSQL acceptance fixture — metrics | 9090 | Acceptance Compose metrics mapping |
| MySQL 8 | 3306 | Disposable MySQL service |
| MariaDB 11.4 | 3308 | Disposable MariaDB service |
| CockroachDB | 26257 | SQL endpoint |
| CockroachDB profile Engine | 16433 | Proxima integration listener |
| CockroachDB metrics | 19091 | CockroachDB profile metrics |
| MongoDB | 27017 | Disposable MongoDB service |
| MongoDB gateway | 27018 | Proxima MongoDB gateway test endpoint |
| Redis gateway | 6380 | TLS gateway endpoint |
| Redis upstream | 6389 | Redis TLS/ACL service |
| Microsoft SQL Server | 1433 | SQL Server test instance |
| Oracle Database | 1521 | Oracle Free listener |
| Apache Cassandra | 19042 | Cassandra native transport |

SQLite runs against local files. DynamoDB uses AWS endpoints and IAM. Elasticsearch and OpenSearch use the HTTPS endpoints supplied through their environment variables; their endpoint ports are defined by the cluster deployment. The runner does not create or reconfigure those external services.

The unified runner sets the PostgreSQL live-profile metrics and dashboard mappings to 19090 and 19080. The standalone PostgreSQL acceptance script retains its own 9090 and 9080 defaults. Do not start both PostgreSQL profiles against the same host ports at the same time.

Override the PostgreSQL host ports through environment variables before launching the demo. The `--port` option changes only the Proxima Engine listener; the other four services use their corresponding environment variables:

```bash
PROXIMA_ENGINE_HOST_PORT=16440 \
PROXIMA_POSTGRES_HOST_PORT=15440 \
PROXIMA_PGBOUNCER_HOST_PORT=16441 \
PROXIMA_METRICS_HOST_PORT=19040 \
PROXIMA_DASHBOARD_HOST_PORT=19041 \
bash scripts/proxima-enterprise-demo.sh --database postgres
```

Choose five distinct free ports. The example values are illustrative; all five services must use distinct free ports.

### Provider environment configuration

Create a private shell environment file outside the repository, then source it before running the demo. Do not commit the file:

```bash
mkdir -p "$HOME/.config/proxima"
chmod 700 "$HOME/.config/proxima"
nano "$HOME/.config/proxima/enterprise-demo.env"
chmod 600 "$HOME/.config/proxima/enterprise-demo.env"
source "$HOME/.config/proxima/enterprise-demo.env"
```

Add only the credentials for the provider profiles you intend to run. Example variable names:

```bash
MSSQL_SA_PASSWORD='use-a-disposable-strong-password'
ORACLE_PASSWORD='use-a-disposable-strong-password'

AWS_REGION='us-east-1'
AWS_PROFILE_TENANT_A='proxima-tenant-a-test'
AWS_PROFILE_TENANT_B='proxima-tenant-b-test'
DYNAMODB_TEST_TABLE='proxima-tenant-acceptance'
DYNAMODB_PARTITION_KEY='tenant_id'
DYNAMODB_SORT_KEY='record_id'

ELASTICSEARCH_URL='https://your-disposable-elasticsearch-endpoint'
ELASTICSEARCH_ADMIN_USER='your-test-admin'
ELASTICSEARCH_ADMIN_PASSWORD='your-test-password'

OPENSEARCH_URL='https://your-disposable-opensearch-endpoint'
OPENSEARCH_ADMIN_USER='your-test-admin'
OPENSEARCH_ADMIN_PASSWORD='your-test-password'
```

Use your actual dedicated test endpoints and secrets. The endpoint strings above are examples of variable placement, not live services. The MySQL and MariaDB fixtures create disposable local root passwords when the corresponding variables are absent.

## 4A. Configure live workload identities for every provider

The acceptance suites and live workload profiles have separate responsibilities. The acceptance suite runs the provider's tenant-security assertions. The live workload opens real native client sessions using the tenant identities in your benchmark configuration and measures provider read round trips under the selected concurrency.

Create a private configuration file from the checked-in template:

~~~bash
mkdir -p "$HOME/.config/proxima"
chmod 700 "$HOME/.config/proxima"
cp scripts/provider-bench-config.example.json "$HOME/.config/proxima/provider-bench-config.json"
chmod 600 "$HOME/.config/proxima/provider-bench-config.json"
~~~

The template contains two tenant entries per provider and uses environment-variable references for credentials. The runner expands those references from the current process environment. Keep the actual credentials in a private environment file or secret manager; do not commit the populated JSON or environment file.

Install the native client libraries in the same Python environment that runs the demo:

~~~bash
python3 -m pip install -r scripts/requirements-provider-bench.txt
~~~

The provider profile object is an array of tenant connections. Each entry must contain a unique tenant_id and the credentials or connection details for that tenant. The number of entries must be at least the --tenants value for every selected provider. A tenant entry must use that tenant's own database identity, database, schema, keyspace, Redis ACL identity, IAM principal, API key or search role. Do not duplicate one administrator credential under multiple tenant IDs.

### Connection profile fields

| Provider | Required fields per tenant entry | Live operation |
|---|---|---|
| PostgreSQL | dsn | Configured read-only SQL query; defaults to SELECT 1 |
| CockroachDB | dsn | Configured read-only SQL query; defaults to SELECT 1 |
| MySQL 8 | host, username, password, optional port and database | Configured read-only SQL query; defaults to SELECT 1 |
| MariaDB | host, username, password, optional port and database | Configured read-only SQL query; defaults to SELECT 1 |
| MongoDB | uri, database, collection | Tenant-filtered find_one when collection is configured; otherwise native ping |
| Redis | url | GET for configured probe_key; otherwise native PING |
| Microsoft SQL Server | connection_string | Configured read-only SQL query; defaults to SELECT 1 |
| SQLite | path | Configured read-only SQL query; defaults to SELECT 1 |
| Oracle Database | username, password, dsn | Configured read-only SQL query; defaults to SELECT 1 FROM DUAL |
| Amazon DynamoDB | profile, region, table, key | GetItem using the tenant IAM profile |
| Apache Cassandra | username, password, keyspace and optional hosts / port | Configured probe_query; defaults to a native cluster query |
| Elasticsearch | url, api_key or username / password, and preferably index | Search request against the tenant's configured index |
| OpenSearch | url, username, password, optional CA file and index | Search request against the tenant's configured index |

The example file at scripts/provider-bench-config.example.json shows the exact JSON shape and environment variable names for all 13 providers. It includes tenant A and tenant B connection entries for each provider. Add the remaining tenant objects when increasing the tenant target. For SQL providers, an optional query field can select a provider-specific read-only query. For MongoDB, configure the tenant's collection and optional tenant filter. For Redis, configure a tenant-scoped probe_key. For Cassandra, configure a read-only probe_query. For Elasticsearch and OpenSearch, configure the tenant index and a tenant-scoped search query.

### Environment variables used by the template

| Provider | Environment variables |
|---|---|
| PostgreSQL | PROXIMA_BENCH_POSTGRES_DSN_A, PROXIMA_BENCH_POSTGRES_DSN_B |
| CockroachDB | PROXIMA_BENCH_COCKROACH_DSN_A, PROXIMA_BENCH_COCKROACH_DSN_B |
| MySQL | PROXIMA_BENCH_MYSQL_HOST, PROXIMA_BENCH_MYSQL_USER_A/B, PROXIMA_BENCH_MYSQL_PASSWORD_A/B, PROXIMA_BENCH_MYSQL_DATABASE_A/B |
| MariaDB | PROXIMA_BENCH_MARIADB_HOST, PROXIMA_BENCH_MARIADB_USER_A/B, PROXIMA_BENCH_MARIADB_PASSWORD_A/B, PROXIMA_BENCH_MARIADB_DATABASE_A/B |
| MongoDB | PROXIMA_BENCH_MONGODB_URI_A/B, PROXIMA_BENCH_MONGODB_DATABASE_A/B |
| Redis | PROXIMA_BENCH_REDIS_URL_A/B |
| Microsoft SQL Server | PROXIMA_BENCH_SQLSERVER_CONNECTION_A/B |
| SQLite | PROXIMA_BENCH_SQLITE_PATH_A/B |
| Oracle Database | PROXIMA_BENCH_ORACLE_USER_A/B, PROXIMA_BENCH_ORACLE_PASSWORD_A/B, PROXIMA_BENCH_ORACLE_DSN |
| Amazon DynamoDB | PROXIMA_BENCH_DYNAMODB_PROFILE_A/B, PROXIMA_BENCH_DYNAMODB_TABLE, AWS_REGION |
| Apache Cassandra | PROXIMA_BENCH_CASSANDRA_HOST, PROXIMA_BENCH_CASSANDRA_USER_A/B, PROXIMA_BENCH_CASSANDRA_PASSWORD_A/B, PROXIMA_BENCH_CASSANDRA_KEYSPACE_A/B |
| Elasticsearch | PROXIMA_BENCH_ELASTICSEARCH_URL, PROXIMA_BENCH_ELASTICSEARCH_API_KEY_A/B |
| OpenSearch | PROXIMA_BENCH_OPENSEARCH_URL, PROXIMA_BENCH_OPENSEARCH_USER_A/B, PROXIMA_BENCH_OPENSEARCH_PASSWORD_A/B, PROXIMA_BENCH_OPENSEARCH_CA_FILE |

Example private environment setup:

~~~bash
nano "$HOME/.config/proxima/enterprise-demo.env"
chmod 600 "$HOME/.config/proxima/enterprise-demo.env"
source "$HOME/.config/proxima/enterprise-demo.env"
~~~

Set the A and B variables to separate tenant-specific principals. For a multi-tenant scale run, create and provision the full tenant identity set on the provider first, then add one matching connection entry for each tenant. The benchmark deliberately fails when the selected tenant count exceeds the number of configured identities.

### Provider-specific read probes

The live profile measures the provider request using the configured tenant identity. SQL providers run a read-only query. MongoDB uses find_one against the tenant's collection when supplied. Redis reads a tenant-scoped key when supplied. DynamoDB issues GetItem using the tenant's IAM profile and partition key. Cassandra executes the configured read-only statement. Elasticsearch and OpenSearch issue a search against the configured tenant index. The runner records the operation and the provider-specific result alongside latency.

The acceptance scripts continue to run their own isolation assertions. Configure the live workload's connection profiles with the same tenant boundary that the acceptance suite verifies. Use only disposable test records and read-only benchmark statements; do not put destructive SQL, update, delete, index, or administrative commands in a query field.

## 5. Security scenarios shown

The provider acceptance scripts exercise provider-appropriate combinations of:

- Tenant A and Tenant B provisioning and own-tenant data access.
- Cross-tenant read and write denial.
- Unauthorized database, schema, keyspace, index or key-namespace access.
- Invalid authentication and privilege-escalation attempts.
- Tenant identity mapping through supported Proxima gateway paths.
- Database-native grants, roles, policies and namespace boundaries.

Shared Engine tests exercise signed emergency token binding, expiry, assignment and replay protections, together with break-glass audit outbox persistence and acknowledgement.

The PostgreSQL live profile additionally exercises signed tenant startup identities, own-tenant reads, cross-tenant read/write/update/delete probes, invalid identity cases, high-concurrency tenant sessions and durable break-glass audit events.

### Provider scenario coverage

The provider suites use the following concrete checks in the current repository:

| Provider | Own-tenant operation | Cross-tenant boundary | Additional checks |
|---|---|---|---|
| PostgreSQL | Signed tenant sessions and own-row reads | Cross-tenant read filtering and write/update/delete rejection | Missing, invalid, expired and tampered identity cases; live concurrency and durable break-glass audit |
| MySQL 8 | Own-database reads and prepared writes through the gateway | Cross-database read/write and database-switch rejection | Invalid password and post-denial tenant binding |
| MariaDB | Own-database reads and prepared writes through the gateway | Cross-database read/write and database-switch rejection | Invalid password and post-denial tenant binding |
| CockroachDB | Tenant-role reads through Proxima | RLS-filtered reads and denied cross-tenant writes | Signed tenant tokens and provider role policies |
| MongoDB | Own database reads through the gateway | Cross-database reads/writes and cross-database lookup rejection | Database enumeration, transaction admission and topology-field checks |
| Redis | Own-namespace reads and writes through TLS gateway | Tenant key namespace separation | Unsupported administrative command denial and invalid credential rejection |
| Microsoft SQL Server | Separate tenant database read/write | Cross-database access and tenant database switching | Elevated-role, impersonation and invalid-password checks |
| SQLite | Tenant file access under native provider tests | File path and symlink boundary checks | Local embedded-provider path handling |
| Oracle Database | Separate schema owner access | Cross-schema data visibility checks | Privilege and role inspection, including elevated privilege checks |
| Amazon DynamoDB | Own-partition GetItem access | Cross-partition GetItem and Query denial | Scan denial and distinct AWS IAM principal verification |
| Apache Cassandra | Own-keyspace reads and writes | Cross-keyspace read denial | Role grants and unauthorized schema operation denial |
| Elasticsearch | Tenant document search | DLS filtering and cross-index denial | FLS field restriction and cluster privilege denial |
| OpenSearch | Tenant document search | DLS filtering and cross-index denial | FLS field restriction and cluster privilege denial |

The shared Engine test group separately exercises emergency token validation and durable audit outbox persistence/acknowledgement. The PostgreSQL live profile exercises the emergency audit path against its live fixture. The current provider acceptance scripts do not execute a separate live break-glass workflow against every provider.

## 6. Performance and workload evidence

Performance numbers must be interpreted with their workload and provider context.

### PostgreSQL live workload

The PostgreSQL profile provisions the configured tenant identity population and opens real PostgreSQL protocol sessions through the Proxima listener and PgBouncer. It records observed request latency distributions, request throughput, peak active sessions and security-event outcomes. The default configuration requests 50,000 tenant identities and up to 25,000 concurrent client sessions. The report records observed concurrency separately from the configured target.

The PostgreSQL profile reports minimum, mean, p50, p90, p95, p99 and maximum latency for its measured security scenarios, along with request counts, throughput, observed concurrency and resource samples.

### Other providers

The current provider acceptance suites produce real provider-specific security assertions and suite execution durations. They do not yet emit a common provider-by-provider query latency and throughput benchmark. The consolidated report keeps suite duration separate from query latency and does not copy PostgreSQL measurements into other provider rows.

For a defensible performance comparison, record the Engine commit, provider version, host CPU and memory, connection/pool settings, tenant population, achieved concurrency, warm-up period, measured duration and operation mix alongside the latency percentiles. Compare providers only under documented, equivalent workload conditions.

## 7. Evidence and report structure

Each run creates a private directory similar to:

```text
verification-results/
└── enterprise-demo-<run-id>/
    ├── report.html
    ├── report.md
    ├── report.json
    ├── events.jsonl
    ├── provider-acceptance.log
    ├── provider-acceptance/
    │   └── tenant-security-<run-id>/
    │       ├── report.json
    │       └── provider-specific logs
    ├── postgresql-live-profile.log
    └── postgresql-live-profile/
        └── postgres-profile-<run-id>/
            ├── report.json
            ├── events.jsonl
            └── measured workload artifacts
```

- `report.html`: shareable provider result overview.
- `report.md`: engineering summary, provider matrix and PostgreSQL workload results.
- `report.json`: machine-readable run manifest, provider outcomes, shared checks and workload configuration.
- `events.jsonl`: timestamped observed process output.
- Provider logs: the native test output for diagnosing each provider.
- PostgreSQL live artifacts: request-level measurements and audit evidence emitted by that workload.

The provider matrix uses PASS, FAIL, BLOCKED and NOT RUN. The runner exits with a non-zero status when the selected catalog is incomplete or a test fails. Keep the full local evidence directory for engineering review; redact credentials and customer data before publishing logs.

## 8. Recommended recording outline

A clear 12–20 minute recording can follow this sequence:

1. Show the public repository and supported database catalog.
2. Clone the repository into a clean working directory.
3. Show the exact one-command entry point and environment checks.
4. Run the full provider selection and show the provider result matrix.
5. Open the relevant provider logs and demonstrate Tenant A/B isolation.
6. Show representative invalid identity and unauthorized access attempts.
7. Show the shared break-glass token and audit test results.
8. Show the PostgreSQL live workload ramp, latency distributions, throughput and observed concurrency.
9. Open the HTML and JSON reports and show the run ID and commit.
10. Explain provider-specific prerequisites and how another engineer can reproduce the run.

Keep the terminal output and report visible. Show the exact provider selected for each test and the actual outcome emitted by that test.

## 9. Ports and local services

The PostgreSQL live profile uses these default host ports:

| Service | Host port |
|---|---:|
| Proxima PostgreSQL listener | 6432 |
| PostgreSQL | 15432 |
| PgBouncer | 16432 |
| Metrics | 19090 |
| Dashboard | 19080 |

Provider acceptance fixtures also use provider-specific ports, including MySQL 3306, MariaDB 3308, MongoDB 27017, Redis 6389 upstream / 6380 gateway, CockroachDB 26257, SQL Server 1433, Oracle 1521 and Cassandra 19042. Elasticsearch and OpenSearch use the configured HTTPS URLs.

The scripts check their required ports before launching disposable fixtures. Stop only the conflicting test service or choose a free port where the profile supports an override.

## 10. Cleanup and safe operation

Provider fixture scripts own and remove the containers, temporary certificates, users, roles, indices, API keys and canary data they create. The PostgreSQL live profile removes its uniquely named Compose project, volumes and generated fixture by default. With `--keep-resources`, it retains only the PostgreSQL live profile resources and prints the cleanup command.

Use disposable databases, test accounts, synthetic records and dedicated AWS IAM principals. Never run destructive acceptance tests against production. Keep environment files and credentials out of Git. The runner redacts recognized credential values from captured process output; inspect artifacts before publishing them.

## 11. Troubleshooting

- Docker unavailable: start Docker Desktop or Docker Engine and verify `docker info` and `docker compose version`.
- Rust build failure: install stable Rust and Cargo, then run `cargo --version`.
- Provider blocked: read the provider result and its log for the exact missing tool, credential or port.
- SQL Server cannot start: verify `MSSQL_SA_PASSWORD` meets SQL Server password requirements and that port 1433 is free.
- Oracle cannot start: verify Docker memory allocation and `ORACLE_PASSWORD`; the initial image startup can take several minutes.
- DynamoDB authorization fails: verify distinct IAM principals, table key schema and the `dynamodb:LeadingKeys` policy.
- Search cluster returns 401/403 during setup: verify the administrator account, HTTPS endpoint and required security feature configuration.
- PostgreSQL live profile cannot bind: select a free Engine listener port with `--port` and check the other documented PostgreSQL profile ports.

## 12. Related engineering references

- [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)
- [Tenant isolation architecture](TENANT_ISOLATION.md)
- [Security architecture](SECURITY.md)
- [Database production verification](DATABASE_PRODUCTION_VERIFICATION.md)
- [Operations and metrics](OPERATIONS.md)
- [Individual provider guides](README.md#database-integration-guides)
