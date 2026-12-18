# Local release and 13-provider scale acceptance

The local release scripts do not invoke GitHub Actions and do not deploy anything.

## Repository release gates

From the Engine repository:

```bash
bash scripts/run-local-release-gates.sh
```

From the Cloud repository:

```bash
bash scripts/run-local-release-gates.sh
```

The scripts run formatting, workspace checks/tests, frontend and SDK checks, the local Terraform provider tests/build, and the repository's launch gates. They do not contact GitHub Actions.

## Real-provider acceptance

Use disposable provider instances and a profile file containing each provider's own endpoint, credentials and required native configuration. Do not reuse a single connection string for unrelated provider types. Start with `scripts/provider-live-profiles.example.json`, replace its environment placeholders and probe statements with your real tenant-scoped tables/collections/keys, and create a file containing one pre-provisioned tenant ID per line. Generate the full profile matrix with:

```bash
python3 scripts/generate-provider-live-profiles.py \
  --tenant-ids /secure/path/tenant-ids.txt \
  --templates /secure/path/provider-templates.json \
  --expected-tenants 50000 \
  --output /secure/path/provider-profiles.json
```

The generator creates one provider profile for each real tenant ID and sets restrictive file permissions. It does not create database tenants or probe records; those must already exist and be isolated in the real provider. The 13-provider orchestrator runs these keys separately: PostgreSQL, MySQL, MariaDB, CockroachDB, MongoDB, Redis, SQL Server, SQLite, Oracle, DynamoDB, Cassandra, Elasticsearch and OpenSearch.

Example staged run:

```bash
bash scripts/run-13-provider-live-acceptance.sh \
  --config /secure/path/provider-profiles.json \
  --tenants 100 \
  --concurrency 100 \
  --duration-seconds 60 \
  --warmup-seconds 10
```

Increase tenant population and concurrency in controlled stages. For the requested high-load run, pass `--tenants 50000 --concurrency 50000`. The script sets the worker limit to the requested concurrency and writes one JSON result per provider plus `summary.json`. A provider is not a pass if it was skipped, not configured, incomplete, or ran below the requested effective concurrency.

A 50,000-worker run can exhaust memory, process limits, database connection limits or local OS resources. The harness does not lower the requested count silently; it reports the observed worker limit and fails the provider run if the requested load was not reached. Record host specifications, provider versions, database settings, connection pools, workload duration, latency percentiles, errors and raw result files alongside any published benchmark.

## Provider-specific scripts

Use the dedicated real-provider scripts for deeper acceptance, including:

- PostgreSQL reference tenant isolation and session revocation.
- MySQL and MariaDB gateway isolation.
- CockroachDB version-aware RLS.
- MongoDB tenant roles and collection boundaries.
- Redis ACL users, key patterns and command allowlists.
- SQL Server tenant predicates and TDS gateway checks.
- SQLite tenant database/file boundaries.
- Oracle schema ownership and VPD requirements.
- DynamoDB IAM `LeadingKeys` conditions.
- Cassandra keyspace and role boundaries.
- Elasticsearch and OpenSearch separately, including their own native security plugins and DLS/FLS behavior.

External credentials and provider versions are deliberately supplied by the operator. A missing provider profile is reported as missing/incomplete, never as a passing test.


## PostgreSQL integration-test credentials

The disposable PostgreSQL integration test now reads its connection settings from environment variables instead of assuming the development password is identical on every machine.

Set these in WSL before running the Engine integration test. Use the actual credentials of the disposable test database; do not commit them:

```bash
export PROXIMA_TEST_DATABASE_HOST=127.0.0.1
export PROXIMA_TEST_DATABASE_PORT=5432
export PROXIMA_TEST_DATABASE_NAME=proxima_dev
export PROXIMA_TEST_DATABASE_USER=proxima
export PROXIMA_TEST_DATABASE_PASSWORD='YOUR_LOCAL_TEST_DATABASE_PASSWORD'

cargo test -p proxima-engine --test postgres_integration -- --nocapture
```

The test user must be allowed to create/drop the isolated `proxima_e2e` schema and create/alter the two disposable tenant roles. The test still uses separate tenant credentials through the Proxima listener. A password-authentication failure means the test database connection settings do not match the running PostgreSQL service; it is not a tenant-isolation assertion failure.
