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

Run the disposable integration harness from the Engine repository:

```bash
bash scripts/test-postgres-integration.sh
```

The script requires Docker, Cargo, OpenSSL and Python 3. It starts a temporary PostgreSQL 17 container bound to loopback on an ephemeral port, generates a random administrator password, exports the exact connection settings consumed by the integration test, explicitly enables destructive setup for that disposable database, runs the test and removes the container on exit.

The test creates or replaces the `proxima_e2e` schema and updates two dedicated tenant test roles. It refuses to run unless `PROXIMA_TEST_DATABASE_ALLOW_DESTRUCTIVE=YES` is set. Do not set that opt-in when pointing the test at a production or shared database.

For an existing disposable PostgreSQL instance, set `PROXIMA_TEST_DATABASE_HOST`, `PROXIMA_TEST_DATABASE_PORT`, `PROXIMA_TEST_DATABASE_USER`, `PROXIMA_TEST_DATABASE_PASSWORD` and `PROXIMA_TEST_DATABASE_NAME`, then set the destructive opt-in and run:

```bash
export PROXIMA_TEST_DATABASE_ALLOW_DESTRUCTIVE=YES
cargo test -p proxima-engine --test postgres_integration -- --nocapture
```

A password-authentication failure means the supplied credentials do not match the selected disposable PostgreSQL service; it is not a tenant-isolation assertion failure.
