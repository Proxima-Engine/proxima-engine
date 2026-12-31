# Verification and test guide

For provider-specific latency measurement procedures across all thirteen supported database systems, see the [Performance Benchmark Catalogue](PERFORMANCE_BENCHMARKS.md). The [PostgreSQL p99 benchmark guide](PERFORMANCE_OVERHEAD_BENCHMARK.md) is the PostgreSQL-specific direct-versus-Engine comparison. These performance tools are separate from tenant-isolation acceptance. This benchmark is separate from tenant-isolation acceptance and does not change runtime enforcement.

Use this guide to run the Engine test suite, exercise tenant isolation across PostgreSQL, MySQL, MariaDB, CockroachDB, MongoDB, Redis, SQLite, Oracle, the SQL Server TDS 7.4 gateway with tenant database-per-tenant authorization, Cassandra's keyspace-per-tenant profile, DynamoDB IAM policy helpers and Elasticsearch and OpenSearch native-role policy helpers, verify the Docker image build and PgBouncer transaction-pool separation, inspect runtime endpoints, and validate signed local evidence. Record the exact source commit and toolchain with each result.

## Unified tenant-security acceptance
## Bounded formal reference model

Run the provider-aware identity and revocation model:

```bash
bash scripts/verify-formal-isolation-model.sh
```

The model explores the shared tenant-boundary invariants across all thirteen
provider families. It complements, but does not replace, real-provider
acceptance. The unified runner executes it automatically and records a
separate `formal_model` result.


For the developer-facing one-command tenant A/B, cross-tenant attack, break-glass and fail-closed workflow across supported providers, use the [Tenant Security Acceptance guide](TENANT_SECURITY_ACCEPTANCE.md) and run `bash scripts/verify-tenant-security.sh` from the repository root. The runner records PASS, FAIL and SKIP separately and writes JSON and Markdown evidence.

## Verification workflow

```mermaid
flowchart TD
  Source[Engine source and configuration] --> Rust[Unit and integration tests]
  Rust --> Provider[Provider-specific tenant acceptance tests]
  Provider --> Runtime[Provider runtime, health and metrics checks]
  Runtime --> Evidence[Attestation and recorded evidence]
  Evidence --> Review[Review commit, configuration and results]
```

## 1. Run Rust tests and build the release binary

```powershell
cargo fmt --all
cargo check --workspace --all-targets
cargo test -p proxima-engine --lib
cargo test -p proxima-engine --bin proxima-engine
cargo build -p proxima-engine --release
```

The library and binary test commands run the Engine unit suites without requiring a live database. The integration tests under `tests/` are separate and must be run only after their corresponding disposable provider service is running.

The PostgreSQL-backed integration test connects to a local PostgreSQL service at `127.0.0.1:5432` using:

- Database: `proxima_dev`
- User: `proxima`
- Password: `proxima-dev-only`

Start a disposable PostgreSQL 17 instance:

```bash
docker run --rm --name proxima-ci-postgres \
  -e POSTGRES_USER=proxima \
  -e POSTGRES_PASSWORD=proxima-dev-only \
  -e POSTGRES_DB=proxima_dev \
  -p 127.0.0.1:5432:5432 postgres:17
```

Keep it running in one terminal, then run the integration test in another PowerShell window:

```powershell
cargo test -p proxima-engine --test postgres_integration -- --ignored
```

The integration test creates the `proxima_e2e` schema and tenant roles in that database. Use a disposable instance because the test drops and recreates its test schema.

The local test does not start PostgreSQL automatically. GitHub Actions provisions a service only when a workflow is run; this local handoff does not trigger Actions.

## 2. Run the two-tenant acceptance test

```bash
bash scripts/test-two-tenants.sh
```

This acceptance script creates two non-superuser tenant roles, enables RLS, starts the Engine with tenant-token enforcement, and checks:

- Tenant A sees only Tenant A's record.
- Tenant B sees only Tenant B's record.
- Tenant A's cross-tenant read returns zero rows.
- Tenant A's cross-tenant write is rejected.
- An invalid tenant token is rejected.

The script runs against the disposable PostgreSQL service configured by CI. Use a disposable local database with the documented credentials when running it manually.

## 3. Run the PgBouncer tenant-pool integration test

```bash
bash scripts/test-pgbouncer-pooling.sh
```

This dedicated integration test starts an isolated Docker Compose project containing PostgreSQL, PgBouncer 1.24.1, and Proxima Engine. It generates signed tenant tokens, provisions two least-privilege tenant roles, and exercises the Engine-to-PgBouncer-to-PostgreSQL path.

The test verifies:

- Tenant A and Tenant B each read only their own records.
- Five sequential connections for Tenant A reuse the same PostgreSQL backend PID.
- Five sequential connections for Tenant B reuse the same PostgreSQL backend PID.
- Tenant A and Tenant B use distinct PostgreSQL backend PIDs and separate role-specific PgBouncer pools.
- Cross-tenant reads return zero rows for both tenants.
- A cross-tenant write is rejected by RLS.
- Missing and invalid tenant tokens are rejected.

The test uses an isolated Compose project and removes its own containers and volumes on exit. Stop any other local stack using the same host ports before running it.

The recorded [PgBouncer evidence](../evidence/pgbouncer-transaction-pooling.txt) contains the earlier local execution environment and observed backend PID values.

## 4. Historical PostgreSQL validation evidence

The [historical PostgreSQL validation record](ENGINEERING_CASE_STUDY.md) documents the provider-specific test environment and the [published validation evidence](../evidence/engineering-validation-2026-11-09.md) contains its run summaries. These results describe that PostgreSQL environment; use the [Enterprise Demo Guide](ENTERPRISE_DEMO.md) for the current multi-provider verification workflow.

Run the repeatable suites from the repository root:

```bash
bash scripts/test-pgbouncer-pooling.sh
bash scripts/test-concurrent-tenant-isolation.sh
bash scripts/test-auth-recovery.sh
```

The completed runs verified:

- PgBouncer transaction pooling reused each tenant role's backend, maintained separate tenant-role pools, denied cross-tenant reads and writes, and rejected missing or invalid tenant context.
- 100 of 100 tenant checks passed with at most 25 concurrent client processes.
- 1,000 of 1,000 tenant checks passed with at most 50 concurrent client processes; every tenant resolved to its expected PostgreSQL role and exactly its own protected row.
- Valid signed tenant context authenticated; missing, malformed, tampered, and expired tokens were rejected.
- After Engine restart, a still-valid token authenticated and an expired token remained rejected.

The RLS policy and role-attribute scenarios in the case study were executed against an isolated disposable database. Removing the tenant policy failed closed; a deliberately permissive policy and a mapped role with `BYPASSRLS` reproduced cross-tenant exposure; restoring the strict policy and `NOBYPASSRLS` restored the tenant row boundary.

The authentication/recovery test connected directly to the Engine endpoint. The PgBouncer path is verified separately by the pooling suite.

## 5. Verify local HTTP surfaces

With the [Quickstart](QUICKSTART.md) stack running:

```bash
curl -fsS http://127.0.0.1:9090/healthz
curl -fsS http://127.0.0.1:9080/api/status
curl -fsS http://127.0.0.1:9090/metrics
```

Then run a SQL query through port 6432. Health confirms that the HTTP handler responds; the SQL query exercises the PostgreSQL protocol path.

## 6. Verify an attestation ledger

The verifier checks the local hash-linked ledger and validates its signatures. Supply the same signing key, organization ID, and node ID used when records were created. The CLI reads the configured ledger path; it does not automatically extract credentials from the Engine identity JSON file.

```bash
export PROXIMA_ATTESTATION_LEDGER_PATH=data/proxima-attestations.jsonl
export PROXIMA_ORGANIZATION_ID='<recorded-organization-id>'
export PROXIMA_NODE_ID='<recorded-node-id>'
export PROXIMA_NODE_SIGNING_KEY_HEX='<64-hex-character-node-key>'
cargo run -p proxima-engine --bin proxima-attest-verify
```

- Exit code 0: one or more records were present and the chain verified.
- Exit code 2: no records exist or the chain is invalid.
- Exit code 1: the ledger could not be read or verification encountered an I/O/runtime error.

Configure the signing credential and required attestation settings before expecting records. See [Configuration](CONFIGURATION.md).

## 7. Generate an emergency token

The command-line tool issues a short-lived signed break-glass token for a tenant:

```bash
export PROXIMA_TENANT_SIGNING_KEY='<local-test-secret-at-least-32-bytes>'
cargo run -p proxima-engine --bin proxima-break-glass-token -- tenant_a 300
```

The maximum lifetime is 900 seconds (15 minutes). The Engine records used nonces in its replay directory and rejects token reuse. Keep generated tokens private and out of logs.

## 8. CI workflow

The [Rust CI workflow](https://github.com/Proxima-Engine/proxima-engine/actions/workflows/ci.yml) runs on pushes to `main` and pull requests targeting `main`. It provisions PostgreSQL 17, MySQL 8.0, MariaDB 11.4 and MongoDB 8; runs Rust and CLI suites; builds the release engine and released gateway binaries; and executes real two-tenant acceptance for MySQL, MariaDB, PostgreSQL, CockroachDB 25.2, MongoDB 8, and the Cassandra keyspace/role profile when its service job is enabled. It also exercises SQLite's embedded file boundary and Oracle's schema-per-tenant profile, plus the restricted Redis gateway and SQL Server tenant database/login isolation in their dedicated CI jobs. CI builds and packages the SQL Server TDS 7.4 gateway; its separately configured compatibility test is `scripts/test-sqlserver-tds-gateway.ps1`. DynamoDB's IAM `LeadingKeys` condition requires a real AWS-account test; DynamoDB Local is insufficient. Elasticsearch and OpenSearch require independent real-cluster acceptance for their respective security APIs and are not certified by helper unit tests. CI build/test success is not equivalent to all-thirteen-provider production acceptance.

A green workflow run is direct evidence that those configured checks passed for its commit. For deployment acceptance, also verify the target environment's TLS, database roles/RLS, network policy, persistence, and recovery procedures.

## Native provider helper boundaries

DynamoDB, Cassandra, Elasticsearch and OpenSearch helper modules do not by themselves provide a Cloud provisioning service or a universal wire gateway. DynamoDB policy output must be applied by a trusted AWS IAM provisioning identity and tested against real IAM. Cassandra CQL must be executed through a separate administrative session with per-tenant credentials stored and rotated securely. Elasticsearch and OpenSearch role descriptors must be applied through their distinct native security APIs, then bound to tenant-specific API keys/backend roles. These helpers are not a substitute for those lifecycle executors.

## Evidence record

For each verification run, record:

- Exact Git commit SHA and container image digest, when applicable.
- Operating system, CPU architecture, Rust toolchain, and container runtime versions.
- Test commands, exit status, and relevant output.
- PostgreSQL and PgBouncer versions and whether the database was disposable.
- Positive tenant access and denied cross-tenant access results.
- Backend PID observations for each tenant role.
- TLS validation and connection behavior for the target environment.
- Attestation verifier command, trusted key fingerprint, organization/node context, and result.

Never include private keys, passwords, signed tokens, or customer data in published evidence.

## 8. Verify the Redis RESP2 tenant gateway

Build the gateway, then run the real Redis 7.4 TLS acceptance fixture:

    cargo build -p proxima-engine --bin proxima-redis-gateway
    bash scripts/test-redis-tenant-gateway-ci.sh

The script creates a disposable TLS-enabled Redis server, provisions two upstream ACL users with tenant-specific key patterns, starts the gateway with two client identities, and tests overlapping keys, multi-key rewriting, raw-prefix injection attempts, denied administrative commands, and invalid client credentials. It uses Docker, OpenSSL, redis-cli with TLS support, and host ports 6380 and 6389. The script removes its temporary Redis container on exit.

The gateway currently supports only its documented RESP2 command allowlist. RESP3, transactions, scripting, Pub/Sub, blocking commands, and arbitrary Redis client compatibility are not supported.

## 9. Verify the SQL Server TDS gateway and tenant database isolation

Proxima Engine includes a SQL Server TDS 7.4 gateway. It accepts SQL Server client connections, terminates client TLS, validates the LOGIN7 principal and requested database against the tenant assignment registry, then opens a separately certificate-verified TLS connection to the assigned SQL Server. SQL Server remains the database engine: it authenticates the tenant login and enforces that login's database permissions. The resulting boundary combines gateway-level tenant/login/database assignment checks with SQL Server's native database-per-tenant and least-privilege controls. This is not a shared-database RLS profile.

Build the gateway:

    cargo build -p proxima-engine --bin proxima-sqlserver-tds-gateway

Run the native SQL Server tenant-principal acceptance fixture against a disposable SQL Server 2022 instance. It binds the test service to 127.0.0.1:1433 and uses sqlcmd 18:

    bash scripts/test-sqlserver-tenant-isolation-ci.sh

Set `MSSQL_SA_PASSWORD` to the disposable instance's administrator password. The test creates two dedicated databases and SQL logins, checks tenant-specific CRUD, and verifies that cross-database reads, database switching, schema creation, login impersonation, and invalid credentials are denied. It drops and recreates its named test databases and logins; never run it against production.

For end-to-end TDS gateway compatibility, run the separately configured test:

    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test-sqlserver-tds-gateway.ps1

That test requires a running gateway and SQL Server endpoint plus the `PROXIMA_SQLSERVER_TDS_TEST_SERVER`, tenant A/B usernames, passwords and database environment variables documented in the script. It checks successful tenant routing, rejection of a cross-tenant initial database request, and SQL Server denial of a database switch. The gateway also enforces a configurable concurrent-session limit and bounded connection/handshake deadlines. Keep both TLS legs certificate-verified and retain provider-side least-privilege provisioning.


## 10. Verify SQLite tenant-file isolation

The SQLite profile uses a trusted application-resolved tenant ID and a separate database file for each tenant. Run the focused suite:

    cargo test -p proxima-engine sqlite_tenant

The tests verify independent tenant data files, traversal-resistant identifiers, symlink rejection, and owner-only Unix directory/file permissions. SQLite has no server-side database roles; do not expose the raw connection to untrusted callers or rely on filesystem permissions to isolate mutually hostile processes running under the same OS identity. See [SQLite tenant isolation](SQLITE_TENANCY.md).

## 11. Verify Oracle schema-per-tenant isolation

Run the real Oracle Free 23 acceptance fixture with Docker available:

    ORACLE_PASSWORD='a-long-random-local-test-password' bash scripts/test-oracle-tenant-isolation-ci.sh

The test creates two schema owners with separate credentials and bounded tablespace quotas, verifies each tenant's local CRUD, and confirms that cross-schema reads and DBA role activation are denied. It destroys the disposable Oracle container on exit. See [Oracle tenant isolation](ORACLE_TENANCY.md).


## 12. Verify Elasticsearch native tenant roles

Run the real-cluster acceptance script against a disposable HTTPS Elasticsearch cluster with the required DLS/FLS feature entitlement:

    bash scripts/test-elasticsearch-tenant-isolation.sh

It creates two tenant API keys with independent index namespaces, then checks tenant-local reads, shared-index DLS filtering, FLS redaction, cross-index denial and cluster-privilege denial. The script invalidates its API keys and removes test indices on exit. It requires curl and jq. OpenSearch is not covered by this script and must be tested independently against its Security plugin.


## 13. Verify OpenSearch native Security roles

Run the separate OpenSearch Security-plugin acceptance script against a disposable HTTPS cluster:

    bash scripts/test-opensearch-tenant-isolation.sh

It creates two internal users, backend-role mappings and native Security roles, then verifies tenant-local reads, shared-index DLS filtering, FLS redaction, cross-index denial and cluster-privilege denial. It removes temporary users, mappings, roles and indices on exit. It requires curl, jq and openssl. This is independent from Elasticsearch acceptance.


## 14. Verify DynamoDB IAM LeadingKeys in AWS

The AWS acceptance script requires two distinct least-privilege AWS CLI profiles, a dedicated test table with tenant partition key, and AWS CLI v2:

    bash scripts/test-dynamodb-leading-keys-aws.sh

It verifies own-partition reads/writes, cross-tenant GetItem and Query denial, and Scan denial against real AWS IAM. DynamoDB Local is not an acceptable substitute. Use a disposable AWS account/table and never run the script against production data.

## Universal policy and evidence assurance

The Engine exposes a typed, fail-closed provider policy compiler in `universal_policy.rs`. It emits declarative provider profiles for the thirteen supported database families; it does not interpolate identifiers into SQL or claim a provider has capabilities it does not have. Provider limitations are included in every plan. Run `cargo test -p proxima-engine universal_policy::tests` and `cargo test -p proxima-engine isolation_assurance::tests`.

`python3 scripts/run-isolation-chaos.py` creates a deterministic fault-scenario manifest. Manifest entries remain `NOT_EXECUTED` until connected to a real runtime fault-injection adapter; this output is not test evidence and must never be counted as PASS.

The draft AP-TIS standard is at `docs/standard/AGATA-TENANT-ISOLATION-STANDARD-v1.md`. Compliance readiness mappings are in the Cloud repository at `docs/compliance/control-mappings.v1.json`; these are evidence crosswalks, not certifications.

The Cloud PostgreSQL integration test accepts `PROXIMA_TEST_PG_HOST`, `PROXIMA_TEST_PG_PORT`, `PROXIMA_TEST_PG_USER`, `PROXIMA_TEST_PG_PASSWORD`, and `PROXIMA_TEST_PG_DATABASE`. Its default local test credentials are `proxima` / `proxima-dev-only` / `proxima_dev` on 127.0.0.1:5432. Set these variables to match the disposable test instance before running the real PostgreSQL test.
