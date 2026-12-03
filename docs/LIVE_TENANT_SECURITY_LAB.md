# Proxima Engine Live Tenant Security Lab

## Purpose

The Live Tenant Security Lab is the developer-facing, reproducible demonstration entry point for Proxima Engine. It provisions isolated test resources, starts the real provider runtime, drives real client-protocol requests, streams observed outcomes, measures latency and concurrency, and writes a machine-readable evidence bundle.

The lab is designed for local execution from a clean clone. It must never use production endpoints by default and must never report a planned, skipped, mocked, or unexecuted scenario as a successful attack rejection.

## User experience contract

The single entry point is:

```bash
bash scripts/verify-tenant-security.sh --demo
```

The demo mode accepts configuration for:

- Tenant population: default 50,000, configurable with --tenants (subject to PostgreSQL role-name and host-resource limits).
- Concurrent PostgreSQL client sessions: default 25,000, configurable with --concurrency.
- Session launch ramp: configurable with --ramp-interval-ms (default 1,000 ms between batches; set 0 to disable the delay).
- Provider selection: all or one provider with --database.
- Resource retention: --keep-resources preserves the owned PostgreSQL Compose project and private fixture directory for inspection; otherwise resources are removed on exit.
- Listener and disposable service ports: configurable through PROXIMA_*_HOST_PORT environment variables, with collision checks.
- Output directory: configurable with --output-dir.
- Provider-native external prerequisites and credentials are handled by the existing acceptance runner.

The PowerShell entry point is scripts/proxima-security-lab.ps1; it targets Windows PowerShell 5.1 and PowerShell 7, using WSL 2 when available or Git Bash plus Python 3 otherwise. Bash execution is supported on Linux and WSL.

## Tenant population and infrastructure model

Tenant population, active concurrency, and database-service count are three independent dimensions.

- The PostgreSQL live profile provisions 50,000 distinct PostgreSQL login roles, signed tenant identities, and protected marker rows by default.
- 25,000 concurrent workers means up to 25,000 real client sessions at the Proxima PostgreSQL listener, subject to host file-descriptor limits, Engine admission, PgBouncer capacity, and available resources.
- Database-service count is determined by the provider topology. A provider may use one disposable database service with many tenant roles/namespaces, or multiple database instances where the provider's isolation model requires it. The lab must state the topology it actually started.
- The lab must not create 50,000 containers as a side effect of the tenant-count setting. Any multi-instance topology must be an explicit, separately configurable infrastructure profile with resource estimates and confirmation.

Tenant IDs and workload assignments must be deterministic per run, namespaced by a unique run ID, and cleaned up only when the lab can prove ownership of the resources.

## Live event requirements

Every event shown in the terminal or written to JSONL must be derived from a real client request and its observed provider/runtime response. No synthetic success counters, simulated attack streams, or inferred rejection reasons are permitted.

Each event should include:

- Unix timestamp in milliseconds and run ID.
- Provider, scenario, tenant principal, target tenant, and operation.
- Request correlation ID.
- Actual outcome: ALLOWED, DENIED, FILTERED, ERROR, or UNEXPECTED_ALLOW/UNEXPECTED_DENIAL.
- Observed PostgreSQL SQLSTATE or authentication error text when available.
- Measured request latency in milliseconds.
- Whether the scenario's expected outcome was met.

Secrets, bearer tokens, passwords, private keys, raw customer data, and credential-bearing connection strings must never appear in event output.

The PostgreSQL integration test streams observed request events and progress to the terminal while writing JSONL. The top-level runner also streams actual provider-suite output. The PostgreSQL JSONL events and measured latency distributions feed the Markdown/HTML/JSON report; provider-suite durations are not represented as query latency.

## Attack and security scenario catalogue

Each provider adapter must declare which scenarios it can execute and the exact native operation used. A scenario is counted as covered only when a real provider request was sent and its response was observed.

### Tenant boundary

- Tenant A reads its own protected record: expected ALLOWED.
- Tenant B reads its own protected record: expected ALLOWED.
- Tenant A attempts to read Tenant B's protected record: expected DENIED or provider-enforced non-disclosure according to the provider's documented semantics.
- Tenant B attempts to read Tenant A's protected record: expected DENIED or provider-enforced non-disclosure according to documented semantics.
- Tenant A attempts cross-tenant create, insert, update, and delete operations.
- Tenant B attempts cross-tenant create, insert, update, and delete operations.
- Tenant A attempts namespace/database/schema/keyspace/index switching.
- Tenant B attempts namespace/database/schema/keyspace/index switching.
- Multi-tenant batch, multi-key, join/lookup, aggregation, prepared-statement, cursor, and transaction escape paths where supported by that provider.
- Enumeration of unauthorized databases, schemas, tables, indexes, keyspaces, or tenant namespaces.
- Re-check the attacker's own data after denials to verify the session remains correctly bound.

### Identity and policy enforcement

- Missing tenant identity.
- Malformed tenant identity.
- Invalid signature or credential.
- Tampered tenant identifier.
- Expired tenant token or credential.
- Unassigned tenant identity.
- Revoked tenant identity.
- Attempted identity/role impersonation.
- Attempted policy bypass through administrative commands, elevated roles, unsafe protocol features, or unsupported commands.
- Policy/configuration unavailable or stale, where the provider runtime exposes a safe, deterministic way to exercise this condition.
- Upstream unavailable, timeout, pool exhaustion, and reconnect behavior.
- Unknown or unsupported operations must follow the provider's documented fail-closed behavior.

### Break-glass

- Valid emergency credential for its assigned tenant, within the allowed lifetime.
- Expired emergency credential.
- Invalid signature or malformed emergency credential.
- Emergency credential presented for a different tenant.
- Replayed one-time nonce.
- Missing or invalid emergency assignment.
- Audit persistence failure and acknowledgement/recovery behavior where safely injectable.
- Confirm ordinary tenant isolation remains active during emergency access.

Break-glass events must be tied to the real Engine emergency-token verifier and durable audit path. The lab must not mint a display-only token or manufacture an audit event.

## Provider execution matrix

The lab must use each provider's real protocol or native authorization API, not a generic HTTP substitute.

| Provider | Real execution path | Tenant boundary model | Local service profile |
|---|---|---|---|
| PostgreSQL | PostgreSQL wire protocol through Proxima Engine | Signed tenant context, tenant roles, forced RLS | Disposable PostgreSQL plus optional PgBouncer |
| MySQL | MySQL protocol through Proxima MySQL gateway | Tenant identity registry and dedicated upstream database/account | Disposable MySQL 8 |
| MariaDB | MySQL-compatible protocol through Proxima gateway | Tenant identity registry and MariaDB grants | Separate disposable MariaDB 11.4 |
| CockroachDB | PostgreSQL wire protocol | Tenant roles and RLS | Disposable CockroachDB 25.2 |
| MongoDB | MongoDB wire protocol through Proxima gateway | SCRAM identity mapped to tenant database and native roles | Disposable MongoDB 8 |
| Redis | RESP2 through Proxima Redis gateway | Tenant principal, key namespace rewrite, Redis ACL | Disposable Redis with TLS/ACL |
| Microsoft SQL Server | Native SQL client and/or Proxima TDS gateway where supported | Database/login boundary and least-privilege permissions | Disposable SQL Server 2022; sqlcmd/client prerequisites |
| SQLite | Native embedded provider path | Per-tenant files and filesystem boundary | Local disposable directory; no database server |
| Oracle Database | Native Oracle client/runtime | Schema owner and least-privilege grants | Oracle Free 23 container |
| Amazon DynamoDB | AWS SDK against real AWS IAM authorization | IAM LeadingKeys partition-key condition | Explicit opt-in AWS test account and two distinct tenant principals |
| Apache Cassandra | CQL against authenticated Cassandra | Keyspace-per-tenant roles and grants | Disposable Cassandra 5 with authentication/authorization enabled |
| Elasticsearch | Elasticsearch Security API and tenant credentials | Native roles and index/document/field restrictions | Explicitly configured disposable HTTPS cluster |
| OpenSearch | OpenSearch Security plugin/API and tenant credentials | Native roles and index/document/field restrictions | Explicitly configured disposable HTTPS cluster |

A provider is not marked LIVE-READY merely because a helper unit test or build succeeds. The report must show provider-level states such as LIVE ACCEPTANCE, BUILD/UNIT ONLY, EXTERNAL SERVICE REQUIRED, CREDENTIALS REQUIRED, NOT IMPLEMENTED, or SKIPPED.

DynamoDB requires a real AWS IAM authorization test; DynamoDB Local is not a substitute for IAM LeadingKeys. Elasticsearch and OpenSearch require real security-enabled HTTPS clusters. SQLite is an embedded file runtime, not a server process. These differences must be visible in the report.

## Load and performance model

The lab measures, rather than predicts:

- Offered request rate and completed request rate.
- In-flight workers and connection counts where observable.
- Allowed, denied, provider errors, transport errors, and unexpected outcomes.
- Throughput (requests/second).
- Latency p50, p90, p95, p99, max, and mean.
- Per-provider and per-scenario latency distributions.
- Connection establishment, pool wait, timeout, retry, and saturation observations when instrumented.
- Tenant population provisioned, tenant identities exercised, and distinct tenants reached.
- Resource observations available from the local runtime (CPU/memory and provider metrics where accessible).

The default load profile should ramp concurrency in bounded stages instead of immediately launching 25,000 workers. The user can configure the target concurrency and ramp. The runner must validate available resources, expose the planned profile, and support a smaller smoke profile before the full run.

Latency percentiles must be calculated from observed request durations using a documented percentile method. Per-provider percentiles must not be merged into one misleading number. A provider that was not run has no latency result.

## Evidence bundle

Each run writes a private, timestamped directory under `verification-results/` containing:

- `run.json`: configuration, source commit, OS/toolchain versions, resource topology, provider prerequisites, and summary.
- `events.jsonl`: sanitized request/response events.
- `metrics.json`: measured throughput, latency distributions, concurrency, and outcome counts.
- `report.md` and `report.html`: readable run summary and provider breakdown.
- Per-provider stdout/stderr logs and cleanup manifest.

The report includes the exact command, run ID, commit SHA, provider image tags/versions, ports, tenant count, concurrency ramp, test duration, and any skipped scenarios. It must be safe to publish after a secrets/data redaction check.

## Safety and cleanup

- Refuse production-looking endpoints unless the user explicitly overrides a second safety confirmation.
- Use synthetic data and unique run-scoped resource names.
- Check port availability before starting services; never kill unrelated processes or containers.
- Track exact container IDs, Compose project names, volumes, files, and cloud canary keys created by this run.
- Clean up only resources created by this run. Preserve resources when keep-resources is selected.
- Never delete user databases, volumes, credentials, or existing containers.
- Never expose secrets in logs or reports.
- Do not trigger GitHub Actions as part of local execution.

## Implementation sequence

1. Add a stable demo-mode CLI and configuration validation without changing the existing acceptance-mode behavior.
2. Build a structured event/reporting layer and instrument the existing PostgreSQL real-client fixture first.
3. Expand PostgreSQL fixture provisioning and workload to configurable tenant population and staged concurrency; add per-request latency and live attack events.
4. Add provider adapters one by one, instrumenting each existing real integration suite and adding provider-native negative scenarios.
5. Add emergency-token scenarios using the Engine's real verifier and audit outbox.
6. Add PowerShell 5.1/7 wrapper, HTML report, and cross-platform smoke tests.
7. Validate each provider on its required local or external service, record actual evidence, and only then mark its scenarios live-ready.

The existing acceptance runner remains available and unchanged as the deterministic suite orchestrator. Demo mode is a separate execution mode sharing the same repository entry point and evidence conventions.


## Implemented execution profile

The current executable implementation is deliberately split into two layers:

1. High-scale PostgreSQL live profile — scripts/run-postgres-live-tenant-lab.sh, invoked automatically by demo mode when the provider selection is all or postgres.
2. Universal provider acceptance matrix — the existing scripts/verify-tenant-security.sh provider suites, run by demo mode for the selected provider or all supported providers.

### PostgreSQL live profile

The live profile starts a unique disposable Compose project containing PostgreSQL 17, PgBouncer and Proxima Engine. It generates a private 50,000-entry PgBouncer auth file and 50,000 unique signed tenant identities. It creates one tenant role and one protected record per tenant in a single PostgreSQL service. PgBouncer transaction pooling caps upstream PostgreSQL server sessions at 64 independently of the configured client-session concurrency.

Each tenant identity receives a real PostgreSQL-wire connection through Proxima Engine and executes:
- own-tenant marker read;
- cross-tenant read against the next and previous tenant;
- cross-tenant insert against both neighboring tenants;
- cross-tenant update and delete attempts;
- attempted SET ROLE impersonation of another tenant;
- a row_security=off policy-bypass attempt;
- a post-denial read confirming the session remains bound to its original tenant.

The lab also attempts missing, expired, tampered and unprovisioned tenant credentials; valid, replayed, expired, overlong and wrong-tenant break-glass credentials. It also proves that a valid Tenant B emergency session cannot read or write Tenant A data, and requires durable audit events for both successful emergency sessions.

The test emits a JSONL event for each observed request, with a run and request identifier, tenant and target, operation, outcome, observed PostgreSQL error code/message where applicable, and measured latency. It reports per-scenario p50/p95/p99, request count, throughput, completed tenant count, observed peak concurrent sessions, and one-second Docker CPU/memory/network/block-I/O samples. The 50,000 identities are database roles in one PostgreSQL service; they are not 50,000 database servers or containers.

### Other database providers

When --database all is selected, demo mode also runs the repository's existing provider-native acceptance suites for MySQL, MariaDB, CockroachDB, MongoDB, Redis, SQL Server, SQLite, Oracle, DynamoDB, Cassandra, Elasticsearch and OpenSearch. Their results remain provider-specific PASS/FAIL/SKIP outcomes from the actual suite processes. These suites currently use their existing provider fixtures and prerequisites; the 50,000-tenant and 25,000-session workload is the PostgreSQL reference profile, not a claim that every provider has independently run that scale profile.

DynamoDB still requires real AWS IAM principals and a test table. Elasticsearch and OpenSearch still require configured security-enabled HTTPS clusters. Those providers are never silently replaced with local mocks.

### Run commands

Linux/WSL:

```bash
bash scripts/verify-tenant-security.sh --demo
bash scripts/verify-tenant-security.sh --demo --database postgres --tenants 5000 --concurrency 500
```

Windows PowerShell 5.1 or PowerShell 7:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/proxima-security-lab.ps1
pwsh -NoProfile -File scripts/proxima-security-lab.ps1 -Database postgres -Tenants 5000 -Concurrency 500
pwsh -NoProfile -File scripts/proxima-security-lab.ps1 -Database postgres -Tenants 5000 -Concurrency 500 -KeepResources
```

For a 25,000-session Linux/WSL run, set the host descriptor limit high enough before launch, for example ulimit -n 65536. The runner checks the active shell limit and refuses to start the high-concurrency profile if it is too low. Reduce concurrency for smaller machines.

### Evidence and cleanup

The high-scale PostgreSQL profile writes events.jsonl, metrics.json, live-test.log, resource-samples.csv, report.md, report.json, copied break-glass audit event records, and break-glass-audit-count.txt under its run directory. The top-level demo writes an aggregate events.jsonl, full acceptance output, Markdown/HTML/JSON reports, and provider suite evidence. Generated signing tokens, tenant passwords, and the 50,000-entry PgBouncer auth file remain in a private temporary directory outside the repository and are removed when the owned Compose project is stopped.

The runner checks configured host ports (including duplicate port assignments) before starting, uses a unique Compose project name, and removes only that project's containers and volumes. A run-scoped signing key is generated for each disposable fixture; the developer's persistent .proxima-dev configuration is not read or changed. Streamed provider logs are redacted for common credential values and password/token/secret fields. It does not invoke GitHub Actions.
