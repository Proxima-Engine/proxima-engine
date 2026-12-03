# Proxima Engine — Enterprise Demo Specification

This specification defines the evidence required for a reproducible, multi-database tenant-security demonstration intended for CTOs, platform engineers, database engineers and application developers.

## Demo objective

A developer must be able to clone Proxima Engine, run one documented command, execute the supported provider profiles, and obtain a reproducible report containing security outcomes and measured performance. Results must come from real provider operations. A provider must never inherit another provider's result.

## Supported provider catalog

The enterprise demo covers all 13 supported providers independently:

1. PostgreSQL
2. MySQL 8
3. MariaDB
4. CockroachDB
5. MongoDB
6. Redis
7. Microsoft SQL Server
8. SQLite
9. Oracle Database
10. Amazon DynamoDB
11. Apache Cassandra
12. Elasticsearch
13. OpenSearch

Provider-specific security controls must be named in the report. Examples include row-level security, database roles and grants, gateway identity enforcement, IAM condition keys, keyspace permissions, and document- or field-level security. These controls are not interchangeable; the test must exercise the mechanism actually configured for that provider.

## Required security scenarios per provider

Each provider profile must report the outcome and evidence for every scenario it supports through the Proxima integration:

1. Provision independent Tenant A and Tenant B identities and canary records.
2. Tenant A reads and writes its own records.
3. Tenant B reads and writes its own records.
4. Tenant A attempts to read, insert, update and delete Tenant B records.
5. Tenant B attempts to read, insert, update and delete Tenant A records.
6. Missing tenant identity is rejected.
7. Malformed or tampered identity is rejected.
8. Expired identity is rejected.
9. Revoked identity is rejected where revocation is part of that provider's identity flow.
10. Identity/credential tenant mismatch is rejected.
11. Unauthorized tenant switching is rejected.
12. Security dependency failure is fail-closed: protected operations are denied.
13. Authorized break-glass access succeeds only within its configured scope and lifetime.
14. Expired, wrong-tenant, replayed or unauthorized break-glass credentials are rejected.
15. Break-glass activity creates a durable, queryable audit record.
16. Canary records are checked after attack attempts to prove denied writes did not modify or delete protected data.

A scenario is PASS only when its assertion and evidence are produced by the live provider profile. Unit tests may supplement these checks but do not replace live provider evidence. Provider-specific scenarios that genuinely do not apply must include a technical explanation and must not be silently counted as passed.

## Performance profile

Every provider must have a provider-appropriate measured workload. The runner must record the actual workload achieved, not just the requested target.

### Workload dimensions

- Tenant population: staged profiles such as 100, 1,000, 5,000, 10,000 and 50,000 identities, subject to provider and machine capacity.
- Concurrency: staged client levels, with configured and observed in-flight operations reported separately.
- Operations: authenticated tenant-scoped reads and writes, plus representative denied cross-tenant probes.
- Duration: warm-up interval, measured interval and cooldown/cleanup interval.
- Stability: sustained workload and burst workload.
- Failure behavior: provider restart or required security dependency interruption where the profile supports safe fault injection.

### Required measurements

For each provider and workload stage, record:

- Request/operation count and successful operations per second.
- p50, p90, p95, p99 and maximum latency.
- Successful, denied, unexpected-allow, unexpected-denial, timeout and error counts.
- Requested and observed concurrency.
- CPU and memory usage for the Engine and provider when measurable.
- Connection count, pool utilization and queue/wait time when measurable.
- Test duration, warm-up duration and achieved tenant population.
- Provider version, Engine commit, OS, CPU, memory, configuration and relevant runtime versions.

Latency must be measured around actual provider operations through the Proxima integration under test. Provider suite duration is not query latency. Synthetic values, copied PostgreSQL values and extrapolated provider results are prohibited.

## Reliability and operational evidence

The run should also capture:

- Engine health and readiness before, during and after the workload.
- Recovery time after supported restart/fault-injection scenarios.
- Connection saturation and back-pressure behavior.
- Resource consumption and error-rate changes during ramp-up.
- Cleanup confirmation for disposable resources.
- Credential redaction in console output and reports.

## Consolidated report contract

One run produces a private evidence directory containing:

- `report.html`: human-readable overview for a demo recording.
- `report.md`: concise engineering summary.
- `report.json`: machine-readable provider and scenario results.
- `events.jsonl`: timestamped observed events and measured operation samples or summaries.
- One provider directory per selected database with its native logs and artifacts.
- A run manifest containing commit, host, software versions, provider versions, configuration, workload and timestamps.

The report must show a 13-provider matrix with PASS, FAIL, BLOCKED and NOT RUN states. It must distinguish a provider acceptance result from a provider live-load result. The overall run must not be labelled complete when a required provider or required scenario did not execute.

## Recording sequence

1. Clone the repository and show the exact one-command entry point.
2. Show environment discovery and provider prerequisites.
3. Run the full 13-provider selection.
4. Show Tenant A/B own-tenant success and cross-tenant denial.
5. Show invalid identity and unauthorized tenant-switch rejection.
6. Demonstrate fail-closed behavior.
7. Perform an authorized break-glass action and retrieve its durable audit record.
8. Show the load ramp and live performance measurements.
9. Open the consolidated HTML report and inspect the JSON evidence.
10. Show the commit and exact command needed to reproduce the run.

The recording must retain visible provider failures and prerequisites. Do not edit a partial run into an apparent 13-provider PASS.

## Current implementation baseline on feat/live-tenant-security-lab

The branch currently provides:

- A single entry point: `bash scripts/verify-tenant-security.sh --lab --database all`.
- Provider acceptance-suite dispatch for the 13-provider catalog.
- Shared break-glass token and audit unit-test suites.
- A dedicated PostgreSQL live tenant workload with measured request latencies, concurrency observations and durable break-glass audit evidence.
- Markdown, HTML and JSON run reports plus timestamped process-output evidence.

The current runner does not yet execute the complete scenario matrix and a provider-specific measured performance profile for every provider. Its 50,000-tenant / 25,000-session live workload and optional pgbench benchmark are PostgreSQL-specific. Existing provider acceptance suites have different coverage and prerequisites; their elapsed suite durations are not provider query-latency measurements.

This baseline is recorded explicitly so the enterprise demo can be completed against the actual acceptance criteria above rather than presenting the current PostgreSQL workload as equivalent coverage for the whole catalog.
