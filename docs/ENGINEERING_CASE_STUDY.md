# Engineering case study: multi-database tenant isolation and enforcement

**Agata Proxima · Proxima Engine · Engineering architecture and validation record**

Agata Proxima is a provider-aware database security and tenant-isolation platform spanning twelve database systems. Proxima Engine is the customer-deployed data plane: it operates between application services and the databases they already use, validates trusted tenant identity, resolves the provider-specific tenant binding, and applies the isolation controls supported by that database. It does not replace the database, require a database migration, or force applications to abandon their existing drivers.

The core engineering principle is consistent across the platform: **tenant identity must be established by a trusted application or service, and database access must be constrained by controls enforced at the provider boundary.** This is not one generic SQL filter applied to every database. PostgreSQL roles and Row-Level Security, MySQL grants, MongoDB database principals, Redis ACLs, SQL Server logins, filesystem boundaries, cloud IAM conditions and provider-native security APIs are distinct enforcement mechanisms. Proxima uses the mechanism appropriate to each provider.

This case study presents the multi-database architecture and the detailed real-service PostgreSQL validation record. It distinguishes implemented runtime integrations from provider acceptance evidence: a successful test on one database is not represented as proof that every provider has passed the same test suite.

## Twelve database systems. Provider-specific enforcement.

| Database system | Proxima integration model | Tenant enforcement boundary |
|---|---|---|
| PostgreSQL | PostgreSQL wire gateway | Signed tenant context, dedicated tenant roles, least-privilege grants and Row-Level Security |
| MySQL | MySQL protocol gateway | Authenticated tenant identity, fixed database binding and restricted upstream accounts |
| MariaDB | MySQL-compatible protocol gateway | Tenant identity binding, database assignment and MariaDB grants |
| CockroachDB | PostgreSQL wire-compatible gateway | Tenant roles and database-native row-level policies |
| MongoDB | OP_MSG protocol gateway | Authenticated SCRAM principal bound to a tenant database |
| Redis | RESP2 protocol gateway | Tenant key namespaces and Redis ACL identities |
| Microsoft SQL Server | TDS 7.4 protocol gateway | Tenant login identity, assigned database and SQL Server permissions |
| SQLite | Native embedded integration | Private database file per tenant, with path and filesystem controls |
| Oracle Database | Native provisioning integration | Dedicated tenant schema owners and least-privilege grants |
| Amazon DynamoDB | AWS-native IAM integration | Restricted table resources and tenant partition-key conditions |
| Apache Cassandra | Native provisioning integration | Tenant keyspaces, dedicated roles and restricted permissions |
| Elasticsearch / OpenSearch | Provider security API integration | Tenant index namespaces and provider-native roles and permissions |

These are provider-specific security boundaries, not interchangeable claims that every database implements PostgreSQL-style RLS. See [Multi-database architecture](ARCHITECTURE.md) and [Provider Runtime Reference](PROVIDER_RUNTIME_REFERENCE.md) for the detailed runtime paths and provider boundaries.

## The enforcement workflow

1. A trusted application backend authenticates the user and resolves organization and tenant membership. A tenant label supplied directly by an untrusted browser is not authorization.
2. The backend supplies tenant identity through the provider's supported server-side connection, token or credential flow.
3. Proxima Engine validates the identity and resolves it to the configured provider-specific tenant binding.
4. The relevant protocol gateway or native adapter constrains the request to that tenant's identity, database, schema, key namespace, file, table partition or index scope.
5. The database or service applies its own authorization controls as an independent enforcement layer.
6. Engine health, configuration state and available verification evidence are exposed through the configured operational workflow.

The Cloud control plane coordinates organization resources, database targets, tenant assignments, configuration delivery and node lifecycle. Customer database traffic remains in the customer-controlled data path between the application, Proxima Engine and the existing database service.

## Detailed real-service validation: PostgreSQL reference profile

The following results are the completed PostgreSQL engineering validation recorded on **9 November 2026**. They are explicitly PostgreSQL results, not a cross-provider acceptance run. Validation used real PostgreSQL processes, real SQL statements, Docker Compose services, signed tenant tokens, PgBouncer transaction pooling and synthetic tenant records in an isolated disposable environment.

### Results

| Test | Observed result |
|---|---|
| PgBouncer transaction pooling | Passed; tenant-role pools remained separate and backend reuse was verified |
| RLS policy removal | Failed closed; zero visible rows |
| Permissive RLS policy | Expected exposure reproduced; Tenant A read Tenant B's row and inserted a row labelled `tenant_b` |
| PostgreSQL `BYPASSRLS` | Expected exposure reproduced; Tenant A's mapped role saw all rows despite `FORCE ROW LEVEL SECURITY` |
| Strict policy and `NOBYPASSRLS` restored | Passed; Tenant A's row boundary was restored |
| 100 distinct tenant identities | 100/100 passed; maximum 25 concurrent client processes |
| 1,000 distinct tenant identities | 1,000/1,000 passed; maximum 50 concurrent client processes |
| Signed-token checks | Valid accepted; missing, malformed, tampered and expired tokens rejected |
| Engine recovery | Valid token authenticated after restart; expired token remained rejected |

### 1. Connection-pool isolation

The test exercised the Engine-to-PgBouncer-to-PostgreSQL path in transaction-pooling mode. Sequential connections for each tenant reused that tenant role's PostgreSQL backend. The two tenant roles used distinct backend processes and separate role-specific pools. Cross-tenant reads and writes were denied by RLS; missing or invalid tenant context was rejected.

```text
PASS: PgBouncer transaction pooling reused each tenant role's backend, kept tenant pools separate, denied cross-tenant reads/writes, and rejected invalid/missing tenant context.
Tenant A backend PID: 89
Tenant B backend PID: 104
```

Reproduce: `bash scripts/test-pgbouncer-pooling.sh`

### 2. Deliberate database-policy failure scenarios

The RLS tests ran against an isolated disposable database containing synthetic rows. They tested the intended configuration and deliberate security misconfiguration:

- **Strict baseline:** the policy exposed only Tenant A's own row.
- **Policy removed:** access failed closed and returned zero visible rows.
- **Permissive policy:** the exposure was reproduced; Tenant A read Tenant B's row and inserted a row labelled `tenant_b`.
- **`BYPASSRLS` enabled:** the mapped tenant role saw all rows despite `FORCE ROW LEVEL SECURITY`.
- **Configuration restored:** restoring `NOBYPASSRLS` and the strict policy restored Tenant A's row boundary.

```text
PASS: baseline RLS exposes only each tenant's own row.
PASS: removing Tenant A's policy failed closed (zero visible rows).
EXPECTED EXPOSURE: permissive RLS policy let Tenant A read Tenant B's row and insert a row labelled tenant_b.
Observed rows before insert: A-secret,B-secret
EXPECTED EXPOSURE: Tenant A's mapped PostgreSQL role has BYPASSRLS and can see all rows despite FORCE ROW LEVEL SECURITY.
Observed role and rows: proxima_tenant_tenant_a|A-inserted-into-B,A-secret,B-secret
PASS: restoring NOBYPASSRLS and the strict policy restored Tenant A's row boundary.
PASS: deliberate RLS misconfiguration scenarios reproduced in an isolated disposable database.
```

The result defines the enforcement boundary: Proxima verifies tenant identity and maps it to the tenant-specific PostgreSQL role; PostgreSQL policies and role attributes determine row visibility. Identity verification does not make unsafe database policy configuration safe. Production deployments require least-privilege tenant roles, strict policies and controlled role administration.

### 3. Validation across 1,000 distinct tenant identities

The test provisioned 1,000 distinct least-privilege PostgreSQL tenant roles and 1,000 synthetic records. It ran 100 tenant checks with at most 25 concurrent client processes, followed by 1,000 tenant checks with at most 50 concurrent client processes. Every check verified the expected PostgreSQL role and exactly that tenant's protected row.

| Measure | 100 tenants | 1,000 tenants |
|---|---:|---:|
| Checks passed | 100/100 | 1,000/1,000 |
| Failed checks | 0 | 0 |
| Maximum concurrent client processes | 25 | 50 |
| Elapsed time | 19.99 s | 220.92 s |
| Observed validation throughput | 5.00 checks/s | 4.53 checks/s |
| Client-command latency, median | 4.645 s | 10.932 s |
| Client-command latency, p95 | 6.855 s | 14.762 s |
| Client-command latency, maximum | 7.463 s | 18.385 s |

Both runs completed with zero failed checks. The concurrency scope is explicit: **50 concurrent client processes maximum, not 1,000 simultaneous open connections.** These timings describe this local test environment; they are not universal performance guarantees or a production capacity claim.

Reproduce: `bash scripts/test-concurrent-tenant-isolation.sh`

### 4. Signed-token validation and Engine recovery

The authentication test connected directly to the Engine endpoint in an isolated Compose environment. It checked valid, missing, malformed, tampered and expired tenant tokens, stopped the Engine, and then restarted it.

```text
PASS: valid signed token authenticated as proxima_tenant_tenant_a.
PASS: missing tenant token was rejected.
PASS: malformed tenant token was rejected.
PASS: tampered tenant-token signature was rejected.
PASS: expired tenant token was rejected.
PASS: database connection failed while the Engine was stopped.
PASS: Engine recovered; the still-valid signed token authenticated after restart.
PASS: expired token remained rejected after Engine recovery.
PASS: authentication and recovery scenarios completed.
SCOPE: disposable local Compose environment, synthetic tenant, and local signing key.
```

Reproduce: `bash scripts/test-auth-recovery.sh`

The recovery test connected directly to the Engine endpoint. PgBouncer transaction-pooling behavior was covered by the separate pooling test.

## Provider verification: evidence stays provider-specific

The twelve integrations share a security objective, but their acceptance requirements differ. Runtime activation, a successful build, a unit test, a mock and a real-service adversarial acceptance run are not equivalent evidence.

The repository verification model distinguishes build verification, protocol verification, isolation verification, operational verification, release-candidate verification and production deployment/observation. Each result is limited to the exact provider version, configuration and environment tested.

The current verification record makes these boundaries explicit:

- PostgreSQL and CockroachDB have provider-specific role, signed-context, TLS and forced-RLS verification paths.
- MySQL and MariaDB have separate compatibility and upstream-account verification paths.
- MongoDB registry coverage and upstream TLS/hello checks do not substitute for adversarial real-server SCRAM acceptance.
- Redis runtime checks cover configured ACL identities and namespace behavior; full provider acceptance remains tied to its dedicated real-service suite.
- SQL Server has a native lifecycle integration suite and a separate TDS gateway compatibility suite.
- SQLite checks per-tenant database files and filesystem boundaries.
- Oracle, Cassandra and DynamoDB have provider-specific provisioning, permission and revocation paths. DynamoDB tenant partition-key enforcement requires real AWS IAM evidence; DynamoDB Local alone is not sufficient.
- Elasticsearch and OpenSearch require secured-cluster checks for provider-native roles, index permissions and supported query and administrative paths.

A provider must not be labelled fully accepted merely because its runtime handler exists or its configuration can be activated. Where real-service acceptance prerequisites have not been exercised, that remains a separate verification gap. A skipped or unimplemented test is never a pass.

Use [Database Production Verification](DATABASE_PRODUCTION_VERIFICATION.md), [Provider Runtime Reference](PROVIDER_RUNTIME_REFERENCE.md) and [Tenant Security Acceptance](TENANT_SECURITY_ACCEPTANCE.md) for provider-specific commands, prerequisites and evidence requirements.

## What this engineering record establishes

Within its documented local test scope, the PostgreSQL reference run establishes that Proxima Engine validated signed tenant context before establishing a tenant-bound PostgreSQL session; mapped the verified identity to a dedicated PostgreSQL role; maintained role separation through PgBouncer transaction pooling; rejected missing, malformed, tampered and expired context; recovered after an Engine restart; and preserved the expected tenant-role and protected-row boundary across 1,000 distinct tenant identities under bounded concurrency.

The deliberate RLS failure scenarios establish that permissive policies and `BYPASSRLS` can expose tenant data. Secure operation therefore depends on correct Engine identity binding and correctly administered database-native permissions and policies.

At platform level, Proxima Engine provides provider-specific runtime integrations for twelve database systems. Acceptance evidence for each provider must be evaluated against that provider's own real-service suite and documented support profile. **This record does not claim that the PostgreSQL test results certify all twelve databases.** It presents the PostgreSQL evidence in detail and the multi-database enforcement architecture in which the other provider-specific validations belong.

## Reproduce the PostgreSQL reference validation

From the Proxima Engine repository root:

```bash
bash scripts/test-pgbouncer-pooling.sh
bash scripts/test-concurrent-tenant-isolation.sh
bash scripts/test-auth-recovery.sh
```

The RLS policy and role-attribute scenarios were run against an isolated disposable database. All validation used synthetic tenant data and local test credentials.

For the wider provider workflow, start with [Verification and test guide](VERIFICATION.md) and [Database Production Verification](DATABASE_PRODUCTION_VERIFICATION.md). Run each provider's real-service acceptance against the exact database version, credentials, TLS settings and deployment topology before making a provider-specific production acceptance claim.

---

**Agata Proxima · Proxima Engine**  
[Website](https://agataproxima.com) · [Repository](https://github.com/Proxima-Engine/proxima-engine) · [Demonstration video](https://github.com/user-attachments/assets/bca488eb-829c-4672-bbe9-b25878e5401c)
