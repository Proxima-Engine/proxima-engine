# Tenant-Isolation Security Model

## Purpose

This document defines the authorization boundaries between an authenticated principal, organization membership, tenant assignment and the physical database session established by Proxima Engine.

Authentication identifies a principal. Organization membership determines the organization within which the principal may act. Tenant assignment maps that organization to an authorized tenant and database target. Session binding ensures that a provider connection remains associated with the tenant context under which it was established.

A valid identity alone does not authorize access to every tenant. A tenant identifier supplied by a client is not an authorization decision.

## Authorization model

| Boundary | Required condition | Enforcement point |
|---|---|---|
| Principal authentication | Identity is validated by the configured authentication mechanism. | Authentication and token validation |
| Organization membership | Principal belongs to the organization that owns the requested tenant. | Cloud authorization and trusted Engine configuration |
| Tenant assignment | Tenant exists in the signed, current binding configuration delivered to the enrolled Engine node. | Engine configuration and binding validation |
| Provider authorization | Tenant maps to the configured provider principal, database/schema/file/namespace and permitted operations. | Provider adapter or protocol gateway |
| Physical session | Client session remains bound to the verified tenant and upstream provider authorization context. | Engine connection/session lifecycle |
| Authorization freshness | Expired, revoked, cleared or superseded state cannot authorize new work. | Token validation, revision checks and revocation state |
| Tenant transition | A connection authenticated for one tenant cannot be reassigned to another tenant. | Session disposal and new-session admission |
| Failure handling | Missing, malformed, expired, revoked, stale or conflicting authorization state is denied. | Admission and provider error handling |

## Session-binding invariants

1. Every admitted request resolves to one authenticated principal, organization and tenant.
2. Tenant ownership is checked against trusted organization and binding state.
3. A physical provider session is bound to the verified tenant and provider identity with which it was established.
4. A tenant switch requires a new tenant-bound upstream session. Existing physical sessions are never relabeled.
5. Expired or revoked authorization cannot be reused for a new session.
6. A stale revision cannot overwrite a newer tenant-binding or revocation revision.
7. A node acknowledgement is valid only for the exact configuration revision applied by that node.
8. A provider control that cannot be safely established is rejected rather than silently weakened.

## Provider-aware reference model

The Engine repository includes a bounded finite-state reference model at `crates/proxima-engine/tests/formal_isolation_model.rs`. It explores organization membership, tenant ownership, provider binding, physical-session assignment, tenant switching, identity expiry and clearing, monotonic binding revisions, revocation application and revision-bound acknowledgements across the thirteen supported database families.

The reference model executes selected authorization and session transitions across the supported provider profiles. Its results are recorded alongside the provider-specific runtime and acceptance tests for the database versions under evaluation.

Run the model:

```bash
bash scripts/verify-formal-isolation-model.sh
```

## PostgreSQL enforcement profile

For PostgreSQL, Proxima Engine validates signed tenant context, resolves the verified tenant to its configured PostgreSQL role and creates a tenant-bound upstream session.

PostgreSQL grants and Row-Level Security (RLS) enforce the role's database permissions. Tenant roles must not be superusers and must not have `BYPASSRLS`. Apply `FORCE ROW LEVEL SECURITY` where the schema requires table owners to remain subject to row policies.

Each accepted client connection remains bound to its own upstream session. When PgBouncer transaction pooling is used, the tenant-specific PostgreSQL role forms part of the pool identity so sessions for different tenant roles are not mixed.

The signed tenant-token session protocol described in [Tenant Credential Revocation and Session Enforcement](TENANT_CREDENTIAL_REVOCATION.md) governs enrolled PostgreSQL sessions. The other database integrations enforce tenant identity through their provider-specific authorization mechanisms and session controls.

See [PostgreSQL deployment](POSTGRESQL.md), [Tenant isolation walkthrough](TENANT_ISOLATION.md) and [Security architecture](SECURITY.md) for configuration and SQL examples.

## Session authorization and token revocation

For enrolled nodes using the Cloud-managed PostgreSQL tenant-token path, Engine registers active sessions against the SHA-256 fingerprint of the exact verified token.

The runtime session registry enforces these properties:

- A verified initial revocation snapshot is required before admission.
- A revoked token fingerprint cannot open a new session.
- Revoking a fingerprint cancels matching active sessions without cancelling sessions associated with other fingerprints.
- Applying an unchanged snapshot is idempotent.
- An expired snapshot authorization lease blocks new sessions and cancels registered active sessions.
- A late snapshot cannot reopen a lease that has already expired.
- Session removal updates the active-session inventory.

Implementation and focused tests: `crates/proxima-engine/src/session_registry.rs`.

Run focused tests:

```bash
cargo test -p proxima-engine session_registry::tests
```

Run the provider security verification suite:

```bash
bash scripts/verify-tenant-security.sh
```

The suite reports each provider result as PASS, FAIL, SKIP, NOT_IMPLEMENTED or REVIEW. A check that cannot execute because its service, credentials or permissions are unavailable remains unverified; it is not counted as a successful provider result.

For PostgreSQL transaction-pooling validation:

```bash
bash scripts/test-pgbouncer-pooling.sh
```

## Provider-specific enforcement

Each integration retains its native authorization model. The PostgreSQL signed tenant-token protocol is not a universal mechanism for revoking native database credentials.

| Provider | Tenant boundary |
|---|---|
| Amazon DynamoDB | IAM resource scope and tenant partition-key conditions |
| Apache Cassandra | Keyspace-scoped roles and permissions |
| CockroachDB | Native tenant roles, grants and version-supported row policies |
| Elasticsearch | Provider-native roles and tenant index authorization |
| Microsoft SQL Server | Tenant login and database assignment with native permissions |
| MongoDB | Database/collection-scoped identities and native authorization |
| MySQL / MariaDB | Tenant-specific upstream identities and database grants |
| OpenSearch | OpenSearch Security roles and tenant index authorization |
| Oracle Database | Dedicated schema owner and least-privilege grants; optional VPD |
| PostgreSQL | Tenant roles, grants, signed tenant context and Row-Level Security |
| Redis | Tenant ACL identities, key namespaces and command restrictions |
| SQLite | Protected database file, process and filesystem boundary |

Revocation and existing-session behavior differ by provider. The exact action, acknowledgement condition and residual session behavior are defined in [Tenant Credential Revocation and Session Enforcement](TENANT_CREDENTIAL_REVOCATION.md).

## Release evidence

A technical release record should identify the tested source commit, Engine version, Rust toolchain, database product/version, provider profile, configuration, executed test suite, result, evidence digest and known exclusions.

Protect tenant-signing keys, node identity material, database credentials and replay state. Restrict database, Engine status and metrics listeners to their intended callers. Use verified TLS for deployed environments and test restarts, upstream outages, token expiry, credential rotation and recovery.

The security model defines authorization and session invariants. Provider-backed tests establish behavior only for the provider versions, configurations and scenarios actually executed. Automated test and build results apply to the source revision and scenarios executed; they do not independently validate a customer's production deployment.
