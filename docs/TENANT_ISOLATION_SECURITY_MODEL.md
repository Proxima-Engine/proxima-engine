# Tenant-Isolation Security Model

## Overview

The Proxima Engine security model defines how authenticated identity, organization membership, tenant assignment and physical database sessions are related. These are separate authorization facts: a valid identity alone does not authorize access to every tenant, and changing tenant identity must not transfer authorization to an already-open physical database session.

The model is implemented through signed tenant-context validation, trusted tenant-binding configuration, provider-specific authorization and session lifecycle enforcement.

## Security properties

| Property | Enforcement rule |
|---|---|
| Organization membership | The authenticated principal must be associated with the organization that owns the requested tenant. |
| Tenant ownership | The requested tenant must be present in the Engine's trusted tenant configuration. |
| Session binding | An accepted database session is bound to its verified tenant identity and upstream authorization context. |
| Identity freshness | Expired, revoked or cleared identity cannot continue authorizing a stale session. |
| Tenant switching | A physical database session must not be reused under a different tenant identity. |
| Reauthentication | A new identity requires a new tenant-bound session; it cannot silently inherit an earlier session. |
| Fail-closed behavior | Missing, malformed, expired, revoked or conflicting context is rejected. |

## Bounded provider-aware reference model

The Engine repository includes an executable finite-state reference model at
`crates/proxima-engine/tests/formal_isolation_model.rs`. It explores the common
identity, tenant-binding, physical-session and revocation invariants against all
twelve supported database families: PostgreSQL, MySQL, MariaDB, CockroachDB,
MongoDB, Redis, Microsoft SQL Server, SQLite, Oracle Database, Amazon DynamoDB,
Apache Cassandra and Elasticsearch/OpenSearch.

The model checks organization membership, tenant ownership, provider binding,
tenant switching, stale physical sessions, identity expiry and clearing,
monotonic binding revisions, revocation application, and revision-bound
acknowledgements. A revocation request makes the modeled binding
non-authorizing before provider acknowledgement; a stale acknowledgement
cannot complete a newer revision.

This is a bounded reference model, not a proof of the Rust runtime, a database
server, or every possible production execution. Provider-specific acceptance
suites remain mandatory and establish only the tested provider version and
configuration. The model deliberately does not pretend that all databases
terminate pre-existing sessions with identical timing or semantics.

Run it directly:

```bash
bash scripts/verify-formal-isolation-model.sh
```

The unified tenant-security acceptance runner also executes it as the
`formal_model` case and records its result in the run report.

## PostgreSQL enforcement

For PostgreSQL, the Engine validates the signed tenant context, maps the verified tenant to its configured PostgreSQL role and establishes a tenant-bound upstream session.

PostgreSQL grants and Row-Level Security (RLS) enforce the database permissions for that role. Tenant roles should be non-superuser and must not have `BYPASSRLS`. Apply `FORCE ROW LEVEL SECURITY` where the schema requires it.

The Engine keeps each accepted client connection bound to its own upstream session. When PgBouncer transaction pooling is used, the tenant-specific PostgreSQL role is part of the pool identity, keeping different tenant roles in separate pools.

See [Security architecture](SECURITY.md) and [Tenant isolation walkthrough](TENANT_ISOLATION.md) for setup and SQL examples.

## Session authorization and revocation

For enrolled nodes using the Cloud-managed PostgreSQL tenant-token protocol, the Engine registers active sessions by the SHA-256 fingerprint of the exact verified token.

The runtime session registry enforces these invariants:

- An initial verified revocation snapshot is required before tenant-session admission.
- A token fingerprint present in the current revocation set cannot open a new session.
- Revoking a fingerprint cancels matching active sessions without cancelling sessions belonging to other fingerprints.
- Reapplying an unchanged snapshot is idempotent.
- An expired snapshot lease blocks new sessions and cancels active registered sessions.
- A late snapshot cannot reopen an authorization lease that has already expired.
- Unregistering a session removes it from the active-session inventory.

The implementation and focused unit tests are in `crates/proxima-engine/src/session_registry.rs`.

## Run the verification

Run the focused session-registry tests from the repository root:

```bash
cargo test -p proxima-engine session_registry::tests
```

Run the broader tenant security acceptance workflow:

```bash
bash scripts/verify-tenant-security.sh
```

The acceptance workflow runs the available provider-specific suites, records unavailable prerequisites as SKIP and produces consolidated Markdown and JSON evidence. A skipped provider suite is not a passing result.

For PostgreSQL pooling, run:

```bash
bash scripts/test-pgbouncer-pooling.sh
```

Run the repository checks before release:

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
```

Use disposable databases and synthetic tenant records for integration testing. See [Tenant Security Acceptance](TENANT_SECURITY_ACCEPTANCE.md) for provider prerequisites, individual provider commands, cleanup and report details.

## Provider enforcement

Each database integration retains its provider-specific authorization model. The PostgreSQL signed tenant-token revocation protocol is not a claim that Cloud token revocation automatically revokes native credentials inside every supported database.

For provider setup, configuration and verification, use the guides in the [documentation index](README.md):

- PostgreSQL: roles, grants and RLS.
- MySQL and MariaDB: tenant-specific upstream identities and database grants.
- CockroachDB: native tenant roles, grants and RLS.
- MongoDB: database-scoped identities and native authorization.
- Redis: tenant-bound sessions, key namespaces and ACL identities.
- Microsoft SQL Server: dedicated logins and database assignment.
- SQLite: protected database file per tenant.
- Oracle: dedicated schema owners and least-privilege grants.
- DynamoDB: IAM conditions tied to tenant partition keys.
- Cassandra: keyspace-scoped roles and grants.
- Elasticsearch and OpenSearch: native role and index authorization.

## Operational review

For a release review, retain the tested commit SHA, Rust toolchain version, provider acceptance reports, deployment configuration and Engine/container artifact digests.

Protect tenant signing keys, node identity material, database credentials and replay state. Restrict database, Engine status and metrics listeners to their intended callers. Use verified TLS for deployed environments and test restarts, upstream outages, token expiry, credential rotation and recovery.

The security model defines the identity and session invariants. Provider acceptance tests verify the corresponding implementation against the tested database version and configuration. CI results apply to the code and test scenarios executed by that run; they do not independently verify a customer's production deployment.
