# Tenant Credential Revocation and Session Enforcement

## Overview

Agata Proxima Cloud maintains the durable tenant-token issuance and revocation ledger and the desired lifecycle of every tenant-to-database binding. Enrolled Proxima Engine nodes authenticate signed token-revocation snapshots, enforce bounded authorization freshness on the PostgreSQL wire path, and reconcile provider-native tenant identity revocation for all twelve database families. These are related but distinct mechanisms: a signed PostgreSQL token snapshot is not itself a universal database credential revocation protocol.

The [Tenant-Isolation Security Model](TENANT_ISOLATION_SECURITY_MODEL.md) defines the identity, organization, tenant and session rules applied by the runtime.

## Credential lifecycle

1. Cloud creates or rotates a tenant token.
2. The Control Plane calculates the token's SHA-256 fingerprint and persists it before returning the credential.
3. Token rotation revokes earlier active tokens before returning the replacement.
4. An organization owner or administrator can revoke all active, unexpired tokens for a tenant.
5. The revocation and its audit event are committed in one database transaction.
6. Cloud queues webhook delivery only after the audit record is durable.

The raw tenant token is not stored in the revocation ledger. If persistence or provider password rotation fails, Cloud does not return a replacement credential.

## Signed Engine synchronization

An enrolled Engine polls the Control Plane using its enrolled 32-byte HMAC-SHA256 node key. The Control Plane validates node identity, organization binding, timestamp, recent heartbeat and a unique nonce. The returned snapshot contains the active revoked-token fingerprints and an HMAC signature.

The Engine validates the node and organization bindings, timestamp, nonce, fingerprint format, signature and snapshot digest before applying the snapshot. Invalid, stale, replayed or incorrectly signed responses do not replace the last verified state.

### Timing and fail-closed behavior

| Control | Value | Runtime behavior |
|---|---:|---|
| Snapshot polling | 5 seconds | Requests current revocation state. |
| Authorization lease | 20 seconds | Maximum age of a verified snapshot that can authorize tenant sessions. |
| Freshness watchdog | 1 second | Checks lease expiry and enforces session cancellation. |
| Snapshot request timeout | 8 seconds | Bounds each pull or acknowledgement request. |

The authorization lease is anchored to the start of the signed snapshot request. A late response cannot restart or extend the lease.

An enrolled Engine requires an initial verified snapshot before admitting PostgreSQL tenant sessions. If synchronization is lost, the Engine denies new PostgreSQL tenant sessions and terminates active registered PostgreSQL tenant sessions when the 20-second lease expires. Admission resumes only after a fresh snapshot is verified and applied. The token-snapshot lease applies to the PostgreSQL token-authentication path; provider-native integrations additionally reconcile signed desired-state binding revisions.

The watchdog cadence is a scheduling interval, not a hard real-time guarantee.

## Active session enforcement

The Engine calculates the SHA-256 fingerprint of the exact verified tenant token and registers the PostgreSQL session in `SessionRegistry`.

When a snapshot revokes that fingerprint:

- The registry marks the fingerprint revoked.
- Matching active session leases are cancelled.
- The PostgreSQL relay exits and drops the client and upstream sockets.
- New sessions using the revoked fingerprint are rejected.

When the authorization lease expires, the Engine applies the same cancellation mechanism to all active registered PostgreSQL tenant sessions and blocks new session admission until synchronization recovers.

## Cloud API operations

Revoke active tenant tokens:

```http
POST /api/v1/tenants/{id}/tokens/revoke
```

Pull the signed revocation snapshot:

```http
POST /api/v1/nodes/tenant-revocations/pull
```

Acknowledge the exact snapshot applied by the Engine:

```http
POST /api/v1/nodes/tenant-revocations/ack
```

The revoke operation requires an authenticated organization session, CSRF protection, owner/admin authorization, organization-scoped tenant lookup and a reason. The response reports `revocation_pending_node_sync` until enrolled nodes acknowledge the issued snapshot.

## Cloud-coordinated database binding revocation

Organization owners/admins can revoke a provider identity and its tenant-to-target binding through:

```http
POST /api/v1/tenant-database-bindings/{id}/revoke
```

The request requires a reason (8–500 characters), organization-scoped authorization and CSRF protection for browser sessions. Cloud performs one durable transaction that marks the binding revoked, revokes any outstanding issued PostgreSQL tenant-token fingerprints for the tenant, advances the desired configuration revision for every Engine node assigned to the target, resets each node's binding state to revocation-pending, and writes the audit event. Webhook delivery is queued only after commit.

Each assigned Engine receives the revoked desired state in its node-authenticated configuration bundle. The Engine must apply the provider-specific revocation and report the exact configuration revision through the signed tenant-binding acknowledgement. Cloud keeps the response at `revocation_pending_node_sync` until the assigned nodes acknowledge. A disconnected or failing node is not counted as successfully revoked. Tenant data is retained; this endpoint revokes access and does not drop tenant data.

The Engine configuration worker polls desired state every 30 seconds. The five-second signed token snapshot poll is a separate PostgreSQL token control. Neither interval is a hard real-time guarantee.

## Provider-specific revocation behavior

Provider authorization systems do not all expose the same active-session controls. The Engine applies the following native action and reports provider evidence; it does not claim identical instantaneous termination semantics across all databases.

| Database | Revocation applied by Engine | Existing-session behavior and boundary |
|---|---|---|
| PostgreSQL | Disable the tenant role with `NOLOGIN`; revoke issued tenant-token fingerprints through the signed Cloud snapshot. | Registered PostgreSQL Engine sessions using a revoked token are cancelled and their sockets closed. |
| CockroachDB | Disable the tenant role and apply the PostgreSQL-wire token revocation path where configured. | Token-bound Engine sessions are cancelled; provider-native sessions outside that path remain subject to CockroachDB session handling. |
| MySQL | Drop the tenant-specific upstream account and replace the supervised MySQL gateway. | Gateway replacement closes sessions passing through that Engine gateway. |
| MariaDB | Drop the tenant-specific upstream account and replace the supervised MySQL-compatible gateway. | Gateway replacement closes sessions passing through that Engine gateway. |
| MongoDB | Drop the tenant-specific SCRAM user and replace the supervised OP_MSG gateway. | Gateway replacement closes sessions passing through that Engine gateway. |
| Redis | Execute `ACL DELUSER` for the tenant ACL identity and replace the supervised RESP2 gateway. | Gateway replacement closes sessions passing through that Engine gateway. |
| SQL Server | Disable the tenant login, issue targeted `KILL` commands for its existing sessions, and replace the TDS gateway. | Requires the configured administrative identity to have session visibility and termination permissions; failure prevents a successful acknowledgement. |
| SQLite | Write a protected local revocation marker for the tenant file identity. | SQLite is an embedded file provider, not a network session gateway. The marker blocks subsequent Engine-managed opens; it cannot forcibly close file handles held by unrelated application processes. |
| Oracle | Lock the schema-owner account, revoke application system privileges, and disconnect the user's existing database sessions. | Requires the administrative executor to have the Oracle privileges needed for `ALTER SYSTEM DISCONNECT SESSION`; failure prevents successful acknowledgement. |
| DynamoDB | Delete the tenant IAM role and prevent new role assumptions. The trust policy denies AssumeRole requests above 900 seconds; the IAM role's configured maximum remains at AWS's valid 3600-second minimum. | Already-issued STS credentials are not synchronously invalidated by role deletion or trust-policy changes. They remain valid until their own expiry, which may be up to the previously configured role maximum (currently 3600 seconds); the 900-second trust-policy condition constrains new AssumeRole sessions only. |
| Apache Cassandra | Set the tenant role to `LOGIN = false` and revoke its keyspace SELECT/MODIFY grants. | CQL does not provide a portable per-role command to kill every existing client connection. Existing connections may remain open; applications must recycle pools, and revoked grants must be observed by the provider authorization layer. |
| Elasticsearch / OpenSearch | Delete the tenant user and its role/mapping through the provider security API. | New authentication is denied after the provider applies the change; already accepted in-flight requests may complete. |

The provider-specific behavior is deliberate. A provider without a safe, portable active-session kill API must not be represented as offering instantaneous session termination. For those providers, the remaining credential/session lifetime and application connection-pool behavior are part of the deployment's revocation threat model.

## Fleet and monitoring

The organization-scoped node API reports:

- `revocation_sync_status`
- `revocation_last_acknowledged_at`
- `revocation_snapshot_timestamp`
- `revocation_snapshot_digest`
- `revocation_revoked_token_count`

Fleet displays revocation synchronization separately from node heartbeat health. A healthy heartbeat alone does not establish that the latest revocation snapshot has been applied.

The Engine Prometheus endpoint exposes:

| Metric | Meaning |
|---|---|
| `proxima_engine_tenant_revocation_snapshots_applied_total` | Verified snapshots applied. |
| `proxima_engine_tenant_revocation_snapshot_acknowledgements_total` | Successful snapshot acknowledgements. |
| `proxima_engine_tenant_revocation_snapshot_lease_expirations_total` | Lease expirations that caused fail-closed session termination. |
| `proxima_engine_tenant_revocation_snapshot_last_success_timestamp_seconds` | Last verified snapshot time. |
| `proxima_engine_tenant_revocation_snapshot_age_seconds` | Current age of the last verified snapshot. |
| `proxima_engine_tenant_revocation_snapshot_present` | Whether an initial verified snapshot has been applied. |
| `proxima_engine_tenant_revocation_snapshot_fresh` | Whether the snapshot remains within its authorization lease. |

Use the configured Engine Prometheus listener and filter for `proxima_engine_tenant_revocation` to inspect synchronization and lease state.

## Engine configuration

An enrolled Engine requires the node identity and signing material provisioned through its enrollment flow. The runtime reads:

- `PROXIMA_NODE_ID`
- `PROXIMA_ORGANIZATION_ID`
- `PROXIMA_NODE_SIGNING_KEY_HEX` — 64 hexadecimal characters representing 32 bytes.
- `PROXIMA_NODE_REVOCATION_PULL_URL`
- `PROXIMA_NODE_REVOCATION_ACK_URL` — optional; when absent, the acknowledgement URL is derived from the pull URL.

Remote endpoints must use HTTPS. Keep the node signing key in the deployment secret store; do not commit it to source control, container images or logs. A configured enrolled node without its required revocation pull URL or signing identity refuses startup rather than silently operating without revocation enforcement.

## Verification

The Engine session-registry tests cover:

- Initial-snapshot admission gating.
- Revoked-token rejection for new sessions.
- Cancellation of matching active sessions.
- Isolation of unrelated token fingerprints.
- Idempotent snapshot application.
- Lease-expiry cancellation.
- Rejection of late snapshots.
- Session unregister behavior.

Run the focused tests:

```bash
cargo test -p proxima-engine session_registry::tests
```

Run the full tenant security acceptance workflow:

```bash
bash scripts/verify-tenant-security.sh
```

Run the Engine repository checks:

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
```

For PostgreSQL pooling acceptance:

```bash
bash scripts/test-pgbouncer-pooling.sh
```

## Provider scope

The signed token snapshot is used for PostgreSQL-wire tenant-token authentication. All twelve database integrations also receive Cloud desired-state binding revocation and use the provider-native actions listed above. The exact guarantees differ by provider and must be read with the provider-specific session behavior and residual windows; do not infer a uniform instant-kill guarantee from the shared Cloud API.

## Related documentation

- [Tenant-Isolation Security Model](TENANT_ISOLATION_SECURITY_MODEL.md)
- [Tenant isolation walkthrough](TENANT_ISOLATION.md)
- [Security architecture](SECURITY.md)
- [Tenant Security Acceptance](TENANT_SECURITY_ACCEPTANCE.md)
- [Cloud-to-Engine runtime lifecycle](CLOUD_ENGINE_RUNTIME_LIFECYCLE.md)
