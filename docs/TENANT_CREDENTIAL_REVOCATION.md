# Tenant Credential Revocation and Session Enforcement

## Scope

Agata Proxima Cloud maintains the tenant-token issuance and revocation ledger and the desired lifecycle of tenant-to-database bindings. Enrolled Proxima Engine nodes authenticate signed revocation snapshots, enforce bounded authorization freshness on the PostgreSQL tenant-token path, and reconcile provider-native tenant identity revocation for the supported database integrations.

The signed PostgreSQL token protocol and provider-native identity revocation are distinct mechanisms. A signed PostgreSQL token snapshot does not revoke a native credential inside every database product.

The [Tenant-Isolation Security Model](TENANT_ISOLATION_SECURITY_MODEL.md) defines the identity, organization, tenant and physical-session invariants.

## Tenant-token lifecycle

1. Cloud creates or rotates a tenant token.
2. The Control Plane calculates the token's SHA-256 fingerprint and persists it before returning the credential.
3. Token rotation revokes earlier active tokens before returning the replacement.
4. An organization owner or administrator can revoke active, unexpired tokens for a tenant.
5. The revocation record and its audit event are committed in one database transaction.
6. Webhook delivery is queued only after the audit record is durable.

The raw tenant token is not stored in the revocation ledger. If persistence or provider password rotation fails, Cloud does not return a replacement credential.

## Signed Engine synchronization

An enrolled Engine polls the Control Plane using its enrolled 32-byte HMAC-SHA256 node key. The Control Plane validates node identity, organization binding, timestamp, recent heartbeat and a unique nonce. The response contains active revoked-token fingerprints and an HMAC signature.

The Engine validates node and organization binding, timestamp, nonce, fingerprint format, signature and snapshot digest before applying the snapshot. Invalid, stale, replayed or incorrectly signed responses do not replace the last verified state.

### Timing and authorization freshness

| Control | Interval / bound | Runtime effect |
|---|---:|---|
| Revocation snapshot polling | 5 seconds | Requests the current signed token-revocation state. |
| Authorization lease | 20 seconds | Maximum age of a verified snapshot that may authorize PostgreSQL tenant-token sessions. |
| Freshness watchdog | 1 second | Checks lease expiry and enforces session cancellation. |
| Snapshot request timeout | 8 seconds | Bounds each pull or acknowledgement request. |

The authorization lease is anchored to the start of the signed snapshot request. A response arriving after lease expiry cannot restart or extend that lease.

An enrolled Engine requires an initial verified snapshot before admitting PostgreSQL tenant-token sessions. If synchronization is lost, the Engine denies new sessions on this path and terminates registered active PostgreSQL sessions when the 20-second authorization lease expires. Admission resumes only after a fresh snapshot is verified and applied.

The 20-second token-snapshot lease governs the PostgreSQL tenant-token authentication path. Provider-native binding revocation is a separate signed desired-state workflow. The watchdog interval is a scheduling cadence, not a hard real-time guarantee.

## Active PostgreSQL session enforcement

Engine calculates the SHA-256 fingerprint of the exact verified tenant token and registers the PostgreSQL session in `SessionRegistry`.

When a snapshot revokes that fingerprint:

- The registry marks the fingerprint revoked.
- Matching active session leases are cancelled.
- The PostgreSQL relay exits and closes the client and upstream sockets.
- New sessions using the revoked fingerprint are rejected.

When the authorization lease expires, the same cancellation mechanism applies to all registered PostgreSQL tenant-token sessions and new admission remains blocked until synchronization recovers.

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

## Cloud-coordinated tenant-to-database binding revocation

Organization owners/admins can revoke a provider identity and its tenant-to-target binding through:

```http
POST /api/v1/tenant-database-bindings/{id}/revoke
```

The request requires a reason (8–500 characters), organization-scoped authorization and CSRF protection for browser sessions. Cloud performs one durable transaction that marks the binding revoked, revokes outstanding issued PostgreSQL tenant-token fingerprints for the tenant, advances the desired configuration revision for every Engine node assigned to the target, resets each node's binding state to revocation-pending, and writes the audit event. Webhook delivery is queued only after commit.

Each assigned Engine receives the revoked desired state in its node-authenticated configuration bundle. Engine applies the provider-specific revocation action and reports the exact configuration revision through the signed tenant-binding acknowledgement. Cloud reports `revocation_pending_node_sync` until every assigned node has acknowledged. A disconnected or failing node is not counted as successfully revoked. Tenant data is retained; this operation revokes access and does not delete tenant data.

The Engine configuration worker polls desired state every 30 seconds. The five-second signed token snapshot poll is a separate PostgreSQL token control. Neither interval is a hard real-time guarantee.

## Provider-specific revocation and session behavior

Provider authorization systems expose different controls for existing sessions. Engine applies the native action below and reports provider evidence. It does not claim identical instantaneous termination behavior across all providers.

| Provider | Engine revocation action | Existing-session behavior and boundary |
|---|---|---|
| PostgreSQL | Disable the tenant role with `NOLOGIN`; revoke issued tenant-token fingerprints through the signed Cloud snapshot. | Registered Engine sessions authenticated with a revoked token are cancelled and their sockets closed. |
| CockroachDB | Disable the tenant role and use the PostgreSQL-wire token path where configured. | Token-bound Engine sessions are cancelled; other provider-native sessions remain subject to CockroachDB session handling. |
| MySQL | Drop the tenant-specific upstream account and replace the supervised MySQL gateway. | Gateway replacement closes sessions passing through that Engine gateway. |
| MariaDB | Drop the tenant-specific upstream account and replace the supervised MySQL-compatible gateway. | Gateway replacement closes sessions passing through that Engine gateway. |
| MongoDB | Drop the tenant-specific SCRAM user and replace the supervised OP_MSG gateway. | Gateway replacement closes sessions passing through that Engine gateway. |
| Redis | Execute `ACL DELUSER` for the tenant ACL identity and replace the supervised RESP2 gateway. | Gateway replacement closes sessions passing through that Engine gateway. |
| Microsoft SQL Server | Disable the tenant login, issue targeted `KILL` commands for its existing sessions, and replace the TDS gateway. | Requires the configured administrative identity to have session visibility and termination permissions. Failure prevents a successful acknowledgement. |
| SQLite | Write a protected local revocation marker for the tenant file identity. | The marker blocks subsequent Engine-managed opens. SQLite is an embedded file provider; unrelated application processes holding file handles cannot be forcibly closed by the Engine. |
| Oracle Database | Lock the schema-owner account, revoke application system privileges and disconnect existing sessions. | Requires the administrative executor to have the privileges needed for `ALTER SYSTEM DISCONNECT SESSION`. Failure prevents successful acknowledgement. |
| Amazon DynamoDB | Attach an explicit Deny policy for older role sessions using `aws:TokenIssueTime` with the documented propagation buffer, then deny new `sts:AssumeRole` through the trust policy. Retain the tenant role as a disabled audit record. | AWS evaluates the Deny policy against already-issued sessions after IAM propagation. New role assumptions are blocked by the trust policy. |
| Apache Cassandra | Set the tenant role to `LOGIN = false` and revoke its keyspace SELECT/MODIFY grants. | CQL has no portable per-role command to terminate every existing client connection. Existing connections may remain open; applications must recycle pools and the provider authorization layer must enforce the changed grants. |
| Elasticsearch | Delete the tenant user and its role/mapping through the Elasticsearch security API. | New authentication is denied after Elasticsearch applies the change; already accepted in-flight requests may complete. |
| OpenSearch | Delete the tenant user and its role/mapping through the OpenSearch Security API. | New authentication is denied after OpenSearch applies the change; already accepted in-flight requests may complete. |

A provider without a safe, portable active-session termination operation must not be described as offering instantaneous session termination. For those providers, credential/session lifetime and application connection-pool behavior remain part of the deployment's revocation threat model.

## Fleet state and observability

The organization-scoped node API reports:

- `revocation_sync_status`
- `revocation_last_acknowledged_at`
- `revocation_snapshot_timestamp`
- `revocation_snapshot_digest`
- `revocation_revoked_token_count`

Fleet displays revocation synchronization separately from node heartbeat health. A healthy heartbeat does not establish that the latest revocation state has been applied.

The Engine Prometheus endpoint exposes:

| Metric | Meaning |
|---|---|
| `proxima_engine_tenant_revocation_snapshots_applied_total` | Verified snapshots applied. |
| `proxima_engine_tenant_revocation_snapshot_acknowledgements_total` | Successful snapshot acknowledgements. |
| `proxima_engine_tenant_revocation_snapshot_lease_expirations_total` | Lease expirations that caused fail-closed session termination. |
| `proxima_engine_tenant_revocation_snapshot_last_success_timestamp_seconds` | Time of the last verified snapshot. |
| `proxima_engine_tenant_revocation_snapshot_age_seconds` | Current age of the last verified snapshot. |
| `proxima_engine_tenant_revocation_snapshot_present` | Whether an initial verified snapshot has been applied. |
| `proxima_engine_tenant_revocation_snapshot_fresh` | Whether the snapshot remains within its authorization lease. |

Filter the configured Engine Prometheus endpoint for `proxima_engine_tenant_revocation` to inspect synchronization and lease state.

## Engine configuration

An enrolled Engine requires node identity and signing material provisioned through enrollment. The runtime reads:

- `PROXIMA_NODE_ID`
- `PROXIMA_ORGANIZATION_ID`
- `PROXIMA_NODE_SIGNING_KEY_HEX` — 64 hexadecimal characters representing 32 bytes.
- `PROXIMA_NODE_REVOCATION_PULL_URL`
- `PROXIMA_NODE_REVOCATION_ACK_URL` — optional; if absent, the acknowledgement URL is derived from the pull URL.

Remote endpoints must use HTTPS. Keep the node signing key in the deployment secret store; do not commit it to source control, container images or logs. A configured enrolled node without its required revocation URL or signing identity refuses startup rather than silently operating without the revocation control.

## Verification

Run the focused session-registry tests:

```bash
cargo test -p proxima-engine session_registry::tests
```

Run the provider security verification workflow:

```bash
bash scripts/verify-tenant-security.sh
```

Run the formal reference model:

```bash
bash scripts/verify-formal-isolation-model.sh
```

Run the PostgreSQL pooling test:

```bash
bash scripts/test-pgbouncer-pooling.sh
```

The verification workflow reports each executed check and records unavailable provider prerequisites explicitly. A provider that could not be exercised remains unverified. Retain the generated reports with the source revision, provider version, configuration and evidence digest.

## Revocation timing and provider behaviour

- The PostgreSQL token-snapshot path has a 5-second polling interval and a 20-second authorization lease.
- The provider-binding configuration worker has a separate 30-second desired-state polling interval.
- Each assigned node must acknowledge the exact revision it applied.
- A disconnected node remains revocation-pending; a heartbeat alone does not count as acknowledgement.
- Provider-native actions and existing-session behavior differ. The provider table above defines the supported action and residual boundary.
- The intervals define the configured polling and watchdog cadence. Revocation completion is recorded against each node acknowledgement and provider action.
