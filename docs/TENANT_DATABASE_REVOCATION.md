# Tenant Database Revocation and Session Enforcement

## Scope

The platform provides two related controls:

1. **Tenant database-binding revocation** — revokes a tenant's assigned database access through the provider-specific Proxima Engine runtime across the supported database integrations.
2. **PostgreSQL tenant-token revocation** — revokes issued token fingerprints, prevents new sessions and terminates active Engine-managed PostgreSQL sessions.

These controls are related but not interchangeable. PostgreSQL token-snapshot enforcement is specific to the PostgreSQL tenant-token path. Other providers use their native identity, gateway and authorization lifecycle.

## Tenant database-binding revocation

### Authorization and request

Cloud exposes:

```http
POST /api/v1/tenant-database-bindings/{id}/revoke
Content-Type: application/json

{"reason":"Customer offboarding approved by organization owner"}
```

The caller must be an authenticated organization owner or administrator. Browser-session requests require CSRF validation. The reason is mandatory and must contain 8–500 characters. The binding is resolved within the caller's organization; a binding belonging to another organization is not disclosed.

### State transition

Cloud commits the revocation request and audit event in one database transaction. The transaction:

- Changes the binding's desired state to `revoked`.
- Clears provider-identity and isolation verification flags.
- Advances the desired configuration revision for every non-revoked Engine assignment of the database target.
- Records per-node acknowledgement state.
- Revokes outstanding, unexpired PostgreSQL tenant-token fingerprints for the tenant.
- Records the actor, reason, provider, target, affected-node count and token-revocation count in the audit event.

The signed, node-bound configuration bundle carries the binding's desired `status=revoked` separately from the node's own acknowledgement state. Cloud does not treat configuration delivery or a heartbeat as proof that revocation has been applied.

Each assigned Engine must execute its provider-specific revocation and submit a node-authenticated acknowledgement for the exact desired revision. Cloud reports completion only when every currently assigned, non-revoked node has acknowledged that revision.

### Revocation states

| State | Meaning |
|---|---|
| `not_requested` | No binding revocation has been requested. |
| `pending_node_sync` | Cloud committed the request; one or more assigned Engines have not acknowledged it. |
| `revoked` | Every currently assigned, non-revoked Engine acknowledged the revoked revision. |
| `failed` | At least one assigned Engine reported a provider-revocation failure. |

A disconnected node remains pending. A failed node does not count as revoked. An owner or administrator can retry a failed request through the same endpoint. Retry advances the desired revision, preserves already completed node revocations and requeues nodes that did not complete. Stale-revision acknowledgements are rejected.

Tenant data is retained. This operation revokes access; it does not delete databases, tenant records or customer data.

### Provider enforcement boundary

The Engine applies the provider-specific lifecycle rather than translating all databases into one generic authorization model.

| Provider | Engine revocation action |
|---|---|
| PostgreSQL / CockroachDB | Disable the tenant database role's login. |
| MySQL / MariaDB | Stop the assigned gateway and remove its local tenant identity registry entry. |
| MongoDB | Stop the assigned gateway and remove its local tenant identity registry entry. |
| Redis | Remove the assigned tenant ACL identity and stop the affected gateway assignment. |
| Microsoft SQL Server | Apply the tenant login/database lifecycle through the TDS runtime. |
| SQLite | Record the local tenant-file revocation marker. |
| Oracle Database | Revoke the tenant schema owner's privileges. |
| Amazon DynamoDB | Revoke the tenant IAM role. |
| Apache Cassandra | Revoke tenant roles and keyspace grants. |
| Elasticsearch / OpenSearch | Revoke tenant identities and associated index permissions. |

**External-account limitation:** MySQL, MariaDB and MongoDB Engine revocation removes the Engine-local gateway route and identity state. It does not by itself prove that an externally managed upstream database account has been deleted or disabled. If that account or its credentials could be used outside the Engine boundary, the database owner must separately disable or rotate the upstream account and verify the provider-side result. An Engine acknowledgement must not be represented as proof of an external account deletion.

## PostgreSQL tenant-token revocation

Cloud stores SHA-256 fingerprints of issued tenant tokens, never the raw token. Token issuance and rotation fail closed if the fingerprint ledger cannot be persisted. Revocation and its audit event are committed transactionally.

Enrolled Engines authenticate revocation-snapshot requests with their node signing key. Cloud binds each request to the node and organization and checks timestamp freshness and nonce uniqueness. The Engine verifies the snapshot signature, digest, node binding and freshness before applying it.

| Control | Value |
|---|---:|
| Snapshot polling | 5 seconds |
| Authorization lease | 20 seconds |
| Freshness watchdog | 1 second |
| Snapshot request timeout | 8 seconds |

The lease starts when the Engine creates the signed pull request. A late response cannot extend an expired lease. Without an initial verified snapshot, or after the lease expires, the Engine rejects new PostgreSQL tenant sessions. At expiry it cancels active registered PostgreSQL sessions. A revoked token fingerprint is rejected for new sessions and matching active session leases are cancelled.

This token-fingerprint protocol is not a substitute for provider-native revocation on the other database integrations.

## Audit and operational evidence

The binding-revocation audit event records the organization, actor, binding, provider, target, reason, pending-node count, revoked-token count and request time. The binding inventory exposes `revocation_status`; per-node binding state exposes the desired and applied configuration revisions and the provider acknowledgement result.

For PostgreSQL token revocation, the Engine exposes:

- `proxima_engine_tenant_revocation_snapshots_applied_total`
- `proxima_engine_tenant_revocation_snapshot_acknowledgements_total`
- `proxima_engine_tenant_revocation_snapshot_lease_expirations_total`
- `proxima_engine_tenant_revocation_snapshot_last_success_timestamp_seconds`
- `proxima_engine_tenant_revocation_snapshot_age_seconds`
- `proxima_engine_tenant_revocation_snapshot_present`
- `proxima_engine_tenant_revocation_snapshot_fresh`

A healthy node heartbeat is not evidence that the latest revocation revision or snapshot has been applied. Monitor acknowledgement freshness separately.

## Verification and release acceptance

The Cloud contract gate validates the revoke endpoint, authorization and audit contract, desired-versus-applied revision handling, failure acknowledgement, migration and OpenAPI request schema:

```bash
bash tests/launch/tenant_database_revocation_gate.sh
```

Engine verification is maintained in the [Tenant Security Acceptance guide](https://github.com/Proxima-Engine/proxima-engine/blob/main/docs/TENANT_SECURITY_ACCEPTANCE.md). Run the provider-specific suites against disposable services and credentials. AWS DynamoDB and managed Elasticsearch/OpenSearch acceptance require real provider services and permissions; local mocks are not evidence of provider IAM enforcement.

A release record must distinguish **PASS**, **FAIL** and **SKIP**. A skipped provider suite, unavailable credential, untested provider version or unacknowledged Engine is not a passing result. Production acceptance applies only to the tested provider version, configuration and scenarios.

## Deployment requirements

- Enroll every Engine that can serve the affected database target.
- Keep node signing keys in protected secret storage.
- Use HTTPS for remote Cloud-to-Engine communication.
- Restrict Engine database and metrics listeners to their intended callers.
- Alert on stale snapshots, pending binding acknowledgements and failed provider revocations.
- Keep Cloud and Engine protocol versions compatible.
- Preserve provider-side audit records and separately verify external account revocation where the provider workflow requires it.
