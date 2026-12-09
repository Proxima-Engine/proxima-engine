# Tenant Database Revocation

## Purpose

Tenant database revocation removes a tenant's authorization to use an assigned database through Proxima Engine. The control is available across the supported database integrations and is coordinated by Agata Proxima Cloud.

The revocation contract is provider-independent:

1. An authorized organization administrator requests revocation.
2. Cloud records the desired revoked state and an auditable configuration revision.
3. Every Engine assigned to the affected target receives the signed configuration.
4. Each Engine applies the revocation using that provider's implemented enforcement mechanism.
5. Each Engine acknowledges the exact revision only after its local provider action succeeds.
6. Cloud reports completion only after all in-scope Engine assignments have acknowledged the revision.

The contract is shared. The enforcement operation is native to each provider. Proxima Engine does not pretend that different database authorization systems have identical semantics.

## Supported database integrations

The revocation workflow covers all twelve supported database families:

| Database integration | Engine enforcement boundary |
|---|---|
| PostgreSQL | Revokes the tenant database role's ability to log in and blocks the revoked tenant identity from new Engine-managed sessions. |
| MySQL | Stops the assigned gateway route and removes the tenant identity from the Engine-local identity registry. |
| MariaDB | Stops the assigned gateway route and removes the tenant identity from the Engine-local identity registry. |
| CockroachDB | Revokes the tenant database role's ability to log in. |
| MongoDB | Stops the assigned gateway route and removes the tenant identity from the Engine-local identity registry. |
| Redis | Removes the assigned tenant ACL identity and stops the affected gateway assignment. |
| Microsoft SQL Server | Applies the tenant login/database authorization lifecycle through the TDS runtime. |
| SQLite | Records and enforces the local tenant-file revocation marker. |
| Oracle Database | Revokes the tenant schema owner's privileges. |
| Amazon DynamoDB | Revokes the tenant IAM role authorization. |
| Apache Cassandra | Revokes tenant roles and keyspace grants. |
| Elasticsearch / OpenSearch | Revokes tenant identities and associated index permissions. |

These are provider-specific enforcement actions, not a claim that every provider uses the same credential type, session model, or revocation API. Provider acceptance must be demonstrated by the corresponding integration tests and, where required, real provider credentials and services.

### External identity and credential boundary

An Engine acknowledgement confirms that the Engine completed the provider action within its documented enforcement boundary. It must not be interpreted as proof that an independently managed external account was deleted or disabled unless the provider integration explicitly performs and verifies that operation.

For MySQL, MariaDB and MongoDB, the Engine action removes the Engine-local gateway route and tenant identity state. If an upstream account or credential remains usable outside the Engine, the database owner must separately disable or rotate it and verify the provider-side result. This boundary is material to offboarding and must be included in operational acceptance.

## Cloud API and authorization

Cloud exposes the organization-scoped operation:

```http
POST /api/v1/tenant-database-bindings/{id}/revoke
Content-Type: application/json

{"reason":"Customer offboarding approved by organization owner"}
```

The request requires an authenticated organization owner or administrator. Browser-session requests require CSRF validation. The reason is mandatory and must contain 8–500 characters. The binding is resolved within the caller's organization; a binding belonging to another organization is not disclosed.

## Desired state, delivery and acknowledgement

Cloud commits the revocation request and its audit event transactionally. It:

- Sets the binding's desired state to `revoked`.
- Clears provider-identity and isolation verification flags.
- Advances the desired configuration revision for every non-revoked Engine assignment of the database target.
- Records acknowledgement state per assigned node.
- Records the actor, reason, provider, target, affected-node count and relevant credential-revocation count in the audit event.

The signed, node-bound configuration bundle carries the desired binding state independently of each node's applied state. Configuration delivery, polling and a healthy heartbeat are not proof that a provider revocation has been applied.

Each assigned Engine must perform its provider-specific action and submit a node-authenticated acknowledgement for the exact desired revision. Cloud reports completion only when every currently assigned, non-revoked Engine has acknowledged that revision.

### Revocation status

| Status | Meaning |
|---|---|
| `not_requested` | No revocation has been requested for the binding. |
| `pending_node_sync` | Cloud has committed the request; at least one assigned Engine has not acknowledged the desired revision. |
| `revoked` | Every currently assigned, non-revoked Engine has acknowledged successful application of the revoked revision. |
| `failed` | At least one assigned Engine reported that its provider-specific revocation action failed. |

A disconnected Engine remains pending. A failed Engine is not counted as revoked. An authorized owner or administrator can retry through the same endpoint. A retry advances the desired revision, preserves completed node revocations and requeues nodes that have not completed. Acknowledgements for stale revisions are rejected.

The operation revokes access; it does not delete the database, tenant records or customer data.

## Failure handling and operational guarantees

- **Fail closed at the Engine boundary:** an Engine must not acknowledge a revocation revision until its provider action succeeds.
- **No delivery-as-completion shortcut:** receiving a configuration bundle or sending a heartbeat does not complete revocation.
- **Revision binding:** acknowledgements are associated with the exact desired revision; stale acknowledgements are rejected.
- **Partial fleet completion:** completed nodes remain completed while disconnected or failed nodes remain visible as pending or failed.
- **Retry safety:** retry requeues incomplete work without undoing already completed revocations.
- **Auditable outcome:** Cloud records the requesting actor, reason, target, provider, affected assignments and acknowledgement outcome.
- **Data preservation:** revocation changes authorization state; it does not perform tenant data deletion.

## Provider-specific credential revocation

PostgreSQL also has a tenant-token revocation mechanism for issued Engine-managed tenant tokens. Cloud stores SHA-256 token fingerprints rather than raw tokens. Enrolled Engines retrieve signed revocation snapshots, validate their node and organization binding, signature, digest and freshness, and reject revoked fingerprints for new PostgreSQL tenant sessions. Matching active registered sessions are cancelled.

That signed token-fingerprint snapshot is a PostgreSQL tenant-token control. It is not the universal database-binding protocol and is not imposed on the other providers. Other integrations enforce revocation through their provider-specific identity, gateway, role, ACL, privilege or IAM lifecycle described above.

The PostgreSQL snapshot implementation uses a 5-second polling interval, a 20-second authorization lease, a 1-second freshness watchdog and an 8-second request timeout. If an enrolled Engine has no verified initial snapshot, or its authorization lease expires, it rejects new PostgreSQL tenant sessions; at lease expiry it cancels active registered PostgreSQL tenant sessions. A late snapshot response cannot extend an already expired lease.

## Audit and observability

The binding-revocation audit event records the organization, actor, binding, provider, target, reason, pending-node count, relevant token-revocation count and request time. The binding inventory exposes `revocation_status`; per-node binding state exposes desired and applied configuration revisions and the provider acknowledgement result.

PostgreSQL token-snapshot metrics are specific to that additional PostgreSQL control:

- `proxima_engine_tenant_revocation_snapshots_applied_total`
- `proxima_engine_tenant_revocation_snapshot_acknowledgements_total`
- `proxima_engine_tenant_revocation_snapshot_lease_expirations_total`
- `proxima_engine_tenant_revocation_snapshot_last_success_timestamp_seconds`
- `proxima_engine_tenant_revocation_snapshot_age_seconds`
- `proxima_engine_tenant_revocation_snapshot_present`
- `proxima_engine_tenant_revocation_snapshot_fresh`

For fleet-level binding revocation, monitor desired-versus-applied revision state, acknowledgement freshness, pending assignments and provider-reported failures. A healthy node heartbeat alone is not evidence that a revocation has been applied.

## Verification and release acceptance

The Cloud contract gate validates the revoke endpoint, authorization and audit contract, desired-versus-applied revision handling, failure acknowledgement, migration and OpenAPI request schema:

```bash
bash tests/launch/tenant_database_revocation_gate.sh
```

Engine verification is maintained in the [Tenant Security Acceptance guide](https://github.com/Proxima-Engine/proxima-engine/blob/main/docs/TENANT_SECURITY_ACCEPTANCE.md). Run the provider-specific suites against disposable services and credentials. AWS DynamoDB and managed Elasticsearch/OpenSearch acceptance require real provider services and permissions; local mocks do not establish provider IAM enforcement.

Release evidence must distinguish **PASS**, **FAIL** and **SKIP**. A skipped provider suite, unavailable credential, untested provider version or unacknowledged Engine is not a passing result. Production acceptance applies only to the provider versions, configurations and scenarios actually tested.

## Deployment requirements

- Enroll every Engine that can serve the affected database target.
- Keep node signing keys in protected secret storage.
- Use HTTPS for remote Cloud-to-Engine communication.
- Restrict Engine database and metrics listeners to their intended callers.
- Alert on pending binding acknowledgements, stale synchronization and failed provider revocations.
- Keep Cloud and Engine protocol versions compatible.
- Preserve provider-side audit records and separately verify external account revocation where the provider workflow requires it.

## Related documentation

- [Tenant Isolation Security Model](TENANT_ISOLATION_SECURITY_MODEL.md)
- [Tenant Credential Revocation and Session Enforcement](TENANT_CREDENTIAL_REVOCATION.md) — PostgreSQL tenant-token snapshot and active-session enforcement.
- [Tenant Security Acceptance](TENANT_SECURITY_ACCEPTANCE.md)
- [Cloud-to-Engine Runtime Lifecycle](CLOUD_ENGINE_RUNTIME_LIFECYCLE.md)
