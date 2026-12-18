# Tenant Credential Revocation

Proxima Engine applies tenant credential and binding revocation across all thirteen database integrations. Agata Proxima Cloud records the requested change, advances the assigned Engine configuration revision and tracks each node's signed acknowledgement. Engine performs the provider-specific identity action and reports the applied revision.

## Revocation workflow

1. An organization owner or administrator requests revocation and supplies a reason.
2. Cloud records the binding change and audit event in one durable transaction.
3. Cloud advances the desired configuration revision for every Engine node assigned to the database target.
4. Each enrolled Engine receives the signed, node-bound configuration.
5. Engine applies the provider-native credential action and reports the exact revision.
6. Cloud displays the fleet result as complete when every assigned node has acknowledged the change.

Tenant data remains in the database. Revocation changes access and identity state.

## Provider actions

| Database | Engine action |
|---|---|
| PostgreSQL | Disables the tenant role with `NOLOGIN`; signed token revocation also cancels matching registered Engine sessions. |
| MySQL | Removes the tenant-specific upstream account and replaces the supervised MySQL gateway. |
| MariaDB | Removes the tenant-specific upstream account and replaces the supervised MySQL-compatible gateway. |
| CockroachDB | Disables the tenant role and applies the PostgreSQL-wire token revocation path where configured. |
| MongoDB | Removes the tenant SCRAM user and replaces the supervised OP_MSG gateway. |
| Redis | Removes the tenant ACL identity and replaces the supervised RESP2 gateway. |
| Microsoft SQL Server | Disables the tenant login, terminates its visible sessions and replaces the TDS gateway. |
| SQLite | Writes a protected revocation marker for the tenant file identity; subsequent Engine-managed opens are denied. |
| Oracle Database | Locks the tenant schema account, revokes application privileges and disconnects existing sessions. |
| Amazon DynamoDB | Applies an explicit deny to older role sessions and blocks new role assumptions through the trust policy. |
| Apache Cassandra | Disables the tenant login and revokes keyspace SELECT/MODIFY grants. |
| Elasticsearch | Removes the tenant user, role and role mapping through the Elasticsearch Security API. |
| OpenSearch | Removes the tenant user, role and role mapping through the OpenSearch Security API. |

The Engine records the provider action and its result. Existing-session handling follows each database's native session and authorization model; the gateway-backed providers replace the supervised gateway during revocation. SQL Server and Oracle use their administrative session controls. DynamoDB applies IAM policy and trust-policy changes. Cassandra applications recycle pools after role changes. SQLite protects Engine-managed file access.

## Cloud API

Revoke a tenant token:

```http
POST /api/v1/tenants/{id}/tokens/revoke
```

Revoke a tenant-to-database binding:

```http
POST /api/v1/tenant-database-bindings/{id}/revoke
```

Pull the signed token-revocation snapshot:

```http
POST /api/v1/nodes/tenant-revocations/pull
```

Acknowledge the applied snapshot:

```http
POST /api/v1/nodes/tenant-revocations/ack
```

Browser requests require an authenticated organization session, CSRF protection, owner/admin authorization and a reason between 8 and 500 characters. The raw tenant token is not stored in the revocation ledger.

## Synchronization and session enforcement

The PostgreSQL tenant-token snapshot path polls every 5 seconds and uses a 20-second authorization lease. A 1-second watchdog checks freshness. An enrolled Engine requires an initial verified snapshot before admitting PostgreSQL tenant-token sessions. When the lease expires, new sessions are denied and registered sessions using that token path are cancelled.

Provider binding changes use the signed desired-state configuration worker, which polls every 30 seconds. Each assigned node must acknowledge the exact revision applied. A disconnected node remains pending until it reconnects and applies the change.

## Fleet status and metrics

Cloud reports the revocation synchronization state separately from node heartbeat health. The fleet record includes the last acknowledgement time, snapshot timestamp and digest, and revoked-token count.

The Engine exposes these Prometheus metrics:

- `proxima_engine_tenant_revocation_snapshots_applied_total`
- `proxima_engine_tenant_revocation_snapshot_acknowledgements_total`
- `proxima_engine_tenant_revocation_snapshot_lease_expirations_total`
- `proxima_engine_tenant_revocation_snapshot_last_success_timestamp_seconds`
- `proxima_engine_tenant_revocation_snapshot_age_seconds`
- `proxima_engine_tenant_revocation_snapshot_present`
- `proxima_engine_tenant_revocation_snapshot_fresh`

## Build and verify

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo test -p proxima-engine session_registry::tests
bash scripts/verify-tenant-security.sh
bash scripts/verify-formal-isolation-model.sh
bash scripts/test-pgbouncer-pooling.sh
```

Run the provider acceptance scripts against disposable instances of the database versions used in deployment. Retain the Engine revision, provider version, configuration revision and generated report.

## Node configuration

Enrolled nodes receive their identity and signing material through the enrollment workflow. The revocation runtime uses:

- `PROXIMA_NODE_ID`
- `PROXIMA_ORGANIZATION_ID`
- `PROXIMA_NODE_SIGNING_KEY_HEX`
- `PROXIMA_NODE_REVOCATION_PULL_URL`
- `PROXIMA_NODE_REVOCATION_ACK_URL` (optional; derived from the pull URL when omitted)

Use HTTPS for remote endpoints and store signing material in the deployment secret store.

## Related guides

- [Secret manager integration](SECRET-MANAGER-INTEGRATION.md)
- [Tenant isolation security model](TENANT_ISOLATION_SECURITY_MODEL.md)
- [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)
