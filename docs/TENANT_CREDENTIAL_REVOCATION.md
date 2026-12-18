# Tenant credential revocation and session enforcement

Proxima Engine applies tenant credential revocation across all thirteen database providers. Cloud records the requested lifecycle change, signs the desired node configuration and tracks each Engine acknowledgement. Engine applies the provider-specific identity action and reports the exact configuration revision.

## Revocation flow

```mermaid
sequenceDiagram
  participant Admin as Organization owner/admin
  participant Cloud as Agata Proxima Cloud
  participant Engine as Proxima Engine
  participant DB as Database provider
  Admin->>Cloud: Revoke tenant credential or binding
  Cloud->>Cloud: Persist revocation and audit event
  Cloud->>Engine: Deliver signed revocation state
  Engine->>Engine: Verify node, organization and revision
  Engine->>DB: Apply provider-native revocation
  DB-->>Engine: Provider result
  Engine->>Cloud: Signed revision acknowledgement
  Cloud-->>Admin: Updated fleet and binding status
```

## Tenant-token lifecycle

Cloud stores the SHA-256 fingerprint of each issued tenant token. The raw token is returned once to the authorized caller and is not stored in the revocation ledger.

1. Cloud creates or rotates a tenant token.
2. The token fingerprint is committed with its audit event.
3. Rotation revokes previous active tokens before returning the replacement.
4. Organization owners and administrators can revoke active, unexpired tokens with an audit reason.
5. Webhook delivery is queued after the transaction commits.

## Signed token synchronization

Enrolled Engine nodes authenticate revocation snapshot requests with their 32-byte HMAC-SHA256 node key. Cloud validates node identity, organization binding, timestamp, heartbeat freshness and a unique nonce. Engine verifies the signature, snapshot digest, timestamp, nonce and organization before applying the snapshot.

The PostgreSQL tenant-token session path uses the following timing controls:

| Control | Value | Runtime behavior |
|---|---:|---|
| Snapshot polling | 5 seconds | Requests the current signed token-revocation state |
| Authorization lease | 20 seconds | Maximum age of a verified snapshot for PostgreSQL tenant-token sessions |
| Freshness watchdog | 1 second | Checks lease expiry and cancels affected sessions |
| Request timeout | 8 seconds | Bounds snapshot pull and acknowledgement requests |

The lease starts when the signed snapshot request begins. An enrolled Engine obtains an initial verified snapshot before admitting PostgreSQL tenant-token sessions. A stale lease blocks new sessions and cancels registered sessions until a fresh snapshot is applied.

Provider-native binding revocation is delivered through the signed desired-configuration workflow. The configuration worker polls every 30 seconds and each assigned node acknowledges the exact applied revision.

## Provider revocation matrix

| Provider | Credential and binding action | Session behavior |
|---|---|---|
| PostgreSQL | Disable tenant role with `NOLOGIN`; revoke token fingerprints through signed snapshots | Engine cancels registered sessions using revoked tenant tokens and closes their sockets |
| MySQL | Drop the tenant upstream account and replace the supervised MySQL gateway | Gateway replacement closes sessions passing through that Engine gateway |
| MariaDB | Drop the tenant account and replace the MySQL-compatible gateway | Gateway replacement closes sessions passing through that Engine gateway |
| CockroachDB | Disable the tenant role and apply the signed tenant-token revocation path where configured | Engine cancels token-bound sessions; provider-native sessions follow CockroachDB session handling |
| MongoDB | Drop the tenant SCRAM user and replace the supervised OP_MSG gateway | Gateway replacement closes sessions passing through that Engine gateway |
| Redis | Delete the tenant ACL user and replace the supervised RESP2 gateway | Gateway replacement closes sessions passing through that Engine gateway |
| Microsoft SQL Server | Disable tenant login, issue targeted `KILL` commands and replace the TDS gateway | The administrative executor terminates sessions associated with the tenant login |
| SQLite | Write a protected revocation marker for the tenant file identity | Engine-managed opens are blocked; operating-system process lifecycle governs existing external file handles |
| Oracle Database | Lock the schema-owner account, revoke application system privileges and disconnect tenant sessions | The administrative executor applies the provider session-disconnect operation |
| Amazon DynamoDB | Attach an explicit Deny policy to older role sessions and block new role assumptions | AWS evaluates the Deny policy after IAM propagation; new STS role assumptions are blocked |
| Apache Cassandra | Set tenant role `LOGIN = false` and revoke keyspace SELECT/MODIFY grants | Applications recycle existing connection pools; updated role grants govern subsequent authorization |
| Elasticsearch | Delete the tenant user, role and mapping through the Elasticsearch Security API | New authentication is rejected after the provider applies the change; accepted in-flight requests complete |
| OpenSearch | Delete the tenant user, role and mapping through the OpenSearch Security API | New authentication is rejected after the provider applies the change; accepted in-flight requests complete |

## Cloud API

Revoke active tenant tokens:

```http
POST /api/v1/tenants/{id}/tokens/revoke
```

Pull the signed token-revocation snapshot:

```http
POST /api/v1/nodes/tenant-revocations/pull
```

Acknowledge the applied snapshot:

```http
POST /api/v1/nodes/tenant-revocations/ack
```

Revoke a tenant-to-database binding:

```http
POST /api/v1/tenant-database-bindings/{id}/revoke
```

The organization-scoped revoke operations require owner/admin authorization, CSRF protection for browser sessions and an 8–500 character reason. Cloud commits the binding status, audit event, desired configuration revision and per-node pending state together. Fleet reports completion as each assigned Engine acknowledges the exact revision.

## Fleet state and metrics

Cloud reports revocation synchronization independently from node heartbeat health. The node API includes:

- `revocation_sync_status`
- `revocation_last_acknowledged_at`
- `revocation_snapshot_timestamp`
- `revocation_snapshot_digest`
- `revocation_revoked_token_count`

Engine Prometheus metrics:

| Metric | Description |
|---|---|
| `proxima_engine_tenant_revocation_snapshots_applied_total` | Verified snapshots applied |
| `proxima_engine_tenant_revocation_snapshot_acknowledgements_total` | Successful snapshot acknowledgements |
| `proxima_engine_tenant_revocation_snapshot_lease_expirations_total` | Authorization lease expirations |
| `proxima_engine_tenant_revocation_snapshot_last_success_timestamp_seconds` | Last verified snapshot time |
| `proxima_engine_tenant_revocation_snapshot_age_seconds` | Current snapshot age |
| `proxima_engine_tenant_revocation_snapshot_present` | Initial verified snapshot state |
| `proxima_engine_tenant_revocation_snapshot_fresh` | Snapshot authorization freshness |

## Engine configuration

Enrolled nodes receive their identity and signing material during secure enrollment. The runtime uses:

- `PROXIMA_NODE_ID`
- `PROXIMA_ORGANIZATION_ID`
- `PROXIMA_NODE_SIGNING_KEY_HEX` — 64 hexadecimal characters representing 32 bytes
- `PROXIMA_NODE_REVOCATION_PULL_URL`
- `PROXIMA_NODE_REVOCATION_ACK_URL` — optional; derived from the pull URL when omitted

Remote endpoints use HTTPS. Store the node signing key in the deployment secret store and restrict file access to the Engine service identity.

## Run verification

```bash
cargo test -p proxima-engine session_registry::tests
bash scripts/verify-tenant-security.sh
bash scripts/verify-formal-isolation-model.sh
bash scripts/test-pgbouncer-pooling.sh
```

The provider verification runner writes timestamped Markdown and JSON reports under `verification-results/`. Each report records the Engine revision, provider version, executed checks and result.
