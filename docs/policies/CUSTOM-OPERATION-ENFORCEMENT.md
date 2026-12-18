# Custom operation enforcement

## Purpose and security boundary

Custom operation enforcement applies an explicit operation allow-list to a tenant's provider identity and application data path. It complements tenant authentication, organization authorization, tenant isolation and the selected database's native permissions. It does not replace those controls.

The Engine recognizes four policy operation values:

- `read` — retrieve tenant-authorized data.
- `write` — create or modify tenant-authorized data.
- `delete` — remove tenant-authorized data.
- `schema_admin` — perform schema or provider-administration work through a separate trusted administrative lifecycle.

The policy field is `allowed_operations`. When it is empty, no additional custom operation restriction has been requested; the existing tenant boundary and provider-native restrictions remain mandatory. When it contains values, only the declared operations are admitted by the applicable provider adapter and native permission plan. Unknown values are rejected.

Tenant application identities are not granted schema-administration privileges. Schema changes, role management, index administration, keyspace administration and equivalent provider control operations belong to a separately authenticated administrative workflow.

## Admission and classification

The policy is validated before it is attached to a provider runtime. The Engine rejects malformed policy documents, unknown operation names, unsupported provider capability combinations and enforcement plans that do not match the compiled policy.

For SQL and CQL request paths, the classifier admits one statement at a time. Empty, malformed, compound or multi-statement input is rejected. Stored-procedure and administrative request paths are not treated as ordinary tenant DML. Protocol-specific adapters apply their own command/request allow-lists; an unsupported request type is denied rather than inferred.

The operation vocabulary is deliberately small and provider-neutral. The enforcement implementation remains provider-specific because database systems expose different permission models.

## Provider enforcement matrix

| Provider | Enforcement path | Important boundary |
|---|---|---|
| PostgreSQL | Tenant-role grants are reconciled to the requested data operations; row-level security remains required. | Role grants do not replace tenant predicates or forced row-level security. |
| MySQL | Database-scoped DML grants and statement classification in the MySQL gateway. | The gateway is the required application path when custom statement restrictions are enabled. |
| MariaDB | MySQL-compatible gateway with MariaDB-specific grants. | Validate the exact server and grant behavior used in production. |
| CockroachDB | Native tenant-role grants and supported row policies. | Capability validation rejects requirements the selected version cannot express. |
| MongoDB | OP_MSG gateway maps admitted commands to read, write or delete. | Aggregation output stages such as `$out` and `$merge` remain denied. |
| Redis | RESP command classification before tenant key namespacing. | Only explicitly supported commands are admitted; administrative and unknown command families remain denied. |
| Microsoft SQL Server | TDS SQL Batch inspection and tenant login/database permissions. | RPC and stored-procedure request paths are rejected while custom operation restrictions are active. |
| SQLite | Tenant-bound adapter classifies a single statement before using its private connection. | Do not expose the raw connection or database file to application code. |
| Oracle Database | Separate application login receives per-object SELECT, INSERT/UPDATE and DELETE grants selected by policy. | The schema owner is not the application identity; system privileges and role grants are not delegated. |
| Amazon DynamoDB | Tenant IAM policy actions are restricted to the selected operations and retain the tenant `LeadingKeys` condition. | The effective AWS principal and table scope remain part of the authorization boundary. |
| Apache Cassandra | Native SELECT and MODIFY grants are combined with a policy-bound CQL executor. | Cassandra MODIFY combines write and delete; the Engine adapter enforces the requested distinction. |
| Elasticsearch | Native index-role privileges are generated and verified for the tenant namespace. | Cluster and security administration remain outside tenant identities. |
| OpenSearch | OpenSearch Security role actions are generated and verified for the tenant namespace. | OpenSearch uses its own provider identity and Security API; it is not an Elasticsearch provider alias. |

## Application integration

### SQLite

Use the tenant-bound adapter rather than opening or distributing a raw SQLite connection:

```rust
let db = SqliteTenantDatabase::open_with_operations(
    tenant_root,
    tenant_key,
    &allowed_operations,
)?;

let rows = db.query("SELECT id, value FROM records", [], |row| {
    Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
})?;

db.execute("INSERT INTO records(value) VALUES (?1)", [&value])?;
db.execute_delete("DELETE FROM records WHERE id = ?1", [record_id])?;
```

The adapter retains the private connection and classifies each statement. Run schema migrations through a trusted administrative path, not through the tenant adapter.

### Oracle Database

Authenticate application traffic with the tenant application account returned by the provider lifecycle. Do not authenticate the application as the schema owner. The schema owner is reserved for trusted provisioning and reconciliation. After adding or changing tenant objects, reconcile the provider profile so the application account's object grants are updated and verified.

### Apache Cassandra

Use the policy-bound tenant executor for application CQL:

```rust
let session = ScyllaCassandraExecutor::connect_tenant_tls(
    endpoint,
    &tenant,
    ca_pem_path,
    &allowed_operations,
).await?;

session
    .execute_tenant_statement("SELECT id FROM proxima_tenant.records")
    .await?;
```

Do not expose an administrator session, raw tenant session or tenant role password to application code. The tenant executor rejects schema statements, mixed batches and unrecognized CQL. It applies the write/delete distinction that Cassandra's native MODIFY permission cannot represent by itself.

## Deployment and acknowledgement

A policy document is not considered enforced because it was saved or compiled. The Engine validates the signed deployment against the authenticated assignment, target, provider, version and document digest. It checks that the provider can express the requested operation set, carries the verified allow-list into the relevant runtime identity/configuration, and reconciles the provider runtime.

The Engine reports an applied acknowledgement only when the matching runtime revision is applied and its health check passes, with no unresolved custom-operation capability error. If a provider cannot express the requested restriction, the assignment remains inactive and the deployment is reported as failed.

See [Signed Policy Deployment](SIGNED-POLICY-DEPLOYMENT.md) for the delivery and acknowledgement protocol.

## Operational requirements

1. Define the exact operations required by the application workload.
2. Review the provider capability decision before deployment.
3. Use the tenant-bound Engine path; direct connections to the database bypass gateway- or adapter-level controls.
4. Keep administrative credentials and schema changes outside tenant application identities.
5. Test allowed operations and every denied operation using separate tenant fixtures.
6. Preserve the Engine commit, provider/version, policy version, configuration revision and acceptance evidence.
7. Re-run provider reconciliation when schema objects, grants, provider versions or policy versions change.

## Verification

Run the focused policy classifier and provider-specific test suites:

```bash
cargo test -p proxima-engine operation_policy
cargo test -p proxima-engine sqlite_tenant
cargo test -p proxima-engine oracle_tenant
cargo test -p proxima-engine cassandra_tenant
```

Run the corresponding real-provider acceptance script for the provider profile being released. Unit tests establish classifier and adapter behavior; they do not replace acceptance against the actual database service, IAM account or secured search cluster.

## Scope limitations

A common policy schema does not make provider authorization semantics identical. Some controls are enforced by native database grants, some by a protocol gateway, some by an Engine adapter, and some by cloud-provider IAM. The provider guide and acceptance evidence must identify the actual enforcement point. A provider capability that cannot be represented safely is rejected; it is not silently weakened.
