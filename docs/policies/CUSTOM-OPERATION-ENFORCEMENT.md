# Custom operation enforcement

Proxima Engine applies tenant operation policies across the thirteen database providers. A policy defines the data operations available to a tenant identity, and the provider runtime enforces that policy through native grants, protocol classification or the tenant-bound adapter.

## Operation model

| Operation | Meaning |
|---|---|
| `read` | Retrieve tenant-authorized data |
| `write` | Insert or modify tenant-authorized data |
| `delete` | Remove tenant-authorized data |
| `schema_admin` | Schema and provider administration through the trusted administrative workflow |

The policy field is `allowed_operations`. The Engine validates the policy, compiles the provider-specific permission set and associates it with the tenant's runtime identity. Unknown operation names are rejected.

## Enforcement architecture

```mermaid
flowchart LR
  Cloud[Signed policy deployment] --> Engine[Proxima Engine]
  Engine --> Validate[Validate version, digest and assignment]
  Validate --> Compile[Compile provider operation policy]
  Compile --> Runtime[Provider runtime and tenant identity]
  Runtime --> DB[(Database provider)]
  Runtime --> Ack[Authenticated runtime acknowledgement]
  Ack --> Cloud
```

## Provider enforcement matrix

| Provider | Enforcement path |
|---|---|
| PostgreSQL | Tenant-role grants and row-level security |
| MySQL | Database-scoped DML grants and MySQL gateway statement classification |
| MariaDB | MariaDB grants and MySQL-compatible gateway classification |
| CockroachDB | Native tenant-role grants and supported row policies |
| MongoDB | OP_MSG command classification and tenant database permissions |
| Redis | RESP command classification and tenant ACL identity |
| Microsoft SQL Server | TDS statement classification and tenant login/database permissions |
| SQLite | Tenant-bound adapter classifies statements on its private connection |
| Oracle Database | Per-object SELECT, INSERT/UPDATE and DELETE grants on the tenant application account |
| Amazon DynamoDB | Tenant IAM actions with `dynamodb:LeadingKeys` conditions |
| Apache Cassandra | Native SELECT/MODIFY grants and a policy-bound CQL executor |
| Elasticsearch | Tenant index-role privileges |
| OpenSearch | OpenSearch Security role actions and tenant index permissions |

Each provider profile translates the shared operation vocabulary into its native authorization model. MongoDB and Redis enforce command classes at their protocol gateways. SQLite enforces statements through its private adapter. Cassandra's native MODIFY permission is combined with Engine classification to retain separate write and delete decisions.

## Configure a policy

A policy contains:

- `schema_version`
- `policy_id`
- `version`
- `tenant_key`
- `deny_unbound_access`
- `deny_cross_tenant_access`
- `require_provider_identity`
- `allowed_operations`

Example:

```json
{
  "schema_version": 1,
  "policy_id": "tenant-read-write",
  "version": 1,
  "tenant_key": "tenant_id",
  "deny_unbound_access": true,
  "deny_cross_tenant_access": true,
  "require_provider_identity": true,
  "allowed_operations": ["read", "write"]
}
```

Compile the policy for the selected provider, review the provider permission plan and submit the version for signed deployment.

## Runtime deployment

1. Cloud creates a versioned policy deployment bound to the organization, node, target, assignment and provider.
2. Cloud includes the policy document, digest and enforcement plan in the authenticated configuration.
3. Engine validates the signed bundle and resolves the exact target assignment.
4. Engine recomputes the policy digest and checks the policy version and provider key.
5. Engine validates the provider permission plan and applies the operation allow-list to the runtime identity or adapter.
6. Engine reconciles the provider and checks runtime health.
7. Engine sends an HMAC-authenticated acknowledgement for the applied revision.
8. Cloud activates the policy version after the assigned deployments report applied.

## Application integration

Use the tenant-bound Engine connection path and derive the tenant from authenticated server-side membership. Keep schema migrations and provider administration in the trusted administrative workflow.

SQLite example:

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

Cassandra example:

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

## Verification

```bash
cargo test -p proxima-engine operation_policy
cargo test -p proxima-engine sqlite_tenant
cargo test -p proxima-engine oracle_tenant
cargo test -p proxima-engine cassandra_tenant
```

Run the provider acceptance script for each database profile in the release matrix. Test every allowed operation, every denied operation and cross-tenant access using separate tenant fixtures.

## Operational workflow

- Version policies and retain their digests.
- Reconcile the provider after policy, schema or grant changes.
- Track the applied configuration revision and runtime health.
- Keep application identities separate from provider administration.
- Retain the deployment acknowledgement with the provider acceptance report.
