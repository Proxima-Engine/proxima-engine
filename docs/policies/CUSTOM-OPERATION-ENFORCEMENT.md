# Custom operation policy enforcement

## Contract

A signed policy's `allowed_operations` is an allow-list containing `read`, `write`, `delete`, and `schema_admin`. An empty list means no additional operation restriction was requested. Unknown operations, malformed statements, multi-statement input, unsupported protocol request types, and unexpressible provider grants fail closed. `schema_admin` is never delegated to tenant data-plane identities; it requires a separate administrative lifecycle.

The Engine copies the verified allow-list into gateway principals and native provider reconciliation. A deployment is acknowledged as applied only after the provider runtime verifies the resulting identity/grants. The SDK-facing adapters described below must be used as the application data path; direct database connections bypass application-layer enforcement and must not be distributed to tenants.

## Provider enforcement paths

| Provider | Enforcement mechanism |
|---|---|
| PostgreSQL | Tenant role table grants are revoked and rebuilt from the allow-list; forced RLS remains mandatory. |
| CockroachDB | Tenant role grant path with tenant row policy required. |
| MySQL | Exact database-scoped DML grants and per-statement SQL classification in the MySQL gateway. |
| MariaDB | Same grant and gateway path as MySQL. |
| MongoDB | Wire gateway maps admitted commands to read/write/delete and rejects commands outside the signed allow-list. `$out` and `$merge` remain denied. |
| Redis | Wire gateway classifies each admitted command before key namespacing. |
| Microsoft SQL Server | TDS gateway inspects SQL Batch requests; RPC/stored-procedure requests are rejected while a custom allow-list is active. |
| Amazon DynamoDB | Tenant IAM policy contains only corresponding actions and retains the `LeadingKeys` tenant condition. |
| Elasticsearch | Native index role privileges are generated from the allow-list and checked after role installation. |
| OpenSearch | OpenSearch Security role actions are generated from the allow-list and checked after role installation. |
| Oracle | A separate `PROXIMA_<TENANT>_APP` login is created. The schema owner is not the application login. The app login receives only per-object SELECT, INSERT/UPDATE, and DELETE grants selected by policy; system privileges are exactly CREATE SESSION and role grants are rejected. Grants are re-reconciled on activation, so new schema objects must be included in a reconciliation before app use. |
| SQLite | `SqliteTenantDatabase::open_with_operations` returns a tenant-bound adapter with a private raw connection. `query`/`query_row`, `execute`, and `execute_delete` classify one SQL statement and enforce the allow-list. The raw rusqlite connection is not publicly exposed. |
| Apache Cassandra | Tenant roles receive SELECT when read is allowed and native MODIFY when write or delete is allowed. Because Cassandra MODIFY combines write/delete, tenant data access must use `ScyllaCassandraExecutor::connect_tenant_tls` and `execute_tenant_statement`; that adapter classifies one CQL statement and blocks the disallowed half of MODIFY. The tenant-bound adapter refuses the admin `execute`, metadata `exists`, and `has_grant` paths. Mixed batches, schema statements, and unknown CQL are rejected. |

## Application integration requirements

### SQLite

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

Do not expose a raw SQLite connection or the tenant database file to application code. Migrations/schema administration must run through a separate trusted administrative path.

### Oracle

The application must authenticate as `OracleTenant::connect_user()` / `application_username()`, never `username()` (the schema owner). The application password is the tenant runtime secret. The schema owner password is derived separately and is used only by the trusted provisioning lifecycle. Re-run native provider reconciliation after adding or changing tenant schema objects so the app user's object grants are updated and verified.

### Cassandra

```rust
let session = ScyllaCassandraExecutor::connect_tenant_tls(
    endpoint,
    &tenant,
    ca_pem_path,
    &allowed_operations,
).await?;
session.execute_tenant_statement("SELECT id FROM proxima_tenant.records").await?;
```

Do not create a general-purpose Scylla session for application traffic and do not expose the tenant role password or raw session. The policy-bound executor is the required tenant query path. BATCH and schema operations are deliberately rejected.

## Important scope boundary

These three provider paths are adapter-level enforcement. Oracle's grants are enforced by Oracle itself; SQLite's statement gate is enforced by the Engine adapter; Cassandra's independent write/delete distinction is enforced by the Engine's policy-bound CQL adapter because Cassandra's native MODIFY privilege cannot express that split. Production acceptance must exercise the actual application connection path, not only the provisioning unit tests.
