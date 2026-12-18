# Apache Cassandra tenant isolation

## Support model

Proxima uses keyspace-per-tenant isolation with a dedicated Cassandra login role per tenant. A trusted reconciliation identity provisions the keyspace and role. The role is explicitly configured as `SUPERUSER = false`, `LOGIN = true`, and must have no inherited role memberships. It receives SELECT when `read` is allowed and Cassandra's native MODIFY permission when either `write` or `delete` is allowed. The reconciler verifies login/superuser flags, inherited-role absence, and the exact expected keyspace permission set. Cassandra's native authorization model combines write and delete under MODIFY, so native grants alone cannot enforce those two operations independently.

To preserve the independent custom-operation policy, tenant application traffic must use the policy-bound `ScyllaCassandraExecutor` adapter. `connect_tenant_tls` authenticates as the tenant role, retains the immutable allow-list in the executor, and `execute_tenant_statement` classifies each single CQL statement before forwarding it. The tenant-bound adapter refuses the administrative `execute`, `exists`, and `has_grant` methods. The raw Scylla session is private. Do not distribute tenant role credentials to clients that can connect directly with a general-purpose Cassandra driver.

## Rust usage

```rust
use proxima_engine::cassandra_tenant::{CassandraTenant, ScyllaCassandraExecutor};

let tenant = CassandraTenant::new("customer_01", &tenant_secret)?;
let session = ScyllaCassandraExecutor::connect_tenant_tls(
    "cassandra.internal:9042",
    &tenant,
    "/etc/proxima/cassandra-ca.pem",
    &allowed_operations,
).await?;
session.execute_tenant_prepared(
    "INSERT INTO proxima_customer_01.records (id, payload) VALUES (?, ?)",
    ("1", "value"),
).await?;
let result = session.execute_tenant_prepared(
    "SELECT id, payload FROM proxima_customer_01.records WHERE id = ?",
    ("1",),
).await?;
let rows = result.into_rows_result()?;
for row in rows.rows::<(String, String)>()? {
    let (id, payload) = row?;
    println!("{id}: {payload}");
}
```

The returned `QueryResult` can be converted into typed rows for SELECT statements; unpaged results should be limited to bounded result sets. Only SELECT, INSERT, UPDATE and DELETE are admitted by the CQL statement classifier. CQL schema administration, unknown statements, semicolon-delimited statements and BATCH statements fail closed. Use `execute_tenant_prepared` for parameterized statements; do not concatenate untrusted values into CQL text.

## Operational requirements

Enable `PasswordAuthenticator` and `CassandraAuthorizer` (or an approved enterprise identity integration). Keep provisioning credentials out of application processes, require TLS, and restrict network access so tenant clients cannot bypass the Engine adapter. A keyspace is a logical isolation boundary inside a cluster, not a separate cluster, encryption key or independent failure domain.

## Verification

```bash
cargo test -p proxima-engine cassandra_tenant -- --nocapture
cargo test -p proxima-engine operation_policy -- --nocapture
bash scripts/test-cassandra-tenant-isolation-ci.sh
```

The shell integration test validates Cassandra's native keyspace boundary; it does not validate independent write/delete filtering. The Rust policy tests validate statement classification. The application must use the policy-bound CQL executor for actual tenant traffic.
