# Apache Cassandra quickstart

Proxima creates a keyspace and restricted Cassandra login role per tenant. Cassandra enforces access to each tenant's own keyspace.

## 1. Clone and build

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine
```

## 2. Generate tenant provisioning CQL

```rust
use proxima_engine::cassandra_tenant::CassandraTenant;

let tenant = CassandraTenant::new("customer_01", &generated_secret)?;
let statements = tenant.provisioning_cql("datacenter1", 1)?;
```

Execute statements only through a trusted provisioning session. RF=1 is for a single-node development cluster; set production replication to the actual replica count in each datacenter. Give tenant roles SELECT and MODIFY only on their own keyspace.

## 3. Verify

```bash
bash scripts/test-cassandra-tenant-isolation-ci.sh
```

The acceptance test provisions two tenant roles, checks tenant-local CRUD and confirms cross-keyspace reads are denied. Repeat against the actual production topology and validate TLS, replication and backup/restore.

**Next:** [Complete Cassandra guide](CASSANDRA_TENANCY.md) · [Operations](OPERATIONS.md)


## 2A. Prepare the Cassandra service

Use a disposable Cassandra cluster for the first run. Confirm that the cluster is reachable from the machine running the provisioning client and note the datacenter name returned by `nodetool status` or the cluster metadata. The example uses `datacenter1`; replace it with the actual datacenter name.

Before generating tenant CQL, enable Cassandra authentication and authorization (PasswordAuthenticator and CassandraAuthorizer, or an approved enterprise identity integration). The provisioning session must be an administrative identity held outside application configuration.

## 2B. Review the generated tenant grants

The generated CQL creates a tenant-specific keyspace and login role. Execute it only through the trusted provisioning session. Inspect the statements before applying them. Each application role must have SELECT and MODIFY on its own keyspace only; it must not receive AUTHORIZE, CREATE, ALTER, DROP or cluster administration privileges.

For a multi-node cluster, use the real replica count for every datacenter in the NetworkTopologyStrategy configuration. RF=1 is only suitable for a single-node local test. A keyspace is a logical boundary within a cluster, not a separate cluster or failure domain.

## 2C. Connect the application

Application traffic must use `ScyllaCassandraExecutor::connect_tenant_tls` with the tenant role, TLS CA and signed operation allow-list. Execute statements through `execute_tenant_statement` or `execute_tenant_prepared`; do not connect with a general-purpose driver or distribute the tenant role password to clients, because Cassandra's native MODIFY grant combines write and delete and the Engine adapter enforces that split.

## 2D. Acceptance checklist

- Tenant A can create, read, update and delete records in its own keyspace.
- Tenant B can perform the same operations in its own keyspace.
- Tenant A cannot read or modify Tenant B's keyspace.
- Tenant application roles cannot grant permissions or administer schemas.
- Write-only and delete-only policy assignments are checked through the policy-bound CQL adapter; direct driver connections are prohibited.
- TLS, replication, backup and restore are verified for the target topology.

For the complete Rust module behavior, generated CQL and operational constraints, see [Cassandra tenant isolation](CASSANDRA_TENANCY.md).


## Windows PowerShell: clone and build

Open PowerShell in the folder where you keep source repositories. Install Git, the stable Rust toolchain and Cargo first. For gateway providers, Docker Desktop is also required for the disposable database service used by the acceptance test.

```powershell
git clone https://github.com/Proxima-Engine/proxima-engine.git
Set-Location .\proxima-engine
cargo build --locked --release -p proxima-engine
if ($LASTEXITCODE -ne 0) { throw "Proxima build failed" }
```

Run the command from the repository root. If you already cloned the repository, use `Set-Location` to enter the extracted `proxima-engine` directory instead of cloning a second copy. Keep generated credentials, certificates and local environment files outside Git.

## Apache Cassandra 5 topology

~~~mermaid
flowchart LR
 App[Trusted application] --> Exec[ScyllaCassandraExecutor]
 Exec -->|TLS / tenant role / operation allow-list| C[(Cassandra 5 cluster)]
 C --> A[(tenant A keyspace)]
 C --> B[(tenant B keyspace)]
~~~

The acceptance runner starts Cassandra 5, enables PasswordAuthenticator, CassandraAuthorizer and CassandraRoleManager, provisions separate tenant roles and keyspaces, then checks tenant-local operations and cross-keyspace denial. Application statements use ScyllaCassandraExecutor::connect_tenant_tls and execute_tenant_statement or execute_tenant_prepared. Cassandra's native MODIFY permission covers both writes and deletes; the Engine adapter enforces separate write and delete operation policy. Direct general-purpose driver connections bypass that operation-policy layer.

## Reproducible acceptance run

~~~bash
bash scripts/test-cassandra-tenant-isolation-ci.sh
~~~

## Troubleshooting

If cqlsh initially connects without authentication, the container is still in its bootstrap phase; wait for the script to enable authentication and restart Cassandra. If authentication fails after restart, verify the generated tenant password and that PasswordAuthenticator is active. Permission errors should be traced to the tenant role's keyspace grants. For multi-node deployments, check NetworkTopologyStrategy replication settings and use the actual datacenter names.

## Release checks

- Record the Engine commit, provider product/version and runtime configuration used by the test.
- Run the acceptance procedure against a disposable instance matching the deployment version.
- Verify tenant-local operations and cross-tenant denial using distinct tenant identities.
- Confirm native roles, policies, TLS settings and credential mappings survive restart.
- Keep credentials and private keys in a secret manager; do not commit test secrets.

## Further reading

- [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)
- [Tenant isolation security model](TENANT_ISOLATION_SECURITY_MODEL.md)
- [Verification and test guide](VERIFICATION.md)
