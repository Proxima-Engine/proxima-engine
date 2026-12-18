# Proxima Engine — Provider Runtime Reference

Proxima Engine includes a supervised runtime path for every database in the Agata Proxima provider catalogue. The Engine receives organization-scoped assignments from Cloud, validates signed configuration, activates the provider runtime, provisions or verifies tenant identities, and reports the applied revision and provider evidence.

## Provider runtime matrix

| Database | Engine runtime | Tenant security boundary | Quickstart | Run provider acceptance |
|---|---|---|---|---|
| PostgreSQL | Native PostgreSQL wire listener | Signed tenant context, tenant roles and row-level security | [Quickstart](QUICKSTART.md) | `cargo test -p proxima-engine --test postgres_integration -- --ignored` |
| MySQL | `proxima-mysql-gateway` | Authenticated tenant identity and dedicated upstream account/database | [Quickstart](QUICKSTART-MYSQL.md) | `bash scripts/test-mysql-gateways-ci.sh` |
| MariaDB | `proxima-mysql-gateway` | Authenticated tenant identity and MariaDB database grants | [Quickstart](QUICKSTART-MARIADB.md) | `cargo test -p proxima-engine --test mariadb_gateway_integration -- --ignored` |
| CockroachDB | PostgreSQL wire runtime | Signed tenant context, tenant roles and row-level security | [Quickstart](QUICKSTART-COCKROACHDB.md) | `bash scripts/test-cockroachdb-tenant-isolation-ci.sh` |
| MongoDB | `proxima-mongodb-gateway` | SCRAM principal mapped to one tenant database | [Quickstart](QUICKSTART-MONGODB.md) | `bash scripts/test-mongodb-tenant-isolation-ci.sh` |
| Redis | `proxima-redis-gateway` | Tenant key namespace and tenant-specific Redis ACL identity | [Quickstart](QUICKSTART-REDIS.md) | `bash scripts/test-redis-tenant-gateway-ci.sh` |
| Microsoft SQL Server | `proxima-sqlserver-tds-gateway` | TDS 7.4 LOGIN7 principal, assigned database and least-privilege SQL Server login | [Quickstart](QUICKSTART-SQLSERVER.md) | `bash scripts/test-sqlserver-tenant-isolation-ci.sh` and `powershell -File scripts/test-sqlserver-tds-gateway.ps1` |
| SQLite | Native embedded runtime | Private database file per tenant, canonical path checks and filesystem permissions | [Quickstart](QUICKSTART-SQLITE.md) | `cargo test -p proxima-engine sqlite_tenant` |
| Oracle Database | Native Oracle runtime | Dedicated schema owner, account lifecycle and least-privilege grants | [Quickstart](QUICKSTART-ORACLE.md) | `bash scripts/test-oracle-tenant-isolation-ci.sh` |
| Amazon DynamoDB | AWS SDK IAM runtime | Exact table ARN and tenant partition-key condition using `dynamodb:LeadingKeys` | [Quickstart](QUICKSTART-DYNAMODB.md) | `bash scripts/test-dynamodb-leading-keys-aws.sh` |
| Apache Cassandra | Native Cassandra runtime | Keyspace-per-tenant roles and restricted grants | [Quickstart](QUICKSTART-CASSANDRA.md) | `bash scripts/test-cassandra-tenant-isolation-ci.sh` |
| Elasticsearch | Native Elasticsearch Security API runtime | Tenant index namespace, Elasticsearch roles and tenant credentials | [Quickstart](QUICKSTART-ELASTICSEARCH.md) | `bash scripts/test-elasticsearch-tenant-isolation.sh` |
| OpenSearch | Native OpenSearch Security runtime | Tenant index namespace, OpenSearch Security roles and tenant credentials | [Quickstart](QUICKSTART-OPENSEARCH.md) | `bash scripts/test-opensearch-tenant-isolation.sh` |

## Cloud-to-Engine lifecycle

1. Register the existing database in **Dashboard → Databases** with its provider, endpoint, environment and protected credentials.
2. Enroll the customer-hosted Engine node and confirm its signed heartbeat.
3. Assign the database target to a node that advertises the provider runtime.
4. Create the tenant/database binding. Cloud generates the provider namespace, identity and tenant credentials, then stores the runtime entry in the encrypted target configuration.
5. Cloud advances the desired configuration revision and delivers signed, encrypted, node-bound configuration to the assigned Engine.
6. The Engine supervisor dispatches the assignment to the matching gateway or native provider runtime.
7. The runtime activates the listener or provider authorization lifecycle, verifies configured identities and records tenant-binding evidence.
8. The Engine acknowledges the applied revision and runtime state to Cloud. The workspace exposes the target, binding, node and verification state.

## Build and local verification

Run from the repository root:

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo build --workspace --bins --release
```

Run the provider acceptance command in the matrix against its dedicated disposable service or test account. The scripts create isolated tenant fixtures, exercise tenant-local operations, verify cross-tenant denial and clean up their test resources.

## Runtime configuration

Provider configuration is delivered through the authenticated Cloud assignment. The Engine validates the provider key, runtime name, configuration revision, tenant-binding coverage and required TLS or cloud identity settings before applying it. Gateway registries and provider credentials are written to the Engine's private runtime directory with restrictive file permissions.

- Network gateways use their provider-specific listener, identity registry and verified upstream connection.
- Native providers use the database's schema, role, IAM, keyspace, index or file authorization model.
- Elasticsearch and OpenSearch require a trusted CA PEM on the Engine node. Set `PROXIMA_SEARCH_UPSTREAM_CA_PEM` to the CA file path, or set `gateway_runtime_config.upstream_tls_ca_file` in the encrypted target runtime configuration. The runtime verifies the upstream HTTPS certificate; it does not offer an insecure TLS mode. The acceptance scripts use `ELASTICSEARCH_CA_CERT` and `OPENSEARCH_CA_CERT` separately.
- Credential rotation advances the desired revision and is reconciled by the assigned Engine.
- Revoked bindings are processed by the matching runtime and represented in applied-state evidence.

## Developer entry points

- [Engine quickstart](QUICKSTART.md)
- [Provider setup guides](README.md#provider-guides)
- [Cloud database API](https://agataproxima.com/developers/api-reference)
- [Cloud integration starter kit, shared JavaScript SDK and CLI](https://agataproxima.com/developers/downloads)
- [Agata CLI](https://agataproxima.com/developers/cli)
