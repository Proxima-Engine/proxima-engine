# Performance benchmark catalogue

This catalogue documents the provider-specific latency tools in the public
Proxima Engine repository. Each provider has its own benchmark because the
protocol, client driver and enforcement path differ. These tools are opt-in;
they do not run automatically during tenant-isolation acceptance.

## Provider benchmarks

| Database | Benchmark path | What it measures | Guide |
|---|---|---|---|
| PostgreSQL | Direct PostgreSQL vs Proxima PostgreSQL wire listener | Client-observed p50/p95/p99 and p99 difference | [PostgreSQL](PERFORMANCE_OVERHEAD_BENCHMARK.md) |
| MySQL | Direct MySQL vs Proxima MySQL gateway | Client-observed SQL latency difference | [MySQL](PERFORMANCE_OVERHEAD_MYSQL.md) |
| MariaDB | Direct MariaDB vs Proxima MySQL-compatible gateway | Client-observed SQL latency difference | [MariaDB](PERFORMANCE_OVERHEAD_MARIADB.md) |
| CockroachDB | Direct CockroachDB vs Proxima PostgreSQL listener | Client-observed SQL latency difference | [CockroachDB](PERFORMANCE_OVERHEAD_COCKROACHDB.md) |
| MongoDB | Direct MongoDB vs Proxima OP_MSG gateway | Client-observed `find_one` latency difference | [MongoDB](PERFORMANCE_OVERHEAD_MONGODB.md) |
| Redis | Direct Redis vs Proxima RESP2 gateway | Client-observed `GET` latency difference | [Redis](PERFORMANCE_OVERHEAD_REDIS.md) |
| Microsoft SQL Server | Direct SQL Server vs Proxima TDS gateway | Client-observed SQL latency difference | [SQL Server](PERFORMANCE_OVERHEAD_SQLSERVER.md) |
| SQLite | Raw rusqlite vs `SqliteTenantDatabase` | In-process native adapter/operation-policy overhead | [SQLite](PERFORMANCE_OVERHEAD_SQLITE.md) |
| Oracle Database | Tenant APP login | Native tenant-account query latency baseline; proxy overhead not applicable | [Oracle](PERFORMANCE_OVERHEAD_ORACLE.md) |
| Amazon DynamoDB | Tenant IAM role using `GetItem` | Native tenant-role request latency baseline; proxy overhead not applicable | [DynamoDB](PERFORMANCE_OVERHEAD_DYNAMODB.md) |
| Apache Cassandra | `ScyllaCassandraExecutor` tenant path | Native tenant-executor query latency baseline; raw-driver bypass comparison excluded | [Cassandra](PERFORMANCE_OVERHEAD_CASSANDRA.md) |
| Elasticsearch | Tenant credential against tenant index | Native tenant search latency baseline; proxy overhead not applicable | [Elasticsearch](PERFORMANCE_OVERHEAD_ELASTICSEARCH.md) |
| OpenSearch | Tenant credential against tenant index | Native tenant search latency baseline; proxy overhead not applicable | [OpenSearch](PERFORMANCE_OVERHEAD_OPENSEARCH.md) |

## How to interpret the results

The first seven entries compare a direct endpoint with a Proxima gateway or
listener using the provider's own protocol and client. SQLite is embedded and
therefore uses an in-process adapter comparison. Oracle, DynamoDB, Elasticsearch
and OpenSearch use provider-native tenant credentials or roles rather than a
Proxima per-query proxy, so a direct-versus-proxy overhead number would be
misleading. Cassandra's policy-bound tenant executor is measured without a raw
driver comparison because that would bypass its operation-policy layer.

A latency baseline is not a security acceptance result. Run the provider's
tenant-isolation acceptance tests separately. Record the exact database and
driver versions, configuration, workload, region/topology and Engine commit
with every real run.

**No live provider latency results are published by these scripts or guides.**
They describe reproducible measurement procedures; actual results must be
generated in the target environment. Do not present the guides as benchmark
results or production performance claims.

## Output and attestation

Each tool writes or prints provider-specific latency evidence. Only the
PostgreSQL benchmark currently generates the
`PROXIMA_ATTESTATION_P99_OVERHEAD_MS` environment file described in its guide.
The other provider benchmarks do not update attestation configuration. Do not
combine provider values into one attestation scalar without a separately
designed provider-scoped attestation schema.
