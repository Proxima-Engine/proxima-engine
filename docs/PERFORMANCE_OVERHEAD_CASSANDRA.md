# Cassandra native tenant executor latency benchmark

Cassandra uses native tenant roles and keyspaces. Application CQL is executed
through Proxima's policy-bound `ScyllaCassandraExecutor`, which classifies
each statement against the tenant operation allow-list before forwarding it.
A general-purpose direct-driver connection bypasses that policy layer and is
not a valid equivalent baseline. This benchmark therefore reports tenant
executor latency, not a fabricated direct-versus-proxy overhead difference.

## Configure

Use a disposable Cassandra cluster, a provisioned tenant role, and its CA
certificate. The tenant role must have read permission on the selected
keyspace. Set:

```bash
export PROXIMA_CASSANDRA_BENCH_ENDPOINT='127.0.0.1:9042'
export PROXIMA_CASSANDRA_BENCH_TENANT_ID='tenant_a'
export PROXIMA_CASSANDRA_BENCH_PASSWORD='replace-with-tenant-role-password'
export PROXIMA_CASSANDRA_BENCH_CA_PEM='/path/to/cassandra-ca.pem'
export PROXIMA_CASSANDRA_BENCH_QUERY='SELECT key FROM proxima_tenant_a.benchmark_records LIMIT 1'
export PROXIMA_CASSANDRA_BENCH_SAMPLES=1000
export PROXIMA_CASSANDRA_BENCH_WARMUP=50
```

The query must be a read-only CQL statement against an existing tenant-owned
table. Do not use administrative system tables or destructive statements.

## Run

```bash
cargo run --release -p proxima-engine --example benchmark-cassandra-native
```

The example connects with `connect_tenant_tls` and executes each sample via
`execute_tenant_statement`. It prints p50, p95, p99 and mean client-observed
latency.

## Interpretation

This is a native tenant-executor latency baseline, not proxy overhead.
Proxima's operation allow-list is checked before the CQL request is forwarded.
A raw driver comparison would bypass that policy layer and is deliberately
excluded. Run the Cassandra tenant-isolation acceptance suite separately.
