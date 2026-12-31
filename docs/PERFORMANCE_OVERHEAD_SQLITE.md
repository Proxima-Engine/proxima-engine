# SQLite native adapter p99 benchmark

SQLite is embedded storage, not a TCP database service. The trusted application
opens a tenant-specific file through `SqliteTenantDatabase`; there is no
database listener or remote proxy endpoint. Therefore a direct-versus-network-
proxy benchmark would be misleading.

This Rust example compares the same read-only `SELECT 1` against the same
tenant SQLite file through raw rusqlite and through Proxima's
`SqliteTenantDatabase::query_row`. It measures in-process adapter and
statement-policy overhead only. It does not measure remote Engine latency.

## Run

From the repository root:

```bash
PROXIMA_SQLITE_BENCH_SAMPLES=10000 \
PROXIMA_SQLITE_BENCH_WARMUP=500 \
cargo run --release -p proxima-engine --example benchmark-sqlite-native
```

On PowerShell:

```powershell
$env:PROXIMA_SQLITE_BENCH_SAMPLES = "10000"
$env:PROXIMA_SQLITE_BENCH_WARMUP = "500"
cargo run --release -p proxima-engine --example benchmark-sqlite-native
```

The example creates a temporary tenant database beneath the operating system
temporary directory, runs the same query against both paths, prints p50/p95/p99
and mean latency, and removes the temporary directory on successful completion.
No existing database or application data is modified.

## Interpretation

The reported p99 difference is the Proxima native adapter p99 minus direct
rusqlite p99 on the same machine and file. It includes Proxima's statement
classification/operation-policy path. It excludes network, remote process,
filesystem contention from other tenants and application-level authentication.
Repeat runs on an otherwise idle host. This result is not comparable to the
PostgreSQL/MySQL/MongoDB wire-gateway overhead figures and must not be supplied
as a universal network-proxy overhead value.
