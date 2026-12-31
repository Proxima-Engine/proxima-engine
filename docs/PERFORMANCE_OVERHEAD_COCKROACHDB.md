# CockroachDB p99 latency overhead benchmark

CockroachDB uses the PostgreSQL wire protocol. This benchmark therefore uses
psycopg 3 to compare the same read-only SQL against the CockroachDB SQL endpoint
directly and through Proxima's PostgreSQL listener configured for CockroachDB.
It is separate from the PostgreSQL benchmark and records CockroachDB-specific
metadata and output.

## Requirements

- Python 3.9 or newer.
- psycopg 3: `python3 -m pip install 'psycopg[binary]'`.
- A safe CockroachDB database and Proxima Engine configured for the CockroachDB
  provider, reachable through its PostgreSQL listener.
- Equivalent SQL permissions and valid TLS certificates for both paths.

## Configure endpoints

```bash
export PROXIMA_COCKROACH_BENCH_DIRECT_HOST=127.0.0.1
export PROXIMA_COCKROACH_BENCH_DIRECT_PORT=26257
export PROXIMA_COCKROACH_BENCH_DIRECT_USER=benchmark_user
export PROXIMA_COCKROACH_BENCH_DIRECT_PASSWORD='replace-me'
export PROXIMA_COCKROACH_BENCH_DIRECT_DB=benchmark_db
export PROXIMA_COCKROACH_BENCH_DIRECT_SSLMODE=verify-full
export PROXIMA_COCKROACH_BENCH_DIRECT_SSLROOTCERT=/path/to/ca.crt

export PROXIMA_COCKROACH_BENCH_PROXY_HOST=127.0.0.1
export PROXIMA_COCKROACH_BENCH_PROXY_PORT=6432
export PROXIMA_COCKROACH_BENCH_PROXY_USER=benchmark_user
export PROXIMA_COCKROACH_BENCH_PROXY_PASSWORD='replace-me'
export PROXIMA_COCKROACH_BENCH_PROXY_DB=benchmark_db
export PROXIMA_COCKROACH_BENCH_PROXY_SSLMODE=verify-full
export PROXIMA_COCKROACH_BENCH_PROXY_SSLROOTCERT=/path/to/ca.crt
```

Use the actual Engine listener port and the correct CA file for each endpoint.
Do not disable TLS verification merely to make a benchmark connect.

## Run

```bash
python3 scripts/benchmark-cockroachdb-p99-overhead.py \
  --clients 5 \
  --iterations-per-client 1000 \
  --warmup-per-client 50
```

The default workload is read-only `SELECT 1`. The JSON report is
`proxima-cockroachdb-p99-benchmark.json` and includes p50, p95, p99, mean,
sample counts and signed p99 overhead (proxied minus direct).

## Interpretation and CockroachDB notes

The result is specific to the CockroachDB cluster, region, TLS configuration,
driver and workload. Runs are sequential and should be repeated under
controlled load. CockroachDB applications must implement the transaction retry
protocol for SQLSTATE `40001`; this simple read-only probe does not measure
retry-heavy transaction behaviour. Use the provider quickstart and verify that
the Proxima PostgreSQL listener is actually configured to route to CockroachDB.
This benchmark does not prove tenant isolation or change attestation settings.
