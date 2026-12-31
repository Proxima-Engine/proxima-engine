# MySQL p99 latency overhead benchmark

This benchmark measures client-observed query latency against the same MySQL
database directly and through the Proxima MySQL wire gateway. It uses
persistent PyMySQL connections, identical SQL, equal client counts, and
separate warm-up phases.

## Requirements

- Python 3.9 or newer.
- PyMySQL: `python3 -m pip install PyMySQL`.
- A safe MySQL benchmark database and a running Proxima MySQL gateway.
- Equivalent read-only benchmark permissions on both endpoints.

## Configure endpoints

Set the direct MySQL endpoint:

```bash
export PROXIMA_MYSQL_BENCH_DIRECT_HOST=127.0.0.1
export PROXIMA_MYSQL_BENCH_DIRECT_PORT=3306
export PROXIMA_MYSQL_BENCH_DIRECT_USER=benchmark_user
export PROXIMA_MYSQL_BENCH_DIRECT_PASSWORD='replace-me'
export PROXIMA_MYSQL_BENCH_DIRECT_DB=benchmark_db
```

Set the Proxima gateway endpoint:

```bash
export PROXIMA_MYSQL_BENCH_PROXY_HOST=127.0.0.1
export PROXIMA_MYSQL_BENCH_PROXY_PORT=3307
export PROXIMA_MYSQL_BENCH_PROXY_USER=benchmark_user
export PROXIMA_MYSQL_BENCH_PROXY_PASSWORD='replace-me'
export PROXIMA_MYSQL_BENCH_PROXY_DB=benchmark_db
```

If the endpoint requires a CA certificate, set
`PROXIMA_MYSQL_BENCH_DIRECT_SSL_CA` and/or
`PROXIMA_MYSQL_BENCH_PROXY_SSL_CA` to the respective CA file path.

## Run

From the repository root:

```bash
python3 scripts/benchmark-mysql-p99-overhead.py \
  --clients 5 \
  --samples-per-client 1000 \
  --warmup 50
```

The default workload is read-only `SELECT 1`. You can provide one alternative
read-only statement using `--sql`. Do not use destructive statements or
multi-statement batches.

The JSON report contains sample counts, p50, p95, p99, mean latency, and the
signed difference (Proxima p99 minus direct p99). The script does not alter
attestation configuration or claim tenant-isolation verification.

## Interpretation

Results are specific to the environment, network, driver, TLS configuration,
database and workload. Direct and proxied measurements run sequentially.
Repeat under controlled load and use representative read-only application
queries before drawing conclusions. Use equivalent permissions and settings
on both paths. The benchmark does not independently validate tenant isolation.
