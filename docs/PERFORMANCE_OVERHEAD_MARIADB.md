# MariaDB p99 latency overhead benchmark

This is the MariaDB-specific counterpart to the MySQL benchmark. It measures
the same read-only SQL statement against a MariaDB server directly and through
Proxima's MySQL wire gateway configured for the MariaDB provider. It uses
persistent PyMySQL connections and reports client-observed p50, p95 and p99.

## Requirements

- Python 3.9 or newer.
- PyMySQL: `python3 -m pip install PyMySQL`.
- A safe MariaDB benchmark database and an active Proxima MariaDB gateway.
- Equivalent read-only permissions on both paths.

## Configure

```bash
export PROXIMA_MARIADB_BENCH_DIRECT_HOST=127.0.0.1
export PROXIMA_MARIADB_BENCH_DIRECT_PORT=3306
export PROXIMA_MARIADB_BENCH_DIRECT_USER=benchmark_user
export PROXIMA_MARIADB_BENCH_DIRECT_PASSWORD='replace-me'
export PROXIMA_MARIADB_BENCH_DIRECT_DB=benchmark_db

export PROXIMA_MARIADB_BENCH_PROXY_HOST=127.0.0.1
export PROXIMA_MARIADB_BENCH_PROXY_PORT=3307
export PROXIMA_MARIADB_BENCH_PROXY_USER=benchmark_user
export PROXIMA_MARIADB_BENCH_PROXY_PASSWORD='replace-me'
export PROXIMA_MARIADB_BENCH_PROXY_DB=benchmark_db
```

For TLS, set `PROXIMA_MARIADB_BENCH_DIRECT_SSL_CA` and/or
`PROXIMA_MARIADB_BENCH_PROXY_SSL_CA` to the CA certificate path.

## Run

```bash
python3 scripts/benchmark-mariadb-p99-overhead.py \
  --clients 5 \
  --iterations-per-client 1000 \
  --warmup-per-client 50
```

The default statement is read-only `SELECT 1`. An alternative single
read-only statement can be supplied with `--sql`. The output is
`proxima-mariadb-p99-benchmark.json`; it includes the signed p99 difference
(Proxima path minus direct path), sample counts and latency percentiles.

## Interpretation

Keep MariaDB server version, TLS, grants, schema, workload and network
conditions equivalent. Runs are sequential and should be repeated under
controlled load. The result is not interchangeable with the MySQL benchmark
and does not prove tenant isolation. No attestation setting is changed.
