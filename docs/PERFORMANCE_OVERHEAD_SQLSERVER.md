# SQL Server p99 latency overhead benchmark

This benchmark compares a read-only SQL statement against Microsoft SQL Server
directly and through Proxima's TDS gateway. It uses pyodbc and the same ODBC
connection settings/SQL semantics on both endpoints.

## Requirements

- Python 3.9 or newer.
- pyodbc: `python3 -m pip install pyodbc`.
- A compatible Microsoft SQL Server ODBC driver installed on the host.
- A safe SQL Server database and a running Proxima TDS gateway.
- Equivalent read-only login permissions on both endpoints.

## Configure

Set complete ODBC connection strings in environment variables:

```bash
export PROXIMA_SQLSERVER_BENCH_DIRECT_CONNECTION_STRING='DRIVER={ODBC Driver 18 for SQL Server};SERVER=127.0.0.1,1433;DATABASE=benchmark_db;UID=benchmark_user;PWD=replace-me;Encrypt=yes;TrustServerCertificate=no'
export PROXIMA_SQLSERVER_BENCH_PROXY_CONNECTION_STRING='DRIVER={ODBC Driver 18 for SQL Server};SERVER=127.0.0.1,14330;DATABASE=benchmark_db;UID=benchmark_user;PWD=replace-me;Encrypt=yes;TrustServerCertificate=no'
```

Use the actual Proxima TDS listener port and correct certificate trust settings.
Do not set `TrustServerCertificate=yes` just to suppress TLS errors in a
measurement intended to represent production.

## Run

```bash
python3 scripts/benchmark-sqlserver-p99-overhead.py \
  --clients 5 \
  --iterations-per-client 1000 \
  --warmup-per-client 50
```

The default workload is read-only `SELECT 1`. A single alternative read-only
statement may be supplied with `--sql`. The report
`proxima-sqlserver-p99-benchmark.json` includes sample counts, p50/p95/p99,
mean and signed p99 overhead. Connection strings are not included in the report.

## Interpretation

Keep SQL Server version, ODBC driver, database, login grants, encryption and
network conditions equivalent. The two runs are sequential; repeat under
controlled load. This is a client-observed latency measurement, not tenant
isolation verification, and it does not modify attestation configuration.
