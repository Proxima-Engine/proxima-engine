# Measuring Proxima Engine p99 latency overhead

This benchmark compares the same PostgreSQL workload against the upstream
database directly and through Proxima Engine. It uses pgbench transaction logs
to calculate p50, p95 and p99 client-observed transaction latency for each path.

It is an opt-in measurement tool. It does not change Engine runtime behaviour,
attestation signing, the Control Plane API, or the existing latency histogram.

## Requirements

- Python 3.9 or newer.
- PostgreSQL client tools with pgbench available on PATH.
- A disposable or otherwise safe benchmark database.
- The Engine running and reachable through its normal PostgreSQL listener.
- Separate credentials/configuration for direct PostgreSQL and the Engine endpoint.

## Configure endpoints

Set the direct database connection:

```bash
export PROXIMA_BENCH_DIRECT_HOST=127.0.0.1
export PROXIMA_BENCH_DIRECT_PORT=5432
export PROXIMA_BENCH_DIRECT_USER=benchmark_user
export PROXIMA_BENCH_DIRECT_DB=benchmark_db
export PROXIMA_BENCH_DIRECT_PASSWORD='...'
```

Set the Engine endpoint using the same logical database and equivalent workload
permissions. If tenant-token admission is enabled, supply the appropriate
PostgreSQL startup options for that environment:

```bash
export PROXIMA_BENCH_PROXY_HOST=127.0.0.1
export PROXIMA_BENCH_PROXY_PORT=6432
export PROXIMA_BENCH_PROXY_USER=benchmark_user
export PROXIMA_BENCH_PROXY_DB=benchmark_db
export PROXIMA_BENCH_PROXY_PASSWORD='...'
# Optional, when required by the Engine deployment:
# export PROXIMA_BENCH_PROXY_OPTIONS='-c proxima_tenant_token=...'
```

Optional per-endpoint variables are PROXIMA_BENCH_DIRECT_OPTIONS /
PROXIMA_BENCH_PROXY_OPTIONS, ..._SSLMODE and ..._SSLROOTCERT. Passwords and
options are read from the environment and are not written to the report.

## Run

From the repository root:

```bash
python3 scripts/benchmark-p99-overhead.py \
  --clients 10 \
  --jobs 2 \
  --warmup 10 \
  --seconds 60
```

The default workload is read-only SELECT 1. For a representative application
workload, pass a pgbench-compatible SQL script with --sql-file. The same script
is used for both endpoints.

The tool writes:

- proxima-p99-benchmark.json: settings, sample counts and p50/p95/p99
  measurements for both endpoints, plus the signed p99 difference.
- proxima-p99-overhead.env: the non-negative measured p99 difference, only
  when the proxied p99 is not lower than the direct p99.

The environment file is not applied automatically. Review the JSON report first,
then configure the resulting PROXIMA_ATTESTATION_P99_OVERHEAD_MS value in the
Engine deployment environment using the deployment's normal secret/config
management process and restart the Engine according to its normal operational
procedure. The existing attestation code will then include that measured value
in subsequent signed records.

If the measured difference is negative, the JSON report preserves that result
and the tool does not create an attestation environment file. Do not silently
clamp a negative result to zero.

## Interpretation and limits

The result is environment- and workload-specific. The benchmark runs the direct
and proxied endpoints sequentially, so host load, cache state and time variation
can influence the comparison. Repeat runs under controlled conditions and use
a representative workload before treating the result as operational evidence.

This benchmark measures client-observed p99 latency difference; it does not
prove tenant isolation, validate RLS policy configuration, or replace the
existing security acceptance tests. It does not modify or bypass tenant
authentication. Use equivalent credentials, permissions, TLS settings and
workload semantics for both paths.

The report does not contain passwords or PGOPTIONS values. Avoid putting
secrets in SQL scripts or command-line arguments.
