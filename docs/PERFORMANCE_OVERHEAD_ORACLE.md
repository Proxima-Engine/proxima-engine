# Oracle native tenant query latency benchmark

Oracle uses Proxima's native account/schema provisioning model. Application
queries execute through the tenant's Oracle APP login; they are not routed
through a Proxima per-query network gateway. A direct-versus-proxy p99
difference is therefore not applicable.

This benchmark measures the query latency of the tenant APP login, using
persistent python-oracledb connections. It records a native tenant-path
baseline and explicitly sets proxy overhead to `null`.

## Requirements and configuration

Install python-oracledb:

```bash
python3 -m pip install oracledb
```

Set the tenant APP account (not the schema owner) and Oracle DSN:

```bash
export PROXIMA_ORACLE_BENCH_APP_USER='PROXIMA_TENANT_APP'
export PROXIMA_ORACLE_BENCH_APP_PASSWORD='replace-me'
export PROXIMA_ORACLE_BENCH_DSN='dbhost.example:1521/FREEPDB1'
```

## Run

```bash
python3 scripts/benchmark-oracle-native-p99.py \
  --clients 5 \
  --iterations-per-client 1000 \
  --warmup-per-client 50
```

The default read-only statement is `SELECT 1 FROM DUAL`. The report
`proxima-oracle-native-p99-benchmark.json` contains p50, p95, p99 and mean
latency. Credentials and DSN are not written to the report.

## Interpretation

This is a tenant APP login latency baseline, not Proxima proxy overhead.
Proxima provisions and verifies the native Oracle accounts and grants; it does
not proxy each SQL request. Use the tenant APP account rather than the schema
owner. Run the Oracle tenant-isolation and operation-enforcement acceptance
scripts separately to verify cross-schema denial and least-privilege grants.
