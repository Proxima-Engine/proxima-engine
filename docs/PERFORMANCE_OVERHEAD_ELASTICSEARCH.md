# Elasticsearch native tenant search latency benchmark

Proxima provisions native Elasticsearch Security roles and tenant credentials.
Applications send search requests directly to Elasticsearch using the tenant
credential; there is no Proxima per-query network proxy. This benchmark measures
tenant-index search latency and records proxy overhead as not applicable.

## Requirements and configuration

Install requests:

```bash
python3 -m pip install requests
```

Set the tenant-specific user and a trusted CA certificate. Do not use the
administrator credential or disable certificate verification.

```bash
export PROXIMA_ELASTIC_BENCH_URL='https://elastic.example:9200'
export PROXIMA_ELASTIC_BENCH_TENANT_INDEX='tenant-tenant_a-records'
export PROXIMA_ELASTIC_BENCH_TENANT_USER='px_tenant_a'
export PROXIMA_ELASTIC_BENCH_TENANT_PASSWORD='replace-me'
export PROXIMA_ELASTIC_BENCH_CA_CERT='/path/to/elastic-ca.crt'
```

## Run

```bash
python3 scripts/benchmark-elasticsearch-native-p99.py \
  --clients 5 \
  --iterations-per-client 500 \
  --warmup-per-client 25 \
  --query-json '{"size":1,"query":{"match_all":{}}}'
```

The script performs read-only `POST /{tenant-index}/_search` calls. The
default query returns one hit. The JSON report contains p50/p95/p99/mean and
sets `proxima_proxy_overhead_ms` to null. It does not record credentials or
the endpoint URL.

## Interpretation

This is a native tenant-credential search latency baseline, not Proxima proxy
overhead. Use the tenant's assigned index, least-privilege credential and
verified TLS. Run the Elasticsearch acceptance suite separately to validate
index isolation, DLS/FLS and cluster-privilege denial on the deployed version.
