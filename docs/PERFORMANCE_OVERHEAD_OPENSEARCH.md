# OpenSearch native tenant search latency benchmark

Proxima provisions native OpenSearch Security users, roles and tenant index
permissions. Application requests go directly to OpenSearch using the tenant
credential; there is no Proxima per-query network proxy. This benchmark
measures tenant-index search latency and records proxy overhead as not
applicable. It is separate from the Elasticsearch benchmark and uses
OpenSearch-specific configuration and report naming.

## Requirements and configuration

Install requests:

```bash
python3 -m pip install requests
```

Set the tenant-specific user and trusted CA certificate:

```bash
export PROXIMA_OPENSEARCH_BENCH_URL='https://opensearch.example:9200'
export PROXIMA_OPENSEARCH_BENCH_TENANT_INDEX='tenant-tenant_a-records'
export PROXIMA_OPENSEARCH_BENCH_TENANT_USER='px_tenant_a'
export PROXIMA_OPENSEARCH_BENCH_TENANT_PASSWORD='replace-me'
export PROXIMA_OPENSEARCH_BENCH_CA_CERT='/path/to/root-ca.pem'
```

Do not use the administrator credential or disable certificate verification.

## Run

```bash
python3 scripts/benchmark-opensearch-native-p99.py \
  --clients 5 \
  --iterations-per-client 500 \
  --warmup-per-client 25 \
  --query-json '{"size":1,"query":{"match_all":{}}}'
```

The script performs read-only `POST /{tenant-index}/_search` calls and writes
`proxima-opensearch-native-p99-benchmark.json` with p50/p95/p99/mean. Proxy
overhead is recorded as null. Credentials and endpoint URL are not recorded.

## Interpretation

This is a native tenant-credential search latency baseline, not Proxima proxy
overhead. Use the tenant's assigned index, least-privilege credential and
verified TLS. Run the OpenSearch acceptance suite separately to validate
index isolation, DLS/FLS and cluster-privilege denial on the deployed version.
OpenSearch Security APIs and role mappings are not interchangeable with
Elasticsearch APIs.
