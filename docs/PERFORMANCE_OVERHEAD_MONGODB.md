# MongoDB p99 latency overhead benchmark

This benchmark compares a read-only MongoDB `find_one` operation against the
same collection directly and through Proxima's MongoDB OP_MSG gateway. It uses
PyMongo with persistent client instances and reports client-observed p50, p95
and p99 latency.

## Requirements

- Python 3.9 or newer.
- PyMongo: `python3 -m pip install pymongo`.
- A safe MongoDB database with an existing collection and equivalent data/indexes
  on both endpoints.
- A running Proxima MongoDB gateway and read-only credentials.

## Configure

```bash
export PROXIMA_MONGO_BENCH_DIRECT_URI='mongodb://benchmark_user:password@127.0.0.1:27017/?authSource=admin'
export PROXIMA_MONGO_BENCH_DIRECT_DB=benchmark_db
export PROXIMA_MONGO_BENCH_DIRECT_COLLECTION=benchmark_collection

export PROXIMA_MONGO_BENCH_PROXY_URI='mongodb://benchmark_user:password@127.0.0.1:27018/?authSource=admin'
export PROXIMA_MONGO_BENCH_PROXY_DB=benchmark_db
export PROXIMA_MONGO_BENCH_PROXY_COLLECTION=benchmark_collection
```

Use the actual gateway listener port and the correct TLS options in each URI.
Avoid shell history exposure when entering credentials; prefer a protected
environment file or secret injection.

## Run

```bash
python3 scripts/benchmark-mongodb-p99-overhead.py \
  --clients 5 \
  --iterations-per-client 500 \
  --warmup-per-client 25 \
  --filter-json '{}'
```

The default filter is an empty document and the measured operation is
`find_one` with an `_id`-only projection. For a representative workload,
provide a read-only filter with `--filter-json`, for example
`'{"status":"active"}'`. Use the same data, indexes and filter semantics on
both endpoints.

The report is `proxima-mongodb-p99-benchmark.json` and contains sample counts,
p50/p95/p99/mean and signed p99 overhead (proxied minus direct).

## Interpretation

The result depends on collection size, indexes, topology, TLS, network and
filter selectivity. The two endpoint runs are sequential; repeat under
controlled load. This is a read-latency measurement, not tenant-isolation
verification, and it does not modify attestation settings.
