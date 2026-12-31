# Redis p99 latency overhead benchmark

This benchmark measures read-only Redis `GET` latency against the same existing
key directly and through Proxima's RESP2 gateway. It uses redis-py and reports
client-observed p50, p95, p99 and mean latency.

## Requirements

- Python 3.9 or newer.
- redis-py: `python3 -m pip install redis`.
- An existing, non-sensitive key with equivalent value and ACL visibility on
  both endpoints.
- A running Proxima Redis RESP2 gateway.

## Configure

```bash
export PROXIMA_REDIS_BENCH_DIRECT_URL='redis://benchmark_user:password@127.0.0.1:6379/0'
export PROXIMA_REDIS_BENCH_PROXY_URL='redis://benchmark_user:password@127.0.0.1:6380/0'
```

For TLS use `rediss://` and the appropriate redis-py TLS query parameters in
each URL. Keep credentials out of source control and shared terminal logs.

## Run

```bash
python3 scripts/benchmark-redis-p99-overhead.py \
  --key proxima:benchmark:existing-key \
  --clients 5 \
  --iterations-per-client 1000 \
  --warmup-per-client 50
```

The key must already exist. The script only issues `GET`; it does not create,
modify or delete Redis data. The JSON report includes the key name, sample
counts, p50/p95/p99/mean and signed p99 overhead (proxied minus direct).

## Interpretation

This measures GET only. It does not represent writes, transactions, Lua
scripts, streams or pub/sub. Use equivalent key contents, Redis ACLs, TLS,
database number and topology. Results are environment-specific; repeat
sequential runs under controlled load. The benchmark does not validate tenant
isolation or modify attestation settings.
