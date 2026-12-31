#!/usr/bin/env python3
"""Measure Redis p99 GET latency directly and through Proxima's RESP2 gateway.

Requires Python 3.9+ and redis-py (pip install redis). The benchmark reads one
existing key and never writes or deletes data.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    import redis
except ImportError:
    print("ERROR: redis-py is required. Install with: python3 -m pip install redis", file=sys.stderr)
    raise SystemExit(2)


def endpoint(prefix: str) -> str:
    name = f"PROXIMA_REDIS_BENCH_{prefix}_URL"
    value = os.environ.get(name)
    if not value:
        raise ValueError(f"Missing environment variable: {name}")
    return value


def percentile(values: list[float], q: float) -> float:
    if not values:
        raise ValueError("No latency samples were collected")
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def worker(url: str, key: str, iterations: int, warmup: int) -> list[float]:
    samples = []
    client = redis.Redis.from_url(url, decode_responses=False, socket_connect_timeout=10,
                                  socket_timeout=30, health_check_interval=0)
    try:
        client.ping()
        for _ in range(warmup):
            client.get(key)
        for _ in range(iterations):
            start = time.perf_counter_ns()
            client.get(key)
            samples.append((time.perf_counter_ns() - start) / 1_000_000)
    finally:
        client.close()
    return samples


def measure(label: str, url: str, key: str, clients: int,
            iterations: int, warmup: int) -> dict:
    started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as pool:
        futures = [pool.submit(worker, url, key, iterations, warmup) for _ in range(clients)]
        values = [sample for future in futures for sample in future.result()]
    return {
        "endpoint": label,
        "samples": len(values),
        "elapsed_seconds": round(time.perf_counter() - started, 3),
        "p50_ms": round(percentile(values, .50), 3),
        "p95_ms": round(percentile(values, .95), 3),
        "p99_ms": round(percentile(values, .99), 3),
        "mean_ms": round(statistics.fmean(values), 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare Redis direct and Proxima RESP2 gateway GET latency.")
    parser.add_argument("--key", required=True, help="Existing non-sensitive key readable by both endpoints")
    parser.add_argument("--clients", type=int, default=5)
    parser.add_argument("--iterations-per-client", type=int, default=1000)
    parser.add_argument("--warmup-per-client", type=int, default=50)
    parser.add_argument("--report", type=Path, default=Path("proxima-redis-p99-benchmark.json"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if args.clients < 1 or args.iterations_per_client < 1 or args.warmup_per_client < 0:
        parser.error("clients and iterations-per-client must be positive; warmup cannot be negative")
    if args.report.exists() and not args.force:
        parser.error(f"{args.report} exists; choose another path or pass --force")
    try:
        direct_url = endpoint("DIRECT")
        proxy_url = endpoint("PROXY")
        direct = measure("direct_redis", direct_url, args.key, args.clients,
                         args.iterations_per_client, args.warmup_per_client)
        proxied = measure("through_proxima_redis_resp2_gateway", proxy_url, args.key,
                          args.clients, args.iterations_per_client, args.warmup_per_client)
    except Exception as exc:
        print(f"ERROR: Redis benchmark failed: {exc}", file=sys.stderr)
        return 1

    report = {
        "schema_version": 1,
        "provider": "redis",
        "protocol": "RESP2",
        "operation": "GET",
        "method": "same existing key read with redis-py, direct and through Proxima RESP2 gateway",
        "settings": {
            "key": args.key,
            "clients": args.clients,
            "iterations_per_client": args.iterations_per_client,
            "warmup_per_client_per_endpoint": args.warmup_per_client,
            "started_at_utc": datetime.now(timezone.utc).isoformat(),
        },
        "direct": direct,
        "through_proxima": proxied,
        "p99_overhead_ms": round(proxied["p99_ms"] - direct["p99_ms"], 3),
        "interpretation": "proxied p99 minus direct p99; specific to key type, value size, Redis topology, TLS and workload",
        "limitations": [
            "This measures GET only; it does not characterize writes, scripts, transactions or pub/sub.",
            "Both endpoints must reference equivalent key data and ACL permissions.",
            "Runs are sequential; repeat under controlled load.",
            "Use a non-sensitive benchmark key; the key name is included in the report.",
            "This latency test does not validate tenant isolation or change attestation configuration."
        ],
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"\nWrote report: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
