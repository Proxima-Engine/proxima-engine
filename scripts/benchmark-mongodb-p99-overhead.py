#!/usr/bin/env python3
"""Measure MongoDB p99 read latency directly and through Proxima's MongoDB OP_MSG gateway.

Requires Python 3.9+ and PyMongo (pip install pymongo). Uses find_one on the
same existing collection with the same filter on both endpoints.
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
    from pymongo import MongoClient
except ImportError:
    print("ERROR: PyMongo is required. Install with: python3 -m pip install pymongo", file=sys.stderr)
    raise SystemExit(2)


def endpoint(prefix: str) -> dict:
    required = ("URI", "DB", "COLLECTION")
    missing = [f"PROXIMA_MONGO_BENCH_{prefix}_{key}" for key in required
               if not os.environ.get(f"PROXIMA_MONGO_BENCH_{prefix}_{key}")]
    if missing:
        raise ValueError("Missing environment variables: " + ", ".join(missing))
    return {
        "uri": os.environ[f"PROXIMA_MONGO_BENCH_{prefix}_URI"],
        "database": os.environ[f"PROXIMA_MONGO_BENCH_{prefix}_DB"],
        "collection": os.environ[f"PROXIMA_MONGO_BENCH_{prefix}_COLLECTION"],
    }


def percentile(values: list[float], q: float) -> float:
    if not values:
        raise ValueError("No latency samples were collected")
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def worker(cfg: dict, query: dict, iterations: int, warmup: int) -> list[float]:
    samples = []
    client = MongoClient(cfg["uri"], serverSelectionTimeoutMS=10000,
                         appname="proxima-mongodb-p99-benchmark")
    try:
        collection = client[cfg["database"]][cfg["collection"]]
        collection.find_one(query, projection={"_id": 1})
        for _ in range(warmup):
            collection.find_one(query, projection={"_id": 1})
        for _ in range(iterations):
            start = time.perf_counter_ns()
            collection.find_one(query, projection={"_id": 1})
            samples.append((time.perf_counter_ns() - start) / 1_000_000)
    finally:
        client.close()
    return samples


def measure(label: str, cfg: dict, query: dict, clients: int,
            iterations: int, warmup: int) -> dict:
    started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as pool:
        futures = [pool.submit(worker, cfg, query, iterations, warmup) for _ in range(clients)]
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
    parser = argparse.ArgumentParser(description="Compare MongoDB direct and Proxima OP_MSG gateway p99 read latency.")
    parser.add_argument("--clients", type=int, default=5)
    parser.add_argument("--iterations-per-client", type=int, default=500)
    parser.add_argument("--warmup-per-client", type=int, default=25)
    parser.add_argument("--filter-json", default="{}", help="JSON MongoDB filter; use a read-only filter")
    parser.add_argument("--report", type=Path, default=Path("proxima-mongodb-p99-benchmark.json"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if args.clients < 1 or args.iterations_per_client < 1 or args.warmup_per_client < 0:
        parser.error("clients and iterations-per-client must be positive; warmup cannot be negative")
    try:
        query = json.loads(args.filter_json)
        if not isinstance(query, dict):
            raise ValueError("filter must be a JSON object")
        direct_cfg = endpoint("DIRECT")
        proxy_cfg = endpoint("PROXY")
    except Exception as exc:
        parser.error(str(exc))
    if args.report.exists() and not args.force:
        parser.error(f"{args.report} exists; choose another path or pass --force")
    try:
        direct = measure("direct_mongodb", direct_cfg, query, args.clients,
                         args.iterations_per_client, args.warmup_per_client)
        proxied = measure("through_proxima_mongodb_op_msg_gateway", proxy_cfg, query,
                          args.clients, args.iterations_per_client, args.warmup_per_client)
    except Exception as exc:
        print(f"ERROR: MongoDB benchmark failed: {exc}", file=sys.stderr)
        return 1

    report = {
        "schema_version": 1,
        "provider": "mongodb",
        "protocol": "MongoDB OP_MSG",
        "method": "same find_one filter and projection against the same collection, direct and through Proxima MongoDB gateway",
        "settings": {
            "clients": args.clients,
            "iterations_per_client": args.iterations_per_client,
            "warmup_per_client_per_endpoint": args.warmup_per_client,
            "filter": query,
            "database": direct_cfg["database"],
            "collection": direct_cfg["collection"],
            "started_at_utc": datetime.now(timezone.utc).isoformat(),
        },
        "direct": direct,
        "through_proxima": proxied,
        "p99_overhead_ms": round(proxied["p99_ms"] - direct["p99_ms"], 3),
        "interpretation": "proxied p99 minus direct p99; specific to collection, index, topology, TLS and workload",
        "limitations": [
            "Direct and proxied runs are sequential; repeat under controlled load.",
            "Both endpoints must target equivalent MongoDB data and indexes.",
            "The filter should be selective and backed by appropriate indexes for representative results.",
            "Client-observed latency includes network and driver overhead.",
            "This read benchmark does not validate tenant isolation or modify attestation configuration."
        ],
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"\nWrote report: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
