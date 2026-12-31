#!/usr/bin/env python3
"""Measure MySQL p99 query latency directly and through Proxima's MySQL gateway.

Requires Python 3.9+ and PyMySQL (pip install PyMySQL). Uses persistent
connections and the same read-only SQL statement on both endpoints.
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
    import pymysql
except ImportError:
    print("ERROR: PyMySQL is required. Install with: python3 -m pip install PyMySQL", file=sys.stderr)
    raise SystemExit(2)


def env_endpoint(prefix: str) -> dict:
    required = ("HOST", "PORT", "USER", "DB", "PASSWORD")
    missing = [f"PROXIMA_MYSQL_BENCH_{prefix}_{key}" for key in required
               if not os.environ.get(f"PROXIMA_MYSQL_BENCH_{prefix}_{key}")]
    if missing:
        raise ValueError("Missing environment variables: " + ", ".join(missing))
    return {
        "host": os.environ[f"PROXIMA_MYSQL_BENCH_{prefix}_HOST"],
        "port": int(os.environ[f"PROXIMA_MYSQL_BENCH_{prefix}_PORT"]),
        "user": os.environ[f"PROXIMA_MYSQL_BENCH_{prefix}_USER"],
        "password": os.environ[f"PROXIMA_MYSQL_BENCH_{prefix}_PASSWORD"],
        "database": os.environ[f"PROXIMA_MYSQL_BENCH_{prefix}_DB"],
        "connect_timeout": int(os.environ.get("PROXIMA_MYSQL_BENCH_CONNECT_TIMEOUT", "10")),
        "read_timeout": int(os.environ.get("PROXIMA_MYSQL_BENCH_READ_TIMEOUT", "30")),
        "write_timeout": int(os.environ.get("PROXIMA_MYSQL_BENCH_WRITE_TIMEOUT", "30")),
        "ssl": {"ca": os.environ[f"PROXIMA_MYSQL_BENCH_{prefix}_SSL_CA"]}
            if os.environ.get(f"PROXIMA_MYSQL_BENCH_{prefix}_SSL_CA") else None,
        "autocommit": True,
        "charset": "utf8mb4",
    }


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("No latency samples were collected")
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def worker(config: dict, sql: str, count: int, warmup: int) -> list[float]:
    samples = []
    connection = pymysql.connect(**config)
    try:
        with connection.cursor() as cursor:
            for _ in range(warmup):
                cursor.execute(sql)
                cursor.fetchall()
            for _ in range(count):
                started = time.perf_counter_ns()
                cursor.execute(sql)
                cursor.fetchall()
                samples.append((time.perf_counter_ns() - started) / 1_000_000)
    finally:
        connection.close()
    return samples


def measure(label: str, config: dict, sql: str, clients: int,
            samples_per_client: int, warmup: int) -> dict:
    started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as pool:
        futures = [pool.submit(worker, config, sql, samples_per_client, warmup)
                   for _ in range(clients)]
        values = [latency for future in futures for latency in future.result()]
    elapsed = time.perf_counter() - started
    return {
        "endpoint": label,
        "samples": len(values),
        "elapsed_seconds": round(elapsed, 3),
        "p50_ms": round(percentile(values, .50), 3),
        "p95_ms": round(percentile(values, .95), 3),
        "p99_ms": round(percentile(values, .99), 3),
        "mean_ms": round(statistics.fmean(values), 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare MySQL direct and Proxima gateway p99 query latency.")
    parser.add_argument("--clients", type=int, default=5)
    parser.add_argument("--samples-per-client", type=int, default=1000)
    parser.add_argument("--warmup", type=int, default=50)
    parser.add_argument("--sql", default="SELECT 1", help="One read-only SQL statement; default: SELECT 1")
    parser.add_argument("--report", type=Path, default=Path("proxima-mysql-p99-benchmark.json"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if args.clients < 1 or args.samples_per_client < 1 or args.warmup < 0:
        parser.error("clients and samples-per-client must be positive; warmup cannot be negative")
    if ";" in args.sql.strip().rstrip(";"):
        parser.error("--sql must contain one statement, not a multi-statement batch")
    if args.report.exists() and not args.force:
        parser.error(f"{args.report} exists; choose another path or pass --force")
    try:
        direct_cfg = env_endpoint("DIRECT")
        proxy_cfg = env_endpoint("PROXY")
        direct = measure("direct_mysql", direct_cfg, args.sql, args.clients,
                         args.samples_per_client, args.warmup)
        proxied = measure("through_proxima_mysql_gateway", proxy_cfg, args.sql,
                          args.clients, args.samples_per_client, args.warmup)
    except Exception as exc:
        print(f"ERROR: MySQL benchmark failed: {exc}", file=sys.stderr)
        return 1

    delta = round(proxied["p99_ms"] - direct["p99_ms"], 3)
    report = {
        "schema_version": 1,
        "provider": "mysql",
        "method": "same SQL statement on persistent PyMySQL connections, direct and through Proxima MySQL wire gateway",
        "settings": {
            "clients": args.clients,
            "samples_per_client": args.samples_per_client,
            "warmup_per_client_per_endpoint": args.warmup,
            "sql": args.sql,
            "started_at_utc": datetime.now(timezone.utc).isoformat(),
        },
        "direct": direct,
        "through_proxima": proxied,
        "p99_overhead_ms": delta,
        "interpretation": "proxied p99 minus direct p99; environment- and workload-specific",
        "limitations": [
            "Direct and proxied runs are sequential; repeat under controlled load.",
            "Client-observed latency includes network and driver overhead.",
            "Use equivalent users, grants, TLS settings, database and read-only workload.",
            "This is a latency measurement, not a tenant-isolation acceptance test.",
            "No attestation environment value is generated or applied automatically."
        ],
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"\nWrote report: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
