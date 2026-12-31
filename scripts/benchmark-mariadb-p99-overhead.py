#!/usr/bin/env python3
"""Measure MariaDB p99 query latency directly and through Proxima's MySQL/MariaDB gateway.

Requires Python 3.9+ and PyMySQL. MariaDB speaks the MySQL client protocol;
this script deliberately uses MariaDB-specific environment names and report
metadata so its evidence cannot be confused with a MySQL benchmark.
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


def endpoint(prefix: str) -> dict:
    required = ("HOST", "PORT", "USER", "DB", "PASSWORD")
    missing = [f"PROXIMA_MARIADB_BENCH_{prefix}_{key}" for key in required
               if not os.environ.get(f"PROXIMA_MARIADB_BENCH_{prefix}_{key}")]
    if missing:
        raise ValueError("Missing environment variables: " + ", ".join(missing))
    ca = os.environ.get(f"PROXIMA_MARIADB_BENCH_{prefix}_SSL_CA")
    return {
        "host": os.environ[f"PROXIMA_MARIADB_BENCH_{prefix}_HOST"],
        "port": int(os.environ[f"PROXIMA_MARIADB_BENCH_{prefix}_PORT"]),
        "user": os.environ[f"PROXIMA_MARIADB_BENCH_{prefix}_USER"],
        "password": os.environ[f"PROXIMA_MARIADB_BENCH_{prefix}_PASSWORD"],
        "database": os.environ[f"PROXIMA_MARIADB_BENCH_{prefix}_DB"],
        "connect_timeout": int(os.environ.get("PROXIMA_MARIADB_BENCH_CONNECT_TIMEOUT", "10")),
        "read_timeout": int(os.environ.get("PROXIMA_MARIADB_BENCH_READ_TIMEOUT", "30")),
        "write_timeout": int(os.environ.get("PROXIMA_MARIADB_BENCH_WRITE_TIMEOUT", "30")),
        "ssl": {"ca": ca} if ca else None,
        "autocommit": True,
        "charset": "utf8mb4",
    }


def percentile(values: list[float], q: float) -> float:
    if not values:
        raise ValueError("No latency samples were collected")
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def run_worker(config: dict, sql: str, count: int, warmup: int) -> list[float]:
    values = []
    conn = pymysql.connect(**config)
    try:
        with conn.cursor() as cursor:
            for _ in range(warmup):
                cursor.execute(sql)
                cursor.fetchall()
            for _ in range(count):
                start = time.perf_counter_ns()
                cursor.execute(sql)
                cursor.fetchall()
                values.append((time.perf_counter_ns() - start) / 1_000_000)
    finally:
        conn.close()
    return values


def measure(name: str, config: dict, sql: str, clients: int,
            iterations: int, warmup: int) -> dict:
    start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as executor:
        jobs = [executor.submit(run_worker, config, sql, iterations, warmup)
                for _ in range(clients)]
        values = [sample for job in jobs for sample in job.result()]
    return {
        "endpoint": name,
        "samples": len(values),
        "elapsed_seconds": round(time.perf_counter() - start, 3),
        "p50_ms": round(percentile(values, .50), 3),
        "p95_ms": round(percentile(values, .95), 3),
        "p99_ms": round(percentile(values, .99), 3),
        "mean_ms": round(statistics.fmean(values), 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare MariaDB direct and Proxima gateway p99 query latency.")
    parser.add_argument("--clients", type=int, default=5)
    parser.add_argument("--iterations-per-client", type=int, default=1000)
    parser.add_argument("--warmup-per-client", type=int, default=50)
    parser.add_argument("--sql", default="SELECT 1")
    parser.add_argument("--report", type=Path, default=Path("proxima-mariadb-p99-benchmark.json"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if args.clients < 1 or args.iterations_per_client < 1 or args.warmup_per_client < 0:
        parser.error("clients and iterations-per-client must be positive; warmup cannot be negative")
    if ";" in args.sql.strip().rstrip(";"):
        parser.error("--sql must be one statement")
    if args.report.exists() and not args.force:
        parser.error(f"{args.report} exists; choose another path or pass --force")
    try:
        direct_cfg = endpoint("DIRECT")
        proxy_cfg = endpoint("PROXY")
        direct = measure("direct_mariadb", direct_cfg, args.sql, args.clients,
                         args.iterations_per_client, args.warmup_per_client)
        proxied = measure("through_proxima_mariadb_gateway", proxy_cfg, args.sql,
                          args.clients, args.iterations_per_client, args.warmup_per_client)
    except Exception as exc:
        print(f"ERROR: MariaDB benchmark failed: {exc}", file=sys.stderr)
        return 1

    report = {
        "schema_version": 1,
        "provider": "mariadb",
        "method": "same SQL statement over persistent PyMySQL connections, direct and through Proxima's MariaDB-enabled MySQL wire gateway",
        "settings": {
            "clients": args.clients,
            "iterations_per_client": args.iterations_per_client,
            "warmup_per_client_per_endpoint": args.warmup_per_client,
            "sql": args.sql,
            "started_at_utc": datetime.now(timezone.utc).isoformat(),
        },
        "direct": direct,
        "through_proxima": proxied,
        "p99_overhead_ms": round(proxied["p99_ms"] - direct["p99_ms"], 3),
        "interpretation": "proxied p99 minus direct p99; specific to this MariaDB version, deployment and workload",
        "limitations": [
            "This measures MariaDB, not MySQL; retain the exact server version in the test record.",
            "The two paths run sequentially; repeat under controlled load.",
            "Client-observed latency includes network and driver overhead.",
            "Use equivalent MariaDB grants, TLS settings, schema and workload on both paths.",
            "This is not a tenant-isolation acceptance test and does not alter attestation configuration."
        ],
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"\nWrote report: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
