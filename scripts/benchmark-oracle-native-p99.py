#!/usr/bin/env python3
"""Measure Oracle tenant application-login query latency.

Oracle uses native schema/account provisioning in Proxima; it does not route
application SQL through a Proxima per-query network gateway. This benchmark
therefore measures the tenant APP login's native query path and explicitly
reports proxy overhead as not applicable.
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
    import oracledb
except ImportError:
    print("ERROR: python-oracledb is required. Install with: python3 -m pip install oracledb", file=sys.stderr)
    raise SystemExit(2)


def percentile(values: list[float], q: float) -> float:
    if not values:
        raise ValueError("No latency samples were collected")
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def worker(user: str, password: str, dsn: str, sql: str,
           iterations: int, warmup: int) -> list[float]:
    values = []
    conn = oracledb.connect(user=user, password=password, dsn=dsn)
    try:
        with conn.cursor() as cursor:
            for _ in range(warmup):
                cursor.execute(sql)
                cursor.fetchall()
            for _ in range(iterations):
                start = time.perf_counter_ns()
                cursor.execute(sql)
                cursor.fetchall()
                values.append((time.perf_counter_ns() - start) / 1_000_000)
    finally:
        conn.close()
    return values


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure Oracle tenant APP login query latency.")
    parser.add_argument("--clients", type=int, default=5)
    parser.add_argument("--iterations-per-client", type=int, default=1000)
    parser.add_argument("--warmup-per-client", type=int, default=50)
    parser.add_argument("--sql", default="SELECT 1 FROM DUAL")
    parser.add_argument("--report", type=Path, default=Path("proxima-oracle-native-p99-benchmark.json"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if args.clients < 1 or args.iterations_per_client < 1 or args.warmup_per_client < 0:
        parser.error("clients and iterations-per-client must be positive; warmup cannot be negative")
    if args.report.exists() and not args.force:
        parser.error(f"{args.report} exists; choose another path or pass --force")

    user = os.environ.get("PROXIMA_ORACLE_BENCH_APP_USER")
    password = os.environ.get("PROXIMA_ORACLE_BENCH_APP_PASSWORD")
    dsn = os.environ.get("PROXIMA_ORACLE_BENCH_DSN")
    if not all((user, password, dsn)):
        parser.error("Set PROXIMA_ORACLE_BENCH_APP_USER, _APP_PASSWORD and _DSN")
    started = time.perf_counter()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.clients) as pool:
            futures = [pool.submit(worker, user, password, dsn, args.sql,
                                   args.iterations_per_client, args.warmup_per_client)
                       for _ in range(args.clients)]
            values = [sample for future in futures for sample in future.result()]
    except Exception as exc:
        print(f"ERROR: Oracle benchmark failed: {exc}", file=sys.stderr)
        return 1

    report = {
        "schema_version": 1,
        "provider": "oracle_database",
        "runtime_model": "native Oracle schema-owner and tenant APP account provisioning; no Proxima per-query network gateway",
        "measurement": "tenant APP login query latency",
        "settings": {
            "clients": args.clients,
            "iterations_per_client": args.iterations_per_client,
            "warmup_per_client": args.warmup_per_client,
            "sql": args.sql,
            "started_at_utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_seconds": round(time.perf_counter() - started, 3),
        },
        "tenant_app_login": {
            "samples": len(values),
            "p50_ms": round(percentile(values, .50), 3),
            "p95_ms": round(percentile(values, .95), 3),
            "p99_ms": round(percentile(values, .99), 3),
            "mean_ms": round(statistics.fmean(values), 3),
        },
        "proxima_proxy_overhead_ms": None,
        "overhead_status": "not_applicable: Oracle SQL executes through the native tenant APP login; Proxima provisions and verifies the native account/grants rather than proxying each query",
        "limitations": [
            "This is a tenant APP account latency baseline, not a direct-versus-proxy overhead comparison.",
            "Use the per-tenant APP login, never the schema owner or provisioning identity.",
            "The DSN and credentials are not written to the report.",
            "Use equivalent database service, grants, TLS and workload for comparisons across runs.",
            "This does not validate cross-schema denial; run the Oracle tenant-isolation acceptance scripts separately."
        ],
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"\nWrote report: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
