#!/usr/bin/env python3
"""Measure SQL Server p99 query latency directly and through Proxima's TDS gateway.

Requires Python 3.9+, pyodbc and a SQL Server ODBC driver. Uses the same
read-only SQL statement over separate persistent ODBC connections.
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
    import pyodbc
except ImportError:
    print("ERROR: pyodbc is required. Install with: python3 -m pip install pyodbc", file=sys.stderr)
    raise SystemExit(2)


def connection_string(prefix: str) -> str:
    name = f"PROXIMA_SQLSERVER_BENCH_{prefix}_CONNECTION_STRING"
    value = os.environ.get(name)
    if not value:
        raise ValueError(f"Missing environment variable: {name}")
    return value


def percentile(values: list[float], q: float) -> float:
    if not values:
        raise ValueError("No latency samples were collected")
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def worker(conn_str: str, sql: str, iterations: int, warmup: int) -> list[float]:
    samples = []
    conn = pyodbc.connect(conn_str, timeout=10, autocommit=True)
    try:
        cursor = conn.cursor()
        for _ in range(warmup):
            cursor.execute(sql)
            cursor.fetchall()
        for _ in range(iterations):
            start = time.perf_counter_ns()
            cursor.execute(sql)
            cursor.fetchall()
            samples.append((time.perf_counter_ns() - start) / 1_000_000)
        cursor.close()
    finally:
        conn.close()
    return samples


def measure(label: str, conn_str: str, sql: str, clients: int,
            iterations: int, warmup: int) -> dict:
    started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as pool:
        futures = [pool.submit(worker, conn_str, sql, iterations, warmup) for _ in range(clients)]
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
    parser = argparse.ArgumentParser(description="Compare SQL Server direct and Proxima TDS gateway p99 latency.")
    parser.add_argument("--clients", type=int, default=5)
    parser.add_argument("--iterations-per-client", type=int, default=1000)
    parser.add_argument("--warmup-per-client", type=int, default=50)
    parser.add_argument("--sql", default="SELECT 1")
    parser.add_argument("--report", type=Path, default=Path("proxima-sqlserver-p99-benchmark.json"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if args.clients < 1 or args.iterations_per_client < 1 or args.warmup_per_client < 0:
        parser.error("clients and iterations-per-client must be positive; warmup cannot be negative")
    if ";" in args.sql.strip().rstrip(";"):
        parser.error("--sql must be one statement")
    if args.report.exists() and not args.force:
        parser.error(f"{args.report} exists; choose another path or pass --force")
    try:
        direct_str = connection_string("DIRECT")
        proxy_str = connection_string("PROXY")
        direct = measure("direct_sqlserver", direct_str, args.sql, args.clients,
                         args.iterations_per_client, args.warmup_per_client)
        proxied = measure("through_proxima_sqlserver_tds_gateway", proxy_str, args.sql,
                          args.clients, args.iterations_per_client, args.warmup_per_client)
    except Exception as exc:
        print(f"ERROR: SQL Server benchmark failed: {exc}", file=sys.stderr)
        return 1

    report = {
        "schema_version": 1,
        "provider": "microsoft_sql_server",
        "protocol": "TDS",
        "method": "same read-only SQL over persistent pyodbc connections, direct and through Proxima TDS gateway",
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
        "interpretation": "proxied p99 minus direct p99; specific to SQL Server version, driver, TLS and workload",
        "limitations": [
            "The connection strings are not written to the report because they may contain credentials.",
            "Direct and proxied runs are sequential; repeat under controlled load.",
            "Use the same ODBC driver version, SQL Server database, login permissions and encryption settings.",
            "This read-only latency benchmark does not validate tenant isolation or alter attestation configuration."
        ],
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"\nWrote report: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
