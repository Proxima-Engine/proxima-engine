#!/usr/bin/env python3
"""Measure CockroachDB p99 SQL latency directly and through Proxima's PostgreSQL wire listener.

Requires Python 3.9+ and psycopg 3 (pip install 'psycopg[binary]'). The same
read-only SQL is issued over persistent PostgreSQL-protocol connections.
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
    import psycopg
except ImportError:
    print("ERROR: psycopg 3 is required. Install with: python3 -m pip install 'psycopg[binary]'", file=sys.stderr)
    raise SystemExit(2)


def connection_kwargs(prefix: str) -> dict:
    required = ("HOST", "PORT", "USER", "DB", "PASSWORD")
    missing = [f"PROXIMA_COCKROACH_BENCH_{prefix}_{key}" for key in required
               if not os.environ.get(f"PROXIMA_COCKROACH_BENCH_{prefix}_{key}")]
    if missing:
        raise ValueError("Missing environment variables: " + ", ".join(missing))
    cfg = {
        "host": os.environ[f"PROXIMA_COCKROACH_BENCH_{prefix}_HOST"],
        "port": int(os.environ[f"PROXIMA_COCKROACH_BENCH_{prefix}_PORT"]),
        "user": os.environ[f"PROXIMA_COCKROACH_BENCH_{prefix}_USER"],
        "password": os.environ[f"PROXIMA_COCKROACH_BENCH_{prefix}_PASSWORD"],
        "dbname": os.environ[f"PROXIMA_COCKROACH_BENCH_{prefix}_DB"],
        "connect_timeout": int(os.environ.get("PROXIMA_COCKROACH_BENCH_CONNECT_TIMEOUT", "10")),
        "application_name": "proxima-cockroach-p99-benchmark",
    }
    sslmode = os.environ.get(f"PROXIMA_COCKROACH_BENCH_{prefix}_SSLMODE", "verify-full")
    cfg["sslmode"] = sslmode
    rootcert = os.environ.get(f"PROXIMA_COCKROACH_BENCH_{prefix}_SSLROOTCERT")
    if rootcert:
        cfg["sslrootcert"] = rootcert
    return cfg


def percentile(values: list[float], q: float) -> float:
    if not values:
        raise ValueError("No latency samples were collected")
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def worker(cfg: dict, sql: str, iterations: int, warmup: int) -> list[float]:
    samples = []
    with psycopg.connect(**cfg, autocommit=True) as conn:
        with conn.cursor() as cur:
            for _ in range(warmup):
                cur.execute(sql)
                cur.fetchall()
            for _ in range(iterations):
                start = time.perf_counter_ns()
                cur.execute(sql)
                cur.fetchall()
                samples.append((time.perf_counter_ns() - start) / 1_000_000)
    return samples


def measure(label: str, cfg: dict, sql: str, clients: int,
            iterations: int, warmup: int) -> dict:
    started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as pool:
        futures = [pool.submit(worker, cfg, sql, iterations, warmup) for _ in range(clients)]
        values = [v for future in futures for v in future.result()]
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
    parser = argparse.ArgumentParser(description="Compare CockroachDB direct and Proxima PostgreSQL-listener p99 latency.")
    parser.add_argument("--clients", type=int, default=5)
    parser.add_argument("--iterations-per-client", type=int, default=1000)
    parser.add_argument("--warmup-per-client", type=int, default=50)
    parser.add_argument("--sql", default="SELECT 1")
    parser.add_argument("--report", type=Path, default=Path("proxima-cockroachdb-p99-benchmark.json"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if args.clients < 1 or args.iterations_per_client < 1 or args.warmup_per_client < 0:
        parser.error("clients and iterations-per-client must be positive; warmup cannot be negative")
    if ";" in args.sql.strip().rstrip(";"):
        parser.error("--sql must be one statement")
    if args.report.exists() and not args.force:
        parser.error(f"{args.report} exists; choose another path or pass --force")
    try:
        direct_cfg = connection_kwargs("DIRECT")
        proxy_cfg = connection_kwargs("PROXY")
        direct = measure("direct_cockroachdb", direct_cfg, args.sql, args.clients,
                         args.iterations_per_client, args.warmup_per_client)
        proxied = measure("through_proxima_postgresql_listener", proxy_cfg, args.sql,
                          args.clients, args.iterations_per_client, args.warmup_per_client)
    except Exception as exc:
        print(f"ERROR: CockroachDB benchmark failed: {exc}", file=sys.stderr)
        return 1

    report = {
        "schema_version": 1,
        "provider": "cockroachdb",
        "protocol": "PostgreSQL wire protocol",
        "method": "same read-only SQL over persistent psycopg 3 connections, direct to CockroachDB and through Proxima's PostgreSQL listener",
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
        "interpretation": "proxied p99 minus direct p99; specific to CockroachDB cluster, region, TLS and workload",
        "limitations": [
            "This is a CockroachDB test through the PostgreSQL wire listener, not a generic PostgreSQL benchmark.",
            "The two paths run sequentially; repeat under controlled load.",
            "Use equivalent SQL users, grants, TLS verification and database settings.",
            "Applications must handle CockroachDB SQLSTATE 40001 transaction retries; this read-only probe does not benchmark retry workloads.",
            "This measures latency only and does not validate tenant isolation or alter attestation configuration."
        ],
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"\nWrote report: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
