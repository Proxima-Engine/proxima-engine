#!/usr/bin/env python3
"""Measure PostgreSQL p99 latency directly and through Proxima Engine.

Requires Python 3.9+ and pgbench. Uses the same SQL script and pgbench settings
for both endpoints. Passwords and PGOPTIONS are read from environment variables.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def percentile(values: list[float], quantile: float) -> float:
    if not values:
        raise ValueError("pgbench produced no transaction latency samples")
    ordered = sorted(values)
    return ordered[max(0, math.ceil(quantile * len(ordered)) - 1)]


def endpoint_env(prefix: str) -> dict[str, str]:
    required = ("HOST", "PORT", "USER", "DB")
    missing = [f"PROXIMA_BENCH_{prefix}_{key}" for key in required
               if not os.environ.get(f"PROXIMA_BENCH_{prefix}_{key}")]
    if missing:
        raise ValueError("Missing environment variables: " + ", ".join(missing))
    result = os.environ.copy()
    mapping = {
        "PGHOST": "HOST", "PGPORT": "PORT", "PGUSER": "USER",
        "PGDATABASE": "DB", "PGPASSWORD": "PASSWORD", "PGOPTIONS": "OPTIONS",
        "PGSSLMODE": "SSLMODE", "PGSSLROOTCERT": "SSLROOTCERT",
    }
    for target, source in mapping.items():
        value = os.environ.get(f"PROXIMA_BENCH_{prefix}_{source}")
        if value is not None:
            result[target] = value
        elif target in ("PGPASSWORD", "PGOPTIONS", "PGSSLROOTCERT"):
            result.pop(target, None)
    result["PGCONNECT_TIMEOUT"] = os.environ.get("PROXIMA_BENCH_CONNECT_TIMEOUT", "10")
    return result


def run_pgbench(label: str, env: dict[str, str], workload: Path,
                clients: int, jobs: int, seconds: int, warmup: int,
                log_dir: Path) -> dict:
    base = ["pgbench", "-n", "--client", str(clients), "--jobs", str(jobs),
            "--file", str(workload), "--no-vacuum"]
    if warmup:
        subprocess.run(base + ["--time", str(warmup)], env=env, check=True)
    prefix = log_dir / f"{label}-txn"
    started = time.time()
    subprocess.run(base + ["--time", str(seconds), "--log",
                           "--log-prefix", str(prefix)], env=env, check=True)
    elapsed = time.time() - started
    samples_us: list[float] = []
    for path in sorted(log_dir.glob(f"{label}-txn.*")):
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                fields = line.split()
                if len(fields) < 7:
                    continue
                try:
                    latency_us = float(fields[6])
                except ValueError:
                    continue
                if math.isfinite(latency_us) and latency_us >= 0:
                    samples_us.append(latency_us)
    if not samples_us:
        raise RuntimeError(f"{label}: no transaction latency samples found in pgbench logs")
    return {
        "endpoint": label,
        "transactions": len(samples_us),
        "elapsed_seconds": round(elapsed, 3),
        "p50_ms": round(percentile(samples_us, 0.50) / 1000, 3),
        "p95_ms": round(percentile(samples_us, 0.95) / 1000, 3),
        "p99_ms": round(percentile(samples_us, 0.99) / 1000, 3),
        "mean_ms": round(statistics.fmean(samples_us) / 1000, 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare PostgreSQL p99 latency directly and through Proxima Engine.")
    parser.add_argument("--clients", type=int, default=10)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--warmup", type=int, default=10)
    parser.add_argument("--sql-file", type=Path)
    parser.add_argument("--report", type=Path, default=Path("proxima-p99-benchmark.json"))
    parser.add_argument("--env-file", type=Path, default=Path("proxima-p99-overhead.env"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    if args.clients < 1 or args.jobs < 1 or args.seconds < 5 or args.warmup < 0:
        parser.error("--clients/--jobs must be positive, --seconds at least 5, and --warmup non-negative")
    if shutil.which("pgbench") is None:
        print("ERROR: pgbench was not found. Install PostgreSQL client tools first.", file=sys.stderr)
        return 2
    for output in (args.report, args.env_file):
        if output.exists() and not args.force:
            print(f"ERROR: {output} already exists; choose another path or pass --force.", file=sys.stderr)
            return 2
    try:
        direct_env = endpoint_env("DIRECT")
        proxy_env = endpoint_env("PROXY")
    except ValueError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2

    report_path, env_path = args.report.resolve(), args.env_file.resolve()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="proxima-p99-") as temporary:
        work_dir = Path(temporary)
        workload = args.sql_file.resolve() if args.sql_file else work_dir / "workload.sql"
        if not args.sql_file:
            workload.write_text("SELECT 1;\n", encoding="utf-8")
        elif not workload.is_file():
            print(f"ERROR: SQL file not found: {workload}", file=sys.stderr)
            return 2
        settings = {
            "clients": args.clients, "jobs": args.jobs,
            "seconds_per_endpoint": args.seconds,
            "warmup_seconds_per_endpoint": args.warmup,
            "workload_file": str(workload) if args.sql_file else "built-in read-only SELECT 1",
            "started_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        try:
            direct = run_pgbench("direct", direct_env, workload, args.clients,
                                 args.jobs, args.seconds, args.warmup, work_dir)
            proxied = run_pgbench("proxima", proxy_env, workload, args.clients,
                                  args.jobs, args.seconds, args.warmup, work_dir)
        except (subprocess.CalledProcessError, OSError, RuntimeError) as error:
            print(f"ERROR: benchmark failed: {error}", file=sys.stderr)
            return 1

    delta_ms = round(proxied["p99_ms"] - direct["p99_ms"], 3)
    report = {
        "schema_version": 1,
        "method": "same pgbench SQL script and settings against direct PostgreSQL and Proxima Engine",
        "settings": settings,
        "direct_postgresql": direct,
        "through_proxima_engine": proxied,
        "p99_overhead_ms": delta_ms,
        "interpretation": "Proxied p99 minus direct p99; environment-specific, not a universal performance claim.",
        "limitations": [
            "The two endpoint runs are sequential, so host load and time variation can affect the comparison.",
            "Use a representative read/write SQL script and repeat runs for production evidence.",
            "This benchmark does not validate tenant isolation; use separate security acceptance tests.",
        ],
    }
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    if delta_ms < 0:
        print("WARNING: proxied p99 was lower than direct p99. The signed difference is preserved in JSON; no attestation env file was written. Repeat under controlled conditions.", file=sys.stderr)
        return 3
    env_path.write_text(
        "# Generated by scripts/benchmark-p99-overhead.py; review the JSON report first.\n"
        f"PROXIMA_ATTESTATION_P99_OVERHEAD_MS={delta_ms:.3f}\n", encoding="utf-8")
    print(f"\nWrote benchmark report: {report_path}")
    print(f"Wrote attestation setting: {env_path}")
    print("Review the report, then apply the measured value to the Engine deployment environment.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
