#!/usr/bin/env python3
"""Measure DynamoDB tenant-role GetItem latency using AWS SDK credentials.

Proxima provisions tenant-scoped IAM roles/policies; application requests go
directly to DynamoDB using the assumed tenant role. This reports native request
latency and marks per-query Proxima proxy overhead as not applicable.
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
    import boto3
except ImportError:
    print("ERROR: boto3 is required. Install with: python3 -m pip install boto3", file=sys.stderr)
    raise SystemExit(2)


def percentile(values: list[float], q: float) -> float:
    if not values:
        raise ValueError("No latency samples were collected")
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def worker(region: str, table: str, key: dict, iterations: int, warmup: int) -> list[float]:
    client = boto3.Session(region_name=region).client("dynamodb")
    samples = []
    for _ in range(warmup):
        client.get_item(TableName=table, Key=key, ConsistentRead=True)
    for _ in range(iterations):
        start = time.perf_counter_ns()
        client.get_item(TableName=table, Key=key, ConsistentRead=True)
        samples.append((time.perf_counter_ns() - start) / 1_000_000)
    return samples


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure DynamoDB GetItem latency with the tenant IAM role.")
    parser.add_argument("--region", default=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"))
    parser.add_argument("--table", default=os.environ.get("PROXIMA_DYNAMODB_BENCH_TABLE"))
    parser.add_argument("--key-json", required=True, help="Full DynamoDB key as JSON AttributeValue map")
    parser.add_argument("--clients", type=int, default=5)
    parser.add_argument("--iterations-per-client", type=int, default=500)
    parser.add_argument("--warmup-per-client", type=int, default=25)
    parser.add_argument("--report", type=Path, default=Path("proxima-dynamodb-native-p99-benchmark.json"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if not args.region or not args.table:
        parser.error("Set AWS_REGION and PROXIMA_DYNAMODB_BENCH_TABLE or pass --region and --table")
    if args.clients < 1 or args.iterations_per_client < 1 or args.warmup_per_client < 0:
        parser.error("clients and iterations-per-client must be positive; warmup cannot be negative")
    try:
        key = json.loads(args.key_json)
        if not isinstance(key, dict) or not key:
            raise ValueError("DynamoDB key must be a non-empty AttributeValue object")
    except Exception as exc:
        parser.error(f"Invalid --key-json: {exc}")
    if args.report.exists() and not args.force:
        parser.error(f"{args.report} exists; choose another path or pass --force")
    try:
        # Resolve identity once so the report identifies the active tenant role without exposing credentials.
        identity = boto3.client("sts", region_name=args.region).get_caller_identity()
        started = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.clients) as pool:
            futures = [pool.submit(worker, args.region, args.table, key,
                                   args.iterations_per_client, args.warmup_per_client)
                       for _ in range(args.clients)]
            values = [sample for future in futures for sample in future.result()]
    except Exception as exc:
        print(f"ERROR: DynamoDB benchmark failed: {exc}", file=sys.stderr)
        return 1

    report = {
        "schema_version": 1,
        "provider": "amazon_dynamodb",
        "runtime_model": "native AWS IAM tenant role and dynamodb:LeadingKeys; application requests go directly to DynamoDB",
        "operation": "GetItem with ConsistentRead=true",
        "settings": {
            "region": args.region,
            "table": args.table,
            "key": key,
            "clients": args.clients,
            "iterations_per_client": args.iterations_per_client,
            "warmup_per_client": args.warmup_per_client,
            "started_at_utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_seconds": round(time.perf_counter() - started, 3),
            "caller_account": identity.get("Account"),
            "caller_arn": identity.get("Arn"),
        },
        "tenant_role_latency": {
            "samples": len(values),
            "p50_ms": round(percentile(values, .50), 3),
            "p95_ms": round(percentile(values, .95), 3),
            "p99_ms": round(percentile(values, .99), 3),
            "mean_ms": round(statistics.fmean(values), 3),
        },
        "proxima_proxy_overhead_ms": None,
        "overhead_status": "not_applicable: Proxima provisions tenant IAM roles/policies; it does not proxy each DynamoDB request",
        "limitations": [
            "This is a tenant IAM role GetItem latency baseline, not a direct-versus-proxy comparison.",
            "Run under the intended tenant role and verify the caller ARN before accepting results.",
            "The benchmark reads one existing item and does not write or delete data.",
            "Run the real AWS LeadingKeys acceptance test separately; DynamoDB Local cannot prove IAM condition enforcement.",
            "No AWS credentials or secret keys are written to the report."
        ],
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"\nWrote report: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
