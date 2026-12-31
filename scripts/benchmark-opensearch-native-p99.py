#!/usr/bin/env python3
"""Measure OpenSearch tenant-index search latency with native Security credentials.

Proxima provisions OpenSearch Security users/roles and tenant index grants.
Application requests go directly to OpenSearch, not through a Proxima
per-query gateway. This measures tenant search latency and marks proxy
overhead as not applicable.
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
    import requests
except ImportError:
    print("ERROR: requests is required. Install with: python3 -m pip install requests", file=sys.stderr)
    raise SystemExit(2)


def percentile(values: list[float], q: float) -> float:
    if not values:
        raise ValueError("No latency samples were collected")
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def worker(url: str, index: str, auth: tuple[str, str], verify: str,
           body: dict, iterations: int, warmup: int) -> list[float]:
    samples = []
    with requests.Session() as session:
        session.auth = auth
        session.verify = verify
        endpoint = f"{url.rstrip('/')}/{index}/_search"
        for _ in range(warmup):
            response = session.post(endpoint, json=body, timeout=30)
            response.raise_for_status()
        for _ in range(iterations):
            start = time.perf_counter_ns()
            response = session.post(endpoint, json=body, timeout=30)
            response.raise_for_status()
            response.json()
            samples.append((time.perf_counter_ns() - start) / 1_000_000)
    return samples


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure OpenSearch tenant search latency.")
    parser.add_argument("--clients", type=int, default=5)
    parser.add_argument("--iterations-per-client", type=int, default=500)
    parser.add_argument("--warmup-per-client", type=int, default=25)
    parser.add_argument("--query-json", default='{"size":1,"query":{"match_all":{}}}')
    parser.add_argument("--report", type=Path, default=Path("proxima-opensearch-native-p99-benchmark.json"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    url = os.environ.get("PROXIMA_OPENSEARCH_BENCH_URL")
    index = os.environ.get("PROXIMA_OPENSEARCH_BENCH_TENANT_INDEX")
    user = os.environ.get("PROXIMA_OPENSEARCH_BENCH_TENANT_USER")
    password = os.environ.get("PROXIMA_OPENSEARCH_BENCH_TENANT_PASSWORD")
    ca = os.environ.get("PROXIMA_OPENSEARCH_BENCH_CA_CERT")
    if not all((url, index, user, password, ca)):
        parser.error("Set PROXIMA_OPENSEARCH_BENCH_URL, _TENANT_INDEX, _TENANT_USER, _TENANT_PASSWORD and _CA_CERT")
    if args.clients < 1 or args.iterations_per_client < 1 or args.warmup_per_client < 0:
        parser.error("clients and iterations-per-client must be positive; warmup cannot be negative")
    try:
        body = json.loads(args.query_json)
        if not isinstance(body, dict):
            raise ValueError("query must be a JSON object")
    except Exception as exc:
        parser.error(f"Invalid query JSON: {exc}")
    if args.report.exists() and not args.force:
        parser.error(f"{args.report} exists; choose another path or pass --force")
    try:
        started = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.clients) as pool:
            futures = [pool.submit(worker, url, index, (user, password), ca, body,
                                   args.iterations_per_client, args.warmup_per_client)
                       for _ in range(args.clients)]
            values = [sample for future in futures for sample in future.result()]
    except Exception as exc:
        print(f"ERROR: OpenSearch benchmark failed: {exc}", file=sys.stderr)
        return 1

    report = {
        "schema_version": 1,
        "provider": "opensearch",
        "runtime_model": "native OpenSearch Security user, role and tenant credential; requests go directly to OpenSearch",
        "operation": "POST tenant-index/_search",
        "settings": {
            "tenant_index": index,
            "clients": args.clients,
            "iterations_per_client": args.iterations_per_client,
            "warmup_per_client": args.warmup_per_client,
            "query": body,
            "started_at_utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_seconds": round(time.perf_counter() - started, 3),
        },
        "tenant_credential_latency": {
            "samples": len(values),
            "p50_ms": round(percentile(values, .50), 3),
            "p95_ms": round(percentile(values, .95), 3),
            "p99_ms": round(percentile(values, .99), 3),
            "mean_ms": round(statistics.fmean(values), 3),
        },
        "proxima_proxy_overhead_ms": None,
        "overhead_status": "not_applicable: Proxima provisions native OpenSearch Security roles and tenant credentials; it does not proxy each search request",
        "limitations": [
            "This is a tenant-credential search latency baseline, not a direct-versus-proxy overhead comparison.",
            "Use the tenant credential and CA verification; do not use the administrator credential or disable TLS verification.",
            "The query must target the tenant's assigned index and remain read-only.",
            "DLS/FLS availability and semantics depend on the deployed OpenSearch version and Security plugin configuration.",
            "Credentials and endpoint URL are not written to the report."
        ],
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"\nWrote report: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
