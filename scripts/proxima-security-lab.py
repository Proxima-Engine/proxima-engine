#!/usr/bin/env python3
"""Live evidence wrapper for Proxima's provider acceptance runner.

Only observed subprocess output and measured client requests/transactions are recorded.
No synthetic security events or fabricated latency values are generated.
"""
import argparse, datetime, html, json, math, os, pathlib, platform, shutil, statistics
import re, subprocess, sys, time, uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROVIDERS = ("postgres","mysql","mariadb","cockroach","mongodb","redis","sqlserver","sqlite","oracle","dynamodb","cassandra","elasticsearch","opensearch")

def bash_path(path):
    if os.name == "nt":
        cygpath = shutil.which("cygpath")
        if cygpath:
            return subprocess.check_output([cygpath, "-u", str(path)], text=True).strip()
    return str(path)

def percentile(values, p):
    if not values: return None
    values = sorted(values)
    rank = p * (len(values)-1)
    lo = int(rank); hi = min(lo+1, len(values)-1)
    return values[lo] + (values[hi]-values[lo])*(rank-lo)

def stream(command, env, events, logfile, component):
    started = time.monotonic()
    sensitive = sorted(
        {value for key, value in env.items()
         if value and re.search(r"(PASS|TOKEN|SECRET|PRIVATE|API_KEY|CREDENTIAL)", key, re.I)},
        key=len, reverse=True
    )
    def redact(value):
        for secret in sensitive:
            value = value.replace(secret, "[REDACTED]")
        value = re.sub(r"(?i)(password|passwd|token|secret|api[_-]?key|client_secret)=([^&\s]+)", r"\1=[REDACTED]", value)
        value = re.sub(r"(://[^:/\s]+:)[^@/\s]+@", r"\1[REDACTED]@", value)
        return value
    with open(logfile, "w", encoding="utf-8", errors="replace") as log, open(events, "a", encoding="utf-8") as event_file:
        proc = subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", bufsize=1)
        for raw in proc.stdout:
            line = redact(raw.rstrip("\r\n"))
            print(line, flush=True); log.write(line + "\n"); log.flush()
            event_file.write(json.dumps({"timestamp_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"elapsed_seconds":round(time.monotonic()-started,6),"kind":"observed_process_output","component":component,"line":line}, ensure_ascii=False)+"\n")
            event_file.flush()
        code = proc.wait()
    return code, time.monotonic()-started

def main():
    p=argparse.ArgumentParser(description="Run Proxima's real provider acceptance suites with live output and evidence.")
    p.add_argument("--database", choices=("all",)+PROVIDERS, default="all")
    p.add_argument("--output-dir", default=str(ROOT/"verification-results"))
    p.add_argument("--no-build", action="store_true")
    p.add_argument("--keep-resources", action="store_true", help="Keep the owned PostgreSQL Compose project and private fixture directory for inspection.")
    p.add_argument("--benchmark", action="store_true", help="Measure real PostgreSQL transactions against PROXIMA_LAB_BENCH_DSN using PROXIMA_LAB_BENCH_TENANT_TOKEN.")
    p.add_argument("--tenants", type=int, default=50000, help="PostgreSQL live-lab tenant identities (2 or more).")
    p.add_argument("--concurrency", type=int, default=25000, help="Maximum concurrent PostgreSQL client sessions.")
    p.add_argument("--jobs", type=int, default=max(1,os.cpu_count() or 1))
    p.add_argument("--duration", type=int, default=60)
    p.add_argument("--ramp-interval-ms", type=int, default=1000, help="Delay between staged PostgreSQL session-launch batches; 0 disables the delay.")
    p.add_argument("--port", type=int, default=int(os.environ.get("PROXIMA_ENGINE_HOST_PORT", "6432")) )
    a=p.parse_args()
    if min(a.concurrency,a.jobs,a.duration,a.port)<1 or a.tenants<2 or a.port>65535 or a.ramp_interval_ms<0: p.error("tenants must be at least 2; concurrency, jobs, duration and port must be positive; ramp interval cannot be negative; port must be <= 65535")
    if a.concurrency > 50000: p.error("concurrency cannot exceed the configured 50000-client PgBouncer profile")
    runid=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex[:8]
    out=pathlib.Path(a.output_dir).expanduser().resolve()/("live-tenant-security-"+runid)
    out.mkdir(parents=True,mode=0o700)
    events=out/"events.jsonl"
    env=os.environ.copy()
    env["PROXIMA_VERIFY_OUTPUT_DIR"]=bash_path(out/"acceptance")
    env["PROXIMA_ENGINE_HOST_PORT"]=str(a.port)
    env.setdefault("PROXIMA_POSTGRES_HOST_PORT","15432")
    env.setdefault("PROXIMA_METRICS_HOST_PORT","19090")
    env.setdefault("PROXIMA_DASHBOARD_HOST_PORT","19080")
    env.setdefault("PROXIMA_PGBOUNCER_HOST_PORT","16432")
    print("PROXIMA ENGINE — MULTI-DATABASE TENANT SECURITY LAB")
    print("Run: "+runid+" | providers: "+a.database)
    print("Evidence: "+str(out))
    print("All selected provider acceptance suites run first. SKIP is not PASS.")
    if a.database in ("all", "postgres"):
        print("The PostgreSQL high-scale live workload runs after the provider results.")
    print("This local command does not invoke GitHub Actions.")
    postgres_live = None
    cmd=["bash","scripts/verify-tenant-security.sh","--database",a.database,"--output-dir",bash_path(out/"acceptance")]
    if a.no_build: cmd.append("--no-build")
    rc,elapsed=stream(cmd,env,events,out/"acceptance-live.log","acceptance")
    reports=list((out/"acceptance").glob("tenant-security-*/report.json"))
    acceptance=json.loads(max(reports,key=lambda x:x.stat().st_mtime).read_text()) if reports else None
    if a.database in ("all", "postgres"):
        live_env = env.copy()
        live_env["PROXIMA_LAB_TENANTS"] = str(a.tenants)
        live_env["PROXIMA_LAB_CONCURRENCY"] = str(a.concurrency)
        live_env["PROXIMA_LAB_RAMP_INTERVAL_MS"] = str(a.ramp_interval_ms)
        if a.keep_resources: live_env["PROXIMA_LAB_KEEP_RESOURCES"] = "1"
        live_env["PROXIMA_LAB_OUTPUT_DIR"] = bash_path(out/"postgres-live")
        live_env["PROXIMA_ENGINE_HOST_PORT"] = str(a.port)
        if a.no_build: live_env["PROXIMA_LAB_NO_BUILD"] = "1"
        live_rc, live_elapsed = stream(
            ["bash", "scripts/run-postgres-live-tenant-lab.sh"],
            live_env, events, out/"postgres-live.log", "postgres-live-lab"
        )
        live_reports = list((out/"postgres-live").glob("postgres-live-*/report.json"))
        live_report = json.loads(max(live_reports, key=lambda x:x.stat().st_mtime).read_text()) if live_reports else None
        live_events = list((out/"postgres-live").glob("postgres-live-*/events.jsonl"))
        if live_events:
            with open(events, "a", encoding="utf-8") as destination:
                for event_file in live_events:
                    destination.write(event_file.read_text(encoding="utf-8", errors="replace"))
        postgres_live = {"exit_code":live_rc,"elapsed_seconds":round(live_elapsed,3),"report":live_report}
    if a.benchmark:
        dsn=os.environ.get("PROXIMA_LAB_BENCH_DSN","")
        token=os.environ.get("PROXIMA_LAB_BENCH_TENANT_TOKEN","")
        pgbench=shutil.which("pgbench")
        if not dsn or not token:
            benchmark={"status":"SKIP","reason":"Set PROXIMA_LAB_BENCH_DSN and PROXIMA_LAB_BENCH_TENANT_TOKEN."}
        elif not pgbench:
            benchmark={"status":"SKIP","reason":"pgbench is not installed."}
        else:
            (out/"benchmark.sql").write_text("SELECT 1;\n")
            prefix=out/"pgbench"
            benv=env.copy(); benv["PGOPTIONS"]="-c proxima_tenant_token="+token
            if "PROXIMA_LAB_BENCH_PASSWORD" in os.environ: benv["PGPASSWORD"]=os.environ["PROXIMA_LAB_BENCH_PASSWORD"]
            bcmd=[pgbench,"--no-vacuum","--log","--log-prefix",str(prefix),"-c",str(a.concurrency),"-j",str(a.jobs),"-T",str(a.duration),"--progress","1","-f",str(out/"benchmark.sql"),dsn]
            print("Running real PostgreSQL benchmark through configured Proxima listener.")
            brc,belapsed=stream(bcmd,benv,events,out/"pgbench.log","pgbench")
            lat=[]
            for f in out.glob("pgbench.*"):
                if f.name.endswith(".log") or f.name.endswith(".sql"): continue
                try:
                    for line in f.read_text(errors="replace").splitlines():
                        cols=line.split()
                        if len(cols)>=3: lat.append(float(cols[2]) / 1000.0)
                except (OSError,ValueError): pass
            benchmark={"status":"PASS" if brc==0 and lat else "FAIL","exit_code":brc,"elapsed_seconds":round(belapsed,3),"workers":a.concurrency,"jobs":a.jobs,"duration_seconds":a.duration,"tenant_scope":"one signed tenant identity supplied to all benchmark connections","transactions":len(lat),"throughput_per_second":round(len(lat)/belapsed,2) if belapsed else None,"latency_ms":{"min":min(lat) if lat else None,"mean":statistics.fmean(lat) if lat else None,"p50":percentile(lat,.5),"p90":percentile(lat,.9),"p95":percentile(lat,.95),"p99":percentile(lat,.99),"max":max(lat) if lat else None}}
            with open(events,"a") as f: f.write(json.dumps({"timestamp_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"kind":"measured_load_summary","provider":"postgresql","result":benchmark})+"\n")
    try: commit=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True,stderr=subprocess.DEVNULL).strip()
    except Exception: commit=None
    report={"schema_version":1,"run_id":runid,"finished_at_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"repository":"Proxima-Engine/proxima-engine","commit":commit,"platform":platform.platform(),"python":platform.python_version(),"provider_selection":a.database,"keep_resources":a.keep_resources,"acceptance_exit_code":rc,"acceptance_elapsed_seconds":round(elapsed,3),"acceptance":acceptance,"postgresql_live_lab":postgres_live,"postgresql_benchmark":benchmark,"benchmark_config":{"workers":a.concurrency if a.benchmark else None,"jobs":a.jobs if a.benchmark else None,"duration_seconds":a.duration if a.benchmark else None,"listener_port":a.port},"load_ramp":{"interval_ms":a.ramp_interval_ms,"stage_size":max(1,a.concurrency//5),"stages":max(1,math.ceil(a.tenants/max(1,a.concurrency//5)))}}
    (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    lines=["# Proxima Engine — Live Tenant Security Lab","",f"- Run: {runid}",f"- Commit: {commit or 'unavailable'}",f"- Provider selection: {a.database}",f"- Acceptance runner: {'PASS' if rc==0 else 'FAIL'} ({elapsed:.2f}s)"]
    if acceptance:
        s=acceptance.get("summary",{})
        lines.append(f"- Provider suites: {s.get('PASS',0)} PASS · {s.get('FAIL',0)} FAIL · {s.get('SKIP',0)} SKIP")
        lines += ["","## Provider results",""]+[f"- {x.get('suite')}: **{x.get('status')}** ({x.get('duration_seconds')}s)" for x in acceptance.get("results",[])]
    if postgres_live:
        pr=postgres_live.get("report") or {}
        pm=pr.get("metrics",{})
        lines += ["","## PostgreSQL live tenant workload",f"- Status: {'PASS' if postgres_live['exit_code']==0 else 'FAIL'}",f"- Tenant identities provisioned: {pr.get('tenant_population')}",f"- Concurrent client sessions configured: {pr.get('concurrent_client_session_limit')}",f"- Peak concurrent sessions observed: {pm.get('peak_concurrent_sessions')}",f"- Durable break-glass audit events: {pr.get('break_glass_audit_events')}",f"- Observed requests: {pm.get('requests_observed')}",f"- Throughput: {pm.get('requests_per_second')} requests/s"]
        for name,dist in pm.get("security_event_distributions",{}).items():
            lines.append(f"- {name}: p50={dist.get('p50_ms')} ms · p95={dist.get('p95_ms')} ms · p99={dist.get('p99_ms')} ms")
    if benchmark:
        l=benchmark.get("latency_ms",{})
        lines += ["","## PostgreSQL measured load",f"- Status: {benchmark['status']}",f"- Transactions: {benchmark.get('transactions',0)}",f"- Throughput: {benchmark.get('throughput_per_second')} transactions/s",f"- Latency ms: p50={l.get('p50')} · p95={l.get('p95')} · p99={l.get('p99')}",f"- Scope: {benchmark.get('tenant_scope',benchmark.get('reason'))}"]
    else: lines += ["","PostgreSQL load benchmark not requested."]
    lines += ["","## Evidence","- events.jsonl: timestamped observed subprocess output and optional measured-load summary.","- acceptance-live.log: full acceptance output.","- report.json: machine-readable report.","- report.html: compact shareable view.","","Latency percentiles are calculated from measured PostgreSQL request durations and, when requested, pgbench transaction logs. Provider suite durations are not query latency. The optional benchmark uses one configured tenant identity; it does not claim 50,000 tenant identities or 25,000 tenant-specific sessions."]
    (out/"report.md").write_text("\n".join(lines)+"\n")
    rows="".join("<tr><td>"+html.escape(str(x.get("suite")))+"</td><td>"+html.escape(str(x.get("status")))+"</td><td>"+html.escape(str(x.get("duration_seconds")))+"</td></tr>" for x in (acceptance or {}).get("results",[]))
    page="<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>Proxima Security Lab</title><style>body{font:16px system-ui;max-width:1000px;margin:40px auto;padding:0 20px;background:#0b1220;color:#e5edf8}h1{color:#8fc7ff}table{width:100%;border-collapse:collapse}td,th{padding:12px;border-bottom:1px solid #26364c;text-align:left}</style></head><body><h1>Proxima Engine — Live Tenant Security Lab</h1><p>Run "+html.escape(runid)+" · "+html.escape(a.database)+"</p><h2>Acceptance: "+("PASS" if rc==0 else "FAIL")+"</h2><p>Elapsed: "+str(round(elapsed,2))+"s</p><table><thead><tr><th>Provider suite</th><th>Status</th><th>Seconds</th></tr></thead><tbody>"+rows+"</tbody></table><p>Raw evidence: report.json, events.jsonl and acceptance-live.log.</p></body></html>"
    if postgres_live:
        pr = postgres_live.get("report") or {}
        pm = pr.get("metrics", {})
        live_html = "<h2>PostgreSQL live tenant workload</h2><p>Tenant identities: "+html.escape(str(pr.get("tenant_population")))+" · Concurrent sessions configured: "+html.escape(str(pr.get("concurrent_client_session_limit")))+" · Peak sessions observed: "+html.escape(str(pm.get("peak_concurrent_sessions")))+" · Requests observed: "+html.escape(str(pm.get("requests_observed")))+" · Throughput: "+html.escape(str(pm.get("requests_per_second")))+" req/s · Break-glass audit events: "+html.escape(str(pr.get("break_glass_audit_events")))+"</p><table><thead><tr><th>Scenario</th><th>Samples</th><th>p50 ms</th><th>p95 ms</th><th>p99 ms</th></tr></thead><tbody>"
        for name, dist in pm.get("security_event_distributions", {}).items():
            live_html += "<tr><td>"+html.escape(name)+"</td><td>"+html.escape(str(dist.get("samples")))+"</td><td>"+html.escape(str(dist.get("p50_ms")))+"</td><td>"+html.escape(str(dist.get("p95_ms")))+"</td><td>"+html.escape(str(dist.get("p99_ms")))+"</td></tr>"
        live_html += "</tbody></table>"
        page = page.replace("<p>Raw evidence:", live_html+"<p>Raw evidence:")
    (out/"report.html").write_text(page)
    print("\nEvidence directory: "+str(out))
    print("Markdown: "+str(out/"report.md"))
    print("HTML: "+str(out/"report.html"))
    print("JSON: "+str(out/"report.json"))
    if postgres_live and postgres_live["exit_code"] != 0: return postgres_live["exit_code"] or 1
    return rc if rc else (1 if benchmark and benchmark.get("status")=="FAIL" else 0)

if __name__=="__main__": raise SystemExit(main())
