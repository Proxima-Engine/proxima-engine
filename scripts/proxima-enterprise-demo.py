#!/usr/bin/env python3
"""Run equal acceptance and live workload profiles for the complete provider catalog."""
import argparse, datetime as dt, html, json, os, pathlib, platform, re, subprocess, sys, time, uuid
ROOT=pathlib.Path(__file__).resolve().parents[1]
PROVIDERS=("postgres","mysql","mariadb","cockroach","mongodb","redis","sqlserver","sqlite","oracle","dynamodb","cassandra","elasticsearch","opensearch")
NAMES={"postgres":"PostgreSQL","mysql":"MySQL 8","mariadb":"MariaDB","cockroach":"CockroachDB","mongodb":"MongoDB","redis":"Redis","sqlserver":"Microsoft SQL Server","sqlite":"SQLite","oracle":"Oracle Database","dynamodb":"Amazon DynamoDB","cassandra":"Apache Cassandra","elasticsearch":"Elasticsearch","opensearch":"OpenSearch"}
SUITES={"postgres":"postgres","mysql":"mysql","mariadb":"mariadb","cockroach":"cockroach","mongodb":"mongodb","redis":"redis","sqlserver":"sqlserver","sqlite":"sqlite","oracle":"oracle","dynamodb":"dynamodb","cassandra":"cassandra","elasticsearch":"elasticsearch","opensearch":"opensearch"}
def redact(s,env):
    for v in sorted({v for k,v in env.items() if v and re.search(r"(PASS|TOKEN|SECRET|PRIVATE|API_KEY|CREDENTIAL)",k,re.I)},key=len,reverse=True): s=s.replace(v,"[REDACTED]")
    s=re.sub(r"(?i)(password|passwd|token|secret|api[_-]?key|client_secret)=([^&\s]+)",r"\1=[REDACTED]",s)
    return re.sub(r"(://[^:/\s]+:)[^@/\s]+@",r"\1[REDACTED]@",s)
def run(cmd,env,logfile,events,component):
    start=time.monotonic(); logfile.parent.mkdir(parents=True,exist_ok=True)
    with logfile.open("w",encoding="utf-8") as log, events.open("a",encoding="utf-8") as ev:
        p=subprocess.Popen(cmd,cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding="utf-8",errors="replace")
        for raw in p.stdout:
            line=redact(raw.rstrip(),env); print(line,flush=True); log.write(line+"\n")
            ev.write(json.dumps({"at":dt.datetime.now(dt.timezone.utc).isoformat(),"elapsed_seconds":round(time.monotonic()-start,6),"kind":"observed_process_output","component":component,"line":line})+"\n")
        return p.wait(),time.monotonic()-start
def read_json(path):
    try:return json.loads(path.read_text())
    except (OSError,ValueError):return None
def command_version(command):
    try:return subprocess.check_output(command,text=True,stderr=subprocess.STDOUT,timeout=5).strip().splitlines()[0]
    except (OSError,subprocess.SubprocessError,IndexError):return None
def memory_total_bytes():
    try:return os.sysconf("SC_PAGE_SIZE")*os.sysconf("SC_PHYS_PAGES")
    except (AttributeError,OSError,ValueError):return None
def main():
    ap=argparse.ArgumentParser(description="Run equal live acceptance and workload profiles for all Proxima database providers.")
    ap.add_argument("--database",choices=("all",)+PROVIDERS,default="all")
    ap.add_argument("--output-dir",default=str(ROOT/"verification-results"))
    ap.add_argument("--config",default=os.getenv("PROXIMA_PROVIDER_BENCH_CONFIG",str(ROOT/"scripts/provider-bench-config.example.json")),help="JSON file containing real tenant connection profiles for each selected provider")
    ap.add_argument("--no-build",action="store_true")
    ap.add_argument("--tenants",type=int,default=2,help="number of real tenant connection identities to exercise for each provider")
    ap.add_argument("--concurrency",type=int,default=64,help="simultaneous live query workers for each provider")
    ap.add_argument("--max-workers",type=int,default=512,help="host safety cap; raise only when the machine can sustain the requested concurrency")
    ap.add_argument("--duration-seconds",type=int,default=30)
    ap.add_argument("--warmup-seconds",type=int,default=5)
    ap.add_argument("--ramp-interval-ms",type=int,default=1000,help="total ramp-up interval applied independently to every provider")
    a=ap.parse_args()
    if a.tenants<2 or a.concurrency<1 or a.max_workers<1 or a.duration_seconds<1 or a.warmup_seconds<0 or a.ramp_interval_ms<0: ap.error("invalid workload settings")
    selected=list(PROVIDERS) if a.database=="all" else [a.database]
    runid=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex[:8]
    out=pathlib.Path(a.output_dir).expanduser().resolve()/f"enterprise-demo-{runid}"; out.mkdir(parents=True,mode=0o700)
    events=out/"events.jsonl"; env=os.environ.copy(); acceptance_dir=out/"provider-acceptance"
    env["PROXIMA_VERIFY_OUTPUT_DIR"]=str(acceptance_dir)
    print("PROXIMA ENGINE — ENTERPRISE MULTI-DATABASE DEMO")
    print(f"Run: {runid} | providers: {a.database} | tenant identities/provider: {a.tenants} | concurrency/provider: {a.concurrency} | evidence: {out}")
    cmd=["bash","scripts/verify-tenant-security.sh","--database",a.database,"--output-dir",str(acceptance_dir)]
    if a.no_build: cmd.append("--no-build")
    arc,aelapsed=run(cmd,env,out/"provider-acceptance.log",events,"provider-acceptance")
    reports=list(acceptance_dir.glob("tenant-security-*/report.json"))
    acceptance=(read_json(max(reports,key=lambda p:p.stat().st_mtime)) or {}) if reports else {}
    suites={x.get("suite"):x for x in acceptance.get("results",[])}
    config=pathlib.Path(a.config).expanduser().resolve() if a.config else None
    providers=[]
    for key in selected:
        suite=suites.get(SUITES[key]); acceptance_status={"PASS":"PASS","FAIL":"FAIL","SKIP":"BLOCKED"}.get((suite or {}).get("status"),"NOT RUN")
        profile_path=out/"provider-workloads"/f"{key}.json"; profile=None; workload_status="BLOCKED"; workload_elapsed=None; workload_detail=None
        if config and config.is_file():
            workload_cmd=[sys.executable,"scripts/provider-live-workload.py","--provider",key,"--config",str(config),"--tenants",str(a.tenants),"--concurrency",str(a.concurrency),"--max-workers",str(a.max_workers),"--duration-seconds",str(a.duration_seconds),"--warmup-seconds",str(a.warmup_seconds),"--ramp-interval-ms",str(a.ramp_interval_ms),"--output",str(profile_path)]
            wrc,workload_elapsed=run(workload_cmd,env,out/"provider-workloads"/f"{key}.log",events,f"{key}-live-workload")
            profile=read_json(profile_path); workload_status=(profile or {}).get("status","FAIL")
            if wrc==1: workload_status="FAIL"
            elif wrc==2 and not profile: workload_status="BLOCKED"
            elif wrc==2 and workload_status=="INCOMPLETE": workload_status="INCOMPLETE"
            if not profile: workload_detail="The provider workload did not produce a report; inspect its provider-specific log."
        else:
            workload_detail=f"Benchmark config file not found: {config}" if config else "Pass --config or PROXIMA_PROVIDER_BENCH_CONFIG."
        status="PASS" if acceptance_status=="PASS" and workload_status=="PASS" else ("FAIL" if acceptance_status=="FAIL" or workload_status=="FAIL" else "INCOMPLETE")
        providers.append({"provider":key,"name":NAMES[key],"status":status,"acceptance":{"status":acceptance_status,"suite":SUITES[key],"duration_seconds":(suite or {}).get("duration_seconds"),"detail":(suite or {}).get("detail")},"workload":{"status":workload_status,"elapsed_seconds":round(workload_elapsed,3) if workload_elapsed is not None else None,"detail":workload_detail,"report":profile}})
    shared=[x for x in acceptance.get("results",[]) if x.get("suite") in ("engine_build","break_glass_tokens","break_glass_audit")]
    for required in ("break_glass_tokens","break_glass_audit"):
        if not any(x.get("suite")==required for x in shared): shared.append({"suite":required,"status":"NOT RUN","duration_seconds":None,"detail":"Required shared Engine check did not emit a result."})
    counts={s:sum(x["status"]==s for x in providers) for s in ("PASS","FAIL","INCOMPLETE")}
    overall="PASS" if counts["PASS"]==len(providers) and arc==0 and all(x.get("status")=="PASS" for x in shared) else ("FAIL" if counts["FAIL"] or arc!=0 or any(x.get("status")=="FAIL" for x in shared) else "INCOMPLETE")
    try: commit=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True,stderr=subprocess.DEVNULL).strip()
    except Exception: commit=None
    report={"schema_version":2,"run_id":runid,"finished_at_utc":dt.datetime.now(dt.timezone.utc).isoformat(),"repository":"Proxima-Engine/proxima-engine","commit":commit,"platform":platform.platform(),"python":platform.python_version(),"runtime_versions":{"docker":command_version(["docker","--version"]),"cargo":command_version(["cargo","--version"])}, "host":{"machine":platform.machine(),"logical_cpu_count":os.cpu_count(),"memory_total_bytes":memory_total_bytes()},"selection":a.database,"overall_status":overall,"provider_summary":counts,"providers":providers,"shared_engine_checks":shared,"acceptance_exit_code":arc,"acceptance_elapsed_seconds":round(aelapsed,3),"workload_config":{"tenant_identity_target_per_provider":a.tenants,"concurrency_target_per_provider":a.concurrency,"max_workers_per_provider":a.max_workers,"warmup_seconds":a.warmup_seconds,"measurement_duration_seconds":a.duration_seconds,"ramp_interval_ms":a.ramp_interval_ms,"config_file":str(config) if config else None},"measurement_contract":{"every_provider":"Every selected provider runs the same live measurement window and reports tenant-owned read verification, native round-trip latency, p50/p90/p95/p99/max, completed/failed requests, throughput and active worker concurrency.","operation":"Provider-native read probe using each selected tenant connection identity; the provider-specific report records the configured probe operation.","security":"Provider tenant-isolation acceptance results are shown beside that provider's live workload measurements."}}
    (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    lines=["# Proxima Engine — Enterprise Multi-Database Demo","",f"- Overall status: **{overall}**",f"- Run: {runid}",f"- Commit: {commit or 'unavailable'}",f"- Platform: {platform.platform()}",f"- Machine: {platform.machine()} · logical CPUs: {os.cpu_count()} · memory bytes: {memory_total_bytes()}",f"- Docker: {report['runtime_versions']['docker'] or 'unavailable'}",f"- Cargo: {report['runtime_versions']['cargo'] or 'unavailable'}","","## Provider workload and acceptance results","","| Provider | Acceptance | Live workload | Tenant identities | Target concurrency | Observed concurrency | In-flight peak | Completed | Failed | Requests/s | min ms | mean ms | p50 ms | p90 ms | p95 ms | p99 ms | max ms |","|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for x in providers:
        w=x["workload"].get("report") or {}; cfg=w.get("workload",{}); lat=w.get("latency_ms",{})
        lines.append(f"| {x['name']} | {x['acceptance']['status']} | {x['workload']['status']} | {cfg.get('tenant_identities_exercised','—')} | {cfg.get('configured_concurrency','—')} | {cfg.get('peak_observed_concurrency','—')} | {cfg.get('peak_observed_in_flight_requests','—')} | {cfg.get('completed_requests','—')} | {cfg.get('failed_requests','—')} | {cfg.get('requests_per_second','—')} | {lat.get('min','—')} | {lat.get('mean','—')} | {lat.get('p50','—')} | {lat.get('p90','—')} | {lat.get('p95','—')} | {lat.get('p99','—')} | {lat.get('max','—')} |")
    lines += ["","## Shared Engine checks","","| Check | Result | Duration |","|---|---|---:|"]
    for x in shared: lines.append(f"| {x.get('suite')} | {x.get('status')} | {x.get('duration_seconds')} s |")
    lines += ["","## Measurement configuration","",f"- Tenant identities per provider: {a.tenants}",f"- Requested concurrency per provider: {a.concurrency}",f"- Worker safety cap per provider: {a.max_workers}",f"- Warm-up: {a.warmup_seconds} seconds",f"- Measured window: {a.duration_seconds} seconds",f"- Ramp-up interval: {a.ramp_interval_ms} ms","","Every provider receives the same workload targets. A provider is INCOMPLETE when its worker safety cap prevents the requested concurrency from being reached or its live profile cannot run.","","## Evidence directory","","- report.html — consolidated overview.","- report.md — engineering summary and all-provider comparison.","- report.json — machine-readable results and workload settings.","- events.jsonl — timestamped process output.","- provider-acceptance/ — provider security suite output.","- provider-workloads/ — per-provider live workload reports and logs.",""]
    (out/"report.md").write_text("\n".join(lines))
    def html_cell(value):
        return "<td>"+html.escape(str(value if value is not None else "—"))+"</td>"
    def html_provider_row(x):
        w=x["workload"].get("report") or {}; cfg=w.get("workload",{}); lat=w.get("latency_ms",{})
        values=[x["name"],x["acceptance"]["status"],x["workload"]["status"],cfg.get("tenant_identities_exercised","—"),cfg.get("configured_concurrency","—"),cfg.get("peak_observed_concurrency","—"),cfg.get("peak_observed_in_flight_requests","—"),cfg.get("completed_requests","—"),cfg.get("failed_requests","—"),cfg.get("requests_per_second","—"),*(lat.get(k,"—") for k in ("min","mean","p50","p90","p95","p99","max"))]
        return "<tr>"+"".join(html_cell(v) for v in values)+"</tr>"
    rows="".join(html_provider_row(x) for x in providers)
    shared_rows="".join("<tr><td>"+html.escape(str(x.get("suite")))+"</td><td>"+html.escape(str(x.get("status")))+"</td><td>"+html.escape(str(x.get("duration_seconds")))+" s</td></tr>" for x in shared)
    page="<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>Proxima Enterprise Multi-Database Demo</title><style>body{font:16px system-ui;max-width:1500px;margin:36px auto;padding:0 20px;background:#0b1220;color:#e5edf8}h1{color:#8fc7ff}table{width:100%;border-collapse:collapse;margin:16px 0 30px}td,th{padding:10px;border-bottom:1px solid #26364c;text-align:left;vertical-align:top;white-space:nowrap}small{color:#aab8ca}</style></head><body><h1>Proxima Engine — Enterprise Multi-Database Demo</h1><p>Run "+html.escape(runid)+" · "+html.escape(a.database)+" · <strong>"+overall+"</strong></p><h2>All-provider acceptance and live workload</h2><table><thead><tr><th>Provider</th><th>Acceptance</th><th>Live workload</th><th>Tenant identities</th><th>Target concurrency</th><th>Observed concurrency</th><th>In-flight peak</th><th>Completed</th><th>Failed</th><th>Requests/s</th><th>min ms</th><th>mean ms</th><th>p50 ms</th><th>p90 ms</th><th>p95 ms</th><th>p99 ms</th><th>max ms</th></tr></thead><tbody>"+rows+"</tbody></table><h2>Shared Engine checks</h2><table><thead><tr><th>Check</th><th>Result</th><th>Duration</th></tr></thead><tbody>"+shared_rows+"</tbody></table><p><small>Full evidence: report.md · report.json · events.jsonl · provider-specific logs</small></p></body></html>"
    (out/"report.html").write_text(page)
    print("\nHTML report: "+str(out/"report.html")); print("JSON report: "+str(out/"report.json"))
    return 0 if overall=="PASS" else (1 if overall=="FAIL" else 2)
if __name__=="__main__": raise SystemExit(main())
