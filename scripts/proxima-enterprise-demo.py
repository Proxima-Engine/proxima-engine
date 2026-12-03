#!/usr/bin/env python3
"""Unified enterprise demo runner. Executes real provider acceptance suites and the PostgreSQL live profile."""
import argparse, datetime as dt, html, json, os, pathlib, platform, re, subprocess, time, uuid
ROOT=pathlib.Path(__file__).resolve().parents[1]
PROVIDERS=("postgres","mysql","mariadb","cockroach","mongodb","redis","sqlserver","sqlite","oracle","dynamodb","cassandra","elasticsearch","opensearch")
NAMES={"postgres":"PostgreSQL","mysql":"MySQL 8","mariadb":"MariaDB","cockroach":"CockroachDB","mongodb":"MongoDB","redis":"Redis","sqlserver":"Microsoft SQL Server","sqlite":"SQLite","oracle":"Oracle Database","dynamodb":"Amazon DynamoDB","cassandra":"Apache Cassandra","elasticsearch":"Elasticsearch","opensearch":"OpenSearch"}
SUITES={"postgres":"postgres","mysql":"mysql_mariadb","mariadb":"mysql_mariadb","cockroach":"cockroach","mongodb":"mongodb","redis":"redis","sqlserver":"sqlserver","sqlite":"sqlite","oracle":"oracle","dynamodb":"dynamodb","cassandra":"cassandra","elasticsearch":"elasticsearch","opensearch":"opensearch"}
def redact(s,env):
    for v in sorted({v for k,v in env.items() if v and re.search(r"(PASS|TOKEN|SECRET|PRIVATE|API_KEY|CREDENTIAL)",k,re.I)},key=len,reverse=True): s=s.replace(v,"[REDACTED]")
    s=re.sub(r"(?i)(password|passwd|token|secret|api[_-]?key|client_secret)=([^&\s]+)",r"\1=[REDACTED]",s)
    return re.sub(r"(://[^:/\s]+:)[^@/\s]+@",r"\1[REDACTED]@",s)
def run(cmd,env,logfile,events,component):
    start=time.monotonic()
    with logfile.open("w",encoding="utf-8") as log, events.open("a",encoding="utf-8") as ev:
        p=subprocess.Popen(cmd,cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding="utf-8",errors="replace")
        for raw in p.stdout:
            line=redact(raw.rstrip(),env); print(line,flush=True); log.write(line+"\n")
            ev.write(json.dumps({"at":dt.datetime.now(dt.timezone.utc).isoformat(),"elapsed_seconds":round(time.monotonic()-start,6),"kind":"observed_process_output","component":component,"line":line})+"\n")
        return p.wait(),time.monotonic()-start
def read_json(p):
    try:return json.loads(p.read_text())
    except (OSError,ValueError):return None
def command_version(command):
    try:return subprocess.check_output(command,text=True,stderr=subprocess.STDOUT,timeout=5).strip().splitlines()[0]
    except (OSError,subprocess.SubprocessError,IndexError):return None
def memory_total_bytes():
    try:return os.sysconf("SC_PAGE_SIZE")*os.sysconf("SC_PHYS_PAGES")
    except (AttributeError,OSError,ValueError):return None
def main():
    ap=argparse.ArgumentParser(description="Run Proxima Engine enterprise multi-database security demo.")
    ap.add_argument("--database",choices=("all",)+PROVIDERS,default="all")
    ap.add_argument("--output-dir",default=str(ROOT/"verification-results"))
    ap.add_argument("--no-build",action="store_true")
    ap.add_argument("--keep-resources",action="store_true")
    ap.add_argument("--tenants",type=int,default=50000)
    ap.add_argument("--concurrency",type=int,default=25000)
    ap.add_argument("--ramp-interval-ms",type=int,default=1000)
    ap.add_argument("--port",type=int,default=int(os.getenv("PROXIMA_ENGINE_HOST_PORT","6432")))
    a=ap.parse_args()
    if a.tenants<2 or not 1<=a.concurrency<=50000 or a.ramp_interval_ms<0 or not 1<=a.port<=65535: ap.error("Invalid workload or port settings.")
    selected=list(PROVIDERS) if a.database=="all" else [a.database]
    runid=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex[:8]
    out=pathlib.Path(a.output_dir).expanduser().resolve()/("enterprise-demo-"+runid); out.mkdir(parents=True,mode=0o700)
    events=out/"events.jsonl"; env=os.environ.copy(); acceptance_dir=out/"provider-acceptance"
    env["PROXIMA_VERIFY_OUTPUT_DIR"]=str(acceptance_dir); env["PROXIMA_ENGINE_HOST_PORT"]=str(a.port)
    env.setdefault("PROXIMA_POSTGRES_HOST_PORT","15432"); env.setdefault("PROXIMA_METRICS_HOST_PORT","19090")
    env.setdefault("PROXIMA_DASHBOARD_HOST_PORT","19080"); env.setdefault("PROXIMA_PGBOUNCER_HOST_PORT","16432")
    print("PROXIMA ENGINE — ENTERPRISE MULTI-DATABASE DEMO")
    print("Run: "+runid+" | providers: "+a.database+" | evidence: "+str(out))
    cmd=["bash","scripts/verify-tenant-security.sh","--database",a.database,"--output-dir",str(acceptance_dir)]
    if a.no_build: cmd.append("--no-build")
    arc,aelapsed=run(cmd,env,out/"provider-acceptance.log",events,"provider-acceptance")
    reports=list(acceptance_dir.glob("tenant-security-*/report.json"))
    acceptance=(read_json(max(reports,key=lambda p:p.stat().st_mtime)) or {}) if reports else {}
    suites={x.get("suite"):x for x in acceptance.get("results",[])}
    providers=[]
    for key in selected:
        x=suites.get(SUITES[key])
        status={"PASS":"PASS","FAIL":"FAIL","SKIP":"BLOCKED"}.get((x or {}).get("status"),"NOT RUN")
        providers.append({"provider":key,"name":NAMES[key],"status":status,"suite":SUITES[key],
                          "suite_duration_seconds":(x or {}).get("duration_seconds"),"detail":(x or {}).get("detail")})
    pg=None
    if "postgres" in selected:
        le=env.copy(); le["PROXIMA_LAB_TENANTS"]=str(a.tenants); le["PROXIMA_LAB_CONCURRENCY"]=str(a.concurrency)
        le["PROXIMA_LAB_RAMP_INTERVAL_MS"]=str(a.ramp_interval_ms); le["PROXIMA_LAB_OUTPUT_DIR"]=str(out/"postgresql-live-profile")
        le["PROXIMA_ENGINE_HOST_PORT"]=str(a.port)
        if a.keep_resources: le["PROXIMA_LAB_KEEP_RESOURCES"]="1"
        if a.no_build: le["PROXIMA_LAB_NO_BUILD"]="1"
        lrc,lelap=run(["bash","scripts/run-postgres-enterprise-profile.sh"],le,out/"postgresql-live-profile.log",events,"postgresql-live-profile")
        lr=list((out/"postgresql-live-profile").glob("postgres-profile-*/report.json"))
        live_events=list((out/"postgresql-live-profile").glob("postgres-profile-*/events.jsonl"))
        for event_path in live_events:
            with events.open("a",encoding="utf-8") as destination:
                destination.write(event_path.read_text(encoding="utf-8",errors="replace"))
        live_report=(read_json(max(lr,key=lambda p:p.stat().st_mtime)) or {}) if lr else None
        pg={"status":"PASS" if lrc==0 and live_report else "FAIL","exit_code":lrc,"elapsed_seconds":round(lelap,3),
            "report":live_report}
    shared=[x for x in acceptance.get("results",[]) if x.get("suite") in ("engine_build","break_glass_tokens","break_glass_audit")]
    shared_names={x.get("suite") for x in shared}
    for required in ("break_glass_tokens","break_glass_audit"):
        if required not in shared_names:
            shared.append({"suite":required,"status":"NOT RUN","duration_seconds":None,"detail":"Required shared Engine check did not emit a result."})
    counts={s:sum(x["status"]==s for x in providers) for s in ("PASS","FAIL","BLOCKED","NOT RUN")}
    overall="PASS" if counts["FAIL"]==counts["BLOCKED"]==counts["NOT RUN"]==0 else "INCOMPLETE"
    if arc != 0 or any(x.get("status")=="FAIL" for x in shared): overall="FAIL"
    if any(x.get("status")!="PASS" for x in shared) and overall=="PASS": overall="INCOMPLETE"
    if pg and pg["status"]!="PASS": overall="FAIL"
    try: commit=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True,stderr=subprocess.DEVNULL).strip()
    except Exception: commit=None
    report={"schema_version":1,"run_id":runid,"finished_at_utc":dt.datetime.now(dt.timezone.utc).isoformat(),
      "repository":"Proxima-Engine/proxima-engine","commit":commit,"platform":platform.platform(),
      "python":platform.python_version(),"runtime_versions":{"docker":command_version(["docker","--version"]),"cargo":command_version(["cargo","--version"])},
      "host":{"machine":platform.machine(),"logical_cpu_count":os.cpu_count(),"memory_total_bytes":memory_total_bytes()},
      "selection":a.database,"overall_status":overall,"provider_summary":counts,
      "providers":providers,"shared_engine_checks":shared,"acceptance_exit_code":arc,
      "acceptance_elapsed_seconds":round(aelapsed,3),"postgresql_live_profile":pg,
      "workload_config":{"tenant_target":a.tenants,"concurrency_target":a.concurrency,"ramp_interval_ms":a.ramp_interval_ms,"port":a.port},
      "measurement_scope":{"postgresql":"Live Engine request latency, throughput and observed concurrency are emitted by the PostgreSQL profile.",
      "other_providers":"Current provider acceptance suites emit security outcomes and suite duration; query-level latency and throughput are not emitted by those suites."}}
    (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    docker_ver=command_version(["docker","--version"]) or "unavailable"
    cargo_ver=command_version(["cargo","--version"]) or "unavailable"
    lines=["# Proxima Engine — Enterprise Multi-Database Demo","",f"- Overall status: **{overall}**",f"- Run: {runid}",f"- Commit: {commit or 'unavailable'}",f"- Platform: {platform.platform()}",f"- Machine: {platform.machine()} · logical CPUs: {os.cpu_count()} · memory bytes: {memory_total_bytes()}",f"- Docker: {docker_ver}",f"- Cargo: {cargo_ver}","","## Provider results","","| Provider | Result | Suite duration | Suite evidence |","|---|---|---:|"]
    for x in providers:
        detail=str(x.get("detail") or "").replace("|","&#124;")
        lines.append(f"| {x['name']} | **{x['status']}** | {x['suite_duration_seconds'] if x['suite_duration_seconds'] is not None else '—'} s | {detail} |")
    lines += ["","## Shared Engine checks","","| Check | Result | Duration |","|---|---|---:|"]
    for x in shared: lines.append(f"| {x.get('suite')} | **{x.get('status')}** | {x.get('duration_seconds')} s |")
    if pg:
        pr=pg.get("report") or {}; m=pr.get("metrics",{})
        lines += ["","## PostgreSQL live workload",f"- Status: **{pg['status']}**",f"- Tenant population: {pr.get('tenant_population')}",
          f"- Configured concurrent sessions: {pr.get('concurrent_client_session_limit')}",f"- Peak observed sessions: {m.get('peak_concurrent_sessions')}",
          f"- Requests observed: {m.get('requests_observed')}",f"- Throughput: {m.get('requests_per_second')} requests/s",
          f"- Durable break-glass audit events: {pr.get('break_glass_audit_events')}","","| Scenario | Samples | p50 ms | p90 ms | p95 ms | p99 ms | max ms |","|---|---:|---:|---|---:|---:|---:|---:|"]
        for name,d in m.get("security_event_distributions",{}).items(): lines.append(f"| {name} | {d.get('samples')} | {d.get('p50_ms')} | {d.get('p90_ms')} | {d.get('p95_ms')} | {d.get('p99_ms')} | {d.get('max_ms')} |")
    lines += ["","## Measurement coverage","",
      "- PostgreSQL: live Engine request latency, throughput and observed concurrency are measured by its live workload.",
      "- Other providers: the current provider suites report security assertions and suite duration. Suite duration is not query latency.",
      "","## Evidence directory","","- report.html — shareable overview.","- report.md — engineering summary.","- report.json — machine-readable provider matrix.",
      "- events.jsonl — timestamped observed process output.","- provider-acceptance/ — provider logs and acceptance report.",
      "- postgresql-live-profile/ — PostgreSQL workload logs and measured evidence when selected.",""]
    (out/"report.md").write_text("\n".join(lines))
    trs="".join("<tr><td>"+html.escape(x["name"])+"</td><td>"+html.escape(x["status"])+"</td><td>"+html.escape(str(x["suite_duration_seconds"] or "—"))+"</td><td>"+html.escape(str(x.get("detail") or ""))+"</td></tr>" for x in providers)
    shared_rows="".join("<tr><td>"+html.escape(str(x.get("suite")))+"</td><td>"+html.escape(str(x.get("status")))+"</td><td>"+html.escape(str(x.get("duration_seconds")))+" s</td></tr>" for x in shared)
    shared_html="<h2>Shared Engine checks</h2><table><thead><tr><th>Check</th><th>Result</th><th>Duration</th></tr></thead><tbody>"+shared_rows+"</tbody></table>"
    perf=""
    if pg:
        metrics=(pg.get("report") or {}).get("metrics",{})
        perf="<h2>PostgreSQL live workload</h2><p>Requests: "+html.escape(str(metrics.get("requests_observed")))+" · Throughput: "+html.escape(str(metrics.get("requests_per_second")))+" requests/s · Peak concurrent sessions: "+html.escape(str(metrics.get("peak_concurrent_sessions")))+"</p><table><thead><tr><th>Scenario</th><th>Samples</th><th>p50 ms</th><th>p90 ms</th><th>p95 ms</th><th>p99 ms</th><th>max ms</th></tr></thead><tbody>"
        for name,d in metrics.get("security_event_distributions",{}).items():
            perf+="<tr><td>"+html.escape(name)+"</td><td>"+html.escape(str(d.get("samples")))+"</td><td>"+html.escape(str(d.get("p50_ms")))+"</td><td>"+html.escape(str(d.get("p90_ms")))+"</td><td>"+html.escape(str(d.get("p95_ms")))+"</td><td>"+html.escape(str(d.get("p99_ms")))+"</td><td>"+html.escape(str(d.get("max_ms")))+"</td></tr>"
        perf+="</tbody></table>"
    page="<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>Proxima Enterprise Demo</title><style>body{font:16px system-ui;max-width:1150px;margin:36px auto;padding:0 20px;background:#0b1220;color:#e5edf8}h1{color:#8fc7ff}table{width:100%;border-collapse:collapse;margin:16px 0 30px}td,th{padding:12px;border-bottom:1px solid #26364c;text-align:left;vertical-align:top}small{color:#aab8ca}</style></head><body><h1>Proxima Engine — Enterprise Multi-Database Demo</h1><p>Run "+html.escape(runid)+" · "+html.escape(a.database)+" · <strong>"+overall+"</strong></p><h2>Provider acceptance</h2><table><thead><tr><th>Provider</th><th>Result</th><th>Suite duration</th><th>Suite evidence</th></tr></thead><tbody>"+trs+"</tbody></table>"+shared_html+perf+"<p><small>Evidence: report.md · report.json · events.jsonl · provider-specific logs</small></p></body></html>"
    (out/"report.html").write_text(page)
    print("\nHTML report: "+str(out/"report.html")); print("JSON report: "+str(out/"report.json"))
    if overall=="FAIL": return 1
    if overall=="INCOMPLETE": return 2
    return 0
if __name__=="__main__": raise SystemExit(main())
