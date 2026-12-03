#!/usr/bin/env python3
"""Uniform live query workload for every configured Proxima provider profile.

Each tenant entry is a real provider identity/connection supplied by the operator.
One native client is kept per worker/tenant; every sample measures a provider-native
ping or SELECT 1 round trip. Provider security assertions are emitted separately by
the tenant-security acceptance suites.
"""
from __future__ import annotations
import argparse, concurrent.futures, datetime as dt, importlib, json, math, os, pathlib, platform, re, statistics, threading, time, uuid, sys

PROVIDERS=("postgres","mysql","mariadb","cockroach","mongodb","redis","sqlserver","sqlite","oracle","dynamodb","cassandra","elasticsearch","opensearch")
NAMES={"postgres":"PostgreSQL","mysql":"MySQL 8","mariadb":"MariaDB","cockroach":"CockroachDB","mongodb":"MongoDB","redis":"Redis","sqlserver":"Microsoft SQL Server","sqlite":"SQLite","oracle":"Oracle Database","dynamodb":"Amazon DynamoDB","cassandra":"Apache Cassandra","elasticsearch":"Elasticsearch","opensearch":"OpenSearch"}

def percentile(values,p):
    if not values: return None
    xs=sorted(values); rank=(len(xs)-1)*p; lo=math.floor(rank); hi=math.ceil(rank)
    return round(xs[lo]+(xs[hi]-xs[lo])*(rank-lo),4)

def expand_env(value):
    if isinstance(value,dict): return {k:expand_env(v) for k,v in value.items()}
    if isinstance(value,list): return [expand_env(v) for v in value]
    if isinstance(value,str): return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}",lambda m:os.environ.get(m.group(1),m.group(0)),value)
    return value

def validate_read_query(query):
    normalized=query.strip().lower()
    forbidden=("insert","update","delete","drop","alter","truncate","create","grant","revoke","execute","call","merge")
    if not (normalized.startswith("select") or normalized.startswith("with")) or ";" in normalized or any(re.search(r"\b"+word+r"\b",normalized) for word in forbidden):
        raise ValueError("SQL benchmark query must be a single read-only SELECT or WITH statement")

def collect_secret_values(value,key=""):
    values=[]
    if isinstance(value,dict):
        for child_key,child in value.items(): values.extend(collect_secret_values(child,str(child_key)))
    elif isinstance(value,list):
        for child in value: values.extend(collect_secret_values(child,key))
    elif isinstance(value,str) and any(part in key.lower() for part in ("password","secret","token","api_key","apikey")) and value:
        values.append(value)
    return values

def sanitize_error(message,secrets):
    for secret in sorted(set(secrets),key=len,reverse=True):
        if secret: message=message.replace(secret,"[REDACTED]")
    message=re.sub(r"(?i)(://[^:/\s]+:)[^@/\s]+@",r"\1[REDACTED]@",message)
    message=re.sub(r"(?i)(password|passwd|token|secret|api[_-]?key)=([^&\s]+)",r"\1=[REDACTED]",message)
    return message

def make_probe(provider,cfg):
    if provider in ("postgres","cockroach"):
        psycopg=importlib.import_module("psycopg")
        query=cfg.get("query","SELECT 1"); validate_read_query(query)
        conn=psycopg.connect(cfg["dsn"],connect_timeout=int(cfg.get("connect_timeout",10)),autocommit=True)
        def probe():
            row=conn.execute(query).fetchone()
            if row is None: raise RuntimeError("Configured SQL tenant probe returned no rows")
            return row
        return probe,conn.close
    if provider in ("mysql","mariadb"):
        pymysql=importlib.import_module("pymysql")
        sql=cfg.get("query","SELECT 1"); validate_read_query(sql)
        conn=pymysql.connect(host=cfg["host"],port=int(cfg.get("port",3306)),user=cfg["username"],password=cfg["password"],database=cfg.get("database"),connect_timeout=int(cfg.get("connect_timeout",10)),autocommit=True)
        def query():
            with conn.cursor() as cur:
                cur.execute(sql); row=cur.fetchone()
                if row is None: raise RuntimeError("Configured SQL tenant probe returned no rows")
                return row
        return query,conn.close
    if provider=="mongodb":
        if not cfg.get("collection"): raise ValueError("MongoDB benchmark requires a tenant-scoped collection")
        pymongo=importlib.import_module("pymongo"); client=pymongo.MongoClient(cfg["uri"],serverSelectionTimeoutMS=int(cfg.get("timeout_ms",10000)))
        collection=client[cfg["database"]][cfg["collection"]]; tenant_id=cfg["tenant_id"]
        def query():
            result=collection.find_one(cfg.get("filter",{"tenant_id":tenant_id}),{"_id":1})
            if result is None: raise RuntimeError("Configured tenant MongoDB probe document does not exist")
            return result
        return query,client.close
    if provider=="redis":
        if not cfg.get("probe_key"): raise ValueError("Redis benchmark requires a tenant-scoped probe_key")
        redis=importlib.import_module("redis"); client=redis.Redis.from_url(cfg["url"],socket_connect_timeout=float(cfg.get("timeout_seconds",10)),socket_timeout=float(cfg.get("timeout_seconds",10)))
        def query():
            value=client.get(cfg["probe_key"])
            if value is None: raise RuntimeError("Configured tenant Redis probe key does not exist")
            return value
        return query,client.close
    if provider=="sqlserver":
        pyodbc=importlib.import_module("pyodbc"); sql=cfg.get("query","SELECT 1"); validate_read_query(sql)
        conn=pyodbc.connect(cfg["connection_string"],timeout=int(cfg.get("connect_timeout",10)),autocommit=True)
        def query():
            cur=conn.cursor(); cur.execute(sql); row=cur.fetchone(); cur.close()
            if row is None: raise RuntimeError("Configured SQL Server tenant probe returned no rows")
            return row
        return query,conn.close
    if provider=="sqlite":
        import sqlite3
        sql=cfg.get("query","SELECT 1"); validate_read_query(sql)
        conn=sqlite3.connect(cfg["path"],timeout=float(cfg.get("timeout_seconds",10)),check_same_thread=False)
        def query():
            row=conn.execute(sql).fetchone()
            if row is None: raise RuntimeError("Configured SQLite tenant probe returned no rows")
            return row
        return query,conn.close
    if provider=="oracle":
        oracledb=importlib.import_module("oracledb"); sql=cfg.get("query","SELECT 1 FROM DUAL"); validate_read_query(sql)
        conn=oracledb.connect(user=cfg["username"],password=cfg["password"],dsn=cfg["dsn"])
        def query():
            cur=conn.cursor(); cur.execute(sql); row=cur.fetchone(); cur.close()
            if row is None: raise RuntimeError("Configured Oracle tenant probe returned no rows")
            return row
        return query,conn.close
    if provider=="dynamodb":
        boto3=importlib.import_module("boto3"); session=boto3.Session(profile_name=cfg.get("profile"),region_name=cfg.get("region"))
        client=session.client("dynamodb",endpoint_url=cfg.get("endpoint_url")); table=cfg["table"]; key=cfg["key"]
        def query():
            result=client.get_item(TableName=table,Key=key,ConsistentRead=bool(cfg.get("consistent_read",False)))
            if "Item" not in result: raise RuntimeError("Configured tenant benchmark item does not exist")
            return result["Item"]
        return query,lambda:None
    if provider=="cassandra":
        cluster_mod=importlib.import_module("cassandra.cluster"); auth=importlib.import_module("cassandra.auth")
        statement=cfg.get("probe_query")
        if not statement: raise ValueError("Cassandra benchmark requires a tenant-keyspace probe_query")
        if not statement.lstrip().upper().startswith("SELECT") or ";" in statement or re.search(r"\b(insert|update|delete|drop|alter|create|grant|revoke)\b",statement,re.I): raise ValueError("Cassandra probe_query must be a single read-only SELECT")
        auth_provider=auth.PlainTextAuthProvider(username=cfg["username"],password=cfg["password"])
        cluster=cluster_mod.Cluster(cfg.get("hosts",["127.0.0.1"]),port=int(cfg.get("port",9042)),auth_provider=auth_provider,connect_timeout=float(cfg.get("timeout_seconds",10)))
        session=cluster.connect(cfg.get("keyspace"))
        def query():
            row=session.execute(statement,timeout=float(cfg.get("query_timeout_seconds",10))).one()
            if row is None: raise RuntimeError("Configured Cassandra probe query returned no rows")
            return row
        return query,cluster.shutdown
    if provider=="elasticsearch":
        if not cfg.get("index"): raise ValueError("Elasticsearch benchmark requires a tenant index")
        module=importlib.import_module("elasticsearch")
        client=module.Elasticsearch(cfg["url"],api_key=cfg.get("api_key"),basic_auth=(cfg["username"],cfg["password"]) if cfg.get("username") else None,verify_certs=bool(cfg.get("verify_certs",True)),request_timeout=float(cfg.get("timeout_seconds",10)))
        def query():
            result=client.search(index=cfg["index"],query=cfg.get("query",{"match_all":{}}),size=1)
            if not result.get("hits",{}).get("hits"): raise RuntimeError("Configured Elasticsearch tenant search returned no documents")
            return result
        return query,client.close
    if provider=="opensearch":
        if not cfg.get("index"): raise ValueError("OpenSearch benchmark requires a tenant index")
        module=importlib.import_module("opensearchpy")
        client=module.OpenSearch(hosts=[cfg["url"]],http_auth=(cfg["username"],cfg["password"]) if cfg.get("username") else None,use_ssl=cfg.get("use_ssl",True),verify_certs=cfg.get("verify_certs",True),ca_certs=cfg.get("ca_certs"),timeout=float(cfg.get("timeout_seconds",10)))
        def query():
            result=client.search(index=cfg["index"],body={"query":cfg.get("query",{"match_all":{}}),"size":1})
            if not result.get("hits",{}).get("hits"): raise RuntimeError("Configured OpenSearch tenant search returned no documents")
            return result
        return query,client.close
    raise ValueError(f"Unsupported provider: {provider}")

def main():
    ap=argparse.ArgumentParser(description="Run equal live provider round-trip workload profiles.")
    ap.add_argument("--provider",choices=PROVIDERS,required=True)
    ap.add_argument("--config",required=True,help="JSON file containing real tenant connection profiles")
    ap.add_argument("--tenants",type=int,default=2)
    ap.add_argument("--concurrency",type=int,default=64)
    ap.add_argument("--duration-seconds",type=int,default=30)
    ap.add_argument("--warmup-seconds",type=int,default=5)
    ap.add_argument("--ramp-interval-ms",type=int,default=1000,help="total worker ramp-up interval")
    ap.add_argument("--max-workers",type=int,default=512,help="host safety cap; raise only when the machine can sustain it")
    ap.add_argument("--output",required=True)
    a=ap.parse_args()
    if min(a.tenants,a.concurrency,a.duration_seconds,a.max_workers)<1 or a.warmup_seconds<0 or a.ramp_interval_ms<0: ap.error("invalid workload values")
    cfg=expand_env(json.loads(pathlib.Path(a.config).read_text()))
    entries=cfg.get(a.provider,{}).get("tenants",[])
    if len(entries)<a.tenants:
        print(f"BLOCKED: {a.provider} has {len(entries)} tenant entries; requested {a.tenants}.",file=sys.stderr)
        return 2
    if any(not isinstance(x,dict) or not x.get("tenant_id") for x in entries[:a.tenants]):
        print("BLOCKED: every selected tenant profile must include tenant_id.",file=sys.stderr)
        return 2
    def unresolved(value):
        if isinstance(value,dict): return sum((unresolved(v) for v in value.values()),[])
        if isinstance(value,list): return sum((unresolved(v) for v in value),[])
        if isinstance(value,str): return re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}",value)
        return []
    missing=sorted(set(unresolved(entries[:a.tenants])))
    if missing:
        print("BLOCKED: missing benchmark environment variables: "+", ".join(missing),file=sys.stderr)
        return 2
    secret_values=collect_secret_values(entries[:a.tenants])
    run_id=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex[:8]
    stop=threading.Event(); lock=threading.Lock(); samples=[]; errors=[]; active=0; peak=0; completed=0
    tenants=entries[:a.tenants]; worker_count=min(a.concurrency,a.max_workers); barrier=threading.Barrier(worker_count+1); measurement_start=[None]
    def worker(worker_id):
        nonlocal active,peak,completed
        tenant_shard=tenants[worker_id::worker_count]
        if not tenant_shard: tenant_shard=[tenants[worker_id%len(tenants)]]
        cursor=0; clients={}
        def invoke(entry):
            key=entry["tenant_id"]
            if key not in clients: clients[key]=make_probe(a.provider,entry)
            return clients[key][0]()
        warm_end=time.monotonic()+a.warmup_seconds
        while time.monotonic()<warm_end and not stop.is_set():
            entry=tenant_shard[cursor%len(tenant_shard)]; cursor+=1
            try: invoke(entry)
            except Exception as exc:
                with lock: errors.append({"tenant_id":entry["tenant_id"],"error":sanitize_error(str(exc),secret_values)[:500]})
                stop.set(); break
        barrier.wait()
        ramp_delay=(worker_id/max(1,worker_count-1))*(a.ramp_interval_ms/1000)
        if ramp_delay: time.sleep(ramp_delay)
        deadline=measurement_start[0]+a.duration_seconds
        while not stop.is_set() and time.monotonic()<deadline:
            entry=tenant_shard[cursor%len(tenant_shard)]; cursor+=1
            with lock: active+=1; peak=max(peak,active)
            started=time.perf_counter()
            try:
                invoke(entry)
                with lock: samples.append((time.perf_counter()-started)*1000); completed+=1
            except Exception as exc:
                with lock: errors.append({"tenant_id":entry["tenant_id"],"error":str(exc)[:500]})
                stop.set()
            finally:
                with lock: active-=1
        for _,close in clients.values():
            try: close()
            except Exception: pass
    start_wall=dt.datetime.now(dt.timezone.utc).isoformat()
    with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
        futures=[pool.submit(worker,i) for i in range(worker_count)]
        measurement_start[0]=time.monotonic(); barrier.wait()
        for future in futures: future.result()
    elapsed=max(0.000001,time.monotonic()-measurement_start[0])
    status="FAIL" if errors or not samples else ("PASS" if worker_count==a.concurrency and peak>=worker_count else "INCOMPLETE")
    report={"schema_version":1,"run_id":run_id,"provider":a.provider,"provider_name":NAMES[a.provider],"status":status,"started_at_utc":start_wall,"finished_at_utc":dt.datetime.now(dt.timezone.utc).isoformat(),"host":{"platform":platform.platform(),"cpu_count":os.cpu_count()},"workload":{"tenant_population":a.tenants,"configured_tenant_identities":len(tenants),"tenant_identities_exercised":len(tenants),"configured_concurrency":a.concurrency,"effective_worker_limit":worker_count,"peak_observed_in_flight":peak,"warmup_seconds":a.warmup_seconds,"measurement_duration_seconds":round(elapsed,4),"ramp_interval_ms":a.ramp_interval_ms,"operation":"provider-native tenant read operation (SQL SELECT, MongoDB find_one, Redis GET, DynamoDB GetItem, Cassandra SELECT, Elasticsearch/OpenSearch search)","completed_requests":completed,"failed_requests":len(errors),"requests_per_second":round(completed/elapsed,4)},"latency_ms":{"samples":len(samples),"min":round(min(samples),4) if samples else None,"mean":round(statistics.fmean(samples),4) if samples else None,"p50":percentile(samples,.50),"p90":percentile(samples,.90),"p95":percentile(samples,.95),"p99":percentile(samples,.99),"max":round(max(samples),4) if samples else None},"errors":errors[:100]}
    path=pathlib.Path(a.output); path.parent.mkdir(parents=True,exist_ok=True); path.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))
    return 0 if status=="PASS" else (2 if status=="INCOMPLETE" else 1)
if __name__=="__main__": raise SystemExit(main())
