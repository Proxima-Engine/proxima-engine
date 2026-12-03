#!/usr/bin/env python3
"""Assemble provider-native tenant connection profiles from a private CSV export."""
import argparse, csv, json, os, pathlib, sys, tempfile

PROVIDERS=("postgres","mysql","mariadb","cockroach","mongodb","redis","sqlserver","sqlite","oracle","dynamodb","cassandra","elasticsearch","opensearch")
IDENTITY_FIELD={"postgres":"dsn","cockroach":"dsn","mysql":"username","mariadb":"username","mongodb":"uri","redis":"url","sqlserver":"connection_string","sqlite":"path","oracle":"username","dynamodb":"profile","cassandra":"username","elasticsearch":"api_key","opensearch":"username"}
REQUIRED={
 "postgres":("dsn","query"),"cockroach":("dsn","query"),
 "mysql":("host","username","password","query"),"mariadb":("host","username","password","query"),
 "mongodb":("uri","database","collection"),"redis":("url","probe_key"),
 "sqlserver":("connection_string","query"),"sqlite":("path","query"),
 "oracle":("username","password","dsn","query"),"dynamodb":("profile","region","table","key"),
 "cassandra":("username","password","keyspace","probe_query"),
 "elasticsearch":("url","index","query"),"opensearch":("url","username","password","index","query")
}
def main():
 ap=argparse.ArgumentParser(description="Build the private benchmark JSON from exported tenant connection records.")
 ap.add_argument("--input",required=True,help="Private CSV with provider,tenant_id,connection_json columns")
 ap.add_argument("--output",required=True,help="Private output JSON path")
 ap.add_argument("--minimum-tenants",type=int,default=2,help="Minimum tenant profiles required per selected provider")
 ap.add_argument("--require-all-providers",action="store_true",help="Require profiles for all 13 supported providers")
 a=ap.parse_args()
 if a.minimum_tenants<1: ap.error("--minimum-tenants must be at least 1")
 profiles={provider:{"tenants":[]} for provider in PROVIDERS}
 seen={provider:set() for provider in PROVIDERS}; seen_identity={provider:set() for provider in PROVIDERS}
 with open(a.input,newline="",encoding="utf-8") as handle:
  reader=csv.DictReader(handle)
  required_headers={"provider","tenant_id","connection_json"}
  if not reader.fieldnames or not required_headers.issubset(set(reader.fieldnames)):
   ap.error("CSV headers must include provider, tenant_id and connection_json")
  for row_number,row in enumerate(reader,start=2):
   provider=(row.get("provider") or "").strip().lower()
   tenant_id=(row.get("tenant_id") or "").strip()
   if provider not in PROVIDERS: ap.error(f"Row {row_number}: unsupported provider")
   if not tenant_id: ap.error(f"Row {row_number}: tenant_id is empty")
   if tenant_id in seen[provider]: ap.error(f"Row {row_number}: duplicate tenant_id for {provider}")
   try: connection=json.loads(row.get("connection_json") or "")
   except json.JSONDecodeError: ap.error(f"Row {row_number}: connection_json is not valid JSON")
   if not isinstance(connection,dict): ap.error(f"Row {row_number}: connection_json must be a JSON object")
   missing=[field for field in REQUIRED[provider] if field not in connection or connection[field] in (None,"")]
   if missing: ap.error(f"Row {row_number}: {provider} connection is missing required fields: {', '.join(missing)}")
   if provider=="elasticsearch" and not (connection.get("api_key") or (connection.get("username") and connection.get("password"))): ap.error(f"Row {row_number}: Elasticsearch requires an API key or username/password")
   if provider=="opensearch" and not (connection.get("username") and connection.get("password")): ap.error(f"Row {row_number}: OpenSearch requires tenant username/password")
   identity=connection.get(IDENTITY_FIELD[provider]) or connection.get("username")
   if identity in seen_identity[provider]: ap.error(f"Row {row_number}: duplicate provider identity for {provider}")
   seen_identity[provider].add(identity)
   if "tenant_id" in connection: ap.error(f"Row {row_number}: keep tenant_id in its own CSV column")
   connection["tenant_id"]=tenant_id
   profiles[provider]["tenants"].append(connection)
   seen[provider].add(tenant_id)
 selected=[p for p in PROVIDERS if profiles[p]["tenants"]]
 if not selected: ap.error("No tenant connection profiles were found")
 required=PROVIDERS if a.require_all_providers else selected
 short=[f"{p}={len(profiles[p]['tenants'])}" for p in required if len(profiles[p]["tenants"])<a.minimum_tenants]
 if short: ap.error(f"Provider tenant profile count is below --minimum-tenants={a.minimum_tenants}: {', '.join(short)}")
 result={p:profiles[p] for p in selected}
 output=pathlib.Path(a.output).expanduser()
 output.parent.mkdir(parents=True,exist_ok=True)
 temporary=output.with_suffix(output.suffix+".tmp")
 temporary.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
 os.chmod(temporary,0o600)
 temporary.replace(output)
 print(f"Wrote private provider connection profiles: {output}")
 print("Tenant profile counts: "+", ".join(f"{p}={len(profiles[p]['tenants'])}" for p in selected))
 print("No connection values or credentials were printed.")
 return 0
if __name__=="__main__": raise SystemExit(main())
