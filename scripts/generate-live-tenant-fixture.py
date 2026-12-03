#!/usr/bin/env python3
"""Generate isolated PostgreSQL live-lab tenant roles, auth file and signed tokens."""
import argparse, hashlib, hmac, json, os, pathlib, time

p=argparse.ArgumentParser()
p.add_argument("--tenants",type=int,default=50000)
p.add_argument("--run-id",required=True)
p.add_argument("--output",required=True)
a=p.parse_args()
a.secret=os.environ.get("PROXIMA_TENANT_SIGNING_KEY","")
if a.tenants < 2: p.error("--tenants must be at least 2")
if len("proxima_tenant_tenant_" + str(a.tenants).zfill(5)) > 63: p.error("tenant count exceeds the PostgreSQL role-name limit")
if len(a.secret.encode()) < 32: p.error("signing secret must be at least 32 bytes")
out=pathlib.Path(a.output); out.mkdir(parents=True,exist_ok=True)
userlist=out/"pgbouncer-userlist.txt"
sql=out/"create-tenant-roles.sql"
credentials=out/"tenants.jsonl"
now=int(time.time())
def sign(payload): return hmac.new(a.secret.encode(),payload.encode("ascii"),hashlib.sha256).hexdigest()
with userlist.open("w",encoding="utf-8") as auth, sql.open("w",encoding="utf-8") as ddl, credentials.open("w",encoding="utf-8") as data:
    ddl.write("BEGIN;\n")
    for i in range(1,a.tenants+1):
        tenant=f"tenant_{i:05d}"
        role="proxima_tenant_"+tenant
        password=hmac.new(a.secret.encode(),(a.run_id+":"+tenant).encode(),hashlib.sha256).hexdigest()[:40]
        auth.write(json.dumps(role)+" "+json.dumps(password)+"\n")
        ddl.write("CREATE ROLE "+role+" LOGIN PASSWORD '"+password+"' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;\n")
        expiry=now+86400
        payload=f"v1.{tenant}.{expiry}"
        token=payload+"."+sign(payload)
        data.write(json.dumps({"tenant_id":tenant,"password":password,"token":token},separators=(",",":"))+"\n")
    ddl.write("COMMIT;\n")
# Dedicated emergency cases for the first tenant, generated with the exact Engine token format.
tenant="tenant_00001"
def bg_token(expiry,nonce):
    payload=f"bg1.{tenant}.{expiry}.{nonce}"
    return payload+"."+sign(payload)
nonce=hashlib.sha256((a.run_id+":break-glass-once").encode()).hexdigest()[:32]
wrong_nonce=hashlib.sha256((a.run_id+":break-glass-expired").encode()).hexdigest()[:32]
meta={
 "tenant_count":a.tenants,
 "tenant_file":str(credentials),
 "tenant_a":tenant,
 "tenant_b":"tenant_00002",
 "tenant_b_password":hmac.new(a.secret.encode(),(a.run_id+":tenant_00002").encode(),hashlib.sha256).hexdigest()[:40],
 "unprovisioned_tenant_token":(lambda payload: payload+"."+sign(payload))(f"v1.tenant_unassigned.{now+86400}"),
 "tenant_a_password":hmac.new(a.secret.encode(),(a.run_id+":"+tenant).encode(),hashlib.sha256).hexdigest()[:40],
 "tenant_a_token":"v1."+tenant+"."+str(now+86400)+"."+sign("v1."+tenant+"."+str(now+86400)),
 "expired_tenant_token":"v1."+tenant+"."+str(now-1)+"."+sign("v1."+tenant+"."+str(now-1)),
 "tampered_tenant_token":"v1.tenant_00002."+str(now+86400)+"."+sign("v1."+tenant+"."+str(now+86400)),
 "break_glass_token":bg_token(now+600,nonce),
 "break_glass_expired_token":bg_token(now-1,wrong_nonce),
 "break_glass_long_lived_token":bg_token(now+901,hashlib.sha256((a.run_id+":break-glass-long").encode()).hexdigest()[:32]),
 "break_glass_wrong_tenant_token":bg_token(now+600,nonce).replace("tenant_00001","tenant_00002",1)
}
(out/"lab-meta.json").write_text(json.dumps(meta,indent=2)+"\n",encoding="utf-8")
if __name__=="__main__":
    print(f"Generated {a.tenants:,} tenant identities, roles and signed tokens in {out}")
