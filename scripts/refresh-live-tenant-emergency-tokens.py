#!/usr/bin/env python3
"""Refresh emergency credentials immediately before live connection probes."""
import argparse,hashlib,hmac,json,os,pathlib,time
p=argparse.ArgumentParser()
p.add_argument("--meta",required=True)
p.add_argument("--run-id",required=True)
a=p.parse_args()
a.secret=os.environ.get("PROXIMA_TENANT_SIGNING_KEY","")
if len(a.secret.encode())<32: p.error("signing secret must be at least 32 bytes")
path=pathlib.Path(a.meta)
meta=json.loads(path.read_text(encoding="utf-8"))
now=int(time.time())
tenant=meta["tenant_a"]
def sign(payload): return hmac.new(a.secret.encode(),payload.encode("ascii"),hashlib.sha256).hexdigest()
def bg(expiry,label):
 nonce=hashlib.sha256((a.run_id+":"+label).encode()).hexdigest()[:32]
 payload=f"bg1.{tenant}.{expiry}.{nonce}"
 return payload+"."+sign(payload)
meta["break_glass_token"]=bg(now+600,"valid-once")
meta["break_glass_expired_token"]=bg(now-1,"expired")
meta["break_glass_long_lived_token"]=bg(now+3600,"overlong")
meta["break_glass_wrong_tenant_token"]=meta["break_glass_token"].replace(tenant,"tenant_00002",1)
tenant_b=meta["tenant_b"]
nonce_b=hashlib.sha256((a.run_id+":valid-tenant-b").encode()).hexdigest()[:32]
payload_b=f"bg1.{tenant_b}.{now+600}.{nonce_b}"
meta["break_glass_tenant_b_token"]=payload_b+"."+sign(payload_b)
path.write_text(json.dumps(meta,indent=2)+"\n",encoding="utf-8")
