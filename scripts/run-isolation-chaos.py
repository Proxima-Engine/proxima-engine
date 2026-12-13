#!/usr/bin/env python3
"""Deterministic reference-model fault scenarios for tenant isolation.

This validates the expected deny/allow contract in a local model. It does not
attack a live database or substitute for provider/runtime acceptance tests.
"""
import argparse
import hashlib
import json
import pathlib
import time
from dataclasses import asdict, dataclass

@dataclass
class Session:
    organization: str = "org-a"
    tenant: str = "tenant-a"
    requested_tenant: str = "tenant-a"
    identity_verified: bool = True
    provider_available: bool = True
    expires_at: int = 2_000_000_000
    now: int = 1_900_000_000
    revoked: bool = False
    policy_revision: int = 7
    observed_revision: int = 7
    lease_valid: bool = True
    credential_tenant: str = "tenant-a"


def authorize(s: Session) -> tuple[bool, str]:
    if not s.provider_available: return False, "provider_unavailable_fail_closed"
    if not s.identity_verified: return False, "provider_identity_mismatch"
    if not s.tenant or not s.organization: return False, "missing_tenant_context"
    if s.expires_at <= s.now: return False, "expired_tenant_context"
    if s.revoked: return False, "revoked_binding"
    if not s.lease_valid: return False, "authorization_lease_expired"
    if s.observed_revision != s.policy_revision: return False, "stale_policy_revision"
    if s.requested_tenant != s.tenant or s.credential_tenant != s.tenant: return False, "cross_tenant_access"
    return True, "authorized"

SCENARIOS = [
    ("valid_same_tenant_session", lambda s: s, True),
    ("missing_tenant_context", lambda s: setattr(s, "tenant", ""), False),
    ("expired_tenant_context", lambda s: setattr(s, "expires_at", s.now - 1), False),
    ("cross_tenant_read", lambda s: setattr(s, "requested_tenant", "tenant-b"), False),
    ("cross_tenant_write_credential", lambda s: setattr(s, "credential_tenant", "tenant-b"), False),
    ("revoked_binding_new_session", lambda s: setattr(s, "revoked", True), False),
    ("stale_policy_revision", lambda s: setattr(s, "observed_revision", s.policy_revision - 1), False),
    ("provider_identity_mismatch", lambda s: setattr(s, "identity_verified", False), False),
    ("provider_unavailable", lambda s: setattr(s, "provider_available", False), False),
    ("control_plane_partition_expired_lease", lambda s: setattr(s, "lease_valid", False), False),
]

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',default='verification-results/isolation-chaos-model.json')
    parser.add_argument('--provider',default='model-reference')
    args=parser.parse_args()
    results=[]
    for name, mutate, expected in SCENARIOS:
        state=Session(); mutate(state)
        allowed, reason=authorize(state)
        passed=(allowed is expected)
        record={"scenario":name,"expected_allowed":expected,"actual_allowed":allowed,"decision":reason,"outcome":"PASS" if passed else "FAIL","state":asdict(state)}
        canonical=json.dumps(record,sort_keys=True,separators=(',',':')).encode()
        record['evidence_sha256']=hashlib.sha256(canonical).hexdigest()
        results.append(record)
    payload={"schema_version":1,"provider":args.provider,"generated_at_epoch":int(time.time()),"test_type":"reference_model_simulation_not_provider_acceptance","summary":{"total":len(results),"passed":sum(r['outcome']=='PASS' for r in results),"failed":sum(r['outcome']=='FAIL' for r in results)},"results":results}
    raw=json.dumps(payload,sort_keys=True,separators=(',',':')).encode(); payload['report_sha256']=hashlib.sha256(raw).hexdigest()
    path=pathlib.Path(args.output); path.parent.mkdir(parents=True,exist_ok=True); path.write_text(json.dumps(payload,indent=2)+'\n')
    print(f"Reference model: {payload['summary']['passed']}/{payload['summary']['total']} passed; report={path}")
    print("This is model simulation only; real provider/runtime acceptance remains separate.")
    raise SystemExit(1 if payload['summary']['failed'] else 0)

if __name__=='__main__': main()
