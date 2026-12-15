# Agata Proxima — A–U implementation closeout map

Audit baseline: 15 December 2026. This map is grounded in the current main-branch source, merged pull requests, and the working implementation branches. It distinguishes implemented, partially implemented, and outstanding work. "Implemented" means source is present; it does not automatically mean every provider has passed live acceptance.

## Repository boundaries

- Public Engine source: https://github.com/Proxima-Engine/proxima-engine
- Private Cloud application and Control Plane: https://github.com/Agata-Proxima/Agata-proxima
- Private repository https://github.com/Agata-Proxima/agata-proxima-cloud is a documentation/boundary repository, not the hosted application source.
- Keep the Engine and Cloud as coordinated repositories. Avoid creating a third implementation source.

## A–U scope

| ID | Workstream | Current verified state | Closeout requirement |
|---|---|---|---|
| A | Provider-neutral security contract | Partial. Engine and Cloud contain provider-specific profiles and capability contracts; PostgreSQL has a privileged historic session path. | One normative contract for tenant binding, isolation, identity, revocation, runtime evidence and provider limitations. Provider adapters remain protocol/native specific. |
| B | Universal tenant isolation | Substantial implementation merged. Engine PR #93 and Cloud PR #298 merged; Engine PR #77 and #78 add acceptance tooling/benchmarks. | Prove each provider's actual isolation boundary with independent live acceptance, including negative cross-tenant reads and writes. |
| C | Universal revocation and freshness | Substantial Phase B implementation merged: Engine PR #90; Cloud PR #296. | Audit and prove provider-specific admission, credential invalidation, existing-session behavior, offline node behavior, acknowledgement, retries and recovery. Do not promise one 20-second bound where a provider cannot enforce it. |
| D | Workload identity | Partial. Phase C Engine workload identity was reverted (PR #92); current Google/Entra OIDC token admission is tied to the PostgreSQL startup path. AWS STS node attestation is implemented but is not app-to-tenant authorization. | Extend application workload identity through protocol/native provider adapters where semantics permit; define provider-specific alternatives and explicit unsupported cases. |
| E | Runtime supervisor and multi-provider assignment | Partial. Native PG/Cockroach assignment still uses the Engine listener's single upstream; independent provider gateway/native adapters exist. Kubernetes reconciler and runtime state machinery exist. | Complete mixed-provider node orchestration, lifecycle ownership, child process restart/backoff, desired/applied generation, health, rollback and cleanup without overwriting a stronger existing provider implementation. |
| F | Cloud-to-Engine configuration delivery | Substantial implementation exists (Cloud secure node config delivery PR #241 merged; Engine runtime reconciliation). | Verify end-to-end signed bundle, envelope keying, atomic rollout, node capability mismatch, stale revision rejection, ack persistence and failure recovery for all provider classes. |
| G | Database credential and secret lifecycle | Partial. Cloud database credential encryption exists; Engine decrypts signed configuration envelopes. Secret-manager runtime references are not uniformly resolved for workload identity bindings. | Finish provider-neutral secret reference resolution/rotation/revocation and ensure credentials do not leak to routing manifests, logs, artifacts or API read responses. |
| H | Provider runtime adapters | Substantial source for 12 database families / 13 provider keys. | Verify version compatibility, isolation controls, credential rotation, revocation, health and fail-closed paths for all 13 keys. |
| I | Universal policy schema/compiler | Partial. Cloud compiler produces preview plans and hardcodes deployable=false; Engine universal_policy compiles declarative plans. | Shared versioned schema, stable canonical serialization, provider capability negotiation and signed typed plans. |
| J | Policy deployment and enforcement | Outstanding. No complete Cloud policy rollout → Engine adapter execution → verified acknowledgement loop is present. | Implement immutable policy revisions, target selection, capability checks, signed deployment envelopes, adapter execution, DB state verification, ack, rollback and audit history. |
| K | Policy failure safety | Partial. The compilers reject weakened tenant-boundary settings and document provider limitations. | Runtime fail-closed behavior on unsupported capability, version drift, bad signatures, stale policy, partial rollout and rollback failure; tests per adapter. |
| L | Proxima Verified evidence authenticity | Partial. Evidence is currently owner/admin submitted JSON with SHA-256 digest chaining, which does not prove execution origin. | Accept evidence from signed Engine/CI artifacts; verify signer, repository, exact commit, provider/version, test suite, run provenance and artifact digest. |
| M | Proxima Verified review and separation of duties | Incomplete. Existing award workflow is performed by owner/admin and records the award actor as reviewer. | Independent reviewer role, submitter/reviewer/issuer separation, approval records, reviewer conflict checks and immutable decision history. |
| N | Certificate signing and public verification | Incomplete. Public certificates expose SHA-256 evidence digest; no signed certificate payload/public-key verification lifecycle is present in current assurance module. | Canonical signed certificate, issuer key IDs, rotation/revocation, published JWKS/public keys, offline verification and signature status. |
| O | Certificate lifecycle and scope | Partial. Assessment and award/expiry exist; lifecycle transitions and universal provider matrix need complete verification. | Suspend, revoke, renew, reassess, supersede, expiry processing, status history, and explicit provider-matrix coverage per PV tier. |
| P | Native Terraform provider | Outstanding. Current Terraform directory is a readiness module, not a complete native typed CRUD provider. | Typed resources/data sources for project/environment/tenant/target/binding/node/policy/deployment as supported; CRUD/import/refresh/delete semantics; acceptance tests; docs and CI. |
| Q | SDKs and developer experience | Substantial SDK/CLI and starter-kit work already present. | Contract-test every supported SDK against OpenAPI and real API fixtures; consistent lifecycle methods, typed models, retries and error contracts. |
| R | Production CI and release operations | Partial. Workflows exist, but Cloud Rust CI still has a dependency-resolution step marked continue-on-error; existing failures and release gates require reconciliation. | Remove masked failures, lock dependencies deterministically, run format/check/test/clippy, migration/API/frontend/SDK/installer/container checks and block release on failure. |
| S | Provider acceptance evidence | Tooling exists: Engine PR #77 acceptance runner, #78 13-key live workload harness, provider scripts/CI. | Real disposable acceptance for each of 13 provider keys, publish machine-verifiable results and signed evidence; separate local/provider-live requirements. |
| T | Scale, resilience and operations | Capacity work merged (Engine #76, Cloud #270/#271). 50k tenants and 50k concurrency not demonstrated as a measured result in the current evidence. | Repeatable load/soak/failover tests at target scale, resource budgets, latency/error SLOs, recovery, backup/restore and DR evidence. |
| U | Documentation, product and repository consistency | Extensive provider-neutral docs and website work merged; open docs and old conflicting statements remain. | Re-audit all public/private docs, SQL Server TDS consistency, revocation semantics, supported provider matrix, Cloud source-of-truth boundary and certificate claims. |

## Existing work that must be preserved

### Engine merged work identified in GitHub
- PR #93: universal tenant isolation programme A–H.
- PR #90: Phase B revocation across all database providers.
- PR #88: workload identity verification primitives (later Phase C runtime work was reverted by PR #92; do not assume end-to-end app identity is active).
- PR #86: Cloud-signed tenant token revocation enforcement in Engine sessions.
- PR #78: equal live workload benchmarks for all 13 provider keys.
- PR #77: tenant security acceptance runner.
- PR #76: Engine capacity and multi-node operations.
- PR #60: universal multi-database Engine release.
- PR #57: Cloud-to-Engine runtime coordinator foundation.
- PRs #67–#69: provider runtime lifecycle / customer enrollment documentation.
  
### Cloud merged work identified in GitHub
- PR #298: universal tenant isolation programme A–H.
- PR #296: Phase B Cloud revocation.
- PR #291: Entra workload identity registration foundation.
- PR #288: formal tenant-isolation state model and verification.
- PR #282: Ed25519 attestation v2.
- PR #270/#271: uncapped tenant/Engine capacity model and pricing.
- PR #241: authenticated database configuration delivery to Engine nodes.
- PR #237: secure multi-database target registration.
- PR #245: Cloud catalogue expansion to twelve database systems.
- PR #262: provider runtime health state.
  
The commit history and PR titles above show that substantial capabilities are already merged. Re-implementing them as parallel replacements is explicitly out of scope.

## Current implementation branches and review links

- Engine implementation PR #97: https://github.com/Proxima-Engine/proxima-engine/pull/97
- Cloud implementation PR #306: https://github.com/Agata-Proxima/Agata-proxima/pull/306

These PRs are incomplete, draft implementation increments—not A–U completion. They must be extended and verified before merge. The current Engine branch adds the guarded PostgreSQL integration harness and additional acceptance wiring. The Cloud branch adds safe database-target disable semantics and limited CI/test adjustments. A speculative Terraform provider scaffold was removed rather than retained because it had not been validated against the actual API contract.

## Integration test correction

The earlier PostgreSQL integration test created the roles `proxima_tenant_tenant_a` and `proxima_tenant_tenant_b`, but connected through the proxy using shared user `proxima`. The tenant connections must use the matching tenant principal names. A separate, explicitly disposable admin URL is required to create fixtures. The integration runner must never target an ordinary development or production database.

## Acceptance gates before calling A–U complete

1. Rust workspace format/check/test/clippy pass for Engine and Cloud.
2. All migrations apply from a clean disposable database and upgrade from the supported prior schema.
3. Frontend production build, SDK contract suites, Terraform tests/build, installer and container checks pass.
4. CI runs all supported provider acceptance scripts; live cloud/provider credentials are supplied through protected secrets or an explicitly triggered isolated acceptance job.
5. Each provider has a recorded PASS/FAIL/SKIP with evidence provenance. A script existing is not a provider PASS.
6. Mixed-provider node assignment and policy rollout/ack/rollback are tested end-to-end.
7. Revocation guarantees are described per provider and proven by tests; no false universal 20-second claim.
8. Proxima Verified requires signed run evidence, independent review and signed certificate verification before issuing enterprise-assurance claims.
9. Scale tests record measured 50,000-tenant / 50,000-concurrency results on a declared host and topology; no hypothetical result is presented as measured.
10. CI release gates do not mask failures with continue-on-error.
11. Public docs and product claims match the actual merged runtime, tests and limitations.

## Status rule

A–U is complete only when every workstream has implementation, tests, documented limitations, successful required CI, and relevant live acceptance evidence. Source presence, compilation alone, a passing unit test, or a drafted PR is not sufficient.
