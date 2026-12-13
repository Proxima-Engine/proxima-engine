# Universal Tenant Isolation — Engineering and Operations Reference

**Document status:** Implementation reference for the Proxima Engine repository.  
**Specification status:** AP-TIS v1.0 is a draft for public technical review.  
**Scope:** Engine runtime, Cloud coordination boundary, provider-specific enforcement, verification evidence, developer integrations and Proxima Verified assessment workflow.

## 1. System boundary and authority

Agata Proxima is a security and tenant-isolation layer between an application and its existing database services. It does not replace the database, migrate customer data into a proprietary store, or make all database engines share one authorization model.

The system has two operational planes:

- **Cloud control plane:** organization-scoped desired state, tenant/database bindings, provider metadata, workload identity registration, deployment orchestration, revocation intent, audit and evidence intake.
- **Customer-hosted Proxima Engine:** node identity, runtime reconciliation, protocol gateways, native provider integrations, tenant-context validation, provider-specific policy execution, session lifecycle and runtime telemetry.

Cloud owns the control-plane record of desired state. The Engine is the data-plane enforcement authority. A Cloud policy preview is not an applied policy. A deployment is not effective until the Engine has acknowledged the exact revision and the corresponding provider acceptance checks have passed.

The Cloud and Engine repositories are independently versioned. Cloud embeds an Engine workspace; the public Engine repository is the customer-facing data plane. Changes to shared behavior must be validated in both workspaces.

## 2. Security invariants

The common tenant-boundary contract is:

1. Every accepted request resolves to one authenticated organization and one tenant.
2. Tenant ownership and organization membership are derived from trusted server-side identity and binding state, not solely from client-controlled tenant identifiers.
3. Missing, malformed, expired, revoked, stale or mismatched identity fails closed.
4. A physical database session remains bound to the tenant and upstream authorization context under which it was created.
5. A tenant switch cannot reuse a physical session authenticated for another tenant.
6. A revocation revision cannot be superseded by an older acknowledgement.
7. Unsupported policy requirements are rejected; compilation must not silently weaken a requirement.
8. Provider-specific guarantees are documented against the provider and server version actually tested.
9. Evidence records retain source revision, provider/version, suite version, explicit outcome and digest.
10. SKIP and NOT_IMPLEMENTED are not PASS and cannot satisfy a critical release gate.

The bounded executable reference model is in `crates/proxima-engine/tests/formal_isolation_model.rs`. Run it with:

```bash
bash scripts/verify-formal-isolation-model.sh
```

The model explores identity, organization membership, tenant ownership, provider binding, session binding, tenant switching, expiry, clearing, monotonic revisions, revocation and revision-bound acknowledgements. It is a bounded reference model, not a proof of every runtime execution, database implementation or distributed failure mode. Provider acceptance tests remain necessary.

## 3. Provider enforcement profiles

A universal API does not imply universal database semantics. The Engine must preserve the native authorization boundary of each provider.

| Provider | Enforcement profile | Important boundary |
|---|---|---|
| PostgreSQL | Tenant roles, grants, RLS and signed tenant context | Verify role attributes, RLS policy and FORCE RLS requirements; session revocation behavior is profile-specific. |
| MySQL | Tenant-bound upstream identities and grants | Do not describe the profile as native row-level security. |
| MariaDB | Tenant-bound identities and MariaDB grants | Validate exact server/version behavior and grant scope. |
| CockroachDB | PostgreSQL-compatible roles, grants and supported RLS behavior | Check exact CockroachDB version/capability support. |
| MongoDB | Database/collection roles and OP_MSG gateway identity mapping | Validate database and action scope; do not assume SQL semantics. |
| Redis | ACL identities, command allowlists and tenant key patterns | Key-pattern configuration and command restrictions are part of the security boundary. |
| Microsoft SQL Server | TDS gateway, login/database assignment and native permissions | Validate login mapping, database scope and TLS configuration. |
| SQLite | Private database file per tenant with process/filesystem isolation | SQLite has no server-side user/role model; filesystem and process boundaries are mandatory. |
| Oracle Database | Dedicated schema owner and least-privilege grants; optional VPD | Validate schema ownership, grants and optional policy configuration. |
| Amazon DynamoDB | IAM resource scope and tenant partition-key conditions | Validate the effective IAM policy and caller identity; credentials and AWS account policy remain external prerequisites. |
| Apache Cassandra | Keyspace/role/permission boundary | Validate keyspace scope and the actual role grants. |
| Elasticsearch / OpenSearch | Tenant index namespaces and native roles; optional document-level controls | Validate index patterns, cluster permissions and document-level controls separately. |

A provider profile must identify the database version, Engine version, enforcement mode, identity source, tenant binding, tested operations, revocation semantics and exclusions. The provider guides in `docs/` are the operational source of truth for setup and acceptance commands.

## 4. A–H implementation map

### A. Formal security verification

The Engine includes a bounded tenant-isolation model and regression tests for identity transitions, tenant switching, stale sessions and revisioned revocation. The model complements runtime tests; it does not replace provider-backed acceptance or constitute a formal proof of the production binary.

### B. Zero-trust sessions and revocation

The session registry tracks active tenant sessions and applies signed revocation snapshots for the documented Cloud-managed token protocol. For the PostgreSQL token path, initial verified state is required before admission; revoked token fingerprints are denied; matching active sessions are cancelled; lease expiry blocks admission and cancels registered sessions; stale snapshots cannot reopen an expired lease.

Native credentials and sessions on other database families have provider-specific semantics. Do not generalize PostgreSQL token-revocation behavior to every provider. The current workload-identity documentation also identifies which OIDC validation is active in the PostgreSQL protocol path and which provider paths are not covered.

### C. Workload identity

The integration surface includes AWS IAM, Google Cloud and Microsoft Entra identity registration and Engine-side identity components. Identity must be bound to the exact organization, tenant, issuer, audience, subject and provider-specific principal. Registration must remain disabled until the Cloud has verified the principal and binding.

**Current scope limitation:** the Engine workload-identity guide states that Google Cloud and Entra OIDC token validation is integrated into the PostgreSQL protocol path. AWS uses a signed STS GetCallerIdentity attestation from the Engine node. Equivalent OIDC validation is not implied for the other eleven provider runtimes. Secret-manager references are not yet resolved by the Engine. See [Workload identity](WORKLOAD_IDENTITY.md) and [Workload identity runtime notes](identity/workload-identity-integrations.md).

### D. Developer ecosystem

The coordinated Cloud download kit contains Go, Python, Java, .NET and Rust client SDKs, plus framework integration guides/examples for Django, Drizzle, FastAPI, Laravel, NestJS, Prisma, Rails and Spring Boot.

SDKs are management/control-plane clients; they do not replace the application's native database driver. Tenant identity must still be resolved from trusted server-side authentication and passed through the configured Engine/provider integration. Use the SDK contract tests and framework examples as integration references, and compile/run the relevant package against the deployed API version before adopting it in production.

### E. Universal policy compiler

The shared policy representation is a control contract, not a promise that every provider supports every control. Compilation must return an explicit provider-specific plan, capability result and validation outcome. Unsupported or untranslatable requirements must fail closed; they must not be silently dropped or approximated with weaker controls.

A preview is diagnostic only. It does not apply a policy. A policy becomes operational only after the Engine validates and acknowledges the exact revision and provider acceptance has been completed. Preserve provider-specific capability and limitation metadata in evidence.

### F. Isolation testing and threat detection

The Engine contains isolation assurance scoring, threat-detection primitives, formal-model tests and reproducible chaos/verification scripts. A critical FAIL, SKIP, NOT_IMPLEMENTED result, or missing/invalid evidence digest blocks release scoring. The score is a test-evidence summary, not a probability of security or a certification.

Run the model and the unified provider acceptance workflow:

```bash
bash scripts/verify-formal-isolation-model.sh
bash scripts/verify-tenant-security.sh
```

The unified runner records provider prerequisites and outcomes. A provider skipped because credentials, services or permissions are unavailable remains unverified. Run each provider's dedicated integration suite against a disposable service before making a provider-specific production claim.

### G. AP-TIS and Proxima Verified

The public [Agata Proxima Tenant Isolation Standard](standard/AGATA-TENANT-ISOLATION-STANDARD-v1.md) defines normative tenant-boundary requirements, provider profiles, evidence outcomes and reassessment conditions. It is a draft specification for technical and legal review, not an accredited industry standard.

Proxima Verified is a proposed vendor assessment programme with PV-Basic, PV-Advanced and PV-Enterprise scopes. An assessment record begins as DRAFT. Evidence must identify the source commit, provider/version, suite version, outcome, payload digest and scope. Independent review is required before an assessment can be awarded. A local unit-test pass does not issue a certificate.

Certificate/evidence records belong to the organization-scoped Cloud assurance workflow. Public technical requirements and the standard live in this open-source Engine repository; private organization assessment records, reviewer actions and customer evidence remain in Cloud. A certificate must identify the product version, provider/version, profile, test-suite version, evidence digest, scope, exclusions, reviewer, issue date and expiry date. Material security or provider changes require reassessment.

### H. Enterprise assurance mappings

The Cloud assurance workflow maps technical evidence to SOC 2, ISO 27001, GDPR and HIPAA control topics. These mappings are evidence crosswalks and readiness aids. They do not establish certification, legal compliance, regulatory approval or independent audit completion.

An assessment must retain mapped control status, evidence references, gaps, mapping version and timestamp. Empty or incomplete evidence must remain visible as incomplete. External audit and legal applicability decisions remain with the organization and its qualified assessors.

## 5. Evidence and certification lifecycle

The intended evidence lifecycle is:

1. Identify the exact source revision, Engine version, provider and provider version.
2. Run the formal model and the relevant provider-specific tests.
3. Record each result as PASS, FAIL, SKIP, NOT_IMPLEMENTED or REVIEW.
4. Attach reproducible evidence and a SHA-256 digest; preserve provenance and limitations.
5. Create or update an organization-scoped assessment in Cloud.
6. Review scope, exclusions, provider coverage, critical failures and unresolved gaps.
7. An authorized independent reviewer records the decision. Only a reviewed assessment with required evidence, reviewer, issue time and expiry may be awarded.
8. Publish only the certificate metadata and evidence summary approved for public disclosure; keep customer-specific evidence private.

The database migration `0064_universal_isolation_assurance.sql` creates the policy-preview, Proxima Verified assessment/evidence and compliance-readiness records. It stores assessment metadata and evidence; it does not itself certify a customer or award a level.

## 6. SDK and framework integration contract

- Authenticate the application user through the application's trusted identity provider.
- Resolve organization membership and tenant ownership on the server.
- Never trust a tenant ID supplied only by a browser or untrusted request body.
- Bind the tenant to the provider-specific Engine connection or signed context.
- Keep management API credentials and provider credentials out of browser bundles.
- Use least-privilege roles, workload identity or scoped credentials where supported.
- Treat SDK API errors, missing tenant context and unsupported policy capabilities as hard failures.
- Pin SDK versions and validate API compatibility during release.

SDK source and framework examples are under the Cloud repository's `download-kit/sdks/` directory. The Engine remains responsible for data-plane enforcement; SDK presence alone does not prove an application integration is secure.

## 7. Operational validation

Run the local workspace checks:

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace --lib --bins
```

These commands validate formatting, compilation and library/binary unit tests. They do not execute every ignored integration test or connect to all twelve live database providers.

Run provider-backed acceptance separately, using disposable instances and the documented provider scripts. Capture:

- source commit and Engine build/version;
- database product and exact server version;
- provider profile and enforcement configuration;
- test command, prerequisites and environment class;
- PASS/FAIL/SKIP/NOT_IMPLEMENTED/REVIEW outcome;
- evidence file reference and SHA-256 digest;
- known exclusions, failures and manual-review requirements.

Do not use simulated concurrency or bounded formal-model output as a substitute for real provider throughput or isolation measurements. Label simulated, unit, integration and production observations separately.

## 8. Release and deployment gates

A release candidate is eligible for deployment only when:

- both Cloud and Engine workspaces compile and pass their required tests;
- migration ordering and rollback behavior are reviewed;
- no tracked environment template or secret is removed or committed;
- provider-specific capability and unsupported-policy behavior is verified;
- critical formal/adversarial tests pass with valid evidence;
- SKIP and NOT_IMPLEMENTED outcomes are disclosed and do not satisfy critical gates;
- Cloud desired-state revisions are acknowledged by the target Engine;
- workload-identity scope and provider coverage are stated precisely;
- the production deployment has a known rollback target and successful health/smoke checks.

Live database acceptance is a separate gate from Rust unit tests. A green unit-test suite does not establish that all provider runtimes, identity integrations or certification workflows are production-ready.

## 9. Related references

- [Tenant-isolation security model](TENANT_ISOLATION_SECURITY_MODEL.md)
- [Formal verification guide](VERIFICATION.md)
- [Workload identity](WORKLOAD_IDENTITY.md)
- [AP-TIS v1.0 draft](standard/AGATA-TENANT-ISOLATION-STANDARD-v1.md)
- [Documentation index](README.md)
- [Cloud SDK and CLI downloads](https://agataproxima.com/developers/downloads)
- [Agata Proxima platform](https://agataproxima.com)
