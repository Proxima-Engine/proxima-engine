# Agata Proxima Tenant Isolation Standard (AP-TIS) v1.0 — Draft for public technical review

**Status:** Draft specification; not an independent certification or claim of compliance.

## 1. Scope
This standard defines testable requirements for tenant isolation at a database access boundary. A conforming deployment must identify its database provider, version, enforcement profile, identity source, tenant binding, revocation behavior and evidence provenance. Provider profiles are not interchangeable.

## 2. Normative requirements
- AP-TIS-001: Every request/session must resolve to one authenticated organization and tenant.
- AP-TIS-002: Missing, malformed, expired, revoked or mismatched tenant context MUST fail closed.
- AP-TIS-003: A principal MUST NOT read or mutate another tenant's data.
- AP-TIS-004: Tenant identity MUST be derived from verified server-side identity/membership, never solely from client-controlled input.
- AP-TIS-005: Provider credentials and principals MUST be least-privilege and tenant-scoped where the provider supports it.
- AP-TIS-006: Policy compilation MUST reject unsupported requirements; it MUST NOT silently weaken them.
- AP-TIS-007: Revocation MUST prevent new admission within the declared lease bound. Active-session termination claims MUST be provider-specific and tested.
- AP-TIS-008: Policy and runtime revisions MUST be bound to deployment acknowledgements and evidence.
- AP-TIS-009: Audit and attestation evidence MUST be integrity-protected, timestamped and attributable to a node/key identity.
- AP-TIS-010: Cross-tenant positive and negative tests MUST be repeated for each provider/version profile.
- AP-TIS-011: Skipped or unimplemented tests MUST NOT be represented as passing.
- AP-TIS-012: Evidence exports MUST include source version, provider/version, test command, outcome, digest and limitations.

## 3. Provider profiles
PostgreSQL/CockroachDB: role and row-level policy profile, subject to exact server-version capability checks. MySQL/MariaDB: database/principal/grant boundary; do not claim row-level isolation by default. MongoDB: database/collection roles and actions. Redis: ACL user, key patterns and command allowlist. SQL Server: database/login and optional security predicates. SQLite: private file/process/filesystem boundary; no server-side user model. Oracle: schema owner/grants and optional VPD. DynamoDB: IAM resource scope and LeadingKeys conditions. Cassandra: keyspace/role/permissions. Elasticsearch/OpenSearch: index namespace/security role and optional document-level controls.

## 4. Evidence outcomes
PASS requires a successful executed test with verifiable evidence. FAIL is a demonstrated violation. SKIP means prerequisites were unavailable and is not a pass. NOT_IMPLEMENTED means the control/test does not exist. REVIEW means manual assessment is required.

## 5. Proxima Verified programme
Proxima Verified is a proposed vendor programme, not a regulator, accredited certification body or substitute for SOC 2/ISO certification. Levels: PV-Basic (documented profile and core negative tests), PV-Advanced (full provider-specific adversarial suite, revocation and evidence integrity), PV-Enterprise (multi-environment repeatability, independent review and operational controls). Every certificate must identify product version, provider/version, profile, test suite version, evidence digest, scope, exclusions, issue/expiry dates and reviewer. No level is awarded by a local unit-test pass alone.

## 6. Renewal and withdrawal
Reassessment is required after a material security change, provider major-version change, relevant vulnerability, or certificate expiry. Failed critical isolation tests suspend the affected profile pending remediation and retest.

## 7. Limitations
This draft requires external technical review and legal review before being represented as an industry standard. It does not certify a deployment or assert that Agata Proxima has SOC 2, ISO 27001, GDPR or HIPAA certification/compliance.
