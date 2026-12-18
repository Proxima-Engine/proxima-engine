# Agata Proxima Tenant Isolation Technical Specification (AP-TIS) v1.0

**Document status:** Technical specification  
**Specification owner:** Agata Proxima  
**Scope:** Tenant isolation at the application-to-database access boundary

## 1. Scope and conformance profile

This specification defines testable requirements for an Agata Proxima deployment that enforces tenant isolation at a database access boundary. A conformance profile identifies the database provider and version, enforcement mode, identity source, tenant binding, revocation behavior, test suite and evidence provenance.

A profile is evaluated against the requirements in this specification and the provider-specific capabilities available in the declared deployment. Provider profiles are not interchangeable.

## 2. Normative requirements

- **AP-TIS-001 — Authenticated context:** Every admitted request or session MUST resolve to one authenticated organization and one tenant.
- **AP-TIS-002 — Fail-closed admission:** Missing, malformed, expired, revoked or mismatched tenant context MUST be rejected.
- **AP-TIS-003 — Tenant separation:** A principal MUST NOT read or modify data assigned to another tenant.
- **AP-TIS-004 — Trusted tenant resolution:** Tenant ownership MUST be derived from verified server-side identity and membership state, not solely from client-controlled input.
- **AP-TIS-005 — Least privilege:** Provider credentials and principals MUST be tenant-scoped and least-privileged where the provider supports those controls.
- **AP-TIS-006 — Policy compilation:** Unsupported or untranslatable requirements MUST be rejected. The compiler MUST NOT silently weaken the policy.
- **AP-TIS-007 — Revocation:** Revocation MUST block new admission within the declared authorization lease. Existing-session termination guarantees MUST be specified and tested per provider.
- **AP-TIS-008 — Revision integrity:** Policy and runtime revisions MUST be bound to deployment acknowledgements and evidence.
- **AP-TIS-009 — Evidence integrity:** Audit and attestation evidence MUST be integrity-protected, timestamped and attributable to a node/key identity.
- **AP-TIS-010 — Provider validation:** Positive and negative tenant-isolation tests MUST be executed for each provider/version profile claimed as verified.
- **AP-TIS-011 — Result integrity:** Tests that were skipped or not implemented MUST NOT be represented as passing.
- **AP-TIS-012 — Evidence provenance:** Evidence exports MUST include source version, provider/version, test command, outcome, digest and limitations.

## 3. Provider enforcement profiles

- **PostgreSQL and CockroachDB:** Tenant roles, grants and supported row-level policies, subject to exact server-version capability checks.
- **MySQL and MariaDB:** Tenant-specific database/principal/grant boundary. Do not claim row-level security by default.
- **MongoDB:** Database/collection roles and permitted actions.
- **Redis:** ACL user, key patterns and command allowlist.
- **Microsoft SQL Server:** Database/login assignment and optional security predicates.
- **SQLite:** Private file, process and filesystem boundary; SQLite has no server-side user/role model.
- **Oracle Database:** Schema owner, least-privilege grants and optional VPD.
- **Amazon DynamoDB:** IAM resource scope and tenant LeadingKeys conditions.
- **Apache Cassandra:** Keyspace, role and permission boundary.
- **Elasticsearch:** Index namespace, Elasticsearch security role and optional document-level controls.
- **OpenSearch:** Index namespace, OpenSearch Security role and optional document-level controls.

## 4. Evidence outcomes

- **PASS:** The declared test executed successfully and has reproducible evidence.
- **FAIL:** The declared test demonstrated a violation or unmet requirement.
- **SKIP:** Required service, credentials or permissions were unavailable. SKIP is unverified and is not a pass.
- **NOT_IMPLEMENTED:** The declared control or test is not implemented.
- **REVIEW:** Manual assessment is required and its reviewer and rationale must be recorded.

## 5. Proxima Verified assessment levels

Proxima Verified is Agata Proxima's provider-scoped database verification and certificate programme.

- **PV Basic:** documented provider profile and core negative isolation tests.
- **PV Advanced:** provider-specific adversarial coverage, revocation tests and evidence integrity.
- **PV Enterprise:** repeatability across environments, operational controls and independent review.

Every certificate identifies the product version, provider/version, profile, test-suite version, evidence digest, scope, exclusions, authorised issuer, issue date and expiry date. The certificate number and public verification record are generated when the assessment is awarded.

## 6. Renewal and withdrawal

Reassessment is required after a material security change, provider major-version change, relevant vulnerability, significant configuration change or expiry. A failed critical isolation requirement suspends the affected provider profile until remediation and retest are complete.

## 7. Certificate scope

Each Proxima Verified certificate applies to the database provider, provider version, product version, deployment scope and evidence set recorded on the certificate. Each additional provider/version profile is evaluated and recorded separately.
