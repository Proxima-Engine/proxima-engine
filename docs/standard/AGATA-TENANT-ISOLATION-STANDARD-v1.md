# Agata Proxima Tenant Isolation Standard (AP-TIS) v1.0

## Purpose and application

The Agata Proxima Tenant Isolation Standard defines the security properties, provider-specific enforcement requirements and evidence criteria used to assess tenant isolation at the application-to-database access boundary.

The standard applies to deployments using Agata Proxima Cloud and the customer-hosted Proxima Engine. It establishes a consistent assessment framework across database providers while preserving each provider's native identity, permission and isolation model.

A conformance assessment is tied to a declared deployment profile. That profile identifies the database provider and exact version, Proxima product and Engine revisions, enforcement mode, identity source, tenant binding, revocation behavior, test-suite version, configuration and evidence provenance. Results apply only to the profile and evidence set evaluated.

The standard uses the normative terms **MUST**, **MUST NOT**, **SHOULD** and **MAY** to express requirements. A MUST or MUST NOT requirement is mandatory for the assessed profile. A SHOULD requirement is expected unless a documented technical reason justifies an alternative.

## 1. Security architecture and trust boundaries

Agata Proxima operates between an application and its existing database service. The database remains the system of record and retains its provider-native authorization semantics.

The architecture separates management authority from runtime enforcement:

- **Agata Proxima Cloud** manages organization and tenant identity, database registrations, provider bindings, policy definitions, Engine enrollment, desired configuration, deployment coordination, revocation intent and assurance records.
- **Proxima Engine** runs in the customer-controlled environment. It validates tenant context, reconciles signed configuration, operates provider gateways and integrations, applies provider-specific authorization controls, manages session lifecycle and produces runtime evidence.
- **The database provider** enforces its native permissions and data-access boundary. Provider capabilities and limitations remain part of the assessed profile.

Cloud configuration is not, by itself, proof of runtime enforcement. The assigned Engine must apply the relevant configuration revision and acknowledge the result. Provider-backed acceptance must then demonstrate the expected positive and negative authorization behavior.

Every admitted request or session MUST resolve to one authenticated principal, one organization, one tenant and one provider binding. Tenant ownership MUST be derived from trusted server-side identity and membership state. A client-supplied tenant identifier MUST NOT be treated as sufficient authorization.

A physical database session MUST remain bound to the tenant and provider authorization context established at admission. A tenant change requires a new session. Missing, malformed, expired, revoked, stale or conflicting authorization state MUST be rejected.

## 2. Normative tenant-isolation requirements

The following requirements define the common security contract for every provider profile.

| Requirement | Control objective |
|---|---|
| **AP-TIS-001 — Authenticated context** | Every admitted request or session MUST resolve to one authenticated organization and one tenant. |
| **AP-TIS-002 — Fail-closed admission** | Missing, malformed, expired, revoked or mismatched tenant context MUST be rejected. |
| **AP-TIS-003 — Tenant separation** | A principal MUST NOT read or modify data assigned to another tenant. |
| **AP-TIS-004 — Trusted tenant resolution** | Tenant ownership MUST be derived from verified server-side identity and membership state, not solely from client-controlled input. |
| **AP-TIS-005 — Least privilege** | Provider credentials and principals MUST be tenant-scoped and least-privileged wherever the provider supports those controls. |
| **AP-TIS-006 — Policy compilation** | Unsupported or untranslatable requirements MUST be rejected. Policy compilation MUST NOT silently weaken a requested boundary. |
| **AP-TIS-007 — Revocation** | Revocation MUST block new admission within the declared authorization lease. Existing-session termination guarantees MUST be specified and tested for each provider. |
| **AP-TIS-008 — Revision integrity** | Policy and runtime revisions MUST be bound to deployment acknowledgements and associated evidence. |
| **AP-TIS-009 — Evidence integrity** | Audit and attestation evidence MUST be integrity-protected, timestamped and attributable to a node or signing-key identity. |
| **AP-TIS-010 — Provider validation** | Positive and negative tenant-isolation tests MUST execute for every provider/version profile represented as verified. |
| **AP-TIS-011 — Result integrity** | Skipped or unimplemented tests MUST NOT be represented as passing. |
| **AP-TIS-012 — Evidence provenance** | Evidence records and exports MUST identify source revision, product and provider versions, test command or test identity, outcome, digest and applicable limitations. |

## 3. Provider-specific enforcement profiles

The common policy model does not make database authorization models interchangeable. Each profile MUST use controls supported by the declared provider and version. A profile MUST identify provider limitations and MUST reject requirements that cannot be enforced by the selected provider configuration.

| Database provider | Enforcement profile | Assessment focus |
|---|---|---|
| **PostgreSQL** | Tenant roles, grants, signed tenant context and supported Row-Level Security policies | Role attributes, grants, policy predicates, FORCE ROW LEVEL SECURITY requirements and the declared token-revocation path. |
| **MySQL** | Tenant-specific upstream accounts, database permissions and grants | Account host rules, authentication, database scope and privilege minimisation. Row-level security MUST NOT be assumed. |
| **MariaDB** | Tenant-specific upstream accounts and MariaDB grants | Exact server-version behavior, account matching, authentication plugin and grant scope. Row-level security MUST NOT be assumed. |
| **CockroachDB** | Native tenant roles, grants and supported row policies | Exact CockroachDB version, supported SQL capabilities, role attributes and policy behavior. |
| **MongoDB** | Database/collection roles and permitted actions | Authentication mechanism, database and collection scope, action permissions and cross-database access. |
| **Redis** | ACL users, key patterns and command allowlists | Key namespace restrictions, permitted commands, authentication and access outside the assigned key pattern. |
| **Microsoft SQL Server** | Database/login assignment, native permissions and optional security predicates | Login mapping, database scope, role membership, predicate behavior and verified transport security. |
| **SQLite** | Private database file with process and filesystem isolation | File ownership, filesystem permissions, process boundary, path handling and access by unrelated processes. SQLite has no server-side user/role model. |
| **Oracle Database** | Dedicated schema owner, least-privilege grants and optional Virtual Private Database policies | Schema ownership, application accounts, grants, VPD predicates and session context. |
| **Amazon DynamoDB** | IAM resource scope and tenant partition-key conditions | Effective IAM principal, resource ARN, LeadingKeys conditions, policy evaluation and relevant account-level controls. |
| **Apache Cassandra** | Keyspace, role and permission boundary | Keyspace scope, role membership, granted permissions and provider-version behavior. |
| **Elasticsearch** | Elasticsearch roles and tenant index namespaces, with optional document-level controls | Index patterns, cluster privileges, document-level security and field-level security where configured. |
| **OpenSearch** | OpenSearch Security roles and tenant index namespaces, with optional document-level controls | Security-plugin role mappings, index permissions, cluster permissions, document-level security and field-level security where configured. |

Elasticsearch and OpenSearch are distinct provider profiles. Evidence for one MUST NOT be reused as evidence for the other unless the assessment explicitly records and justifies the shared test component and independently evaluates the provider-specific controls.

For every profile, the assessment record MUST preserve the exact provider version, Engine revision, configuration revision, capability decisions, test-suite version and exclusions.

## 4. Runtime enforcement, revision control and revocation

### 4.1 Session admission

Before an upstream database session is opened, the Engine validates the tenant context and provider binding required by the selected profile. The session remains associated with that verified context for its lifetime.

A session MUST NOT be reassigned to another tenant. Missing or unverifiable identity, stale configuration, revoked credentials or a provider binding mismatch MUST result in denied admission.

### 4.2 Configuration reconciliation

Cloud publishes desired configuration for an assigned Engine. The Engine validates the signed configuration, assignment identity, provider capability and revision before applying it.

An acknowledgement MUST identify the exact revision and deployment to which it applies. A successful API request, queued deployment or generated policy plan is not an applied-runtime result. Evidence of enforcement requires the Engine's authenticated acknowledgement and provider-specific test results.

### 4.3 Revocation behavior

The assessment MUST describe both new-session admission behavior and existing-session behavior. These are separate properties.

For the Cloud-managed PostgreSQL tenant-token path, the Engine uses a verified signed revocation snapshot. Revoked token fingerprints are denied, matching active sessions can be cancelled through the session registry, and a stale or expired authorization lease blocks new tenant-token sessions.

Provider-native binding revocation follows the provider-specific action and acknowledgement path. Existing-session behavior differs by provider and MUST be evaluated against the declared profile. Examples include gateway session closure, native database session termination, protected SQLite file access and provider-side IAM or role propagation.

The certificate scope MUST state the revocation behavior actually tested. A result for one authentication path MUST NOT be generalized to all credentials or providers.

## 5. Evidence model and result interpretation

An assessment is supported by evidence records that identify the test or control evaluated, provider, test-suite version, source revision, outcome and evidence payload.

Evidence outcomes have the following meanings:

| Outcome | Meaning | Assessment treatment |
|---|---|---|
| **PASS** | The declared test executed successfully and has reproducible evidence. | Eligible to satisfy the corresponding assessment criterion. |
| **FAIL** | The test demonstrated a security violation or an unmet requirement. | Blocks a passing assessment until remediation and successful retesting. |
| **SKIP** | The required service, credentials, permissions or environment were unavailable. | Remains unverified and cannot satisfy a passing criterion. |
| **NOT_IMPLEMENTED** | The declared control or test is not implemented. | Remains unmet and cannot satisfy a passing criterion. |
| **REVIEW** | A manual assessment is required. | Requires a recorded reviewer, rationale and disposition before the criterion can be accepted. |

A PASS result MUST be tied to an executed test. A planned test, test manifest, successful build, unit test or generated report does not establish provider acceptance unless it demonstrates the declared provider behavior.

Evidence provenance SHOULD include:

- Assessment identifier and evidence identifier.
- Organization and provider profile.
- Database provider and exact version.
- Agata Proxima product version and Proxima Engine source revision.
- Test-suite version, test command or test identifier and execution environment.
- Test outcome, execution timestamp and relevant configuration revision.
- Evidence payload digest and evidence-chain digest.
- Known exclusions, limitations and any required manual review.

Evidence payloads SHOULD be retained in a form that permits the assessment decision to be reproduced and independently examined by an authorised reviewer.

## 6. Proxima Verified assessment levels

Proxima Verified is Agata Proxima's provider-scoped database verification programme. Each level defines the depth of evidence required for the provider/version profile being assessed.

| Level | Assessment requirements |
|---|---|
| **PV Basic** | A documented provider profile, verified tenant identity and core negative isolation tests demonstrating that one tenant cannot access another tenant's assigned data. |
| **PV Advanced** | PV Basic requirements plus provider-specific adversarial tests, credential and binding revocation coverage, evidence integrity checks and relevant failure-path validation. |
| **PV Enterprise** | PV Advanced requirements plus repeatability across declared environments, operational control evidence, lifecycle and recovery validation, and documented independent technical review. |

The assessment plan MUST identify the applicable level and map each required criterion to evidence. A higher assessment level includes the requirements of the lower level.

A certificate is awarded for the exact profile and evidence set evaluated. An award for one provider, version, deployment or assessment level does not automatically extend to another.

## 7. Assessment, review and certificate issuance

Certificate issuance is a controlled assessment workflow. Technical evidence establishes whether the declared requirements have been demonstrated; an authorised issuance action records the programme decision and creates the certificate record.

### 7.1 Assessment definition

An organisation owner or administrator creates an assessment by selecting:

- Assessment level: PV Basic, PV Advanced or PV Enterprise.
- AP-TIS standard version.
- Agata Proxima product version.
- Database provider and exact provider version.
- Assessment scope and deployment profile.
- Explicit exclusions.

The assessment is created in draft state and is associated with the organisation that owns the assessment record.

### 7.2 Evidence submission

The assessment owner records evidence against the selected provider. Each evidence entry identifies its evidence kind, provider key, test-suite version, outcome, source revision and structured evidence payload.

The provider key on every evidence entry MUST match the provider selected for the assessment. Evidence is recorded while the assessment remains in draft state.

The Cloud evidence intake calculates a SHA-256 digest for each canonicalised evidence payload. It then calculates a chained digest from the previous assessment digest and the new evidence digest. The resulting assessment evidence digest provides a tamper-evident sequence for the recorded evidence entries.

### 7.3 Technical acceptance gate

The assessment can be submitted for review only when:

1. At least one evidence record exists.
2. An assessment evidence digest has been recorded.
3. Every recorded evidence outcome is PASS.

FAIL, SKIP, NOT_IMPLEMENTED and REVIEW outcomes do not satisfy this gate. The assessment remains in draft until the evidence set meets the gate.

The gate verifies recorded outcomes and evidence presence. It does not independently execute the provider tests or establish that an uploaded test result is truthful. The assessment process therefore depends on evidence provenance, reproducibility and review of the underlying test material.

### 7.4 Review and issuance authority

Submission moves the assessment to the in-review state. Certificate issuance is an authenticated operation restricted to an organisation owner or administrator. The issuance operation rechecks that the assessment is in review, contains evidence and has only PASS outcomes.

The current Cloud issuance handler creates a certificate number, a public verification identifier, an issue timestamp and an expiry timestamp. The default validity period is 365 days; the issuance API accepts a validity period from 30 through 730 days.

The current `assurance.rs` issuance path records the issuing user's display name in the reviewer field and the issuing user's ID as the issuer. The inspected handler does not enforce a distinct reviewer/issuer separation or persist a separate independent review decision. The OpenAPI description advertises an independent review-decision operation and a signed-certificate award; those guarantees must be implemented and verified in the running control plane before they are represented as enforced properties of the issuance workflow.

The current award handler generates the certificate identifier and public ID and associates the certificate with the evidence digest. It does not itself create a detached Ed25519 signature over a certificate payload. Ed25519-signed Engine attestation evidence is a separate evidence mechanism and must not be described as a cryptographic signature on the certificate.

This distinction is material to the approval decision: all-PASS evidence is the automated eligibility gate; the owner/admin issuance action is the current recorded award operation. The evidence gate does not automatically approve or award an assessment.

### 7.5 Certificate record

An issued Proxima Verified record identifies:

- Certificate number and public verification identifier.
- Issuing programme and organisation.
- Assessment level and AP-TIS standard version.
- Agata Proxima product version.
- Database provider and exact provider version.
- Declared scope and exclusions.
- Assessment evidence digest.
- Reviewer/issuer identity as recorded by the issuance workflow.
- Issue date, expiry date and current lifecycle status.

The certificate applies only to the recorded provider/version profile, product version, deployment scope and evidence set.

## 8. Public verification and certificate lifecycle

A public verification record is available at:

`https://agataproxima.com/verify/proxima?id=<public-verification-id>`

The public API is:

`GET /api/v1/public/proxima-verified/{public_id}`

The public response identifies the certificate number, programme, organisation, assessment level, provider and version, product version, standard version, scope, evidence digest, issue date, expiry date and current status.

The public status is derived from the stored lifecycle state and expiry:

- **VALID:** Awarded and within the validity period.
- **SUSPENDED:** Temporarily suspended by an authorised lifecycle action.
- **REVOKED:** Revoked by an authorised lifecycle action.
- **EXPIRED:** The validity period has elapsed.

Lifecycle actions are recorded against the organisation-owned assessment and generate audit events.

| Action | Effect |
|---|---|
| **Renewal** | Creates a new draft assessment linked to the existing certificate. Fresh provider/version evidence, review and issuance are required. |
| **Suspension** | Changes an eligible awarded certificate to suspended and updates its public status. |
| **Reinstatement** | Returns an eligible suspended certificate to awarded status within its validity period. |
| **Revocation** | Changes an eligible awarded or suspended certificate to revoked. Revocation is terminal for that certificate. |
| **Expiry** | Public verification reports expired status after the certificate validity period ends. |

Lifecycle changes require an organisation owner or administrator and a recorded reason. The Cloud control plane records the actor, timestamp, reason and corresponding audit event.

Renewal creates a new assessment and certificate record. The previous certificate remains in the certificate history and retains its own lifecycle record.

## 9. Change control and reassessment

A provider profile MUST be reassessed when a change materially affects the assessed security boundary or the evidence on which the certificate was awarded.

Reassessment is required when any of the following occurs:

- A material change to tenant identity, admission, authorisation or isolation behavior.
- A database provider major-version change or a provider configuration change that affects the assessed controls.
- A material change to the Proxima Engine or Cloud components used by the assessed profile.
- A relevant security vulnerability or newly identified isolation weakness.
- A change to the deployment scope, identity source, revocation behavior or provider enforcement mode.
- Certificate expiry or a renewal request.

A critical isolation failure requires suspension of the affected profile while remediation and retesting are completed. The reassessment record MUST identify the affected certificate, the changed profile, the new source revisions and the new evidence set.

## 10. Assessment record integrity and auditability

Assessment creation, evidence intake, review submission, award and lifecycle changes are organisation-scoped operations. The control plane records audit events for the principal actions and associates evidence records with the assessment that they support.

The evidence digest provides integrity linkage across evidence entries. A public verification identifier provides a stable lookup for the certificate record. These mechanisms serve different purposes:

- The evidence digest identifies the recorded evidence sequence.
- The public verification identifier locates the public certificate record.
- Engine attestation signatures authenticate Engine-generated evidence according to the attestation protocol.
- Certificate issuance records the programme's award, scope and validity period.

The assessment record SHOULD retain enough source material and metadata for an authorised reviewer to reconstruct the basis of the award. Changes to evidence after review submission or award require a new assessment or the applicable lifecycle action; an awarded assessment is treated as an immutable historical record.

## 11. Provider conformance and release evidence

A provider profile may be represented as verified only when the required evidence has been executed for the exact provider version and deployment configuration within its declared scope.

The release and assessment record SHOULD establish:

- Cloud and Engine source revisions and product build versions.
- Successful formatting, compilation and required automated tests.
- Applied database migrations and schema version.
- Provider capabilities and rejected unsupported-policy behavior.
- Provider-backed positive and negative tenant-isolation results.
- Exact Engine configuration revisions and authenticated acknowledgements.
- Workload identity issuer, audience, subject or principal and runtime coverage, where applicable.
- Credential rotation and revocation results for the declared authentication path.
- Reproducible evidence with integrity digests and recorded exclusions.
- Service health, recovery behavior and rollback evidence where required by the selected level.

A successful build or unit-test run is supporting engineering evidence. It does not replace provider-backed acceptance for the database profile being certified.

## 12. Related technical references

- [Universal Tenant Isolation — Engineering and Operations Reference](../UNIVERSAL_TENANT_ISOLATION.md)
- [Tenant-Isolation Security Model](../TENANT_ISOLATION_SECURITY_MODEL.md)
- [Tenant Credential Revocation and Session Enforcement](../TENANT_CREDENTIAL_REVOCATION.md)
- [Tenant Security Acceptance](../TENANT_SECURITY_ACCEPTANCE.md)
- [Provider Verification Commands](../VERIFICATION.md)
- [Database Production Verification](../DATABASE_PRODUCTION_VERIFICATION.md)
- [Audit Evidence and External Exports](../AUDIT_EVIDENCE_AND_EXPORTS.md)
- [Attestation Cryptographic Protocol](../attestation-cryptographic-protocol.md)
