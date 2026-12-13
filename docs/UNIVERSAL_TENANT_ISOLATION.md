# Universal Tenant Isolation — Engineering and Operations Reference

**Document class:** Product architecture and implementation reference  
**Applies to:** Agata Proxima Cloud and customer-hosted Proxima Engine  
**Audience:** Platform engineering, database engineering, security architecture, SRE and enterprise deployment teams

## 1. System architecture and authority

Agata Proxima provides a security and tenant-isolation layer between applications and their existing database services. It does not replace the database, relocate customer data into a proprietary store or erase provider-specific authorization semantics.

The system comprises two operational planes:

- **Cloud control plane:** organization-scoped identity, tenant and database bindings, policy definitions, Engine enrollment, desired configuration, deployment orchestration, revocation intent, audit and assurance evidence.
- **Customer-hosted Proxima Engine:** node identity, configuration reconciliation, protocol gateways, native provider integrations, tenant-context validation, provider authorization, session lifecycle and runtime telemetry.

Cloud manages desired state and records acknowledgements. The Engine is the data-plane enforcement authority. A policy preview is not an active policy; a successful deployment request is not proof that the provider has enforced the requested boundary. The exact configuration revision must be applied and acknowledged by the assigned Engine, followed by provider-specific acceptance.

## 2. Tenant authorization contract

Every accepted connection resolves to one authenticated principal, organization, tenant and provider binding. Organization membership and tenant ownership are validated from trusted server-side state. A client-provided tenant identifier is not sufficient authorization.

A physical database session remains bound to the tenant and provider authorization context established at session admission. A tenant switch requires a new session; an existing connection cannot be reassigned to another tenant.

Missing, malformed, expired, revoked, stale or conflicting authorization state is denied. A stale revision cannot overwrite a newer binding or revocation state. Each acknowledgement refers to the exact configuration revision applied by the node.

## 3. Database provider enforcement profiles

A common policy interface does not make provider behavior interchangeable. Each adapter retains the provider's native authorization model and reports the capability and evidence associated with the exact provider version tested.

| Provider | Enforcement profile | Deployment boundary |
|---|---|---|
| PostgreSQL | Tenant roles, grants, signed tenant context and Row-Level Security | Verify role attributes, policy predicates and FORCE RLS requirements. Signed tenant-token revocation is documented for the PostgreSQL protocol path. |
| MySQL | Tenant-specific upstream identities and grants | This profile uses account/database permissions; it does not imply native row-level security. |
| MariaDB | Tenant-specific upstream identities and MariaDB grants | Validate the exact server version and grant scope. |
| CockroachDB | Native tenant roles, grants and supported row policies | Verify the exact CockroachDB version and supported capability set. |
| MongoDB | Database/collection roles and OP_MSG gateway identity mapping | Validate database and action scope; SQL row-policy semantics do not apply. |
| Redis | ACL identities, command allowlists and tenant key patterns | Key-pattern and command restrictions are both part of the tenant boundary. |
| Microsoft SQL Server | TDS gateway, login/database assignment and native permissions | Validate login mapping, database scope and verified TLS. |
| SQLite | Private database file per tenant with process/filesystem isolation | SQLite has no server-side user/role model; filesystem and process controls are required. |
| Oracle Database | Dedicated schema owner and least-privilege grants; optional VPD | Validate schema ownership, grants and any configured VPD policies. |
| Amazon DynamoDB | IAM resource scope and tenant partition-key conditions | Validate the effective IAM principal and LeadingKeys condition; AWS account policy remains an external prerequisite. |
| Apache Cassandra | Keyspace-scoped role and permission boundary | Validate keyspace scope and actual role grants. |
| Elasticsearch / OpenSearch | Tenant index namespaces and native roles; optional document-level controls | Validate index patterns, cluster permissions and document-level controls separately. |

Unsupported requirements must be rejected. A compiler must not silently drop a required control or substitute a weaker provider feature. Every provider plan must preserve the provider version, capability decision, configuration revision and known exclusions.

## 4. Runtime authorization and revocation

### 4.1 Tenant sessions

The Engine validates trusted tenant context and provider binding before opening the upstream session. Session state remains bound to the verified tenant and provider identity. Missing or unverifiable context fails closed.

### 4.2 PostgreSQL token revocation

For enrolled nodes using the Cloud-managed PostgreSQL tenant-token protocol, Engine requires an initial verified signed revocation snapshot before admitting tenant-token sessions. Revoked fingerprints are denied, matching active sessions are cancelled, and a stale or expired authorization lease blocks new sessions.

The documented control values are a 5-second snapshot polling interval, a 20-second authorization lease, a 1-second freshness watchdog cadence and an 8-second snapshot request timeout. These are separate from the 30-second Cloud desired-state binding reconciliation interval. The intervals are scheduling and authorization bounds, not hard real-time guarantees.

The token-snapshot lease applies to the PostgreSQL tenant-token authentication path. It is not a universal native-credential revocation protocol.

### 4.3 Provider-native tenant-binding revocation

Cloud publishes a signed, revisioned desired-state change for the tenant-to-database binding. Each assigned node applies the provider-specific action and acknowledges the exact revision. A disconnected or failing node remains pending and is not recorded as successfully revoked.

Existing-session behavior varies by provider. PostgreSQL token-bound sessions can be cancelled by the Engine registry. Gateway replacement closes sessions passing through the supervised MySQL, MariaDB, MongoDB and Redis gateways. SQL Server and Oracle rely on provider-native session termination permissions. SQLite uses a protected file-access marker and cannot close handles held by unrelated processes. Cassandra does not offer a portable per-role kill operation for every existing connection. DynamoDB and Elasticsearch/OpenSearch enforce native policy/user changes subject to provider propagation and already accepted in-flight work.

See [Tenant Credential Revocation and Session Enforcement](TENANT_CREDENTIAL_REVOCATION.md) for the endpoint contract, provider action table, node acknowledgement and Prometheus metric definitions.

## 5. Workload identity and secret retrieval

Cloud maintains organization- and tenant-bound workload identity registrations. Provider proof and Engine runtime admission are distinct steps. A binding is not an authorization grant until provider verification succeeds and the signed configuration is delivered to the Engine.

The implementation supports:
- Google-issued OIDC identity-token verification and PostgreSQL startup admission for a verified binding.
- Microsoft Entra OIDC identity-token verification and PostgreSQL startup admission for a verified binding.
- AWS IAM principal registration and enrolled-node STS identity attestation.

The OIDC startup-token authorization call is connected to the PostgreSQL protocol session path. Other provider adapters continue to use their provider-native tenant identity and authorization controls; they do not independently revalidate these OIDC tokens at every protocol boundary.

The workload-identity binding accepts a secret-manager backend identifier and resource reference for AWS Secrets Manager, Google Secret Manager, Azure Key Vault or HashiCorp Vault. The Engine validates and persists these fields in its signed registry. This binding path does not invoke provider secret APIs, retrieve values, refresh them or rotate them. A stored reference is a resource descriptor, not a delivered credential.

Provider-specific acceptance using real accounts, IAM policies and secret-manager permissions remains necessary before making a provider deployment claim.

## 6. Developer integrations

The Cloud download kit provides Go, Python, Java, .NET and Rust SDKs and framework integration material for Django, Drizzle, FastAPI, Laravel, NestJS, Prisma, Rails and Spring Boot.

These are server-side Cloud management clients and integration references. They do not replace native database drivers and do not establish tenant authorization by themselves. Applications must resolve tenant ownership from trusted server-side authentication and membership state, keep management credentials outside browser bundles and pass the resulting tenant context through the documented Engine/provider connection.

Pin package versions, validate API compatibility and execute the relevant contract and framework tests before release.

## 7. Security verification and evidence

The Engine contains a bounded provider-aware reference model, runtime unit tests, provider-specific acceptance suites and isolation/chaos test tooling. The reference model explores selected identity, ownership, session and revocation transitions. It does not prove every runtime execution or replace provider-backed acceptance.

Each test result is identified as PASS, FAIL, SKIP, NOT_IMPLEMENTED or REVIEW. PASS requires an executed test with reproducible evidence. SKIP means the required provider service, credentials or permissions were unavailable; it remains unverified. NOT_IMPLEMENTED identifies a missing control or test. REVIEW requires documented manual assessment.

Run the reference model:

```bash
bash scripts/verify-formal-isolation-model.sh
```

Run the provider security verification workflow:

```bash
bash scripts/verify-tenant-security.sh
```

Run focused session-registry tests:

```bash
cargo test -p proxima-engine session_registry::tests
```

Run the PostgreSQL pooling validation:

```bash
bash scripts/test-pgbouncer-pooling.sh
```

The unified workflow records each configured check and generates Markdown and JSON reports. A provider result is valid only for the exact database version, runtime profile and configuration exercised. Record the source commit, Engine version, provider/version, test command, prerequisites, result, evidence digest and exclusions.

## 8. Proxima Verified assessment framework

Proxima Verified is Agata Proxima's provider-scoped technical assessment programme. It defines evidence requirements and assessment levels; it is not a regulator, an accredited certification body or a substitute for SOC 2 or ISO certification.

The assessment levels are:
- **PV Basic:** documented provider profile and core negative isolation tests.
- **PV Advanced:** provider-specific adversarial coverage, revocation tests and evidence integrity.
- **PV Enterprise:** repeatability across environments, operational controls and independent review.

An assessment must identify product version, provider/version, provider profile, test-suite version, source revision, evidence digest, scope, exclusions, reviewer, issue date and expiry date. An assessment record and evidence submission are not themselves an awarded certificate. Award status requires a completed, authorized review and an auditable decision.

Customer assessment records, reviewer decisions and non-public evidence are organization-scoped in Cloud. Public provider requirements and the technical assessment specification are published in this repository.

## 9. Enterprise control evidence

Cloud provides evidence mappings for SOC 2, ISO 27001, GDPR and HIPAA control topics. These mappings help organize technical evidence and identify gaps. They do not establish certification, legal compliance, regulatory approval or completion of an independent audit.

A readiness record must retain its mapping version, control status, evidence references, gaps and update time. An empty or incomplete evidence set remains incomplete. Organization-level policy, people, legal, operational and audit obligations require their own evidence and independent assessment.

## 10. Release and deployment criteria

A release record must establish:
- Cloud and Engine source revisions and build versions;
- successful formatting, compilation and required automated tests;
- unique and correctly ordered database migrations;
- provider capabilities and unsupported-policy handling;
- provider-backed acceptance for every provider profile claimed as verified;
- exact Engine configuration revisions and acknowledgements;
- workload identity issuer, audience, subject/principal and runtime coverage;
- reproducible evidence with integrity digests and documented exclusions;
- rollback target, service health and production smoke verification.

A successful build or unit-test run does not establish live acceptance for every database integration. Do not label a provider profile verified until its required provider tests have executed successfully.

## 11. Related references

- [Tenant-Isolation Security Model](TENANT_ISOLATION_SECURITY_MODEL.md)
- [Tenant Credential Revocation and Session Enforcement](TENANT_CREDENTIAL_REVOCATION.md)
- [Tenant isolation walkthrough](TENANT_ISOLATION.md)
- [Security architecture](SECURITY.md)
- [Provider verification commands](VERIFICATION.md)
- [AP-TIS v1.0 technical specification](standard/AGATA-TENANT-ISOLATION-STANDARD-v1.md)
