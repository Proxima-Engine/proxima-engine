# Agata Proxima Tenant Isolation Technical Specification (AP-TIS) v1.0

**Document type:** Technical specification  
**Owner:** Agata Proxima  
**Applies to:** Application-to-database tenant identity, authorization and runtime enforcement

## 1. Purpose

AP-TIS defines the tenant-isolation requirements implemented by Agata Proxima Cloud and Proxima Engine. It gives engineering teams one provider-aware model for tenant identity, database authorization, policy deployment, credential revocation and evidence.

A conformance profile records the database provider and version, runtime model, identity source, tenant boundary, revocation behavior, test suite and evidence set.

## 2. System model

```mermaid
flowchart LR
  User[Authenticated application user] --> App[Application backend]
  App --> Engine[Proxima Engine]
  Cloud[Agata Proxima Cloud] -->|Signed identity, policy and target state| Engine
  Engine --> Auth[Provider tenant identity]
  Auth --> DB[(Database provider)]
  Engine --> Evidence[Signed runtime evidence]
```

Cloud manages organization resources, target assignments, tenant bindings and signed desired state. Engine applies the assigned provider profile and enforces the tenant boundary beside the customer's database.

## 3. Normative requirements

| ID | Requirement |
|---|---|
| AP-TIS-001 | Every admitted request or session resolves to one authenticated organization and one tenant. |
| AP-TIS-002 | Missing, malformed, expired, revoked or mismatched tenant context is rejected. |
| AP-TIS-003 | A tenant principal can access data assigned to that tenant only. |
| AP-TIS-004 | Tenant ownership is derived from verified server-side identity and membership state. |
| AP-TIS-005 | Provider credentials and principals use tenant-scoped least-privilege permissions. |
| AP-TIS-006 | Policy compilation validates provider capability and preserves the requested enforcement strength. |
| AP-TIS-007 | Revocation blocks new admission within the declared authorization lease; existing-session behavior is specified per provider. |
| AP-TIS-008 | Policy and runtime revisions are bound to authenticated deployment acknowledgements. |
| AP-TIS-009 | Audit and attestation evidence is integrity-protected, timestamped and attributable to a node/key identity. |
| AP-TIS-010 | Each provider/version conformance profile executes positive and negative tenant-isolation tests. |
| AP-TIS-011 | Evidence records distinguish PASS, FAIL, SKIP, NOT_IMPLEMENTED and REVIEW outcomes. |
| AP-TIS-012 | Evidence records include source revision, provider/version, test command, outcome and digest. |

## 4. Thirteen provider profiles

| Provider | Tenant boundary | Primary enforcement |
|---|---|---|
| PostgreSQL | Tenant role and row-level security | Role grants, signed tenant context and RLS |
| MySQL | Tenant database and account | MySQL gateway and database grants |
| MariaDB | Tenant database and account | MySQL-compatible gateway and MariaDB grants |
| CockroachDB | Tenant role and row policies | PostgreSQL-wire runtime and native authorization |
| MongoDB | Tenant database and collection | OP_MSG gateway and SCRAM authorization |
| Redis | Tenant key namespace | RESP2 gateway and ACL command policy |
| Microsoft SQL Server | Tenant login and database | TDS gateway and SQL Server permissions |
| SQLite | Private database file | Tenant-bound adapter and filesystem controls |
| Oracle Database | Tenant schema and application account | Schema ownership and least-privilege grants |
| Amazon DynamoDB | Tenant partition and IAM role | STS role and `dynamodb:LeadingKeys` |
| Apache Cassandra | Tenant keyspace and role | CQL executor and native permissions |
| Elasticsearch | Tenant index namespace | Elasticsearch roles and index permissions |
| OpenSearch | Tenant index namespace | OpenSearch Security roles and index permissions |

## 5. Evidence outcomes

| Outcome | Meaning |
|---|---|
| PASS | The declared test ran successfully and has reproducible evidence. |
| FAIL | The test identified a security or functional failure. |
| SKIP | The required service, credential or permission was unavailable. |
| NOT_IMPLEMENTED | The declared control or test has no implementation in the assessed revision. |
| REVIEW | An authorised reviewer must record a decision and rationale. |

## 6. Proxima Verified

Proxima Verified assesses the Engine and provider profile against AP-TIS requirements.

| Level | Assessment coverage |
|---|---|
| PV Basic | Core tenant identity, authorization and cross-tenant isolation tests |
| PV Advanced | Provider-specific adversarial tests, credential revocation and evidence integrity |
| PV Enterprise | Repeatability across environments, operational controls and independent review |

Each awarded certificate records product version, provider/version, conformance profile, test-suite version, evidence digest, scope, issuer, issue date, expiry date and public verification identifier.

## 7. Renewal and profile updates

Create a new assessment when a certificate approaches expiry or when a material change affects the assessed provider profile, Engine release, tenant boundary or security controls. The new assessment links to its predecessor and records fresh evidence.

A critical isolation finding places the affected profile into remediation and retest. The certificate lifecycle records issuance, renewal, suspension, reinstatement, expiry and revocation.

## 8. Related implementation references

- [Universal tenant isolation](../UNIVERSAL_TENANT_ISOLATION.md)
- [Tenant isolation security model](../TENANT_ISOLATION_SECURITY_MODEL.md)
- [Tenant credential revocation](../TENANT_CREDENTIAL_REVOCATION.md)
- [Custom operation enforcement](../policies/CUSTOM-OPERATION-ENFORCEMENT.md)
- [Signed policy deployment](../policies/SIGNED-POLICY-DEPLOYMENT.md)
- [Provider verification](../DATABASE_PRODUCTION_VERIFICATION.md)
