# Provider-Neutral Security Contract

**Status:** Foundational architecture contract  
**Scope:** Proxima Engine and every supported database provider  
**Applies to:** PostgreSQL, MySQL, MariaDB, CockroachDB, MongoDB, Redis, Microsoft SQL Server, SQLite, Oracle Database, Amazon DynamoDB, Apache Cassandra, Elasticsearch and OpenSearch.

## 1. Purpose

Proxima defines one tenant-security contract across heterogeneous database systems. No database is the normative reference implementation. Each provider is an implementation of the same platform contract through a provider-native adapter.

The contract standardizes security outcomes and lifecycle semantics. It does not require identical wire protocols, authorization primitives, session controls or physical isolation mechanisms where the underlying databases differ.

## 2. Normative architecture

The runtime is divided into these logical layers:

1. **Identity:** authenticates the calling workload, Engine node and applicable organization.
2. **Tenant authorization:** resolves the authenticated principal to an authorized organization, tenant and target. A caller-supplied tenant identifier is a selector, never proof of authorization.
3. **Policy:** evaluates the versioned tenant-security policy and required provider capabilities.
4. **Provider adapter:** translates the approved operation into provider-native authentication, authorization, resource selection and lifecycle controls.
5. **Session/resource lifecycle:** tracks connections, sessions, credentials, handles or scoped requests according to provider semantics.
6. **Control-plane synchronization:** delivers signed, revisioned desired state and records exact application acknowledgements.
7. **Evidence:** emits attributable, integrity-protected records for decisions, configuration, tests and runtime state.

A provider adapter MUST NOT bypass identity, tenant authorization, policy admission or audit requirements.

## 3. Universal invariants

Every provider implementation MUST enforce these invariants:

- **Organization isolation:** a principal from one organization cannot access another organization's resources.
- **Tenant isolation:** a tenant principal cannot read or mutate another tenant's protected resources.
- **Trusted context:** tenant context is derived from authenticated identity and trusted membership/binding state, not an untrusted request field.
- **Fail-closed admission:** missing, invalid, stale or unverifiable authorization state denies new protected operations.
- **No silent policy weakening:** unsupported requirements are rejected or explicitly represented as unsupported; they are never silently downgraded.
- **Credential separation:** credentials and privileges are scoped to the smallest supported tenant/resource boundary.
- **Revocation:** revoked identities, credentials and bindings cannot authorize new operations after the provider's declared and tested propagation bound.
- **Session/resource handling:** existing sessions, handles, cursors, pooled connections or in-flight operations receive a documented provider-specific revocation treatment.
- **Revision integrity:** policy and desired-state revisions are bound to deployment acknowledgements.
- **Evidence integrity:** security evidence is attributable to a node, provider, version, tenant scope and source revision, and protected against undetected modification.
- **No false acceptance:** skipped, simulated, unavailable or unimplemented checks never count as passing live-provider acceptance.

## 4. Provider adapter contract

Each adapter MUST expose equivalent logical operations, implemented using provider-native mechanisms:

- discover provider and server version;
- report supported and unsupported capabilities;
- validate target and tenant binding;
- establish an authenticated tenant-scoped operation;
- enforce tenant/resource authorization;
- apply and verify policy revisions;
- rotate or replace scoped credentials where supported;
- revoke credentials and bindings;
- terminate, invalidate or constrain existing sessions/resources according to declared semantics;
- reconcile desired state and acknowledge the exact applied revision;
- emit structured health, audit and evidence records.

The API surface may differ internally by protocol. The security result and evidence vocabulary MUST remain consistent.

## 5. Capability model

Capabilities are evaluated per provider, provider version, deployment mode and adapter version. A capability MUST have one of these states:

- **native:** enforced by a provider-native primitive;
- **engine_enforced:** enforced by the Proxima adapter/runtime;
- **combined:** requires both provider and Engine controls;
- **conditional:** available only with explicit configuration, edition, service tier or privilege;
- **unsupported:** unavailable for this profile;
- **unverified:** implementation exists but acceptance evidence is insufficient.

Unsupported and unverified are not passing states for a certification requirement. Capability claims MUST include the applicable provider/version and evidence reference.

## 6. Identity and tenant binding

The authorization decision MUST bind, at minimum:

- authenticated workload or service principal;
- organization identity;
- tenant identity;
- database provider and target;
- permitted operation or privilege scope;
- credential/session/resource identity where applicable;
- policy identifier and revision;
- binding/configuration revision;
- decision timestamp and expiry/freshness information.

Node attestation establishes the identity and integrity posture of an Engine node. It does not, by itself, authorize an application workload or tenant operation. Workload identity and node identity MUST remain distinct authorization inputs.

## 7. Policy lifecycle

Policies are versioned, immutable once published and evaluated against the target provider capability profile before deployment.

A deployable policy requires:

1. schema and semantic validation;
2. provider/version capability validation;
3. rejection of unsupported mandatory controls;
4. signed or authenticated desired-state delivery;
5. provider adapter application;
6. read-back or equivalent verification;
7. acknowledgement of the exact policy and configuration revision;
8. auditable failure and rollback behavior.

A preview or compiled plan is not an applied policy. The system MUST distinguish draft, validated, pending, applied, failed, unsupported and drifted states.

## 8. Revocation and freshness

There is no universal fixed revocation interval implied by this contract. Each provider profile MUST declare and test:

- revocation source and authenticity;
- polling, push or provider-event mechanism;
- maximum authorization-state age for new admission;
- propagation bound and its assumptions;
- treatment of existing sessions and in-flight operations;
- behavior during control-plane or provider outages;
- node acknowledgement semantics;
- recovery and re-admission procedure.

The Engine MUST deny new protected operations when required authorization state is absent, invalid or beyond the profile's permitted freshness bound. Existing-session behavior MUST be described accurately for the provider; a provider that cannot forcibly terminate an external session MUST use and document the strongest enforceable alternative.

## 9. Evidence and acceptance

Every acceptance result MUST identify:

- provider and exact server/service version;
- deployment mode and relevant security configuration;
- Engine and adapter version;
- source commit and build artifact digest;
- test-suite identifier and version;
- test environment identity;
- tenant topology and test scope;
- execution timestamp;
- result: PASS, FAIL, SKIP, NOT_IMPLEMENTED or NOT_APPLICABLE;
- signed evidence or independently verifiable artifact reference.

SKIP, NOT_IMPLEMENTED, NOT_APPLICABLE, mocked services and local emulators MUST NOT be represented as live-provider PASS. Certification policy may permit a documented NOT_APPLICABLE only where the requirement genuinely does not apply and an authorized reviewer accepts the rationale.

## 10. Provider conformance profile

Each provider profile MUST publish a conformance record covering:

| Domain | Required declaration |
|---|---|
| Isolation primitive | Database, schema, keyspace, role, ACL, index, table, file or IAM boundary |
| Authentication | Supported principal and credential mechanisms |
| Authorization | Native and Engine-enforced permission model |
| Tenant context | Trusted context establishment and validation |
| Connection/resource lifecycle | Pooling, sessions, handles and request boundaries |
| Revocation | New-admission and existing-session/resource behavior |
| Policy | Supported controls and rejected controls |
| Workload identity | Supported identity sources and binding semantics |
| Credential rotation | Mechanism, overlap and failure behavior |
| Audit | Events, attribution and integrity |
| Availability | Fail-closed behavior during dependency failure |
| Acceptance | Unit, integration, live-provider and adversarial evidence |

## 11. Compatibility and changes

Changes to this contract require a versioned change record, compatibility analysis, adapter impact assessment, migration guidance and conformance tests. Provider-specific extensions MUST NOT weaken universal invariants.

## 12. Acceptance criterion

A provider is not described as conformant merely because its gateway compiles or its adapter has unit tests. Conformance requires implementation evidence and passing provider/version-specific positive and negative acceptance tests for every mandatory capability claimed by that profile.

The platform is provider-neutral when every supported provider is evaluated against this same contract and the provider-specific differences are explicit, tested and auditable.
