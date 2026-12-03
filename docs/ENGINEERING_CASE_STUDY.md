# Engineering case study: unified multi-database tenant isolation

**Agata Proxima · Proxima Engine · Multi-database security architecture**

Agata Proxima is a database security and tenant-isolation platform designed to protect data across **twelve database systems** through one consistent platform architecture. Proxima Engine runs in the customer's environment, between application services and the databases they already operate. It establishes trusted tenant identity, resolves the correct provider-specific security boundary and constrains database access without replacing the database, moving customer data or requiring applications to abandon their existing drivers and SDKs.

The platform presents one unified operating model to organizations managing different database technologies. Enforcement is not reduced to a generic query filter: each database retains its own authentication, authorization, permissions and operational model. Proxima applies the appropriate controls for each provider while maintaining a consistent tenant identity and policy workflow.

## One platform across twelve database systems

| Database system | Integration path | Tenant-isolation boundary |
|---|---|---|
| PostgreSQL | Wire-protocol gateway | Verified tenant context, dedicated roles, least-privilege grants and row-level policies |
| MySQL | MySQL protocol gateway | Authenticated tenant principal, fixed database mapping and restricted upstream account |
| MariaDB | MySQL-compatible protocol gateway | Tenant identity binding, database assignment and restricted grants |
| CockroachDB | PostgreSQL wire-compatible gateway | Tenant roles, database permissions and row-level policies |
| MongoDB | OP_MSG protocol gateway | Authenticated database principal bound to the tenant's database |
| Redis | RESP2 protocol gateway | Tenant key namespaces, authenticated identities and native ACL permissions |
| Microsoft SQL Server | TDS protocol gateway | Tenant login identity, assigned database and restricted SQL permissions |
| SQLite | Native embedded integration | Separate tenant database files, protected paths and filesystem permissions |
| Oracle Database | Native provisioning integration | Dedicated tenant schema owners and least-privilege grants |
| Amazon DynamoDB | AWS-native IAM integration | Restricted table resources and tenant partition-key conditions |
| Apache Cassandra | Native provisioning integration | Tenant keyspaces, dedicated roles and restricted permissions |
| Elasticsearch and OpenSearch | Provider security API integrations | Tenant index namespaces and provider-native roles and permissions |

These are twelve database systems under one Agata Proxima platform—not twelve unrelated products and not one database's security model copied onto the others. The integration path differs where the underlying technology requires it; the platform's tenant identity, assignment, policy and operational model remains consistent.

## How tenant isolation works across the platform

1. **Trusted identity:** The application backend authenticates the user and establishes organization and tenant membership. A tenant identifier supplied by an untrusted browser or client is never treated as authorization.
2. **Tenant context:** The trusted backend supplies tenant identity through the provider's supported server-side connection, token or credential flow.
3. **Identity validation:** Proxima Engine validates the supplied identity and resolves it to the configured tenant assignment.
4. **Provider-specific enforcement:** The relevant gateway or native adapter applies the correct database boundary: a role, database, schema, key namespace, file, table partition or index scope.
5. **Database-native authorization:** The database or service enforces its own permissions as an independent security layer.
6. **Operational evidence:** Engine reports health, configuration state and available verification results through the configured operational workflow.

The same workflow applies across the supported database catalogue. The enforcement mechanism changes to match the provider; the tenant-isolation objective does not.

## Cloud control plane and customer data plane

Agata Proxima Cloud coordinates organization resources, database targets, tenant assignments, policy configuration and Engine node lifecycle. Proxima Engine runs in the customer's controlled environment and handles the database access path. Database traffic stays between the application, Engine and the customer's existing database service; the Cloud control plane does not sit in the query path.

This separation allows organizations to manage database security centrally while keeping database services, data and runtime enforcement in their own environment.

## Security engineering and failure handling

Tenant isolation must hold across normal requests, invalid identity, configuration errors and attempts to cross tenant boundaries. The platform's provider suites are designed around the same security questions, expressed through each database's native capabilities:

- Can one tenant read, modify, delete or enumerate another tenant's data?
- Can a client switch database, schema, keyspace, namespace, file, table partition or index after authentication?
- Are missing, malformed, expired, revoked or tampered credentials rejected?
- Can prepared statements, transactions, pipelines, bulk operations or alternate protocol paths escape the tenant boundary?
- Do reconnects, pool reuse, timeouts, restarts and concurrent requests preserve tenant identity?
- Can administrative commands, elevated roles or provider-specific APIs bypass the intended restrictions?
- Are denied operations confirmed not to have disclosed or modified another tenant's data?

A secure result requires both denial of unauthorized access and evidence that the denied operation did not expose or mutate another tenant's records. Provider-native configuration is part of the security boundary: unsafe permissions or administrative privileges can undermine isolation even when Engine identity validation is functioning correctly.

## Provider verification and evidence

Agata Proxima uses one verification model across the database catalogue, with a separate real-service acceptance suite for each provider. The model records build, protocol, isolation, operational and release-candidate verification independently. Each result is tied to the exact provider version, Engine revision, configuration and test environment.

The repository currently documents runtime dispatch and provider-specific integration paths for all twelve database systems. It also records where acceptance evidence has additional prerequisites or remains incomplete. Examples include real-server adversarial authentication checks, secured-cluster authorization tests, native lifecycle verification and cloud IAM enforcement. A configured handler, successful build, unit test, mock or local emulator is not equivalent to a complete real-service acceptance run.

The consolidated verification process must report **PASS, FAIL, SKIP or NOT_IMPLEMENTED** separately. Skipped or unimplemented checks are never counted as passes. Cloud assignment activation is not production certification, and a successful run for one provider does not certify another. Production acceptance must be established independently for every provider and supported version using its documented real-service suite.

Use the following engineering records for implementation details and reproducible provider evidence:

- [Multi-database architecture](ARCHITECTURE.md)
- [Provider Runtime Reference](PROVIDER_RUNTIME_REFERENCE.md)
- [Database Production Verification](DATABASE_PRODUCTION_VERIFICATION.md)
- [Tenant Security Acceptance](TENANT_SECURITY_ACCEPTANCE.md)
- [Verification and test guide](VERIFICATION.md)

## What this case study establishes

Agata Proxima provides one multi-database security and tenant-isolation platform across twelve database systems. Proxima Engine connects to the databases organizations already use and applies the appropriate provider-native enforcement boundary through a consistent identity, assignment and operational model.

The platform's architecture is shared; its enforcement and acceptance evidence are provider-specific. This is what allows the system to support different database technologies without pretending that they behave identically, and without making an unverified production claim for any provider.

## Reproduce provider verification

From the Proxima Engine repository root, use the provider verification workflow and the exact provider-specific acceptance instructions documented in [Database Production Verification](DATABASE_PRODUCTION_VERIFICATION.md). Run each provider against its declared database version, real service, credentials, TLS configuration and deployment topology. Review the generated report and artifacts; do not treat SKIP or NOT_IMPLEMENTED as PASS.

---

**Agata Proxima · Proxima Engine**  
[Website](https://agataproxima.com) · [Repository](https://github.com/Proxima-Engine/proxima-engine) · [Demonstration video](https://github.com/user-attachments/assets/bca488eb-829c-4672-bbe9-b25878e5401c)
