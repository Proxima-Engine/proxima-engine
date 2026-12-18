# Proxima Engine documentation

This documentation is the technical reference for installing, integrating, securing, verifying and operating the customer-deployed Engine. Select the provider and deployment model that match the environment. Provider-specific behavior is documented explicitly; shared security contracts are described independently of any one database.

## Install and run

- [Repository README](../README.md) — source checkout, prerequisites, configuration, build and first run.
- [Local development](LOCAL_DEVELOPMENT.md) — toolchain, repository workflow and local test setup.
- [Customer deployment](DEPLOYMENT.md) — containers, network boundaries, TLS and persistent data.
- [Node enrollment](NODE_ENROLLMENT.md) — node identity, bootstrap credentials and secure enrollment.
- [Configuration reference](CONFIGURATION.md) — environment variables, files, permissions and validation.
- [Operations runbook](OPERATIONS.md) — health, logs, metrics, recovery and maintenance.
- [Engine CLI](CLI.md) — node bootstrap, inspection and diagnostics.

## Database integrations

The catalogue contains thirteen provider keys. Elasticsearch and OpenSearch are listed separately because they have distinct provider identities, security APIs and acceptance suites.

| Provider | Runtime model | Integration guide | Quickstart |
|---|---|---|---|
| PostgreSQL | PostgreSQL wire protocol, tenant roles and row-level security | [PostgreSQL](POSTGRESQL.md) | [Quickstart](QUICKSTART.md) |
| MySQL | MySQL protocol gateway and tenant identities | [MySQL](MYSQL.md) | [Quickstart](QUICKSTART-MYSQL.md) |
| MariaDB | MySQL-compatible gateway and MariaDB tenant controls | [MariaDB](MARIADB.md) | [Quickstart](QUICKSTART-MARIADB.md) |
| CockroachDB | PostgreSQL wire compatibility and native tenant roles/policies | [CockroachDB](COCKROACHDB_COMPATIBILITY.md) | [Quickstart](QUICKSTART-COCKROACHDB.md) |
| MongoDB | OP_MSG gateway, SCRAM-SHA-256 and database-per-tenant binding | [MongoDB](MONGODB_TENANT_ISOLATION.md) | [Quickstart](QUICKSTART-MONGODB.md) |
| Redis | RESP2 TLS gateway, command restrictions and tenant key namespaces | [Redis](REDIS_TENANT_GATEWAY.md) | [Quickstart](QUICKSTART-REDIS.md) |
| Microsoft SQL Server | TDS gateway and native database-per-tenant profile | [SQL Server](SQLSERVER_NATIVE_TENANCY.md) | [Quickstart](QUICKSTART-SQLSERVER.md) |
| SQLite | Embedded runtime and private database file per tenant | [SQLite](SQLITE_TENANCY.md) | [Quickstart](QUICKSTART-SQLITE.md) |
| Oracle Database | Dedicated schema owner and least-privilege application grants | [Oracle](ORACLE_TENANCY.md) | [Quickstart](QUICKSTART-ORACLE.md) |
| Amazon DynamoDB | AWS-native IAM policy and tenant partition-key conditions | [DynamoDB](DYNAMODB_TENANCY.md) | [Quickstart](QUICKSTART-DYNAMODB.md) |
| Apache Cassandra | Keyspace-per-tenant roles and restricted permissions | [Cassandra](CASSANDRA_TENANCY.md) | [Quickstart](QUICKSTART-CASSANDRA.md) |
| Elasticsearch | Native roles and tenant index namespaces | [Elasticsearch](ELASTICSEARCH_TENANCY.md) | [Quickstart](QUICKSTART-ELASTICSEARCH.md) |
| OpenSearch | OpenSearch Security roles and tenant index namespaces | [OpenSearch](OPENSEARCH_TENANCY.md) | [Quickstart](QUICKSTART-OPENSEARCH.md) |

Each guide identifies its actual enforcement mechanism. A protocol gateway, native database authorization profile, embedded adapter and cloud IAM policy are different integration models and must not be represented as interchangeable.

## Architecture and security

- [Universal tenant isolation reference](UNIVERSAL_TENANT_ISOLATION.md) — authority boundaries, identity, provider profiles, runtime enforcement and verification.
- [Tenant-isolation security model](TENANT_ISOLATION_SECURITY_MODEL.md) — principal binding, tenant ownership and physical-session invariants.
- [Tenant isolation walkthrough](TENANT_ISOLATION.md) — executable provider-specific examples.
- [Custom operation enforcement](policies/CUSTOM-OPERATION-ENFORCEMENT.md) — read, write and delete allow-lists, provider capability constraints and fail-closed behavior.
- [Signed policy deployment](policies/SIGNED-POLICY-DEPLOYMENT.md) — signed configuration intake, assignment binding, policy validation, local registry and authenticated acknowledgement.
- [Workload identity and secret-manager integration](SECRET-MANAGER-INTEGRATION.md) — tenant-bound workload token admission, four secret-manager backends, runtime coverage and rotation boundaries.
- [Open-source security boundary](OPEN_SOURCE_SCOPE.md) — Engine repository contents and the separation between the customer-side runtime and hosted management services.
- [Tenant credential revocation and session enforcement](TENANT_CREDENTIAL_REVOCATION.md) — revocation scope, provider behavior and acknowledgement.
- [Audit evidence and external exports](AUDIT_EVIDENCE_AND_EXPORTS.md) — separates the Engine's signed local evidence ledger from hosted audit-event exports.
- [Security architecture](SECURITY.md) — deployment controls, threat boundaries and security operations.
- [Cloud-to-Engine runtime lifecycle](CLOUD_ENGINE_RUNTIME_LIFECYCLE.md) — desired configuration, reconciliation and node acknowledgement.
- [AP-TIS v1.0 technical specification](standard/AGATA-TENANT-ISOLATION-STANDARD-v1.md) — normative tenant-isolation requirements and provider profiles.

## Application integration and tooling

Applications retain their existing database drivers. Use the matching provider endpoint and the trusted server-side identity integration for the selected provider.

- [Application integration patterns](INTEGRATIONS.md)
- [Provider runtime and acceptance reference](PROVIDER_RUNTIME_REFERENCE.md)
- [Customer deployment executor](CUSTOMER_DEPLOYMENT_EXECUTOR.md)
- [Gateway authentication reference](MYSQL_GATEWAY_AUTH.md)
- [Engine CLI](CLI.md)

This repository documents and distributes the Engine runtime. It does not contain the source code or private documentation for separately operated hosted management services.

## Verification and release

- [Tenant security acceptance](TENANT_SECURITY_ACCEPTANCE.md) — positive, negative and cross-tenant acceptance workflow.
- [Provider verification commands](VERIFICATION.md) — build, unit, integration and service checks.
- [Database production verification](DATABASE_PRODUCTION_VERIFICATION.md) — provider prerequisites and evidence handling.
- [Disposable PostgreSQL integration test](../scripts/test-postgres-integration.sh) — isolated PostgreSQL 17 setup, randomized credentials and destructive-operation guard.
- [Elasticsearch acceptance script](../scripts/test-elasticsearch-tenant-isolation.sh) — native API-key, DLS, FLS and cluster-privilege checks.
- [OpenSearch acceptance script](../scripts/test-opensearch-tenant-isolation.sh) — Security-plugin roles, backend mappings, DLS, FLS and cluster-privilege checks.
- [Local release and scale acceptance](LOCAL-RELEASE-AND-SCALE-ACCEPTANCE.md) — release checks and measured capacity evidence.
- [Engineering validation case study](ENGINEERING_CASE_STUDY.md) — recorded test conditions and results.
- [Security demonstration](DEVELOPER_SECURITY_DEMO.md) — reproducible demonstration setup.

## Operations

- [API, health and metrics](API.md)
- [Operations runbook](OPERATIONS.md)
- [Scaling](SCALING.md)
- [Container deployment](DEPLOYMENT.md)
- [Kubernetes gateway deployment](../deploy/kubernetes/helm/proxima-gateways/README.md)

## Project resources

- [Engine repository](https://github.com/Proxima-Engine/proxima-engine)
- [Issue tracker](https://github.com/Proxima-Engine/proxima-engine/issues)
