# Open-source repository scope and security boundary

## Repository responsibility

This repository contains Proxima Engine, the customer-deployed Rust data plane used to enforce provider-aware tenant identity, database access boundaries and runtime security controls beside existing database services.

The repository includes the Engine source, provider adapters and gateways, local operator tooling, deployment assets, configuration examples, verification suites and technical documentation required to build and operate the Engine.

## What the repository provides

- Provider-specific database runtime integrations.
- Tenant identity binding and provider authorization enforcement.
- Protocol gateways and native provider adapters where applicable.
- Runtime configuration validation and reconciliation.
- Signed configuration intake and node-authenticated acknowledgement support.
- Custom operation policy enforcement at the applicable provider boundary.
- Local health, metrics, diagnostics and evidence verification.
- Docker, Kubernetes and customer-host deployment assets.
- Provider-specific unit and acceptance test suites.

## What a source checkout does not provide

A source checkout does not grant access to separately operated hosted services, organization workspaces, customer accounts, hosted billing, private control-plane source code, private signing infrastructure or organization-scoped operational records.

The Engine can be built and tested locally using the documented standalone or provider-specific workflows. A hosted management plane may be used to manage organizations, targets, assignments and signed configuration delivery, but it is a separate deployment and authorization boundary. Its private source and documentation are not part of this repository.

## Credential and key boundaries

- Never commit production database credentials, tenant passwords, node signing credentials, TLS private keys or secret-manager access tokens.
- Use a secret manager or protected host environment for production credentials.
- Keep node identity and policy registry files accessible only to the Engine service identity and authorized administrators.
- Do not treat public source availability as permission to access another organization's configuration, keys, tenant data or hosted services.
- A local development signing key is not a production trust anchor.

## Build and verify

Follow the [repository README](../README.md) for source installation and the [documentation index](README.md) for provider-specific setup and verification. Run the acceptance suite for the exact database provider and version being deployed. A successful build or unit test does not establish that every provider has passed live acceptance.

## Supported database systems

The provider catalogue contains PostgreSQL, MySQL, MariaDB, CockroachDB, MongoDB, Redis, Microsoft SQL Server, SQLite, Oracle Database, Amazon DynamoDB, Apache Cassandra, Elasticsearch and OpenSearch. Provider behavior and limitations are documented independently in each provider guide.
