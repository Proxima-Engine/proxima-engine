# OpenSearch tenant isolation

Proxima Engine integrates with OpenSearch through its HTTPS Security API and tenant-specific index namespaces. Cloud assigns the OpenSearch target to an enrolled Engine node. Engine provisions the tenant identity, reconciles its role and index permissions, verifies the runtime and reports the applied configuration revision.

## Architecture

```mermaid
flowchart LR
  App[Application] --> Engine[Proxima Engine]
  Engine -->|Tenant identity| Role[OpenSearch Security role]
  Engine -->|Tenant namespace| Index[(Tenant index)]
  Role --> Index
  Cloud[Agata Proxima Cloud] -->|Signed target configuration| Engine
```

OpenSearch has its own provider key, runtime profile, Security API and acceptance suite. Register an OpenSearch cluster with `provider_key: "opensearch"` and `distribution: "opensearch"`.

## Tenant security model

Each tenant receives:

- A dedicated OpenSearch identity.
- An OpenSearch Security role.
- A tenant-specific index namespace.
- Role mappings for the assigned tenant identity.
- Index-level permissions for the tenant's application operations.

Document-level security (DLS) and field-level security (FLS) are configured where supported by the deployed OpenSearch version and Security plugin. Index-level separation remains the primary namespace boundary. Cluster administration and Security administration are assigned to the trusted provisioning identity.

## Prerequisites

- OpenSearch with the Security plugin enabled.
- HTTPS enabled on the cluster endpoint.
- A trusted CA certificate.
- A provisioning identity with the required Security API permissions.
- A disposable cluster for acceptance.

## Clone, build and test

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine
bash scripts/test-opensearch-tenant-isolation.sh
```

Configure the acceptance script:

```bash
export OPENSEARCH_URL=https://127.0.0.1:9200
export OPENSEARCH_ADMIN_USER=<provisioning-user>
export OPENSEARCH_ADMIN_PASSWORD=<provisioning-password>
export OPENSEARCH_CA_CERT=/path/to/ca.pem
bash scripts/test-opensearch-tenant-isolation.sh
```

The script provisions test identities and exercises role mappings, index permissions, DLS/FLS configuration and cross-tenant access.

## Engine upstream TLS

The Engine verifies the upstream OpenSearch certificate. Configure the CA PEM file through either:

- `PROXIMA_SEARCH_UPSTREAM_CA_PEM` on the Engine node; or
- `gateway_runtime_config.upstream_tls_ca_file` in the encrypted target configuration.

The CA file must exist and be readable by the Engine service account. The acceptance variable `OPENSEARCH_CA_CERT` configures the test script; the Engine runtime uses its own upstream CA setting.

## Cloud-managed onboarding

1. Open **Databases** and register the OpenSearch endpoint.
2. Select the OpenSearch provider profile.
3. Add the provisioning credential to the protected target credential record.
4. Assign the target to an enrolled Engine node advertising the OpenSearch runtime.
5. Create a tenant/database binding.
6. Deploy the signed target configuration.
7. Wait for the Engine's applied revision and healthy runtime status.
8. Verify the tenant role, role mapping and index namespace.

## Application connection

Keep the OpenSearch client already used by the application. The trusted application backend resolves the authenticated tenant and connects through the assigned Engine endpoint using that tenant's OpenSearch identity.

## Revocation and operations

Revoking a tenant binding removes its OpenSearch user, role and role mapping through the Security API. The Engine reports the provider action with the applied configuration revision. New authentication attempts are rejected after OpenSearch applies the updated security state; requests already accepted by the cluster complete under the cluster's request lifecycle.

Monitor Engine runtime health, upstream TLS verification, applied configuration revision and OpenSearch Security API results.

## Related guides

- [OpenSearch quickstart](QUICKSTART-OPENSEARCH.md)
- [Database production verification](DATABASE_PRODUCTION_VERIFICATION.md)
- [Tenant credential revocation](TENANT_CREDENTIAL_REVOCATION.md)
- [Custom operation enforcement](policies/CUSTOM-OPERATION-ENFORCEMENT.md)
