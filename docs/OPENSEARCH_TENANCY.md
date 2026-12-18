# OpenSearch tenant isolation

## Integration model

Proxima Engine integrates with OpenSearch through its native HTTPS security interfaces. Each tenant is associated with a distinct identity and index namespace. The Engine manages the provider-specific role and index permissions; the OpenSearch Security plugin enforces the effective authorization rules.

OpenSearch is a separate provider key from Elasticsearch. It has its own security API, role descriptor and acceptance script. Do not configure an OpenSearch target using the Elasticsearch provider key.

## Security boundary

The tenant application identity must be restricted to its own index namespace. Cluster administration, security administration, snapshot/restore, index-template management and other cluster-wide operations remain outside tenant application identities.

Document-level security (DLS) and field-level security (FLS) may be used where supported by the deployed OpenSearch version and plugin configuration. Index-level separation remains the primary tenant boundary. Validate the effective role mapping and permissions against the actual cluster.

## Prerequisites

- A supported OpenSearch deployment with HTTPS enabled.
- A trusted CA certificate and certificate verification enabled.
- An administrative identity for provisioning and verification, stored outside application code.
- A disposable cluster for acceptance testing.
- The Engine source checkout and the OpenSearch acceptance script.

## Clone, build and verify

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine
bash scripts/test-opensearch-tenant-isolation.sh
```

The acceptance script exercises the OpenSearch Security API against the configured disposable HTTPS cluster. Set `OPENSEARCH_URL`, `OPENSEARCH_ADMIN_USER` and `OPENSEARCH_ADMIN_PASSWORD`. Set `OPENSEARCH_CA_CERT` when the issuing CA is not in the system trust store. `OPENSEARCH_INSECURE_TLS=1` disables certificate verification and is intended only for a disposable local cluster. Do not use a public unauthenticated cluster or production credentials for initial acceptance.

## Engine runtime CA configuration

The Cloud-managed Engine search runtime requires a CA PEM file to verify the upstream HTTPS certificate. Set `PROXIMA_SEARCH_UPSTREAM_CA_PEM` on the Engine node to the CA file path, or set `gateway_runtime_config.upstream_tls_ca_file` in the encrypted database-target runtime configuration. The path must exist and be readable by the Engine service account. The acceptance-script variable `OPENSEARCH_CA_CERT` configures the test script only; it does not configure the Engine runtime. Certificate verification remains enabled.

## Cloud-managed assignment

1. Register the existing OpenSearch HTTPS endpoint as an OpenSearch database target.
2. Set the provider distribution to `opensearch` in the runtime configuration.
3. Store the administrator credential in the protected target credential record.
4. Assign the target to an enrolled Engine node that advertises the OpenSearch runtime.
5. Create one tenant binding per tenant with a distinct index namespace and tenant identity.
6. Deploy the target configuration and wait for the applied revision and provider health result.
7. Verify the effective OpenSearch Security role and backend-role mapping for each tenant.

The management workspace is not required to build or run the open-source Engine. This section describes the managed assignment path when that control plane is part of the deployment.

## Application connection

Applications continue to use their existing OpenSearch client. The trusted backend authenticates the caller, resolves the tenant from server-side authorization state and selects the corresponding tenant credential. Do not send cluster administrator credentials or tenant secrets to browser clients.

## Acceptance criteria

- Tenant A can access only the indices assigned to Tenant A.
- Tenant B can access only the indices assigned to Tenant B.
- Cross-tenant index reads and writes are denied.
- Tenant roles cannot administer the cluster or security configuration.
- DLS/FLS behavior is verified only where supported and configured.
- The cluster certificate is verified by the client.
- Credential rotation and revocation are exercised through the deployment's operational process.
- The test record captures the OpenSearch version, Engine commit, role configuration, command and result.

## Related references

- [Elasticsearch tenant isolation](ELASTICSEARCH_TENANCY.md)
- [OpenSearch quickstart](QUICKSTART-OPENSEARCH.md)
- [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)
- [Security architecture](SECURITY.md)
