# Elasticsearch tenant isolation

## Integration model

Proxima Engine manages tenant identities and index permissions through the Elasticsearch native security API. Elasticsearch has its own provider key, role descriptor, API credential model and acceptance suite. OpenSearch is a separate provider integration with its own Security plugin and is documented in [OpenSearch tenant isolation](OPENSEARCH_TENANCY.md).

Each tenant receives a dedicated identity and index namespace. Apply document-level security (DLS) and field-level security (FLS) where supported by the deployed Elasticsearch version and license. Keep index-level separation as the primary tenant boundary for tenant data.

## Prerequisites

- A disposable HTTPS Elasticsearch cluster with the security features required by the acceptance profile.
- A least-privilege test administrator credential.
- A trusted CA certificate. Certificate verification remains enabled by default.
- `curl`, `jq` and `base64`.
- The Proxima Engine source checkout.

## Clone, build and verify

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine
bash scripts/test-elasticsearch-tenant-isolation.sh
```

Required environment variables:

- `ELASTICSEARCH_URL` — disposable HTTPS cluster URL.
- `ELASTICSEARCH_ADMIN_USER` and `ELASTICSEARCH_ADMIN_PASSWORD` — test administrator credentials.
- `ELASTICSEARCH_CA_CERT` — optional path to the issuing CA certificate when it is not in the system trust store.

`ELASTICSEARCH_INSECURE_TLS=1` disables certificate verification and is intended only for a disposable local test cluster. Do not use it for production acceptance.

## Engine runtime CA configuration

The Cloud-managed Engine search runtime requires a CA PEM file to verify the upstream HTTPS certificate. Set `PROXIMA_SEARCH_UPSTREAM_CA_PEM` on the Engine node to the CA file path, or set `gateway_runtime_config.upstream_tls_ca_file` in the encrypted database-target runtime configuration. The path must exist and be readable by the Engine service account. The acceptance-script variable `ELASTICSEARCH_CA_CERT` configures the test script only; it does not configure the Engine runtime. Certificate verification remains enabled.

The script creates two test indices, tenant-scoped API keys, a DLS query and an FLS allow-list. It verifies tenant-local access, cross-tenant index denial, DLS filtering, FLS redaction and cluster-privilege denial. It invalidates the generated API keys and deletes the test indices on exit.

## Cloud assignment

1. Register the existing Elasticsearch HTTPS endpoint as an Elasticsearch database target.
2. Set the provider distribution to `elasticsearch`.
3. Store the administrator credential in the protected target credential record.
4. Assign the target to a healthy Engine node advertising the Elasticsearch runtime.
5. Create a tenant binding with a distinct index namespace and tenant identity.
6. Deploy the target configuration and wait for the applied revision and provider health result.
7. Verify the effective Elasticsearch role and index permissions for each tenant.

## Tenant security controls

- Use a dedicated tenant role and API credential.
- Scope index permissions to the tenant's own index namespace.
- Apply DLS and FLS to shared-index patterns where supported by the deployed version and license.
- Keep cluster administration, index administration, snapshots, restore and security administration outside tenant application identities.
- Resolve the authenticated tenant on the trusted server side.
- Require HTTPS with certificate verification for the Engine-to-cluster connection.
- Rotate and revoke tenant credentials through the configured operational lifecycle.

## Acceptance criteria

- Tenant A can read its assigned index and cannot read Tenant B's index.
- Tenant B can read its assigned index and cannot read Tenant A's index.
- DLS filters rows belonging to another tenant in a shared-index test.
- FLS removes fields outside the tenant role's field allow-list.
- Tenant roles cannot access cluster administration endpoints.
- The cluster certificate is validated.
- Test evidence records the Elasticsearch version, Engine commit, role configuration and result.

## Application connection

Applications continue using their existing Elasticsearch client. Resolve the authenticated tenant on the trusted backend and select the corresponding tenant credential. Keep administrator credentials in a secret manager and never expose them to browser clients.
