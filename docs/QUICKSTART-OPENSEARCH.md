# OpenSearch quickstart

This guide covers the OpenSearch provider profile. Elasticsearch has a separate provider key and acceptance script.

## 1. Clone and build

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine
```

## 2. Prepare a disposable HTTPS cluster

Record the OpenSearch version, endpoint, CA certificate and administrative credential location. Keep certificate verification enabled. Do not use a public unauthenticated endpoint or production data for the first acceptance run.

## 3. Configure the provider profile

Register the target using the OpenSearch provider key, `opensearch`. Configure the HTTPS endpoint, CA trust and protected administrator credential using the provider runtime configuration described in [OpenSearch tenant isolation](OPENSEARCH_TENANCY.md). Do not reuse the Elasticsearch provider key.

## 4. Run the OpenSearch acceptance suite

```bash
bash scripts/test-opensearch-tenant-isolation.sh
```

The script requires a disposable secured OpenSearch cluster, administrator credentials, `curl`, `jq` and a trusted CA. Read the script's environment-variable declarations before execution and provide the values through the local environment or a secret manager.

## 5. Verify tenant boundaries

- Each tenant has a dedicated role and index namespace.
- Tenant A cannot read or write Tenant B's indices.
- Tenant B cannot read or write Tenant A's indices.
- Tenant identities cannot administer the cluster or security plugin.
- TLS certificate validation succeeds.
- DLS/FLS is tested only when enabled and supported by the deployed version.

## 6. Connect the application

Use the application's existing OpenSearch client from a trusted backend. Resolve tenant membership server-side and select the matching tenant credential. Never embed administrative credentials or reusable tenant secrets in browser code.

**Next:** [OpenSearch tenant isolation](OPENSEARCH_TENANCY.md) · [Security architecture](SECURITY.md) · [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)


## OpenSearch Security plugin topology

~~~mermaid
flowchart LR
 App[OpenSearch client] -->|HTTPS / basic auth| OS[(OpenSearch)]
 OS --> Map[Backend role mapping]
 Map --> Role[Security role]
 Role --> NS[Index pattern]
 Role --> DLS[Document-level query]
 Role --> FLS[Field allow-list]
~~~

The acceptance script requires a secured HTTPS OpenSearch cluster with the Security plugin enabled, plus curl, jq and OpenSSL. It creates separate internal users, backend roles, role mappings and tenant index patterns. It checks own-index reads, cross-index denial, DLS filtering, FLS redaction and cluster-privilege denial, then deletes the generated users, mappings, roles and test indices. The test uses OpenSearch Security APIs; Elasticsearch API-key endpoints and role descriptors are not interchangeable.

## Reproducible acceptance run

~~~bash
export OPENSEARCH_URL='https://REPLACE_WITH_DISPOSABLE_CLUSTER'
export OPENSEARCH_ADMIN_USER='REPLACE_WITH_TEST_ADMIN'
export OPENSEARCH_ADMIN_PASSWORD='REPLACE_WITH_SECRET'
# Optional: set when the issuing CA is not in the system trust store.
export OPENSEARCH_CA_CERT="$PWD/certs/root-ca.pem"
bash scripts/test-opensearch-tenant-isolation.sh
~~~

## Troubleshooting

HTTP 401 indicates administrator or tenant credentials were rejected. HTTP 403 on an own-index query usually points to a missing backend-role mapping or incorrect index pattern. A DLS query returning another tenant's document indicates the role query is missing or malformed. Confirm the Security plugin is initialized and the admin certificate/CA is trusted before investigating authorization.

## Release checks

- Record the Engine commit, provider product/version and runtime configuration used by the test.
- Run the acceptance procedure against a disposable instance matching the deployment version.
- Verify tenant-local operations and cross-tenant denial using distinct tenant identities.
- Confirm native roles, policies, TLS settings and credential mappings survive restart.
- Keep credentials and private keys in a secret manager; do not commit test secrets.

## Further reading

- [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)
- [Tenant isolation security model](TENANT_ISOLATION_SECURITY_MODEL.md)
- [Verification and test guide](VERIFICATION.md)
