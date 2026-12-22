# Elasticsearch quickstart

This guide configures and verifies the Elasticsearch provider. OpenSearch is a separate provider key with its own security API and acceptance procedure; see [OpenSearch quickstart](QUICKSTART-OPENSEARCH.md).

## 1. Clone and build

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine
```

## 2. Prepare a disposable HTTPS cluster

Record the Elasticsearch version, HTTPS endpoint, CA certificate and a least-privilege test administrator credential. Do not use production data or production administrator credentials for the initial acceptance run.

## 3. Configure the provider profile

Register the target using the Elasticsearch provider key, `elasticsearch`. Configure the HTTPS endpoint, certificate trust and protected administrator credential using the provider runtime configuration described in [Elasticsearch tenant isolation](ELASTICSEARCH_TENANCY.md). Do not configure an Elasticsearch target with the OpenSearch provider key.

## 4. Run the acceptance suite

```bash
bash scripts/test-elasticsearch-tenant-isolation.sh
```

Required environment variables:

- `ELASTICSEARCH_URL` — disposable HTTPS cluster URL.
- `ELASTICSEARCH_ADMIN_USER` and `ELASTICSEARCH_ADMIN_PASSWORD` — test administrator credentials.
- `ELASTICSEARCH_CA_CERT` — optional CA certificate file when the issuing CA is not in the system trust store.

`ELASTICSEARCH_INSECURE_TLS=1` disables certificate verification and is intended only for a disposable local cluster. Do not use it for production acceptance.

The script creates two tenant indices and tenant-scoped API keys. It checks tenant-local reads, cross-index denial, DLS filtering, FLS redaction and cluster-privilege denial. Generated API keys and test indices are invalidated or removed on exit.

## 5. Verify tenant boundaries

- Tenant A can read only its assigned index.
- Tenant B can read only its assigned index.
- Cross-tenant index access is denied.
- DLS filters another tenant's document in the shared-index test.
- FLS removes fields outside the tenant role's field allow-list.
- Tenant roles cannot access cluster administration endpoints.
- TLS certificate validation succeeds.

## 6. Connect the application

Applications continue using their existing Elasticsearch client. The trusted backend authenticates the caller, resolves tenant membership server-side and selects the tenant-specific credential. Do not expose administrator credentials or reusable tenant secrets in browser code.

## Related references

- [Elasticsearch tenant isolation](ELASTICSEARCH_TENANCY.md)
- [OpenSearch quickstart](QUICKSTART-OPENSEARCH.md)
- [Custom operation enforcement](policies/CUSTOM-OPERATION-ENFORCEMENT.md)
- [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)
- [Security architecture](SECURITY.md)


## Elasticsearch security plugin topology

~~~mermaid
flowchart LR
 App[Elasticsearch client] -->|HTTPS / API key| ES[(Elasticsearch)]
 ES --> Auth[Native security role]
 Auth --> NS[Index pattern]
 Auth --> DLS[Document-level query]
 Auth --> FLS[Field allow-list]
~~~

The acceptance script requires a secured HTTPS Elasticsearch cluster with the security API enabled, plus curl and jq. It creates two tenant indices, tenant-scoped API keys and canary documents, then checks index isolation, document-level security, field-level security and cluster-privilege denial. It invalidates generated API keys and removes the test indices on exit. Record the exact Elasticsearch version and license/features available on the target cluster before relying on DLS/FLS in production.

## Reproducible acceptance run

~~~bash
export ELASTICSEARCH_URL='https://REPLACE_WITH_DISPOSABLE_CLUSTER'
export ELASTICSEARCH_ADMIN_USER='REPLACE_WITH_TEST_ADMIN'
export ELASTICSEARCH_ADMIN_PASSWORD='REPLACE_WITH_SECRET'
# Optional: set when the issuing CA is not in the system trust store.
export ELASTICSEARCH_CA_CERT="$PWD/certs/elastic-ca.crt"
bash scripts/test-elasticsearch-tenant-isolation.sh
~~~

## Troubleshooting

HTTP 401 indicates invalid administrator or tenant credentials. HTTP 403 on an own-index request indicates the role descriptor or index pattern is incorrect. A DLS test returning a cross-tenant document means the query condition is not being applied. A missing security API or unsupported role feature requires checking the deployed version and license. TLS errors require installing the issuing CA or setting ELASTICSEARCH_CA_CERT; do not disable verification for production.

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
