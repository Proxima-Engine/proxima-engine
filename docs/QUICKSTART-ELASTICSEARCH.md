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
