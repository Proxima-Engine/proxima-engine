# OpenSearch Tenant Isolation

Proxima Engine integrates with OpenSearch through its HTTPS APIs and OpenSearch Security. Each tenant receives a dedicated identity and index namespace. Elasticsearch and OpenSearch are separate provider integrations, with independent provider keys, security APIs and acceptance scripts.

## Provider configuration

| Setting | Value |
|---|---|
| Provider key | `opensearch` |
| Distribution | `opensearch` |
| Default port | `9200` |
| Protocol | HTTPS |
| Tenant boundary | Tenant identity, role and index namespace |
| Authorization | OpenSearch Security |

Tenant application identities receive permissions for their assigned index namespace. Cluster and security administration remain with the provisioning identity.

## Clone and build

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine
```

## Run the acceptance test

Use a disposable OpenSearch cluster with HTTPS enabled and a trusted CA:

```bash
OPENSEARCH_URL=https://127.0.0.1:9200 \
OPENSEARCH_ADMIN_USER=admin \
OPENSEARCH_ADMIN_PASSWORD='<test-password>' \
OPENSEARCH_CA_CERT=/path/to/ca.pem \
bash scripts/test-opensearch-tenant-isolation.sh
```

The script exercises the OpenSearch Security API and tenant index permissions. Set `OPENSEARCH_INSECURE_TLS=1` only for a disposable local cluster when testing a self-signed certificate.

## Cloud-managed deployment

1. Register the database target with provider key and distribution set to `opensearch`.
2. Configure the HTTPS endpoint and protected administrator credentials.
3. Assign the target to an enrolled Engine node with the OpenSearch runtime.
4. Create tenant bindings to provision each tenant identity and index namespace.
5. Publish the target configuration and wait for the Engine's applied revision and provider health.
6. Verify tenant role mappings and permissions using the OpenSearch Security API.

For upstream certificate verification, configure the CA file through `PROXIMA_SEARCH_UPSTREAM_CA_PEM` or `gateway_runtime_config.upstream_tls_ca_file`. The CA path must be readable by the Engine service account.

## Application connection

Use the existing OpenSearch client in the trusted application backend. Authenticate the application user, resolve the tenant from server-side authorization state and connect with that tenant's credentials. Keep cluster administrator credentials and tenant secrets out of browser clients.

## Acceptance checklist

- Tenant A reads and writes only its assigned indices.
- Tenant B reads and writes only its assigned indices.
- Cross-tenant reads and writes are denied.
- Tenant identities cannot administer the cluster or security configuration.
- HTTPS certificate verification succeeds.
- Credential rotation and revocation are applied to the tenant identity.
- The test record includes the OpenSearch version, Engine commit, role configuration and results.

## Related guides

- [Elasticsearch tenant isolation](ELASTICSEARCH_TENANCY.md)
- [OpenSearch quickstart](QUICKSTART-OPENSEARCH.md)
- [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)
