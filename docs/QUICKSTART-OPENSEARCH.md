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
