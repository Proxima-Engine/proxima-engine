# Secret Manager Integration

Proxima Engine integrates tenant workload identity with external secret managers. Secret references are delivered in the signed Engine configuration; the Engine validates the tenant binding and resolves the configured value on the customer host.

## Supported secret managers

| Secret manager | Reference | Engine authentication |
|---|---|---|
| AWS Secrets Manager | Secret ID or ARN | AWS SDK credential chain and the Engine host IAM role |
| Google Secret Manager | Project, secret and version resource | Attached Google service account through the metadata service |
| Azure Key Vault | HTTPS secret URL and version | Azure managed identity |
| HashiCorp Vault | KV v2 path, optional `#field` | `VAULT_ADDR` and service-scoped `VAULT_TOKEN` |

## Database runtime integration

| Provider | Identity and credential integration |
|---|---|
| PostgreSQL | Tenant role, signed tenant context and protected credential handoff |
| MySQL | Tenant-bound workload identity and runtime secret resolution for the upstream account |
| MariaDB | Tenant-bound workload identity and runtime secret resolution for the upstream account |
| CockroachDB | Tenant role, signed tenant context and protected credential handoff |
| MongoDB | Tenant SCRAM identity and provider-native credential configuration |
| Redis | Tenant-bound workload identity and runtime secret resolution for the tenant ACL credential |
| Microsoft SQL Server | Tenant-bound workload-token validation through the TDS gateway |
| SQLite | Private tenant database-file identity and operating-system access |
| Oracle Database | Tenant schema owner and separate application account |
| Amazon DynamoDB | Tenant IAM role and SigV4 credentials |
| Apache Cassandra | Tenant login role and keyspace permissions |
| Elasticsearch | Tenant user, role and index namespace |
| OpenSearch | Tenant user, Security role and index namespace |

Google Cloud and Microsoft Entra workload tokens are validated against the verified tenant workload registry on the supported gateway paths. AWS IAM uses the Engine node's STS identity attestation. Secret-manager retrieval uses the Engine host's cloud identity or the configured Vault service token.

## Tenant binding

The Engine selects the workload binding by tenant ID. The binding must be verified and enabled. A provider-scoped reference must match the requesting runtime. Missing, malformed, ambiguous or unavailable configured references fail closed.

The secret value is supplied to the provider runtime in memory. It is not returned through Cloud APIs or written to the signed workload registry.

## Configure the Engine host

### AWS Secrets Manager
Attach an IAM role with read access to the required secret ARNs. Use the AWS SDK default credential chain; do not configure static access keys in the application.

### Google Secret Manager
Attach a service account with access to the exact secret version referenced by the workload binding.

### Azure Key Vault
Assign the Engine host's managed identity permission to read the referenced Key Vault secret.

### HashiCorp Vault
Set a service-scoped token and Vault endpoint in the Engine service environment:

```bash
VAULT_ADDR=https://vault.example.internal
VAULT_TOKEN=<service-scoped-token>
```

Restrict the token to the required KV v2 path and field. Remote Vault endpoints use HTTPS; plain HTTP is reserved for loopback development.

## Configure and rotate a reference

1. Create the secret in the selected manager and grant the Engine host least-privilege access.
2. Register or update the tenant workload binding with the manager and resource reference.
3. Verify the external workload identity.
4. Publish the signed Engine configuration.
5. Confirm the Engine applied the new revision and the provider runtime is healthy.
6. For rotation, publish the new secret version and reference, then retire the previous version after the new Engine revision is active.

The resolver validates reference format, tenant identity and provider scope; applies bounded request timeouts and a 1 MiB response limit; and holds secret bytes in zeroizing memory buffers. Secret values and access tokens are excluded from logs and API responses.

## Build and test

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo check -p proxima-engine
cargo test -p proxima-engine workload_identity
cargo test -p proxima-engine secret_manager
```

For an environment test, use a disposable tenant and least-privilege identities. Verify successful retrieval and rejection of wrong-tenant, unverified, malformed, provider-mismatched and unavailable references.

## Related guides

- [Tenant credential revocation](TENANT_CREDENTIAL_REVOCATION.md)
- [Node enrollment](NODE_ENROLLMENT.md)
- [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)
