# Workload identity and secret management

Proxima Engine uses verified workload identity and external secret managers to deliver tenant credentials to database runtimes. Cloud records each tenant binding and secret reference in the signed node configuration. Engine validates the binding, retrieves the secret on the customer host, and supplies the resolved value to the assigned runtime in memory.

## Architecture

```mermaid
flowchart LR
  App[Application workload] -->|Tenant-bound identity| Engine[Proxima Engine]
  Cloud[Agata Proxima Cloud] -->|Signed node configuration| Engine
  Engine -->|Verified tenant binding| Resolver[Secret manager resolver]
  Resolver --> AWS[AWS Secrets Manager]
  Resolver --> GCP[Google Secret Manager]
  Resolver --> Azure[Azure Key Vault]
  Resolver --> Vault[HashiCorp Vault]
  Engine --> Runtime[Provider runtime]
  Runtime --> DB[(Tenant database identity)]
```

## Secret-manager backends

| Backend | Secret reference | Host authentication |
|---|---|---|
| AWS Secrets Manager | Secret ID or ARN | AWS SDK credential chain and the Engine host IAM role |
| Google Secret Manager | `projects/{project}/secrets/{secret}/versions/{version}` | Attached service account through Google metadata |
| Azure Key Vault | HTTPS URL under `{vault}.vault.azure.net/secrets/{name}/{version}` | Azure managed identity |
| HashiCorp Vault | KV v2 path, optionally followed by `#field` | `VAULT_ADDR` and `VAULT_TOKEN` |

Google references identify a project, secret and version. Azure references use the Key Vault HTTPS endpoint. Vault references select the `value` field when no field suffix is supplied.

## Workload identity providers

| Identity provider | Principal | Verification |
|---|---|---|
| Google Cloud | Service account | Google-issued OIDC token, issuer, audience, service-account email and expiry |
| AWS IAM | IAM role ARN | Engine-node STS `GetCallerIdentity` attestation |
| Microsoft Entra ID | Service principal or managed identity | Directory, issuer, audience, object ID and expiry |

Cloud stores the organization and tenant binding. Engine accepts the verified binding from the authenticated configuration and checks the workload identity at the relevant runtime admission point.

## Provider runtime integration

The secret resolver supplies credentials to the provider's own identity model. The 13 database profiles remain distinct:

| Provider | Runtime identity |
|---|---|
| PostgreSQL | Tenant role and signed tenant context |
| MySQL | Tenant upstream account and MySQL gateway identity |
| MariaDB | Tenant upstream account and MySQL-compatible gateway identity |
| CockroachDB | Tenant role and row-level security |
| MongoDB | Tenant SCRAM identity and database namespace |
| Redis | Tenant ACL identity and RESP2 gateway |
| Microsoft SQL Server | Tenant login and TDS gateway identity |
| SQLite | Private tenant database file and operating-system access controls |
| Oracle Database | Tenant schema owner and application account |
| Amazon DynamoDB | Tenant IAM role, STS credentials and partition-key conditions |
| Apache Cassandra | Tenant login role and keyspace |
| Elasticsearch | Tenant user, role and index namespace |
| OpenSearch | Tenant user, Security role and index namespace |

Credential-bearing network runtimes receive the resolved tenant credential through the signed runtime configuration. SQLite uses its private file identity, and DynamoDB uses its native IAM role and SigV4 flow.

Google Cloud and Microsoft Entra workload-token admission is available on the PostgreSQL, MySQL, MariaDB, Redis and SQL Server connection paths. AWS IAM workload registration is verified through the enrolled Engine node's STS attestation. Each provider continues to enforce its own tenant identity and authorization model.

## Configure a secret reference

1. Create a least-privilege secret in the selected secret manager.
2. Assign the Engine host the corresponding workload identity or service credential.
3. In Cloud, open **Developer → Identity providers** and select the tenant workload binding.
4. Select the secret-manager backend and enter its exact resource reference.
5. Verify the workload binding and publish the updated node configuration.
6. Confirm the Engine applied the new configuration revision and the provider runtime is healthy.
7. Run a tenant connection test against the assigned database.

For HashiCorp Vault, configure the Engine service:

```bash
VAULT_ADDR=https://vault.example.internal
VAULT_TOKEN=<service-scoped-token>
```

The token should be restricted to the required KV v2 path and field. HTTPS is used for remote Vault endpoints; loopback HTTP is available for local development.

## Binding and credential resolution

Engine selects the binding by tenant ID and validates its enabled state, verification status and optional provider scope. A binding must contain both a manager identifier and a secret reference. A tenant/provider pair resolves to one eligible binding.

The resolved secret is held in zeroizing memory and supplied to the runtime configuration. Secret values and access tokens are excluded from logs, API responses and persisted runtime registries. Remote requests use bounded timeouts and a 1 MiB response limit.

## Credential rotation

1. Create the next secret version in the external manager.
2. Update the tenant binding to reference that version.
3. Publish a new signed Engine configuration revision.
4. Wait for the assigned node to report the revision as applied and healthy.
5. Retire the previous secret version after the runtime has moved to the new credential.

## Build and verify

From the Engine repository root:

```bash
cargo check -p proxima-engine
cargo test -p proxima-engine secret_manager
cargo test -p proxima-engine workload_identity
```

For each configured backend, test a successful retrieval and the tenant/provider mismatch, unverified binding, ambiguous reference, unavailable manager and oversized response paths.

## Runtime configuration

| Variable | Purpose |
|---|---|
| `PROXIMA_SECRET_MANAGER_WORKLOAD_TOKEN_FILE` | Protected file containing the Engine node's projected workload token |
| `VAULT_ADDR` | HashiCorp Vault HTTPS endpoint |
| `VAULT_TOKEN` | Service-scoped Vault token |

Keep the workload token file readable only by the Engine service identity. Store Vault credentials in the deployment secret store.
