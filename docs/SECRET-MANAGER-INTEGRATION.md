# Workload identity and secret-manager integration

## Purpose and trust boundaries

The Engine can validate a tenant-bound workload identity at supported protocol gateways and resolve an optional tenant-bound database credential from an external secret manager. The two operations are separate:

1. Workload identity validation proves that the connecting workload is registered, verified and bound to the requested tenant.
2. Secret resolution retrieves the configured credential using the Engine host's workload identity or a protected Vault token.

Cloud stores the workload binding and secret-manager reference in the authenticated node configuration. The Engine reads the signed registry, validates the tenant binding and performs secret retrieval locally. Cloud does not receive the resolved secret value.

## Supported secret managers

| Backend identifier | Reference format | Runtime authentication |
|---|---|---|
| `aws-secrets-manager` | AWS Secrets Manager secret ID or ARN | AWS SDK default credential chain, including the host's assigned IAM role |
| `google-secret-manager` | `projects/{project}/secrets/{secret}/versions/{version}` | Google Compute Engine metadata service and the attached service account |
| `azure-key-vault` | HTTPS URL under `{vault}.vault.azure.net/secrets/{name}/{version}` | Azure managed identity through the instance metadata service |
| `hashicorp-vault` | KV v2 path, optionally followed by `#field` | `VAULT_ADDR` and `VAULT_TOKEN` supplied to the Engine service |

The Google Secret Manager reference must identify a project, secret and version. Azure references must use HTTPS and the Azure Key Vault host suffix. HashiCorp Vault references default to the `value` field when no field suffix is supplied.

## Runtime coverage

Secret retrieval is currently integrated at these Engine request paths:

| Runtime | Workload identity admission | Secret-manager resolution |
|---|---|---|
| MySQL | Tenant-bound bearer token through the MySQL clear-password authentication path | Optional secret override for the tenant upstream password |
| MariaDB | MySQL-compatible tenant-bound bearer-token path | Optional secret override for the tenant upstream password |
| Redis | Tenant-bound token on the RESP2 gateway | Optional secret override for the tenant upstream credential |
| Microsoft SQL Server | Tenant-bound workload-token verification in the TDS gateway | Secret-manager password resolution is not wired into this TDS authentication path |

The remaining provider runtimes retain their provider-native identity and credential delivery paths. The existence of a secret-manager backend adapter does not imply that every database provider currently invokes it.

Google Cloud and Microsoft Entra OIDC tokens are checked against the verified tenant workload registry. AWS Secrets Manager retrieval uses the Engine host's AWS SDK credential chain; this is distinct from application OIDC token admission.

## Binding selection

The resolver reads the signed workload identity registry and requires an exact tenant ID match. A binding must have `verification_status: "verified"` before its secret reference can be used.

When a binding includes `database_provider_key` or `runtime_provider`, the value must match the requesting runtime. If multiple eligible secret references remain for a tenant/provider pair, resolution fails closed rather than selecting an arbitrary secret. An incomplete manager/reference pair is rejected.

A missing optional reference returns no override. A configured but invalid, unverified, ambiguous or unavailable reference is an error; the gateway rejects the connection instead of falling back to an untrusted secret.

## Runtime configuration

### AWS Secrets Manager

Attach an IAM role to the Engine host with permission to read only the required secret ARNs. The Engine uses the AWS SDK default credential chain. Do not place static AWS access keys in the application configuration.

### Google Secret Manager

Run the Engine on a host with an attached service account that has access to the referenced secret version. The resolver obtains an access token from the Google metadata service and requests the exact secret version.

### Azure Key Vault

Run the Engine on an Azure host with a managed identity that has permission to read the referenced secret. The resolver obtains a token from the Azure instance metadata endpoint and requests the exact Key Vault secret URL.

### HashiCorp Vault

Set the Vault address and token in the Engine service environment:

```bash
VAULT_ADDR=https://vault.example.internal
VAULT_TOKEN=<service-scoped-token>
```

Use a service token restricted to the required KV v2 path and field. The resolver accepts HTTPS Vault endpoints; plain HTTP is restricted to loopback hosts for local development.

## Security controls

- Secret references are validated for length, control characters, traversal and provider-specific URL constraints.
- HTTPS is required for remote Google, Azure and Vault endpoints.
- AWS requests use the SDK's native credential chain.
- Metadata and secret requests have bounded timeouts.
- Provider responses are limited to 1 MiB.
- Secret bytes are held in zeroizing memory buffers and are not written to the Engine registry.
- Secret values and access tokens must not be logged, returned in API responses or persisted in application configuration.
- Tenant identity and verification status are checked before secret resolution.
- Provider-scoped references are matched to the requesting runtime; ambiguous bindings fail closed.

## Rotation and version changes

The resolver reads the configured reference; it does not create, rotate or revoke secrets in the external secret manager. Use immutable or explicitly versioned references where the provider supports them. To change a secret version, update the protected binding/configuration and deliver a new authenticated Engine configuration revision. Verify that the new runtime revision is applied before retiring the previous secret version.

Automatic polling, scheduled rotation and coordinated old/new credential overlap are not provided by this resolver.

## Build and verification

```bash
cargo check -p proxima-engine
cargo test -p proxima-engine workload_identity
cargo test -p proxima-engine secret_manager
```

Run real-provider tests using a disposable tenant and a least-privilege secret-manager identity. Verify both successful retrieval and negative cases: wrong tenant, unverified binding, invalid reference, wrong provider scope, ambiguous references, missing host identity, unavailable manager and oversized response.

## Operational limitations

The secret-manager adapter is not a universal credential broker for every database provider. The integration coverage table above identifies the gateways that currently call it. Provider coverage must be expanded and accepted separately before describing secret retrieval as available on another runtime.
