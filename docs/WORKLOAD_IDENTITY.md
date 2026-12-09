# Workload identity verification

Proxima Engine includes a provider-token verifier for workload OIDC identities and an AWS STS runtime-principal check.

## Google Cloud service accounts

The verifier accepts a Google-issued OIDC identity token and checks:

- RS256 signature using Google's published JWKS endpoint.
- Exact issuer `https://accounts.google.com`.
- Exact configured audience.
- Token expiry and not-before claims.
- The service-account email and `email_verified=true`.

The expected subject is the service-account email. Google token `sub` is not treated as an email address.

## Microsoft Entra workload tokens

The verifier requires a tenant UUID, pins the issuer and signing-key endpoint to that directory, and checks signature, issuer, audience, expiry and the configured object ID (or subject fallback). A token from another directory is rejected.

This library verifier is not a substitute for Cloud organization membership or tenant binding. Callers must resolve the verified subject to a trusted, organization-owned binding before opening a provider session.

## PostgreSQL client admission parameters

For Google Cloud, pass the provider-issued ID token and the Cloud binding ID as startup parameters, together with the normal Cloud-signed tenant token. The Engine removes these private parameters before forwarding startup to PostgreSQL.

```text
proxima_workload_identity_binding=<cloud-binding-uuid>
proxima_workload_identity_token=<google-issued-id-token>
proxima_tenant_token=<cloud-signed-tenant-token>
```

These parameters may be sent as PostgreSQL startup parameters or through libpq `options` using `-c key=value`. Duplicate values are rejected. The binding ID is not itself a credential; the provider token and tenant token must both validate and resolve to the same tenant.

## AWS IAM runtime identity

`verify_aws_runtime_principal` uses the AWS SDK default credential chain and STS `GetCallerIdentity`. It compares the returned assumed-role ARN with the configured IAM role ARN. This verifies the identity attached to the Engine process; it does not prove DynamoDB item-level isolation.

DynamoDB tenant isolation remains enforced by the existing `DynamoTenant` implementation, including its tenant-specific IAM role and `dynamodb:LeadingKeys` condition.

## API

The library exports:

- `WorkloadIdentityExpectation`
- `WorkloadIdentityProvider`
- `VerifiedWorkloadIdentity`
- `verify_oidc_workload_token`
- `verify_aws_runtime_principal`
- `WorkloadIdentityBinding`
- `WorkloadIdentityRegistry`
- `SecretValue` and `secret_manager::resolve_secret`

## Runtime integration boundary

The Engine now loads workload identity bindings only from the node-authenticated, HMAC-signed Cloud configuration bundle. It keeps only `enabled=true` and `verification_status=verified` bindings in its admission registry. PostgreSQL startup accepts `proxima_workload_identity_binding` and, for Google Cloud, `proxima_workload_identity_token`; it verifies the provider identity before forwarding startup, then requires the Cloud-signed `proxima_tenant_token` to resolve to the same tenant. The Entra JWT verifier remains available as a primitive, but the existing Entra organization-login integration is still separate and is not yet distributed as a tenant workload binding. Unknown bindings, malformed tokens, provider mismatches and cross-tenant substitutions fail closed. Revocation is reflected on the next signed configuration refresh (30-second polling) and terminates active sessions tied to the removed binding. If no authenticated Cloud configuration refresh succeeds for 90 seconds, the Engine clears workload bindings and cancels their active sessions; new workload sessions fail closed. Sessions also remain bounded by their signed tenant-token expiry and the existing tenant revocation controls. Do not use a caller-supplied tenant ID as proof of authorization.

Pending AWS role bindings are carried only as attestation candidates. The Engine compares its actual AWS STS `GetCallerIdentity` principal with the exact registered role ARN, then reports a replay-protected HMAC attestation to Cloud using its enrolled node signing key. Pending AWS bindings are never admitted as active session identities.

The `secret_manager` and `secret_reference` values are copied into the signed binding record only as opaque references. `WorkloadIdentityRegistry::resolve_secret` resolves them only for an active verified binding. The adapters cover AWS Secrets Manager (AWS SDK default credential chain), Google Secret Manager (Google metadata identity token; use `projects/{project}/secrets/{name}/versions/{version}`), Azure Key Vault (managed identity metadata token; use the HTTPS secret URL), and HashiCorp Vault (`VAULT_ADDR` plus `VAULT_TOKEN`; use a KV v2 path such as `secret/data/app/db#password`). Retrieval is refreshed per call, response size is capped at 1 MiB, and returned bytes are held in a zeroizing in-memory `SecretValue` with optional provider version metadata. Callers must not log or persist secret bytes.

## Verification

Run the Engine library and workspace tests:

```bash
cargo fmt --all -- --check
cargo test -p proxima-engine workload_identity
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The GitHub Actions workflow builds the Engine and runs its unit/integration suite. For provider acceptance, obtain real tokens from the intended Google service account or Entra directory. For AWS, run the Engine in the intended IAM role and confirm that Cloud accepts the signed STS attestation. Then test cross-tenant substitution, binding revocation and secret retrieval/rotation using each customer's own cloud IAM policies. CI cannot prove access to credentials or secret stores in a customer's external account.
