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

## Runtime integration boundary

The verifier returns an authenticated external principal. The caller must still enforce the Cloud-supplied organization/tenant mapping and fail closed when the binding is missing, disabled, revoked or stale. Do not use a caller-supplied tenant ID as proof of authorization.

Secret-manager resource references are not resolved by this verifier. Keep secret values in the customer deployment's secret store and inject them through the protected runtime configuration until a dedicated resolver adapter is implemented and accepted.

## Verification

Run the Engine library and workspace tests:

```bash
cargo fmt --all -- --check
cargo test -p proxima-engine workload_identity
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

For provider acceptance, obtain real tokens from the intended Google service account or Entra directory. For AWS, run the Engine in the intended IAM role and compare its actual STS identity. Then test cross-tenant substitution and revocation through the Cloud-managed binding lifecycle.
