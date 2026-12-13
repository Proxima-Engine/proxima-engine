# Workload Identity and Tenant Binding

Cloud registers workload principals against an organization and tenant. The Engine accepts only bindings delivered in the authenticated, signed node configuration.

## Provider identity

Google Cloud and Microsoft Entra identity-token validation is integrated with PostgreSQL startup admission. The Engine validates the token against the exact tenant-bound binding, provider JWKS, issuer, audience, subject and expiry before forwarding the PostgreSQL startup packet.

AWS IAM registration uses an enrolled-node STS `GetCallerIdentity` attestation. The node reports a nonce-protected, HMAC-signed proof to Cloud. A pending binding remains disabled until Cloud verifies the exact IAM role.

Google Cloud and Microsoft Entra OIDC token admission currently uses the PostgreSQL session startup path. AWS IAM identity attestation is performed by the enrolled Engine node. Other provider runtimes use their configured native tenant identity and authorization mechanisms.

## Secret-manager reference fields

A workload identity binding may include a secret-manager backend identifier and a resource reference for AWS Secrets Manager, Google Secret Manager, Azure Key Vault or HashiCorp Vault.

The Engine validates the backend identifier and requires a non-empty reference, then persists those fields in the signed workload identity registry. This binding path does not call the secret-manager APIs, retrieve secret values, refresh them or rotate them. A configured reference is a resource descriptor; it is not a delivered credential.

Provider credentials are supplied through the Engine's configured credential and secret-provisioning mechanism.
