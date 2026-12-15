# Workload identity runtime contract

Proxima workload identity is a tenant authorization input, not a replacement for each
database's native authorization model. A provider-issued identity token is verified
against an enabled, tenant-bound Cloud binding before the Engine opens or accepts a
database session. The Engine then uses the provider-specific tenant assignment and
least-privilege database identity. A Google service account is not granted access to
every tenant merely because its token is valid.

## Google Cloud service accounts

Google ID tokens are verified using Google's published signing keys. The Engine checks
RS256, issuer, exact audience, service-account email, verified-email claim, subject,
expiry, issue time and maximum token age. A token must match a verified binding for the
same Proxima tenant. Unknown, stale, revoked, mismatched or missing required identities
fail closed.

The Google token is not stored in the Engine registry or forwarded to the upstream
database. It is presented only to the Proxima gateway over a TLS-protected client
connection. The Engine uses the already assigned tenant-specific upstream database
identity after verification.

## Runtime coverage

| Runtime | Google OIDC workload token path | Enforcement boundary |
|---|---|---|
| PostgreSQL | Implemented in PostgreSQL startup parameters | Tenant token plus exact OIDC binding before upstream authentication |
| CockroachDB | Uses the PostgreSQL wire-session verifier where deployed through that listener | Same wire-session boundary; validate the CockroachDB deployment profile independently |
| MySQL 8 | Implemented using the mysql_clear_password authentication plugin over mandatory gateway TLS | Token is verified before the tenant's configured upstream connection is opened |
| MariaDB | Uses the MySQL gateway authentication path | Same gateway boundary; provider version acceptance remains separate |
| Redis | Implemented as the password value in AUTH username token over mandatory gateway TLS for registry entries marked workload_identity | Token is verified before the configured tenant ACL identity is authenticated upstream |
| MongoDB | Not integrated | Existing SCRAM pass-through does not carry a Proxima OIDC assertion |
| Microsoft SQL Server | Not integrated | TDS LOGIN7 currently has no independent Proxima OIDC assertion field |
| SQLite | Not integrated | Requires a process-bound identity assertion API and filesystem enforcement |
| Oracle Database | Not integrated | Native provisioning path has no Proxima OIDC assertion carrier |
| Amazon DynamoDB | Not integrated as Google identity | Requires explicit Google-to-AWS federation and scoped AssumeRoleWithWebIdentity trust; AWS node attestation is not application identity |
| Apache Cassandra | Not integrated | Requires a supported JWT/OIDC authenticator or a Proxima gateway identity exchange |
| Elasticsearch | Not integrated | Requires a configured OIDC realm or an identity-aware Proxima gateway path |
| OpenSearch | Not integrated | Requires a configured JWT/OIDC authentication domain or an identity-aware Proxima gateway path |

A provider must not be marked workload-identity complete merely because it can store a
binding or because a different provider runtime verifies the same token. Native provider
acceptance is required for each runtime/version profile.

## MySQL and MariaDB gateway registry

A workload-identity user entry has workload_identity: true and
auth_plugin: mysql_clear_password, with no static client password hash. The gateway
requires TLS before authentication. The client sends the short-lived Google ID token as
the clear-password response. The gateway validates it against the signed tenant binding
registry and then opens the tenant's separately configured upstream MySQL/MariaDB
connection. Do not use this mode on a plaintext listener.

## Redis gateway registry

A workload-identity user entry has workload_identity: true and no
client_password_sha256. The client sends the short-lived Google ID token as the Redis
AUTH password. The gateway requires TLS, verifies the token against the tenant binding,
and then authenticates to Redis using the configured tenant-specific upstream ACL user
and password. The upstream secret remains in the protected gateway registry.

## AWS, Entra and Vault

AWS Engine-node STS GetCallerIdentity attestation remains distinct from application
identity. Application-to-tenant AWS identity requires a separate workload assertion and
a tenant-scoped role trust policy. Microsoft Entra uses its directory tenant, issuer,
audience and object ID as the identity tuple. HashiCorp Vault and the cloud secret
managers are secret backends, not workload identity providers by themselves. Secret
references are not considered resolved until the runtime has authenticated to the
secret backend, retrieved a versioned value, applied rotation/revocation and recorded
a safe audit event.

## Fail-closed behavior and acceptance

Missing or invalid identity tokens must not fall back to static gateway credentials for
a registry entry explicitly marked workload_identity. Static-password entries retain
their existing authentication path. The Engine's local workload binding registry must
be delivered through authenticated, integrity-protected node configuration and freshness
checked before use. The 20-second authorization lease remains PostgreSQL-specific and
is not applied to other providers.

Live acceptance must independently test valid identity, wrong tenant, wrong audience,
wrong issuer, expired token, revoked binding, stale registry, missing token, and fallback
attempts against each declared provider version. Source presence and unit tests alone
do not establish production acceptance.
