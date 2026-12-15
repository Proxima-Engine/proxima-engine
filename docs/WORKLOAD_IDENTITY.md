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
| MongoDB | Implemented as a Proxima pre-auth command before SCRAM for principals marked workload_identity_required | Google/Entra token is verified for the claimed tenant; the MongoDB SCRAM principal must resolve to that same tenant |
| Microsoft SQL Server | Implemented through a Proxima private LOGIN7 extension for configured principals | TLS-protected token is verified for the mapped tenant and stripped before forwarding LOGIN7 upstream |
| SQLite | Implemented by open_with_workload_identity | OIDC is checked before the tenant file is opened; callers must use this constructor |
| Oracle Database | Tenant-construction gate API available | new_with_workload_identity verifies the tenant before provisioning; every application session still needs to use the resulting tenant principal |
| Amazon DynamoDB | Tenant-binding gate API available; Google-to-AWS federation remains conditional | new_with_workload_identity verifies the Google token before role binding; AWS trust must independently allow the Google OIDC subject and LeadingKeys must remain scoped |
| Apache Cassandra | Tenant-construction gate API available | new_with_workload_identity verifies before provisioning; application sessions must use the tenant-bound role and must not bypass the gate |
| Elasticsearch | OIDC authorization helper available; HTTP client/session integration remains outstanding | Cluster OIDC realm and backend-role mapping are still required |
| OpenSearch | OIDC authorization helper available; HTTP client/session integration remains outstanding | Security-plugin JWT/OIDC domain and backend-role mapping are still required |

A provider must not be marked workload-identity complete merely because it can store a
binding or because a different provider runtime verifies the same token. Native provider
acceptance is required for each runtime/version profile.

## SQL Server TDS gateway extension

A SQL Server tenant binding can set workload_identity_required to true. A Proxima-aware
TDS client places the token in the LOGIN7 FeatureExt payload as the ASCII bytes
PROXIMA-OIDC:<JWT>, with the LOGIN7 extension length and offset fields set accordingly.
The client-to-gateway connection is already TLS-protected. The gateway verifies the
token against the mapped tenant before opening the upstream SQL Server connection,
then removes the private extension and updates the LOGIN7 packet length before
forwarding the login. SQL Server therefore receives only its normal database login
credentials. This is a Proxima-specific TDS client extension; ordinary TDS drivers do
not emit it unless their connection adapter is extended.

## MongoDB gateway pre-authentication

For a registry user marked workload_identity_required, the client must send a
Proxima-specific command before saslStart:

    { proximaAuthenticate: 1, tenant_id: "<tenant-id>", token: "<OIDC ID token>", $db: "admin" }

The command is accepted only once, before database authentication. The Engine verifies
the token against the exact tenant binding and retains only the tenant ID for the
connection. The subsequent MongoDB SCRAM-SHA-256 username must map to that same tenant.
The bearer token is not forwarded to MongoDB. This is a Proxima gateway extension; a
MongoDB driver integration must send the command before its normal SCRAM handshake.
MongoDB native OIDC authentication and SCRAM pass-through are not conflated.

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
a tenant-scoped role trust policy. The secret resolver uses STS AssumeRoleWithWebIdentity
with the caller's verified OIDC token and AWS_SECRETS_MANAGER_ROLE_ARN; the AWS IAM OIDC
provider and role trust policy must pin the expected issuer, audience and subject.

Microsoft Entra uses its directory tenant, issuer, audience and object ID as the identity
tuple. A Key Vault access token must have the vault audience. The resolver can use an
explicit AZURE_KEY_VAULT_ACCESS_TOKEN, the node's managed identity endpoint, or the
caller token only when AZURE_KEY_VAULT_USE_WORKLOAD_TOKEN=true and the token is valid for
the vault audience.

HashiCorp Vault is a secret backend, not a workload identity provider by itself. The
resolver supports Vault KV v2 references using VAULT_ADDR and either VAULT_TOKEN or a
JWT login role configured by VAULT_JWT_ROLE. The verified workload token is used for the
JWT login when a static Vault token is not configured.

The Engine exposes SecretResolver through the secret_manager module. resolve() requires
a provider key, tenant ID, manager, reference and explicit workload token; it verifies
the token for that tenant before retrieval. Supported managers are AWS Secrets Manager,
Google Secret Manager, Azure Key Vault and HashiCorp Vault. Google Secret Manager uses
GOOGLE_SECRET_MANAGER_ACCESS_TOKEN or the node's Google metadata identity. Azure uses
the access-token or managed-identity paths described above. Secret references are
versioned where the provider supports version pinning. Responses are capped at 1 MiB,
cached per tenant/reference for at most 30 seconds by default, and can be force-refreshed
or invalidated after a rotation event. Secret bytes are zeroized when the final in-memory
reference is dropped and are never written to disk or logged.

The resolver is now an Engine API, but the database-target configuration pipeline does
not yet automatically replace every encrypted credential with a secret-manager
reference. Each runtime integration must call resolve() before constructing its
provider-specific connection configuration and call refresh()/invalidate() when
credential rotation or revocation is acknowledged. Until that wiring and real provider
acceptance are complete, secret-manager support must be described as available retrieval
adapters, not automatic universal secret lifecycle management.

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
