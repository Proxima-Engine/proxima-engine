# Workload identity verification

Proxima Engine verifies provider-issued workload identities against Cloud-authorized tenant bindings. Provider identity is an additional admission check; it does not replace the signed Agata tenant token or the Engine's tenant-isolation policy.

## Supported providers

| Provider | Engine verification | Cloud activation |
|---|---|---|
| Google Cloud | RS256 OIDC token; pinned Google issuer, exact audience and service-account email | Owner/admin submits a short-lived Google-issued ID token |
| Microsoft Entra ID | RS256 OIDC token; directory-pinned issuer/JWKS, exact audience, `tid` and `oid` | Owner/admin submits a Microsoft-issued workload token; directory is inherited from the existing organization Entra connection |
| AWS IAM | Runtime identity through STS `GetCallerIdentity`; exact account and role comparison | Enrolled Engine node sends a nonce-protected HMAC attestation |

A binding is created disabled and pending. Only verified, enabled bindings from the authenticated, HMAC-signed Cloud node configuration are admitted. A caller-supplied tenant ID or binding ID is never sufficient authorization.

## PostgreSQL admission

The current client admission integration is the PostgreSQL wire-protocol session path. A client supplies the Cloud binding ID, the provider token for Google or Entra, and the normal Cloud-signed Proxima tenant token:

```text
proxima_workload_identity_binding=<cloud-binding-uuid>
proxima_workload_identity_token=<provider-issued-oidc-token>
proxima_tenant_token=<cloud-signed-tenant-token>
```

The workload parameters may also be supplied through libpq `options` using `-c key=value`. Duplicate parameters are rejected and private workload parameters are removed before startup is forwarded to PostgreSQL.

The Engine verifies the provider token against the binding's configured issuer, audience and subject. For Entra, the binding carries `provider_tenant_id` separately from Agata's `tenant_id`; the token's `tid` and `oid` must match the registered directory and object ID. The Cloud-signed tenant token must independently resolve to the same Agata tenant as the workload binding. Missing, unknown, stale, revoked or mismatched bindings fail closed.

## Redis admission

The Redis gateway accepts the Agata workload extension after authenticating the configured Redis principal:

```text
AUTH <username> <password> <cloud-binding-uuid> [provider-issued-token]
```

For AWS IAM, omit the provider token because the Engine verifies the runtime role through STS. For Google Cloud and Microsoft Entra, supply the provider-issued OIDC token. The gateway resolves the Agata tenant from the authenticated Redis principal, verifies that the Cloud binding authorizes that same tenant, and consumes the workload token locally; it never forwards the token to Redis upstream. When `PROXIMA_WORKLOAD_IDENTITY_REQUIRED=true`, standard AUTH without the workload extension is rejected. A workload-bound Redis session rechecks its binding against the fresh Cloud snapshot before each command and closes when the binding is revoked or the snapshot lease expires.

**Scope boundary:** PostgreSQL startup, Redis AUTH, MongoDB post-SCRAM admission and MySQL/MariaDB query admission have client-session integrations. SQLite exposes an authorized open API that checks the Cloud workload binding before touching the tenant file. SQL Server exposes an authorized tenant-principal constructor, but its TDS gateway has no protocol-defined workload-token carrier; when `PROXIMA_WORKLOAD_IDENTITY_REQUIRED=true`, it rejects connections rather than treating LOGIN7 database authentication as workload identity. Oracle, DynamoDB, Cassandra, Elasticsearch and OpenSearch expose authorized tenant-construction/role-generation APIs, but their native adapters are reconciliation/provisioning components, not complete request gateways. These APIs must be called by the application request path before opening a provider session or performing data access. These six native provider paths and SQL Server TDS still require gateway wiring and provider-specific integration tests before Phase C can be declared complete.

## MongoDB admission

After native MongoDB SCRAM-SHA-256 authentication completes, the client must issue a Proxima-only command on the `admin` database:

```javascript
{ proximaWorkloadIdentity: 1, bindingId: "<cloud-binding-uuid>", providerToken: "<provider-issued-token>", $db: "admin" }
```

Omit `providerToken` only for AWS IAM runtime identity. The gateway consumes this command locally and does not forward its binding ID or provider token to MongoDB. The authenticated gateway principal selects the Agata tenant; the Cloud binding must authorize that same tenant. When `PROXIMA_WORKLOAD_IDENTITY_REQUIRED=true`, MongoDB data commands are rejected until this admission succeeds. Each subsequent data command reloads the signed snapshot and checks that the binding remains active for the principal's tenant; a missing, stale or revoked binding closes the session.

## MongoDB admission

After native MongoDB SCRAM-SHA-256 authentication completes, issue a Proxima-only command on the `admin` database:

```javascript
{ proximaWorkloadIdentity: 1, bindingId: "<cloud-binding-uuid>", providerToken: "<provider-issued-token>", $db: "admin" }
```

Omit `providerToken` only for AWS IAM runtime identity. The gateway consumes this command locally and never forwards its binding ID or provider token to MongoDB. When `PROXIMA_WORKLOAD_IDENTITY_REQUIRED=true`, MongoDB data commands are denied until admission succeeds. Each later data command reloads the signed snapshot and verifies that the binding remains active for the authenticated principal's tenant; a missing, stale or revoked binding closes the session.

## MySQL and MariaDB admission

After native MySQL/MariaDB password authentication succeeds, send this Proxima-only query before application queries or prepared statements:

```sql
PROXIMA WORKLOAD IDENTITY <cloud-binding-uuid> [provider-issued-token]
```

Omit the token only for AWS IAM runtime identity. The gateway consumes the statement locally and never forwards it to the database. The tenant is taken from the authenticated gateway principal, not from client-supplied SQL. When `PROXIMA_WORKLOAD_IDENTITY_REQUIRED=true`, normal queries, prepared statements and execution are denied until admission succeeds. The signed snapshot is checked again before each query and prepared-statement operation; stale or revoked bindings fail closed.

## Native provider admission APIs

The following library entry points verify a fresh signed Cloud binding and compare its Agata tenant UUID with the tenant already resolved by trusted application code before constructing the provider-scoped object:

- SQLite: `SqliteTenantDatabase::open_authorized` performs identity admission before creating or opening the tenant file.
- SQL Server: `SqlServerTenant::new_authorized` checks the Cloud binding before constructing a tenant login. This does not add an identity carrier to TDS LOGIN7; the TDS gateway rejects connections when workload identity is required until a protocol-safe carrier and session enforcement are implemented.
- Oracle: `OracleTenant::new_authorized` checks the Agata tenant UUID before constructing the schema-owner identity.
- Cassandra: `CassandraTenant::new_authorized` checks the Agata tenant UUID before constructing the role/keyspace identity.
- DynamoDB: `DynamoTenant::new_authorized` checks the Agata tenant UUID before constructing the partition-key/IAM scope.
- Elasticsearch: `elasticsearch_role_descriptor_authorized` checks the Agata tenant UUID before producing the Elasticsearch DLS/FLS role descriptor.
- OpenSearch: `opensearch_role_descriptor_authorized` checks the Agata tenant UUID before producing the OpenSearch Security role descriptor.

These are explicit admission APIs, not automatic interception of arbitrary provider SDK calls. Applications must not call the unauthenticated constructors on request paths where workload identity is mandatory. Native adapter reconciliation alone does not prove that every application request passed workload identity admission.

## Provider behavior

### Google Cloud

The Engine verifies the Google-issued RS256 ID token using Google's published signing keys. It checks the exact issuer `https://accounts.google.com`, audience, expiry/not-before claims and registered service-account identity. Cloud additionally checks `email_verified` and the active organization-owned tenant before activating the binding. The service-account email is the registered subject; the JWT `sub` is not treated as an email address.

### Microsoft Entra ID

The Engine pins issuer and JWKS discovery to the configured directory tenant and validates RS256 signature, issuer, audience, expiry, `tid` and registered `oid`. The directory tenant identifier is distinct from the Agata tenant identifier. Cloud derives the directory and issuer from the organization's existing Entra OIDC connection; workload registration does not create a second human sign-in flow.

### AWS IAM

The Engine uses its runtime credential chain to call STS `GetCallerIdentity`. The returned assumed-role ARN must match the exact registered account and role. IAM role paths that cannot be unambiguously matched are rejected. Pending AWS bindings are attestation candidates only; they are never admitted as active session identities. The Engine signs a nonce-protected attestation with its enrolled node key, and Cloud checks the signature, nonce, heartbeat freshness, organization ownership and exact role before activation.

An STS identity match does not prove DynamoDB item-level tenant isolation. DynamoDB continues to rely on its existing tenant-specific IAM role and `dynamodb:LeadingKeys` condition.

## Signed configuration, freshness and revocation

Cloud distributes verified bindings only in the authenticated, HMAC-signed node configuration. The Engine atomically replaces its active binding set after validating the bundle. Removed bindings are returned to the session registry so sessions associated with those bindings can be cancelled.

The Engine refreshes the signed configuration on its normal 30-second polling interval. If no authenticated refresh succeeds within the 90-second authorization lease, it clears workload bindings and cancels their active sessions; new workload-identity sessions fail closed. Sessions also remain bounded by signed tenant-token expiry and the existing tenant revocation controls.

## Protected secret references

Cloud stores secret-manager identifiers and opaque resource references, never secret values. The Engine resolves references only for an active, verified binding:

- AWS Secrets Manager — AWS SDK default credential chain.
- Google Secret Manager — Google workload/metadata identity; use `projects/{project}/secrets/{name}/versions/{version}`.
- Azure Key Vault — managed-identity token; use the HTTPS secret resource URL.
- HashiCorp Vault — `VAULT_ADDR` and `VAULT_TOKEN`; use a KV v2 reference such as `secret/data/app/db#password`.

Retrieval is performed per call, response size is capped at 1 MiB, and returned bytes are held in a zeroizing in-memory `SecretValue` with optional provider version metadata. Do not log or persist secret bytes. Configure the Engine node's native runtime identity or Vault token with the minimum required permissions.

## Library API

The Engine library exports `WorkloadIdentityExpectation`, `WorkloadIdentityProvider`, `VerifiedWorkloadIdentity`, `verify_oidc_workload_token`, `verify_aws_runtime_principal`, `WorkloadIdentityBinding`, `WorkloadIdentityRegistry`, and `SecretValue` / `secret_manager::resolve_secret`.

## Verification

Run the local checks from the repository root:

```bash
cargo fmt --all -- --check
cargo test -p proxima-engine workload_identity
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Then perform customer-environment acceptance with real provider credentials:

1. Verify a token issued to the registered Google service account and audience.
2. Verify a token issued by the registered Entra directory for the exact object ID and audience.
3. Run the Engine under the registered AWS IAM role and confirm Cloud accepts its signed STS attestation.
4. Attempt cross-organization and cross-tenant substitutions; each must be rejected.
5. Revoke a binding and confirm new sessions are denied and existing sessions are cancelled after signed configuration reconciliation.
6. Verify secret retrieval, rotation and least-privilege access using each customer's actual cloud policies.

Mocks and local-only JWTs are useful for unit tests; they are not evidence of live provider acceptance. CI cannot prove access to a customer's cloud account or secret store.
