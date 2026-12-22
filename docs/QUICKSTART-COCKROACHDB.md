# CockroachDB quickstart

CockroachDB uses the Engine's PostgreSQL wire listener. Your application keeps its PostgreSQL-compatible driver.

## 1. Clone and build

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine --bin proxima-engine
```

## 2. Configure the CockroachDB endpoint

```dotenv
PROXIMA_LISTEN_ADDR=127.0.0.1:6432
PROXIMA_UPSTREAM_ADDR=cockroach.example:26257
PROXIMA_TENANT_ROLE_PREFIX=proxima_tenant_
PROXIMA_UPSTREAM_TLS_MODE=verify-full
PROXIMA_UPSTREAM_TLS_CA_FILE=/etc/proxima/tls/cockroach-ca.pem
PROXIMA_UPSTREAM_TLS_SERVER_NAME=cockroach.example
```

Create non-admin tenant roles and forced row-level-security policies as described in [CockroachDB guide](COCKROACHDB_COMPATIBILITY.md). Do not use root or cluster-admin credentials for tenant traffic.

## 3. Run and verify

```bash
RUST_LOG=info cargo run --release -p proxima-engine
bash scripts/test-cockroachdb-tenant-isolation-ci.sh
```

The acceptance script provisions a disposable CockroachDB 25.2 node and verifies tenant-local operations, cross-tenant filtering/write rejection and invalid-token rejection. Connect clients to `127.0.0.1:6432` with the signed tenant startup parameter described in the guide.

**Next:** [Complete CockroachDB guide](COCKROACHDB_COMPATIBILITY.md) · [Tenant isolation](TENANT_ISOLATION.md)


## 2A. Provision database-side tenant roles

Create one non-admin role per tenant using the `PROXIMA_TENANT_ROLE_PREFIX` naming convention and the normalized tenant identifier. Do not use `root`, cluster-admin, table-owner or any role that bypasses row-level security for application traffic.

For every tenant-bearing shared table, enable and force row-level security. Add tenant-specific `USING` and `WITH CHECK` policies, grant only required schema/table privileges and ensure views, functions, join targets and related tables do not expose cross-tenant data.

## 2B. Configure signed tenant context

The trusted backend issues a short-lived signed Proxima tenant token for the authenticated tenant and supplies it through the documented PostgreSQL startup parameter `proxima_tenant_token` (or the supported PGOPTIONS form). Do not accept an unsigned tenant label from the browser. Configure the upstream CA and certificate server name so CockroachDB TLS is verified.

## 2C. Application connection

Keep the existing PostgreSQL-compatible driver. Point it at the Proxima PostgreSQL listener, not directly at the CockroachDB SQL endpoint. The application must follow CockroachDB's transaction retry protocol for SQLSTATE `40001`; do not blindly replay arbitrary transactions in the proxy.

## 2D. Acceptance checklist

- Tenant A and Tenant B can access their own rows.
- Cross-tenant reads are filtered and cross-tenant writes are rejected.
- Missing, expired and invalid tenant tokens are rejected.
- Tenant roles cannot bypass RLS or administer the cluster.
- Upstream TLS validates the CockroachDB certificate.
- Transaction retry behavior is tested by the application.

See [CockroachDB compatibility guide](COCKROACHDB_COMPATIBILITY.md) for policy examples, transaction semantics and the complete real-service acceptance workflow.


## Windows PowerShell: clone and build

Open PowerShell in the folder where you keep source repositories. Install Git, the stable Rust toolchain and Cargo first. For gateway providers, Docker Desktop is also required for the disposable database service used by the acceptance test.

```powershell
git clone https://github.com/Proxima-Engine/proxima-engine.git
Set-Location .\proxima-engine
cargo build --locked --release -p proxima-engine --bin proxima-engine
if ($LASTEXITCODE -ne 0) { throw "Proxima build failed" }
```

Run the command from the repository root. If you already cloned the repository, use `Set-Location` to enter the extracted `proxima-engine` directory instead of cloning a second copy. Keep generated credentials, certificates and local environment files outside Git.

## CockroachDB 25.2+ topology

~~~mermaid
flowchart LR
  App[PostgreSQL-compatible driver] --> GW[Proxima PostgreSQL wire listener]
  GW --> CTX[Signed tenant context]
  GW -->|tenant role / TLS| CR[(CockroachDB cluster)]
  CR --> RLS[Row policies and SQL grants]
~~~

The acceptance runner creates a disposable CockroachDB 25.2+ cluster with node and client certificates, provisions two tenant SQL identities and starts the Engine listener on 127.0.0.1:16433. It verifies tenant-local reads, cross-tenant read filtering, cross-tenant insert and update denial, and rejection of an invalid tenant token. Use the PostgreSQL-compatible driver and CockroachDB transaction retry handling in the application.

## Reproducible acceptance run

Run from the repository root after the provider service and required credentials described above are ready:

~~~bash
bash scripts/test-cockroachdb-tenant-isolation-ci.sh
~~~

## Troubleshooting

A cluster startup timeout is usually a certificate, container readiness or host-port issue; inspect the runner output and Docker logs for the CockroachDB container. A TLS error means the client CA, server name or node certificate does not match. A tenant query returning another tenant's rows indicates a role, token-to-role mapping or row-policy defect; inspect the effective SQL role and row policy before retrying.

## Release checks

- Record the Engine commit, provider product/version and runtime configuration used by the test.
- Run the acceptance procedure against a disposable instance matching the deployment version.
- Verify tenant-local operations and cross-tenant denial using distinct tenant identities.
- Confirm the provider's native grants, roles, policies and TLS settings are active after restart.
- Store credentials and private keys in the deployment secret manager; keep local files out of source control.

## Further reading

- [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)
- [Tenant isolation security model](TENANT_ISOLATION_SECURITY_MODEL.md)
- [Verification and test guide](VERIFICATION.md)
