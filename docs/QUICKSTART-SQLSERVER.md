# Microsoft SQL Server quickstart

The TDS 7.4 gateway checks the LOGIN7 principal and requested database before forwarding the session to SQL Server over verified TLS.

## 1. Clone and build

```powershell
git clone https://github.com/Proxima-Engine/proxima-engine.git
Set-Location .\proxima-engine
cargo build --locked --release -p proxima-engine --bin proxima-sqlserver-tds-gateway
```

## 2. Provision tenants

Create one SQL Server database and restricted login per tenant. Follow [SQL Server tenant principals](SQLSERVER_NATIVE_TENANCY.md) and keep passwords in a secret manager.

## 3. Configure the gateway

Create the version 1 JSON registry described in [SQL Server runtime configuration](SQLSERVER_NATIVE_TENANCY.md). Set the upstream hostname/port, certificate name, upstream CA, client certificate/key and tenant-to-login/database mappings. Set `PROXIMA_SQLSERVER_TDS_CONFIG` to the registry path and start the gateway using the customer deployment configuration.

## 4. Connect and verify

```powershell
sqlcmd -S tcp:127.0.0.1,14330 -d AGATA_tenant_a -U agata_tenant_a_app -N
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\test-sqlserver-tds-gateway.ps1
bash scripts/test-sqlserver-tenant-isolation-ci.sh
```

Use a disposable SQL Server instance to verify assigned login success, unassigned login rejection, database mismatch rejection and both TLS legs. Trust the gateway certificate; do not disable certificate validation.

**Next:** [Complete SQL Server guide](SQLSERVER_NATIVE_TENANCY.md) · [Deployment](DEPLOYMENT.md)


## 2A. Review the version 1 registry

The registry contains the listener address, upstream SQL Server host and port, upstream certificate name, CA path, gateway client certificate/key, and one mapping per tenant. Each mapping has a unique tenant ID, SQL Server login and database. Keep the registry and private keys in secret storage and exclude them from source control.

The listener defaults to loopback. To expose it on a non-loopback interface, both the signed runtime configuration's `allow_non_loopback` setting and the operator environment setting must explicitly permit it.

## 2B. Provision SQL Server logins

Create a dedicated database and login for each tenant using a controlled SQL Server administration identity. Set the login's default database and grant only the required application data permissions. Do not give application logins server roles, cross-database chaining or elevated database permissions. Store each password in a secret manager.

## 2C. Connect the application

Keep the application's existing SQL Server driver. Point it at the TDS gateway and enable encryption with certificate validation. The requested database must match the database assigned to the LOGIN7 username. Do not use a trust-server-certificate bypass in production.

## 2D. Acceptance checklist

- An assigned tenant login reaches only its assigned database.
- An unknown/unassigned login is rejected.
- A valid login requesting another tenant's database is rejected.
- Client TLS and upstream certificate verification both succeed.
- Tenant logins have no elevated server/database roles.
- Credential rotation and revocation are verified.

See [SQL Server TDS gateway](SQLSERVER_NATIVE_TENANCY.md) for the full registry schema, lifecycle operations, deployment integration and test procedures.


## Windows PowerShell: clone and build

Open PowerShell in the folder where you keep source repositories. Install Git, the stable Rust toolchain and Cargo first. For gateway providers, Docker Desktop is also required for the disposable database service used by the acceptance test.

```powershell
git clone https://github.com/Proxima-Engine/proxima-engine.git
Set-Location .\proxima-engine
cargo build --locked --release -p proxima-engine --bin proxima-sqlserver-tds-gateway
if ($LASTEXITCODE -ne 0) { throw "Proxima build failed" }
```

Run the command from the repository root. If you already cloned the repository, use `Set-Location` to enter the extracted `proxima-engine` directory instead of cloning a second copy. Keep generated credentials, certificates and local environment files outside Git.

## Microsoft SQL Server 2022 topology

~~~mermaid
flowchart LR
 App[SQL Server client] -->|TDS 7.4 / TLS| GW[Proxima TDS gateway]
 GW --> MAP[Login-to-tenant mapping]
 MAP --> DB[(SQL Server)]
 DB --> A[(Tenant A database)]
 DB --> B[(Tenant B database)]
~~~

The native acceptance runner starts SQL Server 2022 Developer Edition on 127.0.0.1:1433, provisions two tenant logins and databases, then verifies tenant-local reads and writes, cross-database denial, database-switch denial, restricted role membership, impersonation denial and invalid-password rejection. It requires Docker, OpenSSL and sqlcmd in the same Linux or WSL environment. This native database test is separate from the TDS gateway protocol test.

## Reproducible acceptance run

Run from the repository root after the provider service and required credentials described above are ready:

~~~bash
export MSSQL_SA_PASSWORD='REPLACE_WITH_DISPOSABLE_STRONG_PASSWORD'
bash scripts/test-sqlserver-tenant-isolation-ci.sh
~~~

## Troubleshooting

If SQL Server does not become ready, inspect Docker logs for the generated container and confirm the SA password satisfies SQL Server complexity requirements. If sqlcmd is missing, install Microsoft sqlcmd tools in the same shell environment running the script. Login failures should be checked against the generated tenant passwords and database login mappings. A successful connection to the other tenant database is a permission defect; inspect database users, grants and login mappings.

## Release checks

- Record the Engine commit, provider product/version and runtime configuration used by the test.
- Run the acceptance procedure against a disposable instance matching the deployment version.
- Verify tenant-local operations and cross-tenant denial using distinct tenant identities.
- Confirm native grants, roles, policies and TLS settings remain active after restart.
- Store credentials and private keys in the deployment secret manager; keep local files out of source control.

## Further reading

- [Provider runtime reference](PROVIDER_RUNTIME_REFERENCE.md)
- [Tenant isolation security model](TENANT_ISOLATION_SECURITY_MODEL.md)
- [Verification and test guide](VERIFICATION.md)
