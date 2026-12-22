# Oracle Database quickstart

The Oracle profile provisions a separate schema owner and application login per tenant. Application connections use the `PROXIMA_<TENANT>_APP` login, never the schema owner or provisioning identity.

## 1. Clone and build

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine
```

## 2. Generate tenant provisioning SQL

```rust
use proxima_engine::oracle_tenant::OracleTenant;

let tenant = OracleTenant::new("customer_01", &generated_secret)?;
for statement in tenant.provisioning_sql() {
    // Execute only with a separate Oracle administration connection.
    println!("{statement}");
}
let tenant_database_user = tenant.connect_user();
let tenant_database_password = tenant.application_password();
```

Execute the generated DDL using a separately authenticated Oracle administration connection. Store tenant passwords in a secret manager.

## 3. Verify against Oracle Free

```bash
export ORACLE_PASSWORD='disposable-test-secret'
bash scripts/test-oracle-tenant-isolation-ci.sh
bash scripts/test-oracle-operation-enforcement-ci.sh
```

The script provisions two schema owners and verifies tenant-local access, cross-schema data isolation and effective grants. It removes its disposable test container on exit.

**Next:** [Complete Oracle guide](ORACLE_TENANCY.md) · [Security](SECURITY.md)


## 2A. Prepare Oracle Free

Use a disposable Oracle Free 23 instance for acceptance. Keep the Oracle administration connection separate from tenant application connections. Confirm the USERS tablespace and the privileges available to the provisioning account before executing generated DDL.

## 2B. Apply the tenant schema

The generated statements create one schema owner per tenant with a bounded quota and only the schema object-creation privileges described in the full guide. Review the statements and execute them through the separately authenticated Oracle administration connection. Do not execute provisioning DDL as a tenant user. Store generated tenant passwords in a secret manager.

## 2C. Configure application pools

Create a separate connection pool for each tenant using `tenant.connect_user()` (the `_APP` login) and `tenant.application_password()` (the derived app password). Never connect application traffic as `tenant.username()` (the `_OWNER` schema owner). Resolve tenant membership on the trusted backend before selecting the pool. Do not share the provisioning identity with application processes, and do not use a single privileged account with a mutable CURRENT_SCHEMA as a tenant boundary.

## 2D. Acceptance checklist

- Each tenant can create and access objects in its own schema.
- A tenant cannot read another tenant's marker data.
- Tenant users have no DBA role, ANY privileges or unintended cross-schema object grants.
- Tenant credentials are stored and rotated securely.
- Backup, recovery and the required PDB/database isolation level are documented.

This profile is schema-per-tenant within one Oracle database/PDB; it is not database-per-tenant. See [Oracle Database tenant isolation](ORACLE_TENANCY.md) for the exact grants and verification assertions.


## Windows PowerShell: clone and build

Open PowerShell in the folder where you keep source repositories. Install Git, the stable Rust toolchain and Cargo first. For gateway providers, Docker Desktop is also required for the disposable database service used by the acceptance test.

```powershell
git clone https://github.com/Proxima-Engine/proxima-engine.git
Set-Location .\proxima-engine
cargo build --locked --release -p proxima-engine
if ($LASTEXITCODE -ne 0) { throw "Proxima build failed" }
```

Run the command from the repository root. If you already cloned the repository, use `Set-Location` to enter the extracted `proxima-engine` directory instead of cloning a second copy. Keep generated credentials, certificates and local environment files outside Git.

## Oracle Database 23 Free topology

~~~mermaid
flowchart LR
 App[Trusted application backend] --> Pool[Per-tenant connection pool]
 Pool -->|APP login| DB[(Oracle Free 23 / PDB)]
 DB --> A[Schema owner A]
 DB --> B[Schema owner B]
 Admin[Provisioning identity] -->|DDL and grants| DB
~~~

The acceptance scripts start disposable Oracle Free 23 containers and connect to FREEPDB1. The isolation suite creates separate tenant schema owners and checks own-schema access, cross-schema data denial, role activation and effective privileges. The operation-enforcement suite separately verifies write-only and delete-only application identities. Application pools must use the tenant APP login, not the schema owner. Run both suites to cover schema isolation and operation-level grants.

## Reproducible acceptance run

Run from the repository root after the provider service and required credentials described above are ready:

~~~bash
export ORACLE_PASSWORD='REPLACE_WITH_DISPOSABLE_STRONG_PASSWORD'
bash scripts/test-oracle-tenant-isolation-ci.sh
bash scripts/test-oracle-operation-enforcement-ci.sh
~~~

## Troubleshooting

If Oracle Free does not become ready, inspect container logs and allow the first database initialization to finish. ORA-01017 indicates a username/password or service-name mismatch; verify the FREEPDB1 connect string and secret. Tablespace or quota errors require checking USERS tablespace availability and owner quota. If an application login can read another schema, inspect DBA_TAB_PRIVS, DBA_SYS_PRIVS, DBA_ROLE_PRIVS and PUBLIC grants.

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
