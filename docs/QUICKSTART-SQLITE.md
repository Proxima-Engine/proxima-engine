# SQLite quickstart

SQLite is embedded storage. The trusted application opens a private database file for the authenticated tenant through Proxima's native Rust module.

## 1. Clone and build

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine
```

## 2. Open a tenant database

```rust
use proxima_engine::sqlite_tenant::SqliteTenantDatabase;

let db = SqliteTenantDatabase::open_with_operations(
    "/var/lib/proxima/sqlite",
    "tenant-a",
    &["read".into(), "write".into()],
)?;
db.query("SELECT id, payload FROM records", [], |row| {
    Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
})?;
let payload = "tenant-scoped sample";
db.execute("INSERT INTO records(payload) VALUES (?1)", [&payload])?;
```

Tenant identity must come from trusted server-side authentication. Never accept a file path or tenant ID directly from an untrusted SQL client. Use a persistent volume and restrictive filesystem permissions. The adapter keeps the raw connection private; application code must use `query`, `query_row`, `execute`, and `execute_delete`. Schema migrations run only through a separate trusted migration path.

## 3. Verify

```bash
cargo test -p proxima-engine sqlite_tenant
```

The tests cover physical file separation, path traversal, symlink rejection and Unix file permissions. Follow the full guide for WAL-aware backup and recovery.

**Next:** [Complete SQLite guide](SQLITE_TENANCY.md) · [Architecture](ARCHITECTURE.md)


## 2A. Set the persistent storage root

Choose a directory on a persistent local volume that is writable only by the trusted application process. The module creates one tenant directory and SQLite file under this root. Do not place the directory under a public web root or a path writable by unrelated services.

Example storage layout:

```text
/var/lib/proxima/sqlite/
  tenant-a/tenant.sqlite
  tenant-b/tenant.sqlite
```

## 2B. Bind identity in the application

Authenticate the user and resolve organization and tenant membership before opening the database. Pass only the trusted tenant identifier and signed operation allow-list to `SqliteTenantDatabase::open_with_operations`. Never accept a filesystem path, tenant identifier or database filename directly from a browser or untrusted SQL client. Keep each connection bound to its original tenant for its full lifetime.

## 2C. Operate and back up safely

The module applies path validation and filesystem protections, enables foreign keys, disables trusted schema, enables secure deletion and WAL journaling, and uses a bounded busy timeout. Keep the root directory and its contents protected by OS permissions. Use separate OS identities or volumes when a stronger infrastructure boundary is required.

Use SQLite's online backup API or a quiesced consistent backup that includes WAL state. Copying only the main database file while WAL is active is not a valid backup procedure.

## 2D. Acceptance checklist

- Tenant A and Tenant B open different physical database files.
- Path traversal and symlink attempts are rejected.
- Files and directories have restrictive permissions on Unix.
- Tenant identity comes from trusted server-side authorization.
- Backup and restore are tested with WAL state included.

See [SQLite tenant isolation](SQLITE_TENANCY.md) for the storage layout, hardening controls and full verification details.


## Windows PowerShell: clone and build

Open PowerShell in the folder where you keep source repositories. Install Git, the stable Rust toolchain and Cargo first. For gateway providers, Docker Desktop is also required for the disposable database service used by the acceptance test.

```powershell
git clone https://github.com/Proxima-Engine/proxima-engine.git
Set-Location .\proxima-engine
cargo build --locked --release -p proxima-engine
if ($LASTEXITCODE -ne 0) { throw "Proxima build failed" }
```

Run the command from the repository root. If you already cloned the repository, use `Set-Location` to enter the extracted `proxima-engine` directory instead of cloning a second copy. Keep generated credentials, certificates and local environment files outside Git.

## SQLite tenant files topology

~~~mermaid
flowchart LR
 Auth[Trusted application authorization] --> API[SqliteTenantDatabase API]
 API -->|tenant ID and operation allow-list| Resolve[Path resolver]
 Resolve --> A[(tenant-a / tenant.sqlite)]
 Resolve --> B[(tenant-b / tenant.sqlite)]
 OS[Filesystem permissions] --> A
 OS --> B
~~~

SQLite is opened in-process through the Rust tenant module. The trusted backend resolves tenant membership and passes the tenant ID plus signed operation allow-list to SqliteTenantDatabase::open_with_operations. The module derives the tenant file location beneath the configured root and applies path validation, symlink checks, restrictive file permissions, foreign-key enforcement, secure deletion and WAL journaling. There is no TCP database listener to expose or probe.

## Reproducible acceptance run

Run from the repository root after the provider service and required credentials described above are ready:

~~~bash
cargo test --locked -p proxima-engine sqlite_tenant
~~~

## Troubleshooting

A missing-database error usually means the configured tenant root does not exist or the process cannot create the tenant directory. Permission errors require checking the service account's ownership and directory mode. A busy error should be investigated through concurrent writer behavior and the configured busy timeout. For backup failures, use SQLite's online backup API or quiesce the database and include WAL state; copying only the main file while WAL is active can lose committed data.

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
