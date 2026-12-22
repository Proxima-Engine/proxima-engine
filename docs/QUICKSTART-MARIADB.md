# MariaDB quickstart

This runs the MySQL-compatible tenant gateway against MariaDB 11.4.

## 1. Clone and build

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine --bin proxima-mysql-gateway
```

## 2. Start MariaDB 11.4

```bash
docker run -d --name proxima-mariadb -e MARIADB_ROOT_PASSWORD=proxima-mariadb-local -p 127.0.0.1:3308:3306 mariadb:11.4
docker exec proxima-mariadb healthcheck.sh --connect --innodb_initialized
```

## 3. Provision tenant identities

Follow [MariaDB gateway guide](MARIADB.md) to create separate tenant databases and restricted upstream users, generate client verifiers and write `secrets/mysql-identities.json`. Keep the identity registry private and exclude it from Git.

## 4. Start and connect

```bash
export PROXIMA_MYSQL_IDENTITY_REGISTRY=./secrets/mysql-identities.json
export PROXIMA_MYSQL_LISTEN_ADDR=127.0.0.1:3307
RUST_LOG=info ./target/release/proxima-mysql-gateway
```

In another terminal, confirm the gateway is listening and connect Tenant A:

```bash
nc -z 127.0.0.1 3307
mysql --protocol=TCP -h 127.0.0.1 -P 3307 -u tenant_a_app -p tenant_a
```

Repeat with Tenant B. Run the MariaDB integration suite against the disposable service:

```bash
cargo test -p proxima-engine --test mariadb_gateway_integration -- --ignored
```

Verify tenant-local CRUD, cross-tenant denial and database-switch denial.

## 5. Stop

```bash
docker rm -f proxima-mariadb
```

**Next:** [Complete MariaDB guide](MARIADB.md) · [Configuration](CONFIGURATION.md) · [Security](SECURITY.md)


## 3A. Understand the identity registry

The MySQL-compatible gateway maps each client username to one immutable tenant ID and MariaDB database. The registry contains the upstream connection URL and a one-way client password verifier; it must not contain client plaintext passwords. Keep the file private, set restrictive filesystem permissions and exclude it from Git.

Use separate upstream MariaDB accounts for each tenant. Grant only required data operations on that tenant's database. Do not grant global privileges, system-schema access, account administration or server administration. The selected database must match the registry mapping.

## 3B. Validate the connection path

The gateway is a separate process from the PostgreSQL Engine listener. Keep the local listener on loopback during development. For remote MariaDB services, configure verified TLS and private networking. Applications continue using their existing MySQL-compatible driver and connect to the gateway address.

## 3C. Acceptance checklist

- Each tenant's valid client identity maps to its assigned MariaDB database.
- Invalid credentials and unknown users are rejected.
- Cross-tenant reads and writes are denied.
- Database-switch attempts are rejected.
- Upstream accounts cannot access the other tenant's database.
- TLS and registry permissions are checked before production.

See [MariaDB gateway guide](MARIADB.md) for the full registry format, password verifier generation, SQL provisioning, Windows commands and integration verification.


## Windows PowerShell: clone and build

Open PowerShell in the folder where you keep source repositories. Install Git, the stable Rust toolchain and Cargo first. For gateway providers, Docker Desktop is also required for the disposable database service used by the acceptance test.

```powershell
git clone https://github.com/Proxima-Engine/proxima-engine.git
Set-Location .\proxima-engine
cargo build --locked --release -p proxima-engine --bin proxima-mysql-gateway
if ($LASTEXITCODE -ne 0) { throw "Proxima build failed" }
```

Run the command from the repository root. If you already cloned the repository, use `Set-Location` to enter the extracted `proxima-engine` directory instead of cloning a second copy. Keep generated credentials, certificates and local environment files outside Git.

## MariaDB 11.4 gateway topology

~~~mermaid
flowchart LR
  App[MySQL-compatible application driver] -->|MySQL protocol / TLS| GW[Proxima MySQL gateway]
  GW --> REG[MariaDB tenant identity registry]
  GW -->|tenant-specific MariaDB account| DB[(MariaDB 11.4)]
  DB --> A[(tenant_a)]
  DB --> B[(tenant_b)]
~~~

The MariaDB acceptance path uses the MariaDB 11.4 service on 127.0.0.1:3308 and the Proxima MySQL-protocol gateway on 127.0.0.1:3307. MariaDB remains the upstream database: the runner provisions MariaDB databases and accounts, then verifies the gateway against that service. It checks tenant-local reads, denied cross-database reads and writes, database-switch denial, invalid client authentication and prepared statements. The MySQL and MariaDB test suites share the gateway executable but provision and test separate database services.

## Reproducible acceptance run

Run from the repository root after the provider service and required credentials described above are ready:

~~~bash
cargo build --locked -p proxima-engine --bin proxima-mysql-gateway
PROXIMA_MYSQL_GATEWAY_SELECTION=mariadb bash scripts/test-mysql-gateways-ci.sh
~~~

## Troubleshooting

If the runner reports that MariaDB is not ready, inspect docker logs proxima-mariadb and confirm port 3308 is available. If the gateway exits, inspect its log and verify the registry points to upstream port 3308 rather than the MySQL port 3306. If a tenant can select the other database, inspect MariaDB grants and the exact database value in that tenant's registry record.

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
