# MySQL quickstart

This runs the dedicated MySQL protocol gateway against a disposable MySQL 8 service.

## 1. Clone and build

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine --bin proxima-mysql-gateway
```

## 2. Start MySQL 8

```bash
docker run -d --name proxima-mysql -e MYSQL_ROOT_PASSWORD=proxima-mysql-local -p 127.0.0.1:3306:3306 mysql:8
docker exec proxima-mysql mysqladmin ping -uroot -pproxima-mysql-local --silent
```

## 3. Provision two tenants

Follow [MySQL gateway guide](MYSQL.md) to create separate tenant databases, restricted upstream accounts, client password verifiers and `secrets/mysql-identities.json`. Do not use a shared administrator identity for application traffic.

## 4. Start and connect

```bash
export PROXIMA_MYSQL_IDENTITY_REGISTRY=./secrets/mysql-identities.json
export PROXIMA_MYSQL_LISTEN_ADDR=127.0.0.1:3307
RUST_LOG=info ./target/release/proxima-mysql-gateway
```

In another terminal, confirm the gateway is listening:

```bash
nc -z 127.0.0.1 3307
mysql --protocol=TCP -h 127.0.0.1 -P 3307 -u tenant_a_app -p tenant_a
```

Repeat with Tenant B. Confirm each identity cannot access the other database. Use verified TLS and private networking before connecting remote upstreams.

## 5. Verify and stop

Run the two-tenant MySQL gateway acceptance suite:

```bash
bash scripts/test-mysql-gateways-ci.sh
```

Remove the local server with `docker rm -f proxima-mysql`.

**Next:** [Complete MySQL guide](MYSQL.md) · [Configuration](CONFIGURATION.md) · [Security](SECURITY.md)


## 3A. Understand the identity registry

The gateway registry maps each client-facing username to one immutable tenant ID, one database, an upstream URL, an authentication plugin and a one-way client password verifier. It stores no client plaintext password. Keep the registry in a private directory with restrictive filesystem permissions and exclude it from Git. Do not reuse an upstream database password as the client-facing password.

Use separate upstream accounts for Tenant A and Tenant B. Grant only the required database-level data operations. Do not grant global privileges, system-schema access, user administration or server administration. The requested database must exactly match the registry entry.

## 3B. Validate the connection path

The MySQL gateway is a separate executable from the PostgreSQL listener. Confirm the gateway process is listening on the configured address before connecting. The application keeps its MySQL driver and points it at the gateway. Keep the listener on loopback for local testing; use private networking and verified TLS for remote upstreams.

## 3C. Acceptance checklist

- Valid tenant credentials authenticate and map to the expected database.
- Invalid client passwords and unknown usernames are rejected.
- Tenant A cannot select or modify Tenant B's database.
- Database switching cannot escape the assigned tenant database.
- Upstream credentials are least-privilege and isolated per tenant.
- TLS and registry file permissions are verified before production.

See [MySQL gateway guide](MYSQL.md) for the complete registry schema, verifier generation, PowerShell commands, gateway configuration and integration verification.


## Windows PowerShell: clone and build

Open PowerShell in the folder where you keep source repositories. Install Git, the stable Rust toolchain and Cargo first. For gateway providers, Docker Desktop is also required for the disposable database service used by the acceptance test.

```powershell
git clone https://github.com/Proxima-Engine/proxima-engine.git
Set-Location .\proxima-engine
cargo build --locked --release -p proxima-engine --bin proxima-mysql-gateway
if ($LASTEXITCODE -ne 0) { throw "Proxima build failed" }
```

Run the command from the repository root. If you already cloned the repository, use `Set-Location` to enter the extracted `proxima-engine` directory instead of cloning a second copy. Keep generated credentials, certificates and local environment files outside Git.

## MySQL 8 gateway topology

~~~mermaid
flowchart LR
  App[MySQL application driver] -->|TLS / MySQL protocol| GW[Proxima MySQL gateway]
  GW --> REG[Identity registry]
  GW -->|tenant-specific upstream account| DB[(MySQL 8)]
  DB --> A[(tenant_a)]
  DB --> B[(tenant_b)]
~~~

The gateway authenticates the client username and password verifier, resolves the immutable tenant and database mapping, and opens the upstream session with that tenant's dedicated MySQL account. The requested database must match the registry entry. The acceptance runner expects MySQL on 127.0.0.1:3306 and starts the gateway on 127.0.0.1:3307. It exercises invalid authentication, cross-database reads and writes, USE denial, session binding and prepared statements.

## Reproducible acceptance run

Run from the repository root after the provider service and required credentials described above are ready:

~~~bash
cargo build --locked -p proxima-engine --bin proxima-mysql-gateway
PROXIMA_MYSQL_GATEWAY_SELECTION=mysql bash scripts/test-mysql-gateways-ci.sh
~~~

## Troubleshooting

A connection refusal on 3307 means the gateway did not start or the listener address differs from PROXIMA_MYSQL_LISTEN_ADDR. Check the gateway log and registry path. A failure to reach 3306 means the MySQL container is not ready or its published port is occupied. An authentication failure usually means the client verifier, auth plugin or upstream account password does not match the registry. A cross-database failure must be investigated in the registry mapping and upstream grants; do not solve it by granting global privileges.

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
