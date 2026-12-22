# MongoDB quickstart

The MongoDB gateway binds each authenticated SCRAM-SHA-256 principal to one tenant database.

## 1. Clone and build

```bash
git clone https://github.com/Proxima-Engine/proxima-engine.git
cd proxima-engine
cargo build --locked --release -p proxima-engine --bin proxima-mongodb-gateway
```

## 2. Prepare tenant identities

Start a disposable MongoDB standalone service. Create one database and least-privilege user per tenant. Create `secrets/mongodb-identities.json` using the registry schema in [MongoDB guide](MONGODB_TENANT_ISOLATION.md). Prepare the gateway certificate/key and upstream CA files.

## 3. Configure and start

```bash
export PROXIMA_MONGODB_LISTEN_ADDR=127.0.0.1:27018
export PROXIMA_MONGODB_UPSTREAM_ADDR=127.0.0.1:27017
export PROXIMA_MONGODB_IDENTITY_REGISTRY=./secrets/mongodb-identities.json
export PROXIMA_MONGODB_TLS_CERT_FILE=./secrets/gateway-cert.pem
export PROXIMA_MONGODB_TLS_KEY_FILE=./secrets/gateway-key.pem
export PROXIMA_MONGODB_UPSTREAM_TLS=true
export PROXIMA_MONGODB_UPSTREAM_TLS_CA_FILE=./secrets/mongodb-ca.pem
./target/release/proxima-mongodb-gateway
```

Use the configured TLS server name and verify the upstream certificate. The customer Compose `mongodb` profile is also documented in the full guide.

## 4. Verify

Connect with a MongoDB driver using TLS and `directConnection=true`. Run `bash scripts/test-mongodb-tenant-isolation-ci.sh` against the disposable service to verify authentication, database binding, cross-database denial and rejected unsupported commands.

**Next:** [Complete MongoDB guide](MONGODB_TENANT_ISOLATION.md) · [Deployment](DEPLOYMENT.md)


## 2A. Create tenant database users

Create one MongoDB database and one upstream user per tenant. Assign each user a role scoped to its own database. Do not grant `root`, `readWriteAnyDatabase`, `dbAdminAnyDatabase` or cluster-wide privileges. The gateway identity registry contains the client username, tenant ID, database and auth source; it does not store upstream passwords.

A tenant maps to exactly one database, and one database cannot be assigned to multiple tenant IDs. Review the registry before starting the gateway.

## 2B. Configure TLS and Compose

Client-to-gateway TLS is mandatory. Mount the gateway certificate and private key, and configure the upstream CA file and certificate server name. The optional customer Compose `mongodb` profile is available for deployments that use the repository's customer Compose file. Create all referenced secret files before starting that profile.

## 2C. Application connection

Use the application's existing MongoDB driver pointed at the gateway. Enable TLS and `directConnection=true`; use the assigned tenant username and its upstream password. Resolve tenant membership on the trusted backend and select the matching credential. Do not expose tenant credentials or registry contents to browser clients.

## 2D. Acceptance checklist

- SCRAM-SHA-256 succeeds for an assigned tenant principal.
- The authenticated principal is bound to its configured database.
- Cross-database commands are denied.
- Unsupported commands and topology information that could bypass the boundary are rejected or sanitized as specified in the full guide.
- Client TLS and verified upstream TLS both succeed.
- Upstream MongoDB roles are database-scoped and least-privilege.

See [MongoDB tenant isolation](MONGODB_TENANT_ISOLATION.md) for the registry schema, complete Compose secret list, supported command behavior and test details.


## Windows PowerShell: clone and build

Open PowerShell in the folder where you keep source repositories. Install Git, the stable Rust toolchain and Cargo first. For gateway providers, Docker Desktop is also required for the disposable database service used by the acceptance test.

```powershell
git clone https://github.com/Proxima-Engine/proxima-engine.git
Set-Location .\proxima-engine
cargo build --locked --release -p proxima-engine --bin proxima-mongodb-gateway
if ($LASTEXITCODE -ne 0) { throw "Proxima build failed" }
```

Run the command from the repository root. If you already cloned the repository, use `Set-Location` to enter the extracted `proxima-engine` directory instead of cloning a second copy. Keep generated credentials, certificates and local environment files outside Git.

## MongoDB 8 gateway topology

~~~mermaid
flowchart LR
  App[MongoDB driver] -->|OP_MSG / SCRAM-SHA-256 / TLS| GW[Proxima MongoDB gateway]
  GW --> REG[Tenant identity registry]
  GW -->|dedicated SCRAM identity| MDB[(MongoDB 8)]
  MDB --> A[(tenant_a_db)]
  MDB --> B[(tenant_b_db)]
~~~

Start a disposable MongoDB 8 service with root authentication on 127.0.0.1:27017 before running the suite. Set PROXIMA_MONGODB_TEST_URI to its administrator URI; the runner provisions tenant_a_db and tenant_b_db, creates database-scoped SCRAM users, generates a short-lived gateway certificate and starts the gateway on 127.0.0.1:27018. The test exercises the MongoDB driver through the gateway, tenant-local reads, cross-database read/write denial, database enumeration controls, cursor continuation and rejection of unsupported transaction behavior.

## Reproducible acceptance run

Run from the repository root after the provider service and required credentials described above are ready:

~~~bash
cargo build --locked -p proxima-engine --bin proxima-mongodb-gateway
export PROXIMA_MONGODB_TEST_URI='mongodb://root:REPLACE_ME@127.0.0.1:27017/admin?authSource=admin&directConnection=true'
bash scripts/test-mongodb-tenant-isolation-ci.sh
~~~

## Troubleshooting

If the runner exits before starting the gateway, verify PROXIMA_MONGODB_TEST_URI and administrator authentication against 27017. If it cannot bind 27018, stop the process already using that port. If SCRAM fails, verify the username, password and authSource=admin values in the identity registry. The integration test's TLS bypass is limited to its disposable generated certificate; production clients must validate the gateway certificate.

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
