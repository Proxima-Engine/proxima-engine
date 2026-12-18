# Oracle Database tenant isolation

## Support model

Proxima now separates the Oracle schema owner from the tenant application login. Each tenant has `PROXIMA_<TENANT>_OWNER` and `PROXIMA_<TENANT>_APP`. The owner creates and owns schema objects; the application login is the only identity used by tenant application connections. Do not distribute the schema-owner identity or its derived password.

The implementation is in `crates/proxima-engine/src/oracle_tenant.rs`. The trusted Oracle administration connection provisions both identities, then reconciles object grants from the signed `allowed_operations` policy.

## Privilege model

- The schema owner receives only the DDL system privileges needed to create tenant objects, with default roles disabled and no ANY/DBA privileges.
- The application identity receives exactly `CREATE SESSION`, no roles, and no grantable object privileges.
- `read` grants SELECT on tenant tables/views and SELECT on sequences.
- `write` grants INSERT and UPDATE on tenant tables/views and SELECT on sequences required for inserts.
- `delete` grants DELETE on tenant tables/views.
- Object grants outside the tenant schema, extra object grants, extra system privileges, roles, and grant-option privileges fail verification.

The tenant runtime secret is used as derivation input. `OracleTenant::application_password()` returns the derived application credential; `OracleTenant::connect_user()` / `application_username()` returns the `_APP` login. The schema-owner password is derived separately and remains inside the trusted provisioning lifecycle. Application code must never use `tenant.username()` or the schema-owner password.

## Reconciliation requirement

Oracle does not provide a simple default-object-grant equivalent that safely covers every future object without a schema DDL trigger. Therefore, the Engine re-enumerates tenant tables, views and sequences and reapplies the exact application grants during native provider reconciliation. After a tenant schema migration creates or changes objects, run reconciliation before allowing application traffic to use those objects. Verification fails if the current grants do not exactly match the requested policy.

## Rust usage

```rust
use proxima_engine::oracle_tenant::OracleTenant;

let tenant = OracleTenant::new("customer_01", &tenant_secret)?;
let application_username = tenant.connect_user();
// Use application_username + tenant_secret for the tenant connection pool.
// Provisioning and schema migrations use the trusted Oracle admin executor.
```

## Verification

Run the Rust tests:

```bash
cargo test -p proxima-engine oracle_tenant -- --nocapture
bash scripts/test-oracle-operation-enforcement-ci.sh
```

The existing `scripts/test-oracle-tenant-isolation-ci.sh` remains a baseline schema-isolation test. The custom-operation path additionally requires running native provider reconciliation against the target Oracle service and verifying app-user privileges for read-only, write-only, and delete-only policy assignments. Do not interpret the legacy owner-only integration script as proof of custom-operation enforcement.
