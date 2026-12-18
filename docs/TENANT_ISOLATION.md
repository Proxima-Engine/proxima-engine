# Tenant isolation: PostgreSQL roles, signed context, and RLS

This guide configures two tenant roles, enables PostgreSQL Row-Level Security (RLS), signs tenant context, and sends each tenant through Proxima Engine. It finishes with positive and negative SQL checks so the database boundary is visible and reproducible.

Run the commands against the disposable local database from the [Quickstart](QUICKSTART.md).

## 1. Create two tenant roles and an RLS-protected table

Run from the repository root:

```bash
docker compose -f compose.dev.yaml exec -T postgres psql -U proxima -d appdb <<'SQL'
DROP SCHEMA IF EXISTS tenant_demo CASCADE;
DROP ROLE IF EXISTS proxima_tenant_tenant_a;
DROP ROLE IF EXISTS proxima_tenant_tenant_b;

CREATE ROLE proxima_tenant_tenant_a LOGIN PASSWORD 'tenant-a-password' NOSUPERUSER NOBYPASSRLS;
CREATE ROLE proxima_tenant_tenant_b LOGIN PASSWORD 'tenant-b-password' NOSUPERUSER NOBYPASSRLS;

CREATE SCHEMA tenant_demo;
CREATE TABLE tenant_demo.records (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id text NOT NULL,
  secret text NOT NULL
);

INSERT INTO tenant_demo.records (tenant_id, secret)
VALUES ('tenant_a', 'A-secret'), ('tenant_b', 'B-secret');

ALTER TABLE tenant_demo.records ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_demo.records FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_a_isolation ON tenant_demo.records
  FOR ALL TO proxima_tenant_tenant_a
  USING (tenant_id = 'tenant_a')
  WITH CHECK (tenant_id = 'tenant_a');
CREATE POLICY tenant_b_isolation ON tenant_demo.records
  FOR ALL TO proxima_tenant_tenant_b
  USING (tenant_id = 'tenant_b')
  WITH CHECK (tenant_id = 'tenant_b');

GRANT USAGE ON SCHEMA tenant_demo TO proxima_tenant_tenant_a, proxima_tenant_tenant_b;
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_demo.records TO proxima_tenant_tenant_a, proxima_tenant_tenant_b;
GRANT USAGE, SELECT ON SEQUENCE tenant_demo.records_id_seq TO proxima_tenant_tenant_a, proxima_tenant_tenant_b;
SQL
```

The roles are ordinary PostgreSQL logins, not superusers, and do not have `BYPASSRLS`. Each role receives a policy that limits its access to its own tenant identifier.

## 2. Enable tenant-token enforcement

Generate a strong local signing key:

```bash
openssl rand -hex 32
```

For the local CLI path, run `python scripts/agata.py init` and copy the literal `tenant_signing_key` from `.proxima-dev/dev-config.json` into the Engine environment as `PROXIMA_TENANT_SIGNING_KEY`. Treat the key as a secret.

For the Compose Engine, export the key before recreating the Engine container:

```bash
export PROXIMA_TENANT_SIGNING_KEY='<same-local-key>'
docker compose -f compose.dev.yaml up -d --build --force-recreate engine
```

The trusted service that signs tenant tokens must use the same key. Keep the signing key on trusted server-side infrastructure; never place it in browser or mobile code.

## 3. Mint short-lived tenant tokens

For Tenant A:

```bash
export PROXIMA_TENANT_SIGNING_KEY='<same-local-key>'
TENANT_TOKEN_A=$(python scripts/agata.py token --tenant tenant_a --ttl 300)
```

For Tenant B:

```bash
TENANT_TOKEN_B=$(python scripts/agata.py token --tenant tenant_b --ttl 300)
```

The token format is:

```text
v1.<tenant_id>.<expiry_unix_seconds>.<hex_hmac_sha256>
```

The HMAC-SHA256 signature covers the exact string `v1.<tenant_id>.<expiry_unix_seconds>`. Tenant IDs may contain ASCII letters, numbers, hyphens, and underscores. The Engine rejects expired, malformed, or incorrectly signed tokens.

In an application, mint tokens only on a trusted server after verifying the authenticated user's tenant membership.

## 4. Connect as Tenant A through Proxima

The Engine derives the upstream PostgreSQL role from the verified tenant ID. The client connects to the proxy as `proxima` and supplies the password for the mapped tenant role:

```bash
PGPASSWORD='tenant-a-password' PGOPTIONS="-c proxima_tenant_token=$TENANT_TOKEN_A" \
  psql "host=127.0.0.1 port=6432 dbname=appdb user=proxima sslmode=disable" \
  -c "SELECT tenant_id, secret FROM tenant_demo.records;"
```

Expected result: only `tenant_a | A-secret`.

Check the cross-tenant read:

```bash
PGPASSWORD='tenant-a-password' PGOPTIONS="-c proxima_tenant_token=$TENANT_TOKEN_A" \
  psql "host=127.0.0.1 port=6432 dbname=appdb user=proxima sslmode=disable" \
  -c "SELECT count(*) FROM tenant_demo.records WHERE tenant_id = 'tenant_b';"
```

Expected result: `0`.

Check the cross-tenant write:

```bash
PGPASSWORD='tenant-a-password' PGOPTIONS="-c proxima_tenant_token=$TENANT_TOKEN_A" \
  psql "host=127.0.0.1 port=6432 dbname=appdb user=proxima sslmode=disable" \
  -c "INSERT INTO tenant_demo.records (tenant_id, secret) VALUES ('tenant_b', 'denied');"
```

Expected result: PostgreSQL rejects the insert under the RLS policy.

## 5. Connect as Tenant B

```bash
PGPASSWORD='tenant-b-password' PGOPTIONS="-c proxima_tenant_token=$TENANT_TOKEN_B" \
  psql "host=127.0.0.1 port=6432 dbname=appdb user=proxima sslmode=disable" \
  -c "SELECT tenant_id, secret FROM tenant_demo.records;"
```

Expected result: only `tenant_b | B-secret`.

## 6. What the tests verify

- A valid signed tenant token is checked during PostgreSQL connection startup.
- The Engine maps the verified tenant ID to the configured tenant-role prefix.
- The private token startup option is removed before the startup packet is forwarded.
- Tenant A and Tenant B receive their own PostgreSQL role and RLS policy.
- Cross-tenant reads return zero rows.
- Cross-tenant writes are rejected by PostgreSQL.
- Missing or invalid tenant context is rejected when `PROXIMA_TENANT_SIGNING_KEY` is configured.

## 7. Verify connection pooling

Run the dedicated [PgBouncer tenant-pool integration test](../scripts/test-pgbouncer-pooling.sh):

```bash
bash scripts/test-pgbouncer-pooling.sh
```

The test starts an isolated Compose project, sends Tenant A and Tenant B through Proxima Engine and PgBouncer transaction pooling, and checks five sequential connections per tenant. Each tenant's connections reuse the same backend PID; the two tenant roles use distinct backend PIDs and separate PgBouncer pools. It also checks cross-tenant read/write denial and missing/invalid token rejection.

The same test runs in the repository's GitHub Actions workflow. The earlier local execution record is available in [PgBouncer transaction-pooling evidence](../evidence/pgbouncer-transaction-pooling.txt).

## Operational requirements

- Use a disposable database with synthetic tenant records for this walkthrough.
- Keep tenant roles non-superuser and without `BYPASSRLS`.
- Apply RLS policies to every tenant-scoped table and every relevant operation.
- Protect the token-signing key and issue tokens only after trusted application authorization.
- Keep direct privileged database paths outside ordinary application traffic.
- Use verified TLS and restricted network access for deployed environments.
- Repeat positive and negative tests after changing roles, grants, policies, drivers, proxy settings, or pool configuration.

See [Security](SECURITY.md), [Deployment](DEPLOYMENT.md), and [Verification](VERIFICATION.md).


## Formal identity, tenant-binding and session invariants

The Engine security model treats authenticated identity, organization membership, tenant assignment and physical database sessions as separate authorization facts. A session is admitted only after the caller's signed tenant context is verified and the tenant is assigned to the Engine's trusted configuration. A tenant identity change must not inherit an already-open physical session; close the old session and establish a new tenant-bound connection. Revocation, expiry and identity clearing invalidate the authorization context rather than allowing a previously authenticated connection to continue under stale identity.

The executable reference model in the managed Agata Proxima repository explores a bounded state space for these transitions and checks the stated invariants. It is a repeatable finite-state reference model, not a theorem-prover proof of all production code, all concurrency schedules or every database provider. Provider-specific integration and adversarial tests remain the evidence for the actual runtime boundary.

## Cloud-managed tenant-token revocation and session freshness

For enrolled Proxima Engine nodes, the Agata Proxima Cloud Control Plane is the durable authority for issued PostgreSQL tenant-token fingerprints and revocation records. The Engine computes a SHA-256 fingerprint of the exact signed token; the raw token is not stored in the revocation ledger. Token issuance fails closed if its fingerprint cannot be persisted. Credential rotation revokes prior unexpired tokens before a replacement credential is returned.

An organization owner or administrator can revoke the tenant's previously issued, unexpired tokens through the authenticated Cloud API. The operation is organization-scoped, CSRF-protected, role-checked and audited. The API response means that the Cloud revocation record was committed; it does not mean every disconnected node has already acknowledged it.

### Signed node synchronization

Enrolled nodes authenticate snapshot requests with their enrolled 32-byte HMAC-SHA256 node key. The Control Plane resolves the organization from the enrolled node record, validates node eligibility, heartbeat freshness, request timestamp and a replay-protected nonce, then returns a signed, sorted snapshot of active revoked-token fingerprints. The Engine verifies the node and organization bindings, timestamp, nonce, fingerprint format, response signature and snapshot digest before applying the snapshot.

After applying a snapshot, the Engine sends a signed acknowledgement containing the snapshot timestamp, digest and revoked-token count. The Control Plane accepts it only when it matches the latest snapshot issued to that node, and persists the per-node acknowledgement. Fleet status distinguishes an acknowledged fresh snapshot from a pending acknowledgement, a stale snapshot and a node that has not yet acknowledged any snapshot. A healthy process heartbeat alone is not evidence of revocation synchronization.

### Bounded freshness and fail-closed behavior

The enrolled PostgreSQL tenant-token path uses these controls:

| Control | Value | Security meaning |
|---|---:|---|
| Snapshot polling cadence | 5 seconds | Normal interval between attempts to retrieve current revocation state |
| Authorization lease | 20 seconds | Maximum age of a verified snapshot that may authorize tenant sessions |
| Freshness watchdog | 1 second | Runtime cadence for checking and enforcing lease expiry |
| Snapshot/acknowledgement HTTP timeout | 8 seconds | Maximum duration of an individual HTTP operation |

The lease clock is anchored to the start of the signed snapshot request. Response latency cannot extend the authorization window: a response arriving after the lease is discarded. Before the first valid snapshot, enrolled tenant-session admission is denied. If the Control Plane becomes unreachable, the last verified snapshot is usable only until its lease expires. On expiry, the Engine denies new PostgreSQL tenant sessions and cancels all active registered PostgreSQL tenant sessions. Admission resumes only after a new snapshot is verified and applied.

The five-second polling cadence is not a remote-revocation guarantee. The security bound is the 20-second authorization lease measured from the start of the last accepted pull request, plus runtime scheduling delay. The one-second watchdog is a check cadence, not a hard real-time scheduling guarantee. No distributed system can deliver a new remote revocation to a disconnected node at the instant it is committed; the lease prevents that disconnection from preserving tenant authorization indefinitely.

### Provider scope

The signed token-fingerprint protocol above applies to the PostgreSQL tenant-token authentication and relay path. It does not revoke arbitrary credentials directly inside every database product. MySQL, MariaDB, CockroachDB, MongoDB, Redis, SQL Server, SQLite, Oracle, DynamoDB, Cassandra and Elasticsearch and OpenSearch continue to use their provider-specific identity, tenant-binding, privilege and revocation controls. Do not interpret the PostgreSQL token ledger as universal native-credential revocation.

### Metrics and operational evidence

The Engine's Prometheus endpoint exposes `proxima_engine_tenant_revocation_snapshots_applied_total`, `proxima_engine_tenant_revocation_snapshot_acknowledgements_total`, `proxima_engine_tenant_revocation_snapshot_lease_expirations_total`, `proxima_engine_tenant_revocation_snapshot_last_success_timestamp_seconds`, `proxima_engine_tenant_revocation_snapshot_age_seconds`, `proxima_engine_tenant_revocation_snapshot_present` and `proxima_engine_tenant_revocation_snapshot_fresh`. Cloud Fleet reports the latest issued and acknowledged snapshot metadata separately. An acknowledgement is an authenticated statement from the enrolled Engine process that it applied the snapshot; it is not independent remote attestation of the host or proof against a compromised Engine binary.

For deployment, keep node identity and signing keys in protected secret storage, use HTTPS outside explicit loopback development, restrict the metrics listener to trusted monitoring, and verify the enrolled node's snapshot freshness and acknowledgement state as part of operations. The exact Cloud API contract and managed runtime release must be kept version-compatible.


### Cloud dashboard operations

Organization owners and administrators can open **Tenants → Revoke tenant tokens**, select an active tenant, enter an 8–500 character audit reason and confirm the action. The dashboard invokes the organization-scoped revocation API. A success message is shown only after the revocation update and audit event have committed atomically. The response reports the number of active, unexpired token fingerprints revoked and explicitly reports that node synchronization is pending; it does not claim that every node has already applied the snapshot.

Open **Node Management → Tenant revocation synchronization** to see aggregate counts for fresh snapshots, pending acknowledgements, stale/fail-closed nodes and nodes awaiting their first snapshot. The Fleet table refreshes every ten seconds and shows the issued and acknowledged snapshot metadata per node. Use the Prometheus metrics above for time-series alerting and external monitoring.

A node that has never enrolled does not run the Cloud revocation poller. An enrolled node missing its required pull URL or signing identity refuses startup rather than silently operating without revocation enforcement.
