# Zero-trust tenant session enforcement

This document describes the Engine-side implementation of tenant-token revocation and bounded authorization freshness. The Cloud Control Plane is the durable authority for issued-token fingerprints and revocation records; the customer-deployed Engine verifies signed snapshots and enforces them locally.

## Runtime security boundary

For a tenant-authenticated PostgreSQL connection, the Engine derives a SHA-256 fingerprint from the exact signed tenant token and registers the active session in `SessionRegistry`. The registry rejects revoked fingerprints, signals matching active sessions when a revocation is applied, and cancels every registered tenant session when the snapshot authorization lease expires.

The registry is process-local. The Cloud Control Plane persists issued-token fingerprints and revocation state. An enrolled Engine requires a fresh signed snapshot after every process start before it admits tenant sessions.

The token format documented here is the PostgreSQL tenant startup-token format. Other database integrations retain the existing native-provider lifecycle: the native provider runtime consumes revoked Cloud tenant-binding states, disables or revokes the corresponding provider identity, and reports signed lifecycle evidence through the tenant-binding coordinator. This registry is not duplicated across those runtimes, and they do not authenticate using the PostgreSQL startup token.

## Snapshot pull and signature verification

The Engine resolves its pull URL in this order:

1. `PROXIMA_NODE_REVOCATION_PULL_URL`, when configured.
2. A URL derived from `PROXIMA_NODE_ENROLLMENT_URL`.
3. A URL derived from `PROXIMA_NODE_HEARTBEAT_URL`.
4. A URL derived from `PROXIMA_ATTESTATION_INGEST_URL`.

The default route is `POST /api/v1/nodes/tenant-revocations/pull`. The Engine disables HTTP redirects and applies the existing HTTPS and explicit local-development transport policy.

Each request is authenticated with the enrolled node's 32-byte HMAC-SHA256 key. The canonical UTF-8 request is:

~~~text
proxima-node-config-pull-v1
<node_id>
<organization_id>
<timestamp>
<nonce>
~~~

The Control Plane resolves organization identity from the node record, validates the timestamp, node state, recent heartbeat, signature and nonce uniqueness, then returns a sorted list of revoked token fingerprints.

The Engine validates the response's node ID, organization ID, timestamp and nonce against the request. It validates every fingerprint as a 64-character hexadecimal SHA-256 value and verifies the response HMAC over:

~~~text
proxima-tenant-revocation-snapshot-v1
<node_id>
<organization_id>
<timestamp>
<nonce>
<fingerprint-1>
<fingerprint-2>
...
~~~

The registry is changed only after all bindings, fingerprint formats and the response signature are valid. A malformed or unauthenticated response does not refresh the authorization lease.

## Bounded freshness and disconnected operation

| Control | Value |
|---|---:|
| Snapshot pull cadence | 5 seconds |
| Snapshot authorization lease | 20 seconds |
| Freshness watchdog | 1 second |
| Pull/ack HTTP timeout | 8 seconds |

The polling cadence is not an instantaneous global revocation guarantee. The Engine anchors its monotonic lease clock to the start of the signed pull request, not response receipt, and discards any response whose round trip exceeds the 20-second lease. Network latency cannot restart or extend the authorization window. The 20-second authorization lease bounds how long the Engine can continue relying on a snapshot after it last verified one. If the Control Plane is disconnected, the Engine's freshness watchdog expires the lease, blocks new tenant session registration and signals every active registered tenant session for termination. The watchdog checks at a one-second cadence and signals sessions on the first pass after lease expiry. The cadence is not a hard real-time guarantee; actual task execution can be delayed by scheduler or host-resource pressure.

An enrolled Engine also fails closed before its first valid snapshot. After connectivity is restored, tenant session admission resumes only after a fresh signed snapshot is verified and applied. A restarted Engine repeats the initial-snapshot gate because the local registry is intentionally not treated as durable authority.

The lease is independent of the tenant token's own expiration; whichever boundary occurs first ends authorization.

## Active session cancellation

When the registry receives a newly revoked fingerprint, it sends a cancellation signal to every active session registered under that exact fingerprint. The PostgreSQL relay selects between normal bidirectional traffic and the cancellation signal. Cancellation returns a connection-aborted error, exits the relay task and drops both client and upstream sockets.

When the snapshot lease expires, the registry sends the same cancellation signal to all active registered tenant sessions, regardless of fingerprint. New tenant sessions are denied until a verified snapshot is applied. Unrelated token fingerprints are not cancelled by a token-specific revocation.

## Signed acknowledgement

After a snapshot has been verified and applied, the Engine computes the SHA-256 digest of the signed canonical response and sends an acknowledgement to:

`POST /api/v1/nodes/tenant-revocations/ack`

The default acknowledgement URL is derived from the pull URL. For a custom pull route, set `PROXIMA_NODE_REVOCATION_ACK_URL` explicitly.

The acknowledgement is signed using the enrolled node key over:

~~~text
proxima-node-tenant-revocation-ack-v1
<node_id>
<organization_id>
<timestamp>
<nonce>
<snapshot_timestamp>
<snapshot_digest>
<revoked_token_count>
~~~

The Control Plane authenticates the node and accepts the acknowledgement only when its timestamp, digest and revoked-token count exactly match the latest snapshot issued to that node. The issued snapshot digest is persisted before the signed response is returned. Replayed acknowledgement nonces and stale or mismatched snapshot acknowledgements are rejected. The Fleet API exposes acknowledgement status, timestamp, digest and revoked-token count separately from heartbeat health.

An acknowledgement is an authenticated statement by the Engine process that it applied the snapshot. It is not remote attestation of the host or proof against a compromised Engine binary.

## Prometheus metrics

The Engine exposes these metrics on its configured metrics listener:

| Metric | Meaning |
|---|---|
| `proxima_engine_tenant_revocation_snapshots_applied_total` | Verified signed snapshots applied |
| `proxima_engine_tenant_revocation_snapshot_acknowledgements_total` | Successful acknowledgement requests |
| `proxima_engine_tenant_revocation_snapshot_lease_expirations_total` | Lease expirations that forced fail-closed session termination |
| `proxima_engine_tenant_revocation_snapshot_last_success_timestamp_seconds` | Unix timestamp of the last verified snapshot |
| `proxima_engine_tenant_revocation_snapshot_age_seconds` | Age of the last verified snapshot |
| `proxima_engine_tenant_revocation_snapshot_present` | Whether an initial snapshot has been applied |
| `proxima_engine_tenant_revocation_snapshot_fresh` | Whether the last snapshot remains within its authorization lease |

For an enrolled node, `snapshot_present=0` means no verified baseline has been applied. `snapshot_fresh=0` means the tenant-session admission gate is closed.

## Configuration and startup requirements

The enrolled Engine identity bootstrap supplies:

- `PROXIMA_NODE_ID`;
- `PROXIMA_ORGANIZATION_ID`;
- `PROXIMA_NODE_SIGNING_KEY_HEX`, a 32-byte key represented by 64 hexadecimal characters.

The node signing key is loaded from the persisted enrollment identity. Do not copy it into source control, container images or logs. The Control Plane and Engine must use the same enrolled node key.

If `PROXIMA_NODE_ID` is set but the required pull URL or signing identity is missing or invalid, startup fails rather than silently disabling tenant revocation enforcement.

## Verification

The `session_registry` unit tests cover:
- fail-closed admission before the first verified snapshot;
- rejection of a revoked fingerprint;
- cancellation of active sessions using the revoked fingerprint;
- isolation of unrelated fingerprints;
- idempotent snapshot application;
- lease-expiry cancellation of active sessions and denial of new sessions;
- removal of completed sessions from the active-session inventory.

The full workspace CI also checks formatting, compilation, tests, Clippy, integration workflows and supply-chain controls. Real Control Plane and database acceptance must additionally exercise initial enrollment, signed pull, revocation, acknowledgement, disconnect/lease expiry, restart and recovery.

## Relationship to the formal model

The [formal tenant-isolation model](formal-tenant-isolation-model.md) describes bounded identity, tenant-binding and session invariants. The Engine registry and lease implement runtime enforcement for the PostgreSQL tenant-token session path. The bounded model is an executable reference model, not a theorem-prover proof of every production provider implementation.
