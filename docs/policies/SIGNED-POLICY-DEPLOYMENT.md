# Signed policy deployment and runtime acknowledgement

## Purpose

This document describes how the Engine receives, validates, persists and acknowledges a policy deployment delivered as part of an authenticated node configuration bundle.

The Engine is the enforcement point for the customer-side database runtime. A policy saved in a management system, compiled into a plan or queued for delivery is not evidence of enforcement. The Engine must validate the deployment against its authenticated assignment, verify the policy document and plan, confirm provider capability, reconcile the runtime and report the exact result.

## Deployment identity

Each policy deployment is bound to:

- deployment identifier;
- organization and enrolled Engine node;
- database-target assignment identifier;
- database target identifier;
- provider key;
- policy identifier and version;
- canonical policy document and SHA-256 digest;
- provider enforcement plan.

The provider key is one of the thirteen supported provider values. Elasticsearch and OpenSearch are separate provider identities.

The deployment record is accepted only when its assignment, target and provider match an assignment contained in the authenticated configuration bundle. A policy cannot be substituted onto another node, target or provider by changing an identifier in the deployment payload.

## Engine validation sequence

When the Engine processes a signed configuration bundle, it performs the following checks before provider reconciliation:

1. Read the policy deployment entries from the authenticated bundle.
2. Resolve each deployment's assignment identifier to an assignment in that same bundle.
3. Compare the deployment's assignment, database target and provider identifiers with the resolved assignment.
4. Validate the deployment status and positive policy version.
5. Serialize the policy document canonically and recompute its SHA-256 digest.
6. Reject a digest mismatch.
7. Deserialize the policy into the Engine's canonical tenant policy model.
8. Require the document version to match the deployment version.
9. resolve the provider key to a supported provider value.
10. Compile the policy for that provider and validate the signed enforcement plan's policy identifier, version, provider and fail-closed setting.
11. Validate that the requested custom operation set is expressible by the selected provider integration.
12. Persist the validated policy registry before continuing runtime reconciliation.

Any malformed, substituted, stale or unsupported policy aborts the affected configuration generation or leaves the assignment inactive. The Engine does not silently remove an unsupported operation or replace the requested boundary with a weaker one.

## Local policy registry

The default registry path is:

`data/runtime-private/active-policy-deployments.json`

Override it with:

`PROXIMA_NODE_POLICY_REGISTRY_PATH`

On Unix, the registry is written through a temporary file, synchronized and renamed into place with owner-only file permissions (0600). Protect the parent directory and its backups with the same service-identity boundary as the Engine's node identity and other runtime-private state. On Windows, apply an ACL that limits access to the Engine service identity and authorized administrators.

The registry is local runtime state. It is not a replacement for the signed configuration source, the Cloud deployment record or the database's native authorization state.

## Runtime enforcement

After validation, the Engine associates the validated policy with the exact database assignment. The verified operation allow-list is carried into the relevant provider runtime identities and adapters. Provider-native grants are reconciled where supported; protocol gateways and tenant-bound adapters enforce command or statement restrictions where required.

Provider capability is checked before the Engine can report success. A capability error is recorded as `CUSTOM_OPERATION_ENFORCEMENT_UNAVAILABLE`; the corresponding assignment is left inactive rather than acknowledged as enforced.

The Engine considers the runtime ready only when the runtime reconciliation state is applied, runtime health has passed and the applied revision equals the desired revision. A policy deployment is eligible for an `applied` acknowledgement only when those runtime conditions and the provider capability check both pass.

See [Custom Operation Enforcement](CUSTOM-OPERATION-ENFORCEMENT.md) for provider-specific enforcement mechanisms and application integration requirements.

## Authenticated acknowledgement

The Engine acknowledgement includes the node, organization, deployment, assignment, target, policy version, provider, document digest, timestamp, nonce, status, runtime-enforced flag and optional error code.

The acknowledgement is authenticated with HMAC-SHA256 using the enrolled node signing credential and a versioned canonical message. The signed message binds all deployment identifiers and the policy digest to the acknowledgement status. The Engine generates a fresh nonce for each acknowledgement.

Allowed result states are:

- `applied` — the exact provider runtime revision is active, healthy and capable of enforcing the requested policy.
- `failed` — validation, capability, reconciliation or runtime health did not satisfy the enforcement contract.

An `applied` acknowledgement with `runtime_enforced=false` is rejected by the Engine acknowledgement builder and by the receiving control-plane endpoint. Failure acknowledgements include a bounded machine-readable error code where available.

## Control-plane acknowledgement handling

The receiving control plane authenticates the node, verifies the HMAC and organization association, rejects a reused nonce, and matches the acknowledgement against the exact stored deployment record. The match includes node, assignment, target, provider, policy version and document digest.

A deployment request remains pending until the assigned Engine reports its result. The policy becomes active only after all deployment records for that policy version have an applied status. A queued delivery or successful configuration download is not an applied result.

The control-plane API surface is:

| Operation | Endpoint |
|---|---|
| Request deployment | `POST /api/v1/policies/{id}/deploy` |
| Inspect per-node deployment results | `GET /api/v1/policies/{id}/deployments` |
| Submit node acknowledgement | `POST /api/v1/nodes/policies/ack` |

These endpoints are authenticated control-plane operations. They are not exposed as public anonymous APIs.

## Failure handling and rollback

A failed policy deployment remains inactive. Operators should inspect the provider capability result, Engine reconciliation state, runtime health, deployment digest and node acknowledgement before retrying.

A new policy version must be delivered and acknowledged against its own immutable deployment identity and digest. Rollback is a new controlled policy/configuration transition to a previously reviewed version; it must not be represented as deleting historical deployment evidence or rewriting an acknowledged record.

If a node is offline or cannot acknowledge, the control plane must retain the deployment as pending or failed. It must not infer success from elapsed time, a healthy heartbeat alone or the existence of a desired configuration.

## Security and operations requirements

- Keep the node signing credential private to the enrolled Engine service identity.
- Protect the runtime-private policy registry and its parent directory.
- Do not log policy secrets, tenant credentials or node signing keys.
- Preserve deployment identifiers, policy versions, digests and acknowledgements for audit.
- Treat replay, identity mismatch, digest mismatch and unsupported provider capability as security-relevant failures.
- Test both successful enforcement and negative acknowledgement behavior for each provider runtime.
- Keep tenant application identities separate from schema and provider administration.

## Verification

Focused Engine tests:

```bash
cargo test -p proxima-engine policy_deployment
cargo test -p proxima-engine operation_policy
```

Provider-specific unit and acceptance tests must be run for the provider being released. The complete rollout acceptance must verify that the control plane creates the deployment record, the Engine receives the authenticated bundle, the Engine applies the exact policy to the provider runtime, the acknowledgement is authenticated and replay-protected, and the control plane activates the policy only after all assigned nodes report applied.

A unit test of policy parsing or acknowledgement construction is not equivalent to end-to-end rollout acceptance.
