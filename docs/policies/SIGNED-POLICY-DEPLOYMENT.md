# Signed policy deployment

Proxima Engine receives versioned policy deployments inside the authenticated node configuration. Each deployment is bound to the organization, Engine node, database target, assignment, provider, policy version and document digest.

## Deployment architecture

```mermaid
sequenceDiagram
  participant Cloud as Agata Proxima Cloud
  participant Engine as Proxima Engine
  participant Provider as Database provider
  Cloud->>Cloud: Create versioned deployment
  Cloud->>Engine: Deliver signed configuration bundle
  Engine->>Engine: Verify node and organization identity
  Engine->>Engine: Match target assignment and provider
  Engine->>Engine: Validate policy version and SHA-256 digest
  Engine->>Provider: Reconcile tenant grants and runtime policy
  Provider-->>Engine: Runtime result
  Engine->>Cloud: HMAC-authenticated acknowledgement
  Cloud->>Cloud: Update deployment and policy state
```

## Deployment record

Each deployment contains:

| Field | Description |
|---|---|
| Deployment ID | Unique deployment record |
| Organization and node | Enrolled Engine identity |
| Assignment and target | Exact database target assigned to the node |
| Provider key | One of the thirteen database provider profiles |
| Policy ID and version | Immutable policy version |
| Policy document | Canonical policy JSON |
| Document digest | SHA-256 digest of the canonical document |
| Enforcement plan | Provider-specific permission and runtime plan |

Elasticsearch and OpenSearch use separate provider keys and enforcement profiles.

## Engine validation

For each policy deployment, Engine:

1. Reads the policy entry from the authenticated node configuration.
2. Resolves its assignment in the same configuration bundle.
3. Matches organization, node, target, assignment and provider identifiers.
4. Validates deployment status and policy version.
5. Serializes the policy document canonically and recomputes its SHA-256 digest.
6. Validates the document version and policy identifier.
7. Compiles the policy for the selected provider.
8. Validates the signed enforcement plan against the compiled policy.
9. Persists the validated policy registry.
10. Reconciles the provider runtime and checks its health.

The local registry is stored at:

`data/runtime-private/active-policy-deployments.json`

Set `PROXIMA_NODE_POLICY_REGISTRY_PATH` to use another path. On Unix, Engine writes the registry atomically with owner-only file permissions. On Windows, apply an ACL for the Engine service identity and authorized administrators.

## Provider runtime enforcement

The verified operation allow-list is applied through the selected provider's runtime identity, grants, protocol gateway or tenant adapter. The provider capability check runs before the runtime reports applied.

The Engine reports the policy as applied when the matching configuration revision is active, the runtime is healthy and the provider enforcement plan has been reconciled.

## Authenticated acknowledgement

Engine signs the acknowledgement with the enrolled node HMAC-SHA256 signing credential. The canonical message binds:

- node and organization;
- deployment and assignment;
- target and provider;
- policy ID and version;
- document digest;
- timestamp and unique nonce;
- deployment status and runtime enforcement result.

The Control Plane verifies the node identity, organization association, HMAC, nonce and exact deployment record before updating policy state.

## Control Plane API

| Operation | Endpoint |
|---|---|
| Request policy deployment | `POST /api/v1/policies/{id}/deploy` |
| Inspect node deployment results | `GET /api/v1/policies/{id}/deployments` |
| Submit Engine acknowledgement | `POST /api/v1/nodes/policies/ack` |

## Rollback

Rollback creates a new policy version from a previously reviewed document. The new version receives its own deployment identity and digest and follows the same validation, provider reconciliation and acknowledgement sequence.

## Build and verify

```bash
cargo test -p proxima-engine policy_deployment
cargo test -p proxima-engine operation_policy
```

For an end-to-end rollout, deploy the policy to a disposable target, confirm the provider permissions, inspect the Engine runtime revision and verify the authenticated acknowledgement in Cloud.

## Security and operations

- Keep node signing material in the Engine deployment secret store.
- Restrict the local policy registry and its backups to the Engine service identity.
- Retain policy documents, versions, digests and acknowledgements for audit.
- Monitor runtime health and the applied revision for each target.
- Keep tenant application identities separate from provider administration.
