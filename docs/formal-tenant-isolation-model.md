# Formal Tenant-Isolation Security Model

**Workstream:** Phase A — Formal Security Verification  
**Model version:** 1.0  
**Implementation:** `crates/proxima-engine/tests/formal_isolation_model.rs`  
**Status:** Executable finite-state reference model; provider/runtime refinement remains a separate acceptance layer.

## 1. Purpose and boundary

This model defines the security contract for authenticated organization identity, tenant binding, database-session establishment, identity revocation and expiry. It is deliberately provider-neutral. It does not replace the PostgreSQL, MySQL, MongoDB, Redis, SQL Server, Oracle, DynamoDB, Cassandra, SQLite, CockroachDB or Elasticsearch/OpenSearch provider enforcement tests.

The model explores a bounded system containing two organizations, one authorized user and two tenants per organization. Two organizations are the minimum needed to expose cross-organization binding errors. The state machine is implemented as executable Rust tests and exhaustively explores every reachable state under the defined action set.

## 2. State

A state contains:

- **Principal:** authenticated organization, user and active/revoked status, or no principal.
- **Tenant binding:** the tenant selected within the authenticated organization, or no binding.
- **Physical session:** organization, tenant and identity epoch captured when the session was opened, or no session.
- **Identity epoch:** a finite generation marker changed whenever identity is replaced, cleared, revoked or expired.

The physical session and authorization state are intentionally distinct. A network/database connection may still physically exist after revocation; it must no longer authorize protected work.

## 3. Actions and transition rules

| Action | Preconditions | State effect |
|---|---|---|
| Authenticate | User belongs to organization; no existing physical session | Establish principal, advance identity epoch, clear previous tenant binding |
| Bind tenant | Active principal; tenant belongs to principal organization | Bind the tenant |
| Open session | Active principal and valid tenant binding; no existing session | Capture organization, tenant and current identity epoch |
| Close session | A physical session exists | Remove session and tenant binding |
| Revoke | Active principal | Mark principal inactive, advance epoch and clear binding |
| Expire | Active principal | Mark principal inactive, advance epoch and clear binding |
| Clear identity | Principal exists | Remove principal, advance epoch and clear binding |

An identity cannot switch tenant while a physical session is open. The session must first be closed; a new binding and session then follow. An unauthorized membership or cross-organization tenant binding has no valid transition.

## 4. Security invariants

**A1 — Organization membership:** an authenticated principal must belong to the organization it claims.

**A2 — Tenant ownership:** a tenant binding must resolve to the same organization as the active principal.

**A3 — Session binding:** a session captures one organization, one tenant and one identity epoch. The session cannot be rebound to another tenant.

**A4 — No stale authorization:** a session is authorized only while the principal is active, the organization and tenant still match, and the session epoch equals the current identity epoch.

**A5 — Revocation and expiry:** revocation or expiry advances the identity epoch and invalidates authorization for every previously opened session. A stale physical connection is not permission to continue work.

**A6 — Reauthentication isolation:** a stale physical session must be closed before a new identity can be established; a new identity cannot revive an old session.

**A7 — Fail closed:** missing principal, missing tenant binding, unknown tenant, unauthorized membership, stale epoch or conflicting session state produces no authorized transition.

## 4.1 Formal predicates

Let `Principal` be the authenticated principal (or `None`), `Binding` the selected tenant (or `None`), `Session` the physical session (or `None`), and `Epoch` the current identity generation.

- `Member(org, user)` is true only for an authorized organization membership.
- `Owner(tenant)` returns the organization that owns the tenant.
- `ValidPrincipal` means the principal exists, is active and satisfies `Member(principal.org, principal.user)`.
- `ValidBinding` means there is no binding, or a valid principal exists and `Owner(Binding) = Principal.org`.
- `SessionAuthorized` means a session exists, the principal is valid, the session organization equals the principal organization, the session tenant equals the current binding, the tenant owner equals the session organization, and the session epoch equals the current epoch.
- `StaleSessionDenied` means that whenever a physical session's captured epoch differs from the current epoch, `SessionAuthorized` is false.

The safety property is the conjunction:

```text
TenantIsolationSafety ==
    ValidPrincipal
    /\\ ValidBinding
    /\\ SessionScopeMatchesPrincipal
    /\\ SessionScopeMatchesBinding
    /\\ StaleSessionDenied
```

The executable checker evaluates these conditions over every reachable state and after every accepted transition. The finite model deliberately treats physical connection closure and authorization revocation as separate facts.

## 5. Executable verification

Run:

```sh
bash scripts/verify-formal-isolation-model.sh
```

The script runs the finite-state exploration and all focused transition regressions without requiring external database credentials or cloud services.

The model checker asserts every reachable state and every accepted transition. Focused tests cover cross-organization membership, cross-organization tenant binding, tenant-switch attempts during an open session, revocation, expiry and reauthentication after revocation.

## 6. Refinement obligations for the production Engine

The reference model is a specification, not a claim that a finite model alone proves every provider implementation correct. The following refinement obligations connect it to production behavior:

1. The Engine must derive organization and tenant context from verified identity, not an untrusted caller-supplied tenant identifier.
2. The verified context must be immutable for the lifetime of the physical database session.
3. A failed, missing, malformed, expired or revoked context must not fall back to a shared/default tenant identity.
4. Connection pools must not return a tenant-bound physical connection to another tenant without complete verified cleanup; where cleanup cannot be guaranteed, discard the connection.
5. Revocation must prevent new session authorization immediately and invalidate/terminate active sessions within the provider's documented enforcement interval.
6. Each provider adapter must prove that its native role, namespace, ACL, policy or resource condition enforces the same tenant scope.
7. Runtime regression tests must exercise allowed tenant-local operations and denied cross-tenant operations through the actual Engine path.

## 7. Relationship to existing verification

This work extends, rather than duplicates, the existing [Proxima Verification](verification.md) and [Deep Adversarial Verification](adversarial-verification.md) suites. Those suites already cover protocol parsing, PostgreSQL RLS, actual proxy integration, malformed context, prepared statements, TLS and deployment assumptions. The finite-state model adds explicit identity/session transition semantics and a repeatable state-space exploration step.

The model does not replace real PostgreSQL integration, provider-specific verification, adversarial deployment testing or external acceptance. Those remain required release evidence.
