//! Bounded, provider-aware reference model for tenant identity and session authorization.
//!
//! This model is intentionally independent of database I/O. It checks the common
//! security invariants across all thirteen supported database families. Provider
//! acceptance suites remain responsible for proving each adapter's native behavior.

use std::collections::{HashSet, VecDeque};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Provider {
    PostgreSql,
    MySql,
    MariaDb,
    CockroachDb,
    MongoDb,
    Redis,
    SqlServer,
    Sqlite,
    Oracle,
    DynamoDb,
    Cassandra,
    Elasticsearch,
    OpenSearch,
}

impl Provider {
    const ALL: [Self; 13] = [
        Self::PostgreSql,
        Self::MySql,
        Self::MariaDb,
        Self::CockroachDb,
        Self::MongoDb,
        Self::Redis,
        Self::SqlServer,
        Self::Sqlite,
        Self::Oracle,
        Self::DynamoDb,
        Self::Cassandra,
        Self::Elasticsearch,
        Self::OpenSearch,
    ];
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Principal {
    organization: u8,
    user: u8,
    active: bool,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum BindingStatus {
    Active,
    RevocationPending,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Binding {
    organization: u8,
    tenant: u8,
    provider: Provider,
    revision: u8,
    status: BindingStatus,
    acknowledged_revision: Option<u8>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Session {
    organization: u8,
    tenant: u8,
    provider: Provider,
    identity_epoch: u8,
    binding_revision: u8,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct State {
    principal: Option<Principal>,
    binding: Option<Binding>,
    session: Option<Session>,
    identity_epoch: u8,
}

impl State {
    fn initial() -> Self {
        Self {
            principal: None,
            binding: None,
            session: None,
            identity_epoch: 0,
        }
    }

    /// A physical session may remain open after revocation or expiry. It is
    /// authorized only while every identity and binding dimension still matches.
    fn authorized(&self) -> bool {
        let (Some(principal), Some(binding), Some(session)) =
            (self.principal, self.binding, self.session)
        else {
            return false;
        };

        principal.active
            && binding.status == BindingStatus::Active
            && tenant_owner(binding.tenant) == Some(binding.organization)
            && principal.organization == binding.organization
            && session.organization == principal.organization
            && session.tenant == binding.tenant
            && session.provider == binding.provider
            && session.identity_epoch == self.identity_epoch
            && session.binding_revision == binding.revision
    }

    fn invariant_holds(&self) -> bool {
        if let Some(principal) = self.principal {
            if !member_of(principal.organization, principal.user) {
                return false;
            }
        }

        if let Some(binding) = self.binding {
            if tenant_owner(binding.tenant) != Some(binding.organization)
                || binding.revision == 0
                || binding.acknowledged_revision.is_some_and(|revision| {
                    revision != binding.revision || binding.status != BindingStatus::Revoked
                })
            {
                return false;
            }
        }

        if let Some(session) = self.session {
            // An open physical session can outlive its binding or identity.
            // If it is still authorized, however, every dimension must match.
            if self.authorized() {
                let (Some(principal), Some(binding)) = (self.principal, self.binding) else {
                    return false;
                };
                if !principal.active
                    || principal.organization != session.organization
                    || binding.organization != session.organization
                    || binding.tenant != session.tenant
                    || binding.provider != session.provider
                    || binding.revision != session.binding_revision
                    || session.identity_epoch != self.identity_epoch
                {
                    return false;
                }
            }
        }

        true
    }
}

// Two organizations and four tenants are the smallest fixture that exercises
// both cross-organization denial and same-organization tenant switching.
fn tenant_owner(tenant: u8) -> Option<u8> {
    match tenant {
        0 | 1 => Some(0),
        2 | 3 => Some(1),
        _ => None,
    }
}

fn member_of(organization: u8, user: u8) -> bool {
    matches!((organization, user), (0, 0) | (1, 1))
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Authenticate { organization: u8, user: u8 },
    BindTenant { tenant: u8, provider: Provider },
    OpenSession { provider: Provider },
    CloseSession,
    RequestRevocation,
    ApplyRevocation { revision: u8 },
    AcknowledgeRevocation { revision: u8 },
    ExpireIdentity,
    ClearIdentity,
}

fn step(state: State, action: Action) -> Option<State> {
    let mut next = state;

    match action {
        Action::Authenticate { organization, user } => {
            if !member_of(organization, user) || next.session.is_some() {
                return None;
            }
            next.identity_epoch = next.identity_epoch.wrapping_add(1);
            next.principal = Some(Principal {
                organization,
                user,
                active: true,
            });
            next.binding = None;
        }
        Action::BindTenant { tenant, provider } => {
            let principal = next.principal?;
            if !principal.active
                || next.session.is_some()
                || tenant_owner(tenant) != Some(principal.organization)
                || next
                    .binding
                    .is_some_and(|binding| binding.status != BindingStatus::Active)
            {
                return None;
            }

            let revision = next
                .binding
                .map_or(1, |binding| binding.revision.saturating_add(1));
            next.binding = Some(Binding {
                organization: principal.organization,
                tenant,
                provider,
                revision,
                status: BindingStatus::Active,
                acknowledged_revision: None,
            });
        }
        Action::OpenSession { provider } => {
            let principal = next.principal?;
            let binding = next.binding?;
            if !principal.active
                || binding.status != BindingStatus::Active
                || binding.organization != principal.organization
                || binding.provider != provider
                || tenant_owner(binding.tenant) != Some(principal.organization)
                || next.session.is_some()
            {
                return None;
            }

            next.session = Some(Session {
                organization: principal.organization,
                tenant: binding.tenant,
                provider,
                identity_epoch: next.identity_epoch,
                binding_revision: binding.revision,
            });
        }
        Action::CloseSession => {
            next.session?;
            next.session = None;
        }
        Action::RequestRevocation => {
            let mut binding = next.binding?;
            if binding.status != BindingStatus::Active {
                return None;
            }
            binding.revision = binding.revision.checked_add(1)?;
            binding.status = BindingStatus::RevocationPending;
            binding.acknowledged_revision = None;
            next.binding = Some(binding);
        }
        Action::ApplyRevocation { revision } => {
            let mut binding = next.binding?;
            if binding.status != BindingStatus::RevocationPending || revision != binding.revision {
                return None;
            }
            binding.status = BindingStatus::Revoked;
            next.binding = Some(binding);
        }
        Action::AcknowledgeRevocation { revision } => {
            let mut binding = next.binding?;
            if binding.status != BindingStatus::Revoked || revision != binding.revision {
                return None;
            }
            binding.acknowledged_revision = Some(revision);
            next.binding = Some(binding);
        }
        Action::ExpireIdentity => {
            let mut principal = next.principal?;
            if !principal.active {
                return None;
            }
            principal.active = false;
            next.principal = Some(principal);
            next.identity_epoch = next.identity_epoch.wrapping_add(1);
        }
        Action::ClearIdentity => {
            next.principal?;
            next.principal = None;
            next.binding = None;
            next.identity_epoch = next.identity_epoch.wrapping_add(1);
        }
    }

    next.invariant_holds().then_some(next)
}

fn actions(provider_under_test: Provider) -> Vec<Action> {
    let mut result = vec![
        Action::Authenticate {
            organization: 0,
            user: 0,
        },
        Action::Authenticate {
            organization: 1,
            user: 1,
        },
        Action::Authenticate {
            organization: 0,
            user: 1,
        },
        Action::Authenticate {
            organization: 1,
            user: 0,
        },
        Action::CloseSession,
        Action::RequestRevocation,
        Action::ApplyRevocation { revision: 1 },
        Action::ApplyRevocation { revision: 2 },
        Action::AcknowledgeRevocation { revision: 1 },
        Action::AcknowledgeRevocation { revision: 2 },
        Action::ExpireIdentity,
        Action::ClearIdentity,
    ];

    for tenant in 0..4 {
        result.push(Action::BindTenant {
            tenant,
            provider: provider_under_test,
        });
    }
    for provider in Provider::ALL {
        result.push(Action::OpenSession { provider });
    }

    result
}

#[test]
fn exhaustively_checks_identity_and_binding_invariants_for_all_thirteen_providers() {
    for provider in Provider::ALL {
        let mut seen = HashSet::new();
        let mut queue = VecDeque::from([State::initial()]);
        let mut transitions = 0usize;

        while let Some(state) = queue.pop_front() {
            if !seen.insert(state) {
                continue;
            }

            assert!(
                state.invariant_holds(),
                "invariant violation for {provider:?}: {state:?}"
            );

            if let Some(session) = state.session {
                if !state.authorized() {
                    assert!(
                        state.binding.is_none_or(|binding| {
                            binding.status != BindingStatus::Active
                                || binding.revision != session.binding_revision
                        }) || state.principal.is_none_or(|principal| !principal.active)
                            || session.identity_epoch != state.identity_epoch,
                        "unauthorized session retained current authority for {provider:?}: {state:?}"
                    );
                }
            }

            for action in actions(provider) {
                if let Some(next) = step(state, action) {
                    transitions += 1;
                    assert!(
                        next.invariant_holds(),
                        "transition violated invariant for {provider:?}: {next:?}"
                    );
                    queue.push_back(next);
                }
            }
        }

        assert!(
            seen.len() >= 10,
            "model exploration did not cover enough states for {provider:?}"
        );
        assert!(
            transitions >= seen.len(),
            "model exploration did not exercise enough transitions for {provider:?}"
        );
    }
}

#[test]
fn cross_organization_identity_and_tenant_binding_are_rejected() {
    let state = State::initial();
    assert!(step(
        state,
        Action::Authenticate {
            organization: 0,
            user: 1
        }
    )
    .is_none());

    let authenticated = step(
        state,
        Action::Authenticate {
            organization: 0,
            user: 0,
        },
    )
    .unwrap();
    assert!(step(
        authenticated,
        Action::BindTenant {
            tenant: 2,
            provider: Provider::PostgreSql
        }
    )
    .is_none());
}

#[test]
fn a_session_cannot_cross_provider_or_switch_tenants_while_open() {
    let authenticated = step(
        State::initial(),
        Action::Authenticate {
            organization: 0,
            user: 0,
        },
    )
    .unwrap();
    let bound = step(
        authenticated,
        Action::BindTenant {
            tenant: 0,
            provider: Provider::PostgreSql,
        },
    )
    .unwrap();
    let open = step(
        bound,
        Action::OpenSession {
            provider: Provider::PostgreSql,
        },
    )
    .unwrap();

    assert!(open.authorized());
    assert!(step(
        open,
        Action::OpenSession {
            provider: Provider::MySql,
        }
    )
    .is_none());
    assert!(step(
        open,
        Action::BindTenant {
            tenant: 1,
            provider: Provider::PostgreSql,
        }
    )
    .is_none());

    let closed = step(open, Action::CloseSession).unwrap();
    let rebound = step(
        closed,
        Action::BindTenant {
            tenant: 1,
            provider: Provider::PostgreSql,
        },
    )
    .unwrap();
    assert!(step(
        rebound,
        Action::OpenSession {
            provider: Provider::PostgreSql,
        }
    )
    .is_some());
}

#[test]
fn revocation_blocks_new_admission_before_provider_acknowledgement() {
    let authenticated = step(
        State::initial(),
        Action::Authenticate {
            organization: 0,
            user: 0,
        },
    )
    .unwrap();
    let bound = step(
        authenticated,
        Action::BindTenant {
            tenant: 0,
            provider: Provider::Cassandra,
        },
    )
    .unwrap();
    let open = step(
        bound,
        Action::OpenSession {
            provider: Provider::Cassandra,
        },
    )
    .unwrap();

    let requested = step(open, Action::RequestRevocation).unwrap();
    assert!(
        requested.session.is_some(),
        "physical session remains tracked"
    );
    assert!(
        !requested.authorized(),
        "revocation request invalidates the old binding"
    );
    let closed = step(requested, Action::CloseSession).unwrap();
    assert!(
        step(
            closed,
            Action::OpenSession {
                provider: Provider::Cassandra,
            }
        )
        .is_none(),
        "a pending revocation blocks new session admission"
    );
    assert!(
        step(closed, Action::AcknowledgeRevocation { revision: 2 }).is_none(),
        "an acknowledgement cannot precede provider application"
    );

    let applied = step(closed, Action::ApplyRevocation { revision: 2 }).unwrap();
    assert!(!applied.authorized());
    assert!(
        step(applied, Action::AcknowledgeRevocation { revision: 1 }).is_none(),
        "stale acknowledgements cannot complete a newer revision"
    );

    let acknowledged = step(applied, Action::AcknowledgeRevocation { revision: 2 }).unwrap();
    assert_eq!(acknowledged.binding.unwrap().acknowledged_revision, Some(2));
    assert!(
        step(
            acknowledged,
            Action::BindTenant {
                tenant: 1,
                provider: Provider::Cassandra,
            }
        )
        .is_none(),
        "a revoked assignment is terminal and cannot be reused"
    );
}

#[test]
fn expiry_and_identity_clearing_cannot_reanimate_a_physical_session() {
    for action in [Action::ExpireIdentity, Action::ClearIdentity] {
        let authenticated = step(
            State::initial(),
            Action::Authenticate {
                organization: 0,
                user: 0,
            },
        )
        .unwrap();
        let bound = step(
            authenticated,
            Action::BindTenant {
                tenant: 0,
                provider: Provider::Redis,
            },
        )
        .unwrap();
        let open = step(
            bound,
            Action::OpenSession {
                provider: Provider::Redis,
            },
        )
        .unwrap();

        let invalidated = step(open, action).unwrap();
        assert!(invalidated.session.is_some());
        assert!(!invalidated.authorized());
        assert!(
            step(
                invalidated,
                Action::Authenticate {
                    organization: 1,
                    user: 1,
                }
            )
            .is_none(),
            "a new principal cannot inherit an old physical session"
        );
    }
}
