use std::{
    collections::{HashMap, HashSet},
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::sync::{watch, Mutex};
use uuid::Uuid;

const DEFAULT_SNAPSHOT_LEASE: Duration = Duration::from_secs(20);

#[derive(Clone, Default)]
pub struct SessionRegistry {
    inner: Arc<Mutex<RegistryState>>,
}

#[derive(Default)]
struct RegistryState {
    revoked_fingerprints: HashSet<String>,
    sessions: HashMap<Uuid, ActiveSession>,
    snapshot_required: bool,
    snapshot_loaded: bool,
    snapshot_received_at: Option<Instant>,
    snapshot_lease: Duration,
}

struct ActiveSession {
    fingerprint: String,
    cancel: watch::Sender<bool>,
}

#[derive(Debug)]
pub struct SessionLease {
    pub id: Uuid,
    pub revoked: watch::Receiver<bool>,
}

impl SessionRegistry {
    pub async fn configure_snapshot_lease(&self, lease: Duration) {
        let mut state = self.inner.lock().await;
        state.snapshot_lease = if lease.is_zero() {
            DEFAULT_SNAPSHOT_LEASE
        } else {
            lease
        };
    }

    pub async fn require_verified_snapshot(&self) {
        let mut state = self.inner.lock().await;
        state.snapshot_required = true;
        if state.snapshot_lease.is_zero() {
            state.snapshot_lease = DEFAULT_SNAPSHOT_LEASE;
        }
    }

    pub async fn register(&self, fingerprint: String) -> io::Result<SessionLease> {
        let mut state = self.inner.lock().await;
        if state.snapshot_required {
            let fresh = state.snapshot_loaded
                && state
                    .snapshot_received_at
                    .is_some_and(|received| received.elapsed() <= state.snapshot_lease);
            if !fresh {
                state.snapshot_loaded = false;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "tenant revocation snapshot is absent or stale; session admission is fail-closed",
                ));
            }
        }
        if state.revoked_fingerprints.contains(&fingerprint) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "tenant token fingerprint has been revoked",
            ));
        }
        let id = Uuid::new_v4();
        let (cancel, revoked) = watch::channel(false);
        state.sessions.insert(
            id,
            ActiveSession {
                fingerprint,
                cancel,
            },
        );
        Ok(SessionLease { id, revoked })
    }

    pub async fn unregister(&self, id: Uuid) {
        self.inner.lock().await.sessions.remove(&id);
    }

    pub async fn revoke_fingerprint(&self, fingerprint: &str) -> usize {
        let mut state = self.inner.lock().await;
        state.revoked_fingerprints.insert(fingerprint.to_owned());
        let mut notified = 0;
        for session in state.sessions.values() {
            if session.fingerprint == fingerprint && session.cancel.send(true).is_ok() {
                notified += 1;
            }
        }
        notified
    }

    pub async fn apply_revocation_snapshot<I, S>(&self, revoked_fingerprints: I) -> usize
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.apply_revocation_snapshot_with_age(revoked_fingerprints, Duration::ZERO)
            .await
    }

    pub async fn apply_revocation_snapshot_with_age<I, S>(
        &self,
        revoked_fingerprints: I,
        snapshot_age: Duration,
    ) -> usize
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let snapshot_received_at = Instant::now()
            .checked_sub(snapshot_age)
            .unwrap_or_else(Instant::now);
        let mut state = self.inner.lock().await;
        let incoming: HashSet<String> = revoked_fingerprints.into_iter().map(Into::into).collect();
        state.snapshot_loaded = true;
        state.snapshot_received_at = Some(snapshot_received_at);
        let newly_revoked: Vec<String> = incoming
            .difference(&state.revoked_fingerprints)
            .cloned()
            .collect();
        // The Control Plane snapshot is the authoritative set of still-unexpired
        // revocations. Expired credentials are independently rejected by token
        // verification, so replacing the set also bounds long-running memory use.
        state.revoked_fingerprints = incoming;
        let mut notified = 0;
        for session in state.sessions.values() {
            if newly_revoked
                .iter()
                .any(|fingerprint| fingerprint == &session.fingerprint)
                && session.cancel.send(true).is_ok()
            {
                notified += 1;
            }
        }
        notified
    }

    // Returns true exactly once when a previously valid snapshot lease expires.
    // All active tenant sessions are cancelled at expiry, not merely new sessions.
    pub async fn enforce_snapshot_freshness(&self) -> bool {
        let mut state = self.inner.lock().await;
        if !state.snapshot_required || !state.snapshot_loaded {
            return false;
        }
        let fresh = state
            .snapshot_received_at
            .is_some_and(|received| received.elapsed() <= state.snapshot_lease);
        if fresh {
            return false;
        }
        state.snapshot_loaded = false;
        for session in state.sessions.values() {
            let _ = session.cancel.send(true);
        }
        true
    }

    pub async fn snapshot_age(&self) -> Option<Duration> {
        self.inner
            .lock()
            .await
            .snapshot_received_at
            .map(|received| received.elapsed())
    }

    pub async fn snapshot_is_fresh(&self) -> bool {
        let state = self.inner.lock().await;
        !state.snapshot_required
            || (state.snapshot_loaded
                && state
                    .snapshot_received_at
                    .is_some_and(|received| received.elapsed() <= state.snapshot_lease))
    }

    pub async fn active_sessions_for_fingerprint(&self, fingerprint: &str) -> usize {
        self.inner
            .lock()
            .await
            .sessions
            .values()
            .filter(|session| session.fingerprint == fingerprint)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn required_snapshot_blocks_admission_until_verified_snapshot_arrives() {
        let registry = SessionRegistry::default();
        registry
            .configure_snapshot_lease(Duration::from_secs(20))
            .await;
        registry.require_verified_snapshot().await;
        assert_eq!(
            registry
                .register("token-fingerprint".into())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        registry
            .apply_revocation_snapshot(std::iter::empty::<String>())
            .await;
        assert!(registry.register("token-fingerprint".into()).await.is_ok());
    }

    #[tokio::test]
    async fn revocation_rejects_new_sessions_and_cancels_existing_sessions() {
        let registry = SessionRegistry::default();
        let mut first = registry.register("token-a".into()).await.unwrap();
        let _other = registry.register("token-b".into()).await.unwrap();

        assert_eq!(registry.revoke_fingerprint("token-a").await, 1);
        assert!(*first.revoked.borrow_and_update());
        assert_eq!(
            registry
                .register("token-a".into())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(registry.register("token-b".into()).await.is_ok());
    }

    #[tokio::test]
    async fn snapshots_are_idempotent_and_only_cancel_newly_revoked_fingerprints() {
        let registry = SessionRegistry::default();
        let mut lease = registry.register("token-a".into()).await.unwrap();
        assert_eq!(registry.apply_revocation_snapshot(["token-a"]).await, 1);
        assert_eq!(registry.apply_revocation_snapshot(["token-a"]).await, 0);
        assert!(*lease.revoked.borrow_and_update());
    }

    #[tokio::test]
    async fn stale_snapshot_fails_closed_and_terminates_active_sessions() {
        let registry = SessionRegistry::default();
        registry
            .configure_snapshot_lease(Duration::from_millis(5))
            .await;
        registry.require_verified_snapshot().await;
        registry
            .apply_revocation_snapshot(std::iter::empty::<String>())
            .await;
        let mut lease = registry.register("token-a".into()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(registry.enforce_snapshot_freshness().await);
        assert!(*lease.revoked.borrow_and_update());
        assert!(!registry.snapshot_is_fresh().await);
        assert_eq!(
            registry
                .register("token-b".into())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(!registry.enforce_snapshot_freshness().await);
    }

    #[tokio::test]
    async fn late_snapshot_cannot_reopen_expired_admission_lease() {
        let registry = SessionRegistry::default();
        registry
            .configure_snapshot_lease(Duration::from_secs(20))
            .await;
        registry.require_verified_snapshot().await;
        registry
            .apply_revocation_snapshot_with_age(
                std::iter::empty::<String>(),
                Duration::from_secs(21),
            )
            .await;
        assert!(!registry.snapshot_is_fresh().await);
        assert!(registry.register("new-token".into()).await.is_err());
    }

    #[tokio::test]
    async fn later_authoritative_snapshot_prunes_expired_revocations() {
        let registry = SessionRegistry::default();
        registry.apply_revocation_snapshot(["expired-token"]).await;
        assert_eq!(
            registry
                .register("expired-token".into())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        registry
            .apply_revocation_snapshot(std::iter::empty::<String>())
            .await;
        assert!(registry.register("expired-token".into()).await.is_ok());
    }

    #[tokio::test]
    async fn unregister_removes_session_from_inventory() {
        let registry = SessionRegistry::default();
        let lease = registry.register("token-a".into()).await.unwrap();
        assert_eq!(registry.active_sessions_for_fingerprint("token-a").await, 1);
        registry.unregister(lease.id).await;
        assert_eq!(registry.active_sessions_for_fingerprint("token-a").await, 0);
    }
}
