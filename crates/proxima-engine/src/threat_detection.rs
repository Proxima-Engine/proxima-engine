//! Deterministic tenant-isolation anomaly rules; emits signals, never grants access.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    CrossTenantDenied,
    RevokedCredentialReuse,
    WorkloadIdentityMismatch,
    StalePolicyRevision,
    UnboundSession,
    ProviderUnavailable,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecuritySignal {
    pub tenant_id: String,
    pub principal_fingerprint: String,
    pub kind: SignalKind,
    pub observed_at_epoch: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolationAlert {
    pub tenant_id: String,
    pub principal_fingerprint: String,
    pub kind: SignalKind,
    pub severity: Severity,
    pub occurrences: usize,
    pub window_seconds: u64,
    pub action: &'static str,
}
#[derive(Debug)]
pub struct IsolationThreatDetector {
    events: Mutex<HashMap<(String, String, SignalKind), Vec<Instant>>>,
    window: Duration,
}
impl IsolationThreatDetector {
    pub fn new(window: Duration) -> Self {
        Self {
            events: Mutex::new(HashMap::new()),
            window,
        }
    }
    pub fn observe(&self, signal: SecuritySignal, now: Instant) -> Option<IsolationAlert> {
        let key = (
            signal.tenant_id.clone(),
            signal.principal_fingerprint.clone(),
            signal.kind,
        );
        let mut events = self.events.lock().ok()?;
        let samples = events.entry(key).or_default();
        samples.retain(|at| now.duration_since(*at) <= self.window);
        samples.push(now);
        let count = samples.len();
        let (severity, action) = match signal.kind {
            SignalKind::CrossTenantDenied
            | SignalKind::RevokedCredentialReuse
            | SignalKind::WorkloadIdentityMismatch
            | SignalKind::UnboundSession => {
                if count >= 5 {
                    (Severity::Critical, "block_principal_and_alert")
                } else if count >= 3 {
                    (Severity::High, "apply_security_breaker_and_alert")
                } else {
                    (Severity::Medium, "record_and_monitor")
                }
            }
            SignalKind::StalePolicyRevision | SignalKind::ProviderUnavailable => {
                if count >= 5 {
                    (Severity::High, "fail_closed_and_alert")
                } else {
                    (Severity::Low, "record_and_monitor")
                }
            }
        };
        Some(IsolationAlert {
            tenant_id: signal.tenant_id,
            principal_fingerprint: signal.principal_fingerprint,
            kind: signal.kind,
            severity,
            occurrences: count,
            window_seconds: self.window.as_secs(),
            action,
        })
    }
    pub fn prune(&self, now: Instant) {
        if let Ok(mut events) = self.events.lock() {
            events.retain(|_, samples| {
                samples.retain(|at| now.duration_since(*at) <= self.window);
                !samples.is_empty()
            });
        }
    }
}
impl Default for IsolationThreatDetector {
    fn default() -> Self {
        Self::new(Duration::from_secs(60))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn signal(kind: SignalKind) -> SecuritySignal {
        SecuritySignal {
            tenant_id: "tenant-a".into(),
            principal_fingerprint: "sha256:principal".into(),
            kind,
            observed_at_epoch: 1,
        }
    }
    #[test]
    fn repeated_cross_tenant_attempts_escalate_and_never_authorize() {
        let d = IsolationThreatDetector::default();
        let now = Instant::now();
        assert_eq!(
            d.observe(signal(SignalKind::CrossTenantDenied), now)
                .unwrap()
                .severity,
            Severity::Medium
        );
        assert_eq!(
            d.observe(
                signal(SignalKind::CrossTenantDenied),
                now + Duration::from_secs(1)
            )
            .unwrap()
            .severity,
            Severity::Medium
        );
        assert_eq!(
            d.observe(
                signal(SignalKind::CrossTenantDenied),
                now + Duration::from_secs(2)
            )
            .unwrap()
            .severity,
            Severity::High
        );
        assert_eq!(
            d.observe(
                signal(SignalKind::CrossTenantDenied),
                now + Duration::from_secs(3)
            )
            .unwrap()
            .action,
            "apply_security_breaker_and_alert"
        );
    }
    #[test]
    fn critical_identity_reuse_is_scoped_to_principal_and_tenant() {
        let d = IsolationThreatDetector::default();
        let now = Instant::now();
        for n in 0..5 {
            d.observe(
                signal(SignalKind::RevokedCredentialReuse),
                now + Duration::from_secs(n),
            )
            .unwrap();
        }
        let alert = d
            .observe(
                signal(SignalKind::RevokedCredentialReuse),
                now + Duration::from_secs(6),
            )
            .unwrap();
        assert_eq!(alert.severity, Severity::Critical);
        let other = SecuritySignal {
            tenant_id: "tenant-b".into(),
            ..signal(SignalKind::RevokedCredentialReuse)
        };
        assert_eq!(d.observe(other, now).unwrap().occurrences, 1);
    }
    #[test]
    fn old_events_expire_from_the_window() {
        let d = IsolationThreatDetector::new(Duration::from_secs(10));
        let now = Instant::now();
        d.observe(signal(SignalKind::CrossTenantDenied), now);
        let alert = d
            .observe(
                signal(SignalKind::CrossTenantDenied),
                now + Duration::from_secs(11),
            )
            .unwrap();
        assert_eq!(alert.occurrences, 1);
    }
}

static GLOBAL_DETECTOR: OnceLock<IsolationThreatDetector> = OnceLock::new();
pub fn global_detector() -> &'static IsolationThreatDetector {
    GLOBAL_DETECTOR.get_or_init(IsolationThreatDetector::default)
}
