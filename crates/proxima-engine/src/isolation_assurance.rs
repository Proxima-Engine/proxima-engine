//! Deterministic isolation assurance scoring over recorded test evidence.
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Pass,
    Fail,
    Skip,
    NotImplemented,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub provider: String,
    pub scenario: String,
    pub outcome: Outcome,
    pub critical: bool,
    pub evidence_sha256: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssuranceScore {
    pub score: u8,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub not_implemented: usize,
    pub release_blocked: bool,
    pub findings: Vec<String>,
}
pub fn score(items: &[Evidence]) -> AssuranceScore {
    let mut pass = 0;
    let mut fail = 0;
    let mut skip = 0;
    let mut missing = 0;
    let mut findings = Vec::new();
    let mut blocked = false;
    for e in items {
        match e.outcome {
            Outcome::Pass => {
                pass += 1;
                if e.evidence_sha256.as_deref().map_or(true, |v| {
                    v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit())
                }) {
                    findings.push(format!(
                        "{}:{} passed without a valid SHA-256 evidence digest",
                        e.provider, e.scenario
                    ));
                    if e.critical {
                        blocked = true;
                    }
                }
            }
            Outcome::Fail => {
                fail += 1;
                findings.push(format!("{}:{} failed", e.provider, e.scenario));
                if e.critical {
                    blocked = true;
                }
            }
            Outcome::Skip => {
                skip += 1;
                findings.push(format!(
                    "{}:{} skipped; not counted as a pass",
                    e.provider, e.scenario
                ));
                if e.critical {
                    blocked = true;
                }
            }
            Outcome::NotImplemented => {
                missing += 1;
                findings.push(format!("{}:{} is not implemented", e.provider, e.scenario));
                if e.critical {
                    blocked = true;
                }
            }
        }
    }
    let total = items.len();
    let score = if total == 0 {
        0
    } else {
        ((pass * 100) / total) as u8
    };
    AssuranceScore {
        score,
        passed: pass,
        failed: fail,
        skipped: skip,
        not_implemented: missing,
        release_blocked: blocked,
        findings,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn ev(outcome: Outcome, critical: bool, digest: Option<&str>) -> Evidence {
        Evidence {
            provider: "postgresql".into(),
            scenario: "cross-tenant-read".into(),
            outcome,
            critical,
            evidence_sha256: digest.map(str::to_owned),
        }
    }
    #[test]
    fn skips_never_count_as_pass() {
        let r = score(&[
            ev(Outcome::Pass, false, Some(&"a".repeat(64))),
            ev(Outcome::Skip, true, None),
        ]);
        assert_eq!(r.score, 50);
        assert!(r.release_blocked);
        assert_eq!(r.skipped, 1);
    }
    #[test]
    fn critical_failure_blocks_release() {
        assert!(score(&[ev(Outcome::Fail, true, None)]).release_blocked);
    }
    #[test]
    fn empty_evidence_is_zero_not_full_score() {
        assert_eq!(score(&[]).score, 0);
    }
    #[test]
    fn missing_digest_on_pass_is_a_finding() {
        let r = score(&[ev(Outcome::Pass, true, None)]);
        assert!(r.release_blocked);
        assert_eq!(r.score, 100);
    }
}
