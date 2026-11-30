//! Generic deterministic replay validator — covers FindingClass::Other
//! (custom exploit chains, auth-forged sinks, eval RCE, flag capture).
//!
//! Evidence shape:
//!   { "request": {"method","url","headers":{...},"body"},
//!     "expect": "<marker>" }
//! We replay it (any method/body) and require: marker present AND absent
//! from a baseline GET without exploit context.

use crate::finding::{Finding, FindingClass};
use crate::probe::ProbeClient;
use crate::validator::Validator;
use crate::verdict::Verdict;

pub struct ReplayValidator {
    pub probe: ProbeClient,
}

#[async_trait::async_trait]
impl Validator for ReplayValidator {
    fn class(&self) -> FindingClass {
        FindingClass::Other
    }

    async fn validate(&self, f: &Finding) -> Verdict {
        match crate::validator::marker_replay(&self.probe, f).await {
            Ok(reproduction) => Verdict::Verified { reproduction },
            Err(reason) => {
                // Semantic oracle: no marker reproduced, but exploitation
                // may still have provably changed the system's state.
                match crate::validator::semantic_confirm(&self.probe, f).await {
                    Ok(reproduction) => Verdict::Verified { reproduction },
                    Err(sem) => Verdict::Rejected {
                        reason: format!("{reason}; semantic: {sem}"),
                    },
                }
            }
        }
    }
}

/// The generic marker-replay check bound to a specific class — used to
/// cover classes that have no dedicated validator yet (Authn, Nosqli,
/// Smuggling, Crypto, Crash) instead of dropping those findings.
pub struct ClassBoundReplayValidator {
    pub probe: ProbeClient,
    pub cls: FindingClass,
}

#[async_trait::async_trait]
impl Validator for ClassBoundReplayValidator {
    fn class(&self) -> FindingClass {
        self.cls
    }
    async fn validate(&self, f: &Finding) -> Verdict {
        match crate::validator::marker_replay(&self.probe, f).await {
            Ok(reproduction) => Verdict::Verified {
                reproduction: format!("{reproduction} (generic replay — no dedicated {:?} validator)", self.cls),
            },
            Err(reason) => match crate::validator::semantic_confirm(&self.probe, f).await {
                Ok(reproduction) => Verdict::Verified {
                    reproduction: format!("{reproduction} (semantic oracle — no dedicated {:?} validator)", self.cls),
                },
                Err(sem) => Verdict::Rejected {
                    reason: format!("{reason}; semantic: {sem}"),
                },
            },
        }
    }
}

