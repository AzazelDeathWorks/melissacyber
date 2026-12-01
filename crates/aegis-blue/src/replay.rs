use crate::detection::RuleFormat;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Result of replaying the attack against the patched target / new rule:
/// exploit blocked + alert fired = vaccine verified.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayResult {
    pub finding_id: Uuid,
    pub exploit_blocked: bool,
    /// At least one emitted rule matched the recorded request.
    pub alert_fired: bool,
    #[serde(default)]
    pub rules: Vec<DetectionReplay>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionReplay {
    pub rule_id: Option<Uuid>,
    pub format: RuleFormat,
    pub status: DetectionReplayStatus,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionReplayStatus {
    Matched,
    NoMatch,
    CouldNotEvaluate,
}
