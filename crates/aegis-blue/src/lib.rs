//! aegis-blue — the closed red->blue loop nobody else ships:
//! finding -> patch -> retest -> detection rule -> replay verification
//! ("offensive vaccine").

pub mod detection;
mod detection_engine;
pub mod matcher;
pub mod patch;
pub mod patch_verify;
pub mod replay;
pub mod vaccine;

pub use detection::{
    evaluate_rule, sigma_for, suricata_for, DetectionRule, RecordedRequest, RuleFormat,
};
pub use patch::PatchProposal;
pub use patch_verify::{verify_patches, PatchStatus, PatchVerification};
pub use replay::{DetectionReplay, DetectionReplayStatus, ReplayResult};
pub use vaccine::{run_blue, BlueReport};
