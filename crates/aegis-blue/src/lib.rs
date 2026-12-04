//! aegis-blue — the closed red->blue loop nobody else ships:
//! finding -> patch -> retest -> detection rule -> replay verification
//! ("offensive vaccine").

pub mod detection;
pub mod matcher;
pub mod vaccine;
pub mod patch;
pub mod patch_verify;
pub mod replay;

pub use detection::{sigma_for, sigma_matches, suricata_for, DetectionRule, RuleFormat};
pub use vaccine::{run_blue, BlueReport};
pub use patch::PatchProposal;
pub use patch_verify::{verify_patches, PatchStatus, PatchVerification};
pub use replay::ReplayResult;
