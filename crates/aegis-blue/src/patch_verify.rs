//! Patch verification (T11 — XBOW's re-test-every-fix standard):
//! after the operator's patch is applied, re-run the same deterministic
//! validators. A finding whose exploit no longer reproduces is blocked;
//! one that still reproduces means the patch is ineffective — either way
//! the answer is deterministic, never a model's opinion.

use aegis_validate::{Finding, ValidatorRegistry, Verdict};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchStatus {
    Blocked,
    StillExploitable,
    Inconclusive,
    CouldNotRetest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchVerification {
    pub finding_id: Uuid,
    pub status: PatchStatus,
    pub detail: String,
}

impl PatchVerification {
    pub fn exploit_blocked(&self) -> bool {
        self.status == PatchStatus::Blocked
    }
}

/// Re-validate every verified finding against the patched target.
pub async fn verify_patches(
    verified: &[(Finding, Verdict)],
    validators: &ValidatorRegistry,
) -> Vec<PatchVerification> {
    let mut out = vec![];
    for (f, v) in verified {
        if !matches!(v, Verdict::Verified { .. }) {
            continue;
        }
        let Some(val) = validators.get(&f.class) else {
            out.push(PatchVerification {
                finding_id: f.id,
                status: PatchStatus::CouldNotRetest,
                detail: format!("no validator for {:?} — cannot retest", f.class),
            });
            continue;
        };
        let (verdict, probes) = aegis_validate::probe::observe_retest(val.validate(f)).await;
        let (status, detail) = match verdict {
            Verdict::Verified { reproduction } => (
                PatchStatus::StillExploitable,
                format!("still reproducible — patch ineffective: {reproduction}"),
            ),
            Verdict::Rejected { reason } if probes.completed && !probes.failed => (
                PatchStatus::Blocked,
                format!("no longer reproduces: {reason}"),
            ),
            Verdict::Rejected { reason } => (
                PatchStatus::Inconclusive,
                format!("no reliable retest exchange; check target health: {reason}"),
            ),
            other => (
                PatchStatus::Inconclusive,
                format!("inconclusive retest: {other:?}"),
            ),
        };
        out.push(PatchVerification {
            finding_id: f.id,
            status,
            detail,
        });
    }
    out
}

/// Verify the bounded HTTP case using two independently collected bundles.
pub fn verify_header_patch(
    before: &std::path::Path,
    after: &std::path::Path,
) -> anyhow::Result<serde_json::Value> {
    use aegis_evidence::bundle;
    let (original, original_manifest) = bundle::verify_with_digest(before)?;
    let (fixed, fixed_manifest) = bundle::verify_with_digest(after)?;
    anyhow::ensure!(
        original.engagement_id != fixed.engagement_id
            && original.finished_unix_ms <= fixed.started_unix_ms,
        "expected separate, ordered observations"
    );
    anyhow::ensure!(
        !original.event.nosniff && fixed.event.nosniff,
        "header regression failed"
    );
    anyhow::ensure!(
        original.body_sha256 == fixed.body_sha256 && original.event.status == fixed.event.status,
        "catalog functional regression"
    );
    Ok(
        serde_json::json!({"case":bundle::CASE,"finding_id":crate::patch::header_finding_id(original.engagement_id),
        "before_manifest_sha256":original_manifest,"after_manifest_sha256":fixed_manifest,
        "security_regression":"passed","functional_regression":"passed"}),
    )
}
