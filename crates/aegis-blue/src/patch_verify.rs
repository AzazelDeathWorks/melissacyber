//! Patch verification (T11 — XBOW's re-test-every-fix standard):
//! after the operator's patch is applied, re-run the same deterministic
//! validators. A finding whose exploit no longer reproduces is blocked;
//! one that still reproduces means the patch is ineffective — either way
//! the answer is deterministic, never a model's opinion.

use aegis_validate::{Finding, ValidatorRegistry, Verdict};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchVerification {
    pub finding_id: Uuid,
    pub exploit_blocked: bool,
    pub detail: String,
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
                exploit_blocked: false,
                detail: format!("no validator for {:?} — cannot retest", f.class),
            });
            continue;
        };
        let r = val.validate(f).await;
        let blocked = !matches!(r, Verdict::Verified { .. });
        out.push(PatchVerification {
            finding_id: f.id,
            exploit_blocked: blocked,
            detail: match r {
                Verdict::Verified { reproduction } => {
                    format!("still reproducible — patch ineffective: {reproduction}")
                }
                Verdict::Rejected { reason } => format!("no longer reproduces: {reason}"),
                other => format!("inconclusive retest: {other:?}"),
            },
        });
    }
    out
}
