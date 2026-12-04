use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A proposed fix for a verified finding: diff + rationale + which test
/// suite must pass (Atlantis P4 pattern: generate, build, test).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchProposal {
    pub id: Uuid,
    pub finding_id: Uuid,
    pub diff: String,
    pub rationale: String,
}

/// Guidance when the finding cannot be mapped to a supported source repair.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchAdvisory {
    pub finding_id: Uuid,
    pub rationale: String,
}

const FIXTURE_HASH: &str = "c0a34bef721b19984afe7c7b12d2dda3f2281631acc97fc5ef502b6672632c74";
pub const FIXTURE_FILE: &str = "lab/vulnerable_app.py";

pub(crate) fn header_finding_id(engagement: Uuid) -> Uuid {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{engagement}/{}", aegis_evidence::bundle::CASE));
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(id).into_uuid()
}

/// Generate the supported source repair only after verifying the observed finding.
pub fn propose_header_patch(
    evidence: &std::path::Path,
    source_root: &std::path::Path,
) -> anyhow::Result<PatchProposal> {
    let observation = aegis_evidence::bundle::verify(evidence)?;
    anyhow::ensure!(!observation.event.nosniff, "header already compliant");
    let bytes = crate::matcher::read_input(&source_root.join(FIXTURE_FILE), 65536)?;
    anyhow::ensure!(
        aegis_evidence::bundle::sha256(&bytes) == FIXTURE_HASH,
        "unsupported fixture revision"
    );
    let source = std::str::from_utf8(&bytes)?;
    let anchor = "        self.end_headers(); self.wfile.write(body.encode())\n";
    anyhow::ensure!(
        source.matches(anchor).count() == 1,
        "ambiguous response writer"
    );
    let fixed = source.replace(
        anchor,
        &format!("        self.send_header(\"X-Content-Type-Options\", \"nosniff\")\n{anchor}"),
    );
    let diff = similar::TextDiff::from_lines(source, &fixed)
        .unified_diff()
        .context_radius(3)
        .header(&format!("a/{FIXTURE_FILE}"), &format!("b/{FIXTURE_FILE}"))
        .to_string();
    Ok(PatchProposal{id:Uuid::new_v4(),finding_id:header_finding_id(observation.engagement_id),diff,
        rationale:"H._r finalizes the response without X-Content-Type-Options. Insert the nosniff header before end_headers.".into()})
}
