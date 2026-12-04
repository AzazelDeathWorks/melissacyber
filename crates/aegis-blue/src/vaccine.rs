//! The closed red->blue loop ("offensive vaccine"):
//! verified finding -> detection rule -> replay -> alert proof.
//!
//! Patch generation stays advisory in Faz 2 (LLM-optional); the
//! detection+replay half is fully deterministic.

use crate::detection::{
    evaluate_rule, sigma_for, suricata_for, with_recorded_request, DetectionRule, RuleFormat,
};
use crate::patch::PatchAdvisory;
use crate::replay::{DetectionReplay, DetectionReplayStatus, ReplayResult};
use aegis_validate::{Finding, FindingClass, Verdict};
use std::path::Path;

#[derive(Debug, serde::Serialize)]
pub struct BlueReport {
    #[serde(serialize_with = "rule_index")]
    pub detections: Vec<DetectionRule>,
    pub replays: Vec<ReplayResult>,
    pub patch_advisories: Vec<PatchAdvisory>,
}

// Raw rule files can contain request literals. Public reports only index them.
fn rule_index<S: serde::Serializer>(
    rules: &[DetectionRule],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut list = serializer.serialize_seq(Some(rules.len()))?;
    for rule in rules {
        list.serialize_element(&serde_json::json!({"id":rule.id,"finding_id":rule.finding_id,"format":rule.format,"attck":rule.attck}))?;
    }
    list.end()
}

fn remediation(f: &Finding) -> String {
    match f.class {
        FindingClass::Sqli | FindingClass::Nosqli =>
            "Parameterize the query (prepared statements); never interpolate input into SQL.".into(),
        FindingClass::CmdInjection =>
            "Remove shell invocation; use execve-style arg arrays + strict input allowlists.".into(),
        FindingClass::Ssti =>
            "Render templates with a sandboxed engine; never evaluate user input as template source.".into(),
        FindingClass::Xss =>
            "Context-aware output encoding (HTML attr/body/JS); add a strict CSP.".into(),
        FindingClass::Ssrf =>
            "Egress allowlist on the fetcher; resolve+pin DNS; block RFC1918/link-local/metadata ranges.".into(),
        FindingClass::FilePath =>
            "Resolve paths against a fixed base dir; reject '..' and absolute paths after canonicalization.".into(),
        _ => "See finding evidence; add input validation and least-privilege boundaries.".into(),
    }
}

/// Run the blue half on verified findings. Deterministic — no provider
/// needed. Writes detections/*.yml and blue_report.json.
pub fn run_blue(
    verified: &[(Finding, Verdict)],
    artifacts_dir: &Path,
) -> anyhow::Result<BlueReport> {
    let det_dir = artifacts_dir.join("detections");
    std::fs::create_dir_all(&det_dir)?;

    let mut report = BlueReport {
        detections: vec![],
        replays: vec![],
        patch_advisories: vec![],
    };

    for (f, verdict) in verified {
        if !matches!(verdict, Verdict::Verified { .. }) {
            continue;
        }
        let mut rules = Vec::new();
        for (format, artifact, extension) in [
            (RuleFormat::Sigma, sigma_for(f), "yml"),
            (RuleFormat::Suricata, suricata_for(f), "rule"),
        ] {
            let (rule_id, evaluation) = match artifact {
                Ok(rule) => {
                    std::fs::write(
                        det_dir.join(format!("{}.{extension}", rule.id)),
                        &rule.content,
                    )?;
                    let evaluation =
                        with_recorded_request(f, |request| evaluate_rule(&rule, request));
                    let id = rule.id;
                    report.detections.push(rule);
                    (Some(id), evaluation)
                }
                Err(err) => (None, Err(err)),
            };
            let (status, detail) = match evaluation {
                Ok(true) => (DetectionReplayStatus::Matched, None),
                Ok(false) => (DetectionReplayStatus::NoMatch, None),
                Err(err) => (
                    DetectionReplayStatus::CouldNotEvaluate,
                    Some(err.to_string()),
                ),
            };
            rules.push(DetectionReplay {
                rule_id,
                format,
                status,
                detail,
            });
        }
        report.replays.push(ReplayResult {
            finding_id: f.id,
            exploit_blocked: false, // target unpatched — honest answer
            alert_fired: rules
                .iter()
                .any(|rule| rule.status == DetectionReplayStatus::Matched),
            rules,
        });

        // 3. Patch advisory (fix guidance; code diffs land with repo targets).
        report.patch_advisories.push(PatchAdvisory {
            finding_id: f.id,
            rationale: remediation(f),
        });
    }

    std::fs::write(
        artifacts_dir.join("blue_report.json"),
        serde_json::to_string_pretty(&report)?,
    )?;
    Ok(report)
}
