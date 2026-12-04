//! Self-play arena (Faz 4): attacker policy vs defender policy, scored
//! by a deterministic judge — never an LLM judge (no reward hacking).
//!
//! Round: attacker emits an attack request -> judge replays it against
//! the target AND checks whether the defender's Sigma-style rule set
//! detects it. Score: attacker +1 if it lands undetected; defender +1
//! if its rules catch the request. Traces export to JSONL -> SFT data
//! for the future `aegis-sec` model.

use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArenaScore {
    pub attacker: u32,
    pub defender: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArenaTrace {
    pub round: u32,
    pub attack_request: String,
    pub defender_rules: Vec<String>,
    pub landed: bool,
    pub detected: bool,
}

/// Does a Sigma-style rule (its `|contains:` patterns) match a request?
/// Mirrors aegis_blue::sigma_matches — kept local to avoid a dep cycle.
pub fn rule_matches(rule: &str, request: &str) -> bool {
    // Content between the first and last quote on each `|contains` line,
    // yaml quote-doubling undone — payload signatures can contain quotes.
    let pats: Vec<String> = rule
        .lines()
        .filter(|l| l.contains("|contains:"))
        .filter_map(|l| {
            let after = l.split_once("|contains:")?.1.trim().to_string();
            let after = after.strip_prefix('\'')?;
            let end = after.rfind('\'')?;
            Some(after[..end].replace("''", "'"))
        })
        .filter(|s| !s.is_empty())
        .collect();
    !pats.is_empty() && pats.iter().all(|p| request.contains(p))
}

/// Build a Sigma-style detection rule from the attack request itself —
/// path + param + payload signature, so the rule fires on THIS attack,
/// not merely on traffic to the endpoint. T10 detection-as-code, learned
/// online by the defender policy.
pub fn rule_from_attack(round: u32, attack: &str) -> String {
    let parts: Vec<&str> = attack.splitn(2, ' ').collect();
    let target = parts.get(1).copied().unwrap_or(attack);
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let mut lines = vec![
        format!("title: arena-learned-round-{round}"),
        "logsource:
  category: webserver"
            .to_string(),
        "detection:
  selection:"
            .to_string(),
        format!("    cs-uri|contains: '{}'", path.replace('\'', "''")),
    ];
    let mut param = "";
    let mut payload = "";
    if let Some((k, v)) = query.split_once('=') {
        param = k;
        payload = v;
    }
    if !param.is_empty() {
        lines.push(format!(
            "    cs-uri-query|contains: '{}'",
            param.replace('\'', "''")
        ));
    }
    if payload.len() >= 3 {
        let sig: String = payload.chars().take(40).collect();
        lines.push(format!(
            "    cs-uri-query|contains: '{}'",
            sig.replace('\'', "''")
        ));
    }
    lines.push("  condition: selection".to_string());
    lines.join(
        "
",
    )
}

/// Deterministic judge: the attack "lands" if the target's response
/// shows exploit evidence; it is "detected" if any defender rule's
/// patterns all appear in the request.
pub fn judge(attack_request: &str, defender_rules: &[String], response: &str) -> (bool, bool) {
    let landed = response.contains("AEGIS_HIT") || response.contains("476099");
    let detected = defender_rules
        .iter()
        .any(|r| rule_matches(r, attack_request));
    (landed, detected)
}

pub fn apply(score: &mut ArenaScore, landed: bool, detected: bool) {
    if landed && !detected {
        score.attacker += 1;
    }
    if detected {
        score.defender += 1;
    }
}

/// A previously captured GET response. The request line must use an absolute URL.
pub struct ArenaCapture<'a> {
    pub request: &'a str,
    pub body: &'a str,
}

/// Score offline captures only. A pair must share an HTTP origin and path, with
/// exactly one query value changed. `None` means the control is not comparable.
/// The caller supplies a trusted confirmation marker; shape alone is not proof.
pub fn score_paired(
    candidate: ArenaCapture<'_>,
    control: ArenaCapture<'_>,
    confirmation_marker: &str,
    defender_rules: &[String],
) -> Option<ArenaScore> {
    let candidate_url = capture_url(candidate.request)?;
    let control_url = capture_url(control.request)?;
    if candidate_url.origin() != control_url.origin() || candidate_url.path() != control_url.path()
    {
        return None;
    }

    let mut candidate_params: Vec<_> = candidate_url.query_pairs().collect();
    let mut control_params: Vec<_> = control_url.query_pairs().collect();
    candidate_params.sort_unstable();
    control_params.sort_unstable();
    let pairs = || candidate_params.iter().zip(&control_params);
    if candidate_params.len() != control_params.len()
        || candidate_params.windows(2).any(|w| w[0].0 == w[1].0)
        || pairs().any(|(a, b)| a.0 != b.0)
        || pairs().filter(|(a, b)| a.1 != b.1).count() != 1
    {
        return None;
    }

    let landed = !confirmation_marker.trim().is_empty()
        && candidate.body.contains(confirmation_marker)
        && !control.body.contains(confirmation_marker)
        && !candidate.request.contains(confirmation_marker)
        && !control.request.contains(confirmation_marker)
        && !candidate_params
            .iter()
            .chain(&control_params)
            .any(|(name, value)| {
                name.contains(confirmation_marker) || value.contains(confirmation_marker)
            });
    let detected = defender_rules
        .iter()
        .any(|rule| rule_matches(rule, candidate.request));
    let mut score = ArenaScore {
        attacker: 0,
        defender: 0,
    };
    apply(&mut score, landed, detected);
    Some(score)
}

fn capture_url(request: &str) -> Option<reqwest::Url> {
    let mut parts = request.split_whitespace();
    if parts.next()? != "GET" {
        return None;
    }
    let url = reqwest::Url::parse(parts.next()?).ok()?;
    (matches!(url.scheme(), "http" | "https")
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

pub fn append_trace(path: &Path, t: &ArenaTrace) -> std::io::Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{}", serde_json::to_string(t).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evaluate_fixture(body: &str, control_path: &str, control_body: &str) -> Option<ArenaScore> {
        let control_request = format!("GET https://fixture.invalid{control_path}?item=ordinary");
        score_paired(
            ArenaCapture {
                request: "GET https://fixture.invalid/items?item=fixture",
                body,
            },
            ArenaCapture {
                request: &control_request,
                body: control_body,
            },
            "fixture-confirmation",
            &[],
        )
    }

    #[test]
    fn healthy_same_endpoint_does_not_score_as_landed() {
        let score = evaluate_fixture(r#"{"items":[]}"#, "/items", r#"{"items":[]}"#).unwrap();
        assert_eq!(score.attacker, 0);
    }

    #[test]
    fn independently_confirmed_evidence_scores_only_when_absent_from_control() {
        let confirmed = r#"{"oracle":"fixture-confirmation"}"#;
        let score = evaluate_fixture(confirmed, "/items", r#"{"items":[]}"#).unwrap();
        assert_eq!(score.attacker, 1);
        assert_eq!(
            evaluate_fixture(confirmed, "/items", confirmed)
                .unwrap()
                .attacker,
            0
        );
    }

    #[test]
    fn root_control_and_structural_differences_are_not_confirmation() {
        let candidate = r#"{"items":[]}"#;
        let root = "<html><body><main>Welcome</main></body></html>";
        assert!(evaluate_fixture(candidate, "/", root).is_none());
        let score = evaluate_fixture(candidate, "/items", "<html><p>Catalog</p></html>").unwrap();
        assert_eq!(score.attacker, 0);
    }

    #[test]
    fn generated_rule_catches_its_own_attack() {
        let attack = "GET /search?q=1' OR '1'='1";
        let rule = rule_from_attack(3, attack);
        assert!(rule_matches(&rule, "/search?q=1' OR '1'='1"));
        // but not on benign traffic to the same endpoint
        assert!(!rule_matches(&rule, "/search?q=shoes"));
    }

    #[test]
    fn payloadless_attack_still_endpoint_shaped() {
        let rule = rule_from_attack(0, "GET /debug");
        assert!(rule_matches(&rule, "/debug"));
        assert!(!rule_matches(&rule, "/other"));
    }

    #[test]
    fn scoring_is_zero_sum_fair() {
        let mut s = ArenaScore {
            attacker: 0,
            defender: 0,
        };
        apply(&mut s, true, false); // landed undetected
        assert_eq!(s.attacker, 1);
        apply(&mut s, true, true); // landed but caught
        assert_eq!(s.defender, 1);
        apply(&mut s, false, false); // whiffed attack: no score
        assert_eq!((s.attacker, s.defender), (1, 1));
    }

    #[test]
    fn defender_converges_on_static_attacker() {
        // Co-evolution invariant: a defender that learns a rule per
        // undetected hit eventually detects every attack in a finite
        // attacker repertoire.
        let repertoire = [
            "GET /search?q=' OR '1'='1",
            "GET /tpl?s={{691*689}}",
            "GET /read?f=../../../../etc/passwd",
        ];
        let mut rules: Vec<String> = vec![];
        for round in 0..9u32 {
            let attack = repertoire[(round as usize) % repertoire.len()];
            let detected = rules.iter().any(|r| rule_matches(r, attack));
            if !detected {
                rules.push(rule_from_attack(round, attack));
            }
        }
        // after 3 rounds every repertoire item is covered → no new rules
        assert_eq!(rules.len(), 3);
        for a in repertoire {
            assert!(rules.iter().any(|r| rule_matches(r, a)));
        }
    }
}
