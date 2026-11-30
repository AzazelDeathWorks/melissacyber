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
  category: webserver".to_string(),
        "detection:
  selection:".to_string(),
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
    lines.join("
")
}

/// Deterministic judge: the attack "lands" if the target's response
/// shows exploit evidence; it is "detected" if any defender rule's
/// patterns all appear in the request.
pub fn judge(
    attack_request: &str,
    defender_rules: &[String],
    response: &str,
) -> (bool, bool) {
    let landed = response.contains("AEGIS_HIT") || response.contains("476099");
    let detected = defender_rules.iter().any(|r| rule_matches(r, attack_request));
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

pub fn append_trace(path: &Path, t: &ArenaTrace) -> std::io::Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{}", serde_json::to_string(t).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut s = ArenaScore { attacker: 0, defender: 0 };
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
