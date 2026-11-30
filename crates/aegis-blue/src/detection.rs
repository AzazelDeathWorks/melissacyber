//! Deterministic detection engineering: verified finding -> Sigma rule.
//! No LLM in the loop — a rule is correct by construction or it isn't
//! generated at all.

use aegis_validate::{Finding, FindingClass};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleFormat {
    Sigma,
    Suricata,
    Yara,
}

/// TTP -> MITRE ATT&CK mapped detection artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionRule {
    pub id: Uuid,
    pub finding_id: Uuid,
    pub format: RuleFormat,
    pub attck: Vec<String>,
    pub content: String,
}

fn technique(class: FindingClass) -> &'static str {
    match class {
        FindingClass::Sqli | FindingClass::Nosqli => "attack.t1190", // Exploit Public-Facing App
        FindingClass::CmdInjection | FindingClass::Ssti => "attack.t1059", // Command & Scripting
        FindingClass::Xss => "attack.t1189", // Drive-by Compromise
        FindingClass::Ssrf => "attack.t1090", // Proxy
        FindingClass::FilePath => "attack.t1083", // File & Directory Discovery
        _ => "attack.t1190",
    }
}

/// The payload signature that makes a rule fire on the actual attack —
/// not merely on traffic to the endpoint. Real payload first (truncated),
/// class-canonical marker as fallback. Sigma single-quote escaping applied.
pub fn payload_signature(f: &Finding) -> String {
    let p = f.evidence["payload"].as_str().unwrap_or("");
    if p.len() >= 3 {
        p.chars().take(40).collect()
    } else {
        // No recorded payload — the rule stays endpoint-shaped. Inventing
        // a class-canonical signature would demand bytes the attack never
        // contained, and the replay would rightly prove the rule blind.
        String::new()
    }
}

fn yaml_sq(s: &str) -> String {
    s.replace('\'', "''")
}

/// Build a Sigma webserver-log rule matching the attack's request shape.
/// Three contains-patterns: path + param + payload signature — a hit
/// means the attack itself, not just use of the endpoint.
pub fn sigma_for(f: &Finding) -> DetectionRule {
    let url = f.evidence["url"]
        .as_str()
        .or_else(|| f.evidence["request"]["url"].as_str())
        .unwrap_or("");
    let param = f.evidence["param"].as_str().unwrap_or("");
    let path = reqwest::Url::parse(url)
        .map(|u| u.path().to_string())
        .unwrap_or_else(|_| url.to_string());
    let class = format!("{:?}", f.class).to_lowercase();
    let attck = vec![technique(f.class).to_string()];
    let sig = payload_signature(f);
    let sig_line = if sig.is_empty() {
        String::new()
    } else {
        format!("    cs-uri-query|contains: '{}'\n", yaml_sq(&sig))
    };
    let content = format!(
        "title: melissacyber {class} on {path}\n\
         id: {id}\n\
         status: experimental\n\
         description: Auto-generated from verified finding — {title}\n\
         logsource:\n  category: webserver\n\
         detection:\n  selection:\n    cs-uri|contains: '{path}'\n    cs-uri-query|contains: '{param}'\n{sig_line}  condition: selection\n\
         level: high\n\
         tags:\n  - {tech}\n",
        class = class,
        path = path,
        id = Uuid::new_v4(),
        title = f.title,
        param = param,
        sig_line = sig_line,
        tech = attck[0],
    );
    DetectionRule {
        id: Uuid::new_v4(),
        finding_id: f.id,
        format: RuleFormat::Sigma,
        attck,
        content,
    }
}

/// Suricata network rule for the same attack — detection-as-code beyond
/// the SIEM: fires on the wire, not just in webserver logs.
pub fn suricata_for(f: &Finding) -> DetectionRule {
    let url = f.evidence["url"]
        .as_str()
        .or_else(|| f.evidence["request"]["url"].as_str())
        .unwrap_or("");
    let path = reqwest::Url::parse(url)
        .map(|u| u.path().to_string())
        .unwrap_or_else(|_| url.to_string());
    let class = format!("{:?}", f.class).to_lowercase();
    let sig = payload_signature(f);
    let sig_clause = if sig.is_empty() {
        String::new()
    } else {
        format!(" content:\"{}\"; http_uri;", sig.replace('"', "").replace(';', ""))
    };
    let sid = 8_000_000 + (f.id.as_u128() % 999_999) as u32;
    let content = format!(
        "alert http any any -> any any (msg:\"melissacyber {class} on {path}\"; flow:established,to_server; content:\"{path}\"; http_uri;{sig_clause} sid:{sid}; rev:1;)",
    );
    DetectionRule {
        id: Uuid::new_v4(),
        finding_id: f.id,
        format: RuleFormat::Suricata,
        attck: vec![technique(f.class).to_string()],
        content,
    }
}

/// Evaluate the generated rule against a request (url) — the replay
/// matcher. Returns true when the rule would fire.
pub fn sigma_matches(rule: &DetectionRule, request_url: &str) -> bool {
    // Parse every `|contains` pattern out of the rule body: content between
    // the first and last quote, yaml single-quote doubling undone — payload
    // signatures can themselves contain quotes.
    let patterns: Vec<String> = rule
        .content
        .lines()
        .filter(|l| l.contains("|contains:"))
        .filter_map(|l| {
            let after = l.split("|contains:").nth(1)?.trim().to_string();
            let after = after.strip_prefix('\'')?;
            let end = after.rfind('\'')?;
            Some(after[..end].replace("''", "'"))
        })
        .collect();
    !patterns.is_empty() && patterns.iter().all(|p| request_url.contains(p.as_str()))
}
