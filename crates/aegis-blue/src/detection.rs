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
        FindingClass::Xss => "attack.t1189",                         // Drive-by Compromise
        FindingClass::Ssrf => "attack.t1090",                        // Proxy
        FindingClass::FilePath => "attack.t1083",                    // File & Directory Discovery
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

fn path(f: &Finding) -> String {
    let url = f.evidence["url"]
        .as_str()
        .or_else(|| f.evidence["request"]["url"].as_str());
    url.and_then(|s| reqwest::Url::parse(s).ok())
        .map(|u| u.path().to_owned())
        .unwrap_or_default()
}

fn rule_id(f: &Finding, format: &[u8]) -> Uuid {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(f.id.as_bytes());
    hash.update(format);
    let bytes: [u8; 32] = hash.finalize().into();
    let mut id = [0; 16];
    id.copy_from_slice(&bytes[..16]);
    uuid::Builder::from_custom_bytes(id).into_uuid()
}

pub fn sigma_for(f: &Finding) -> DetectionRule {
    use serde_json::json;
    let id = rule_id(f, b"sigma");
    let attck = vec![technique(f.class).to_string()];
    let mut selection = json!({"cs-uri-stem":path(f)});
    let terms: Vec<_> = [
        f.evidence["param"].as_str().unwrap_or_default().to_owned(),
        payload_signature(f),
    ]
    .into_iter()
    .filter(|s| !s.is_empty())
    .collect();
    if !terms.is_empty() {
        selection["cs-uri-query|contains|all"] = json!(terms);
    }
    let document = json!({
        "title":format!("MelissaCyber {:?} HTTP request", f.class), "id":id,
        "status":"experimental", "level":"high", "tags":attck,
        "logsource":{"category":"webserver"},
        "detection":{"selection":selection,"condition":"selection"}
    });
    // The document only contains serializable JSON primitives.
    let content = serde_yaml::to_string(&document).expect("JSON document serializes to YAML");
    DetectionRule {
        id,
        finding_id: f.id,
        format: RuleFormat::Sigma,
        attck,
        content,
    }
}

pub fn suricata_for(f: &Finding) -> DetectionRule {
    let sid = 8_000_000 + (f.id.as_u128() % 999_999) as u32;
    let mut content = String::from("alert http any any -> any any (http.uri.raw;");
    for s in [path(f), payload_signature(f)]
        .iter()
        .filter(|s| !s.is_empty())
    {
        let literal = if s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        {
            s.clone()
        } else {
            let hex: Vec<_> = s.bytes().map(|b| format!("{b:02x}")).collect();
            format!("|{}|", hex.join(" "))
        };
        content.push_str(&format!(" content:\"{literal}\";"));
    }
    content.push_str(&format!(" sid:{sid}; rev:1;)"));
    DetectionRule {
        id: rule_id(f, b"suricata"),
        finding_id: f.id,
        format: RuleFormat::Suricata,
        attck: vec![technique(f.class).into()],
        content,
    }
}

/// Compatibility adapter for URL-only callers. Only request fields are available.
pub fn sigma_matches(rule: &DetectionRule, request_url: &str) -> bool {
    use crate::matcher::{Sigma, WebEvent};
    if !matches!(rule.format, RuleFormat::Sigma) || reqwest::Url::parse(request_url).is_err() {
        return false;
    }
    let Some((_, authority)) = request_url.split_once("://") else {
        return false;
    };
    let suffix = authority
        .find(['/', '?', '#'])
        .map_or("", |i| &authority[i..]);
    let target = suffix.split('#').next().unwrap_or_default();
    let target = if target.starts_with('/') {
        target.to_owned()
    } else {
        format!("/{target}")
    };
    let event = WebEvent {
        method: String::new(),
        request_target: target,
        status: 0,
        nosniff: false,
    };
    // Legacy URL-only API has no response or method. Never synthesize a match on missing fields.
    Sigma::parse(&rule.content).is_ok_and(|rule| rule.url_only() && rule.evaluate(&event).matched)
}
