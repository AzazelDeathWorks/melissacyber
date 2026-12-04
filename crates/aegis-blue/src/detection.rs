//! Detection artifacts and their offline validation against recorded HTTP.
//! Sigma uses the raw request target, path and query (`cs-uri`, `cs-uri-stem`,
//! `cs-uri-query`), plus optional `cs-method`, `cs-body` and `http-header-*`.
//! Suricata uses the raw URI, method or request body in a client-to-server HTTP
//! transaction. This is not packet reassembly or validation of a deployed SIEM.

pub use crate::detection_engine::RecordedRequest;
use crate::detection_engine::{sigma_matches, suricata_matches};
use aegis_validate::{Finding, FindingClass};
use anyhow::{anyhow, bail, ensure, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleFormat {
    Sigma,
    Suricata,
    Yara,
}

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
        FindingClass::Sqli | FindingClass::Nosqli => "attack.t1190",
        FindingClass::CmdInjection | FindingClass::Ssti => "attack.t1059",
        FindingClass::Xss => "attack.t1189",
        FindingClass::Ssrf => "attack.t1090",
        FindingClass::FilePath => "attack.t1083",
        _ => "attack.t1190",
    }
}

pub(crate) fn with_recorded_request<T>(
    f: &Finding,
    evaluate: impl FnOnce(&RecordedRequest<'_>) -> Result<T>,
) -> Result<T> {
    let e = &f.evidence;
    let request = &e["request"];
    let source = request["url"]
        .as_str()
        .or_else(|| e["url"].as_str())
        .ok_or_else(|| anyhow!("no recorded HTTP URL"))?;
    let url = reqwest::Url::parse(source)?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.fragment().is_none()
            && source.bytes().all(|b| b.is_ascii_graphic() && b != b'\\'),
        "URL is not an unambiguous recorded HTTP target"
    );
    let (_, authority_and_target) = source
        .split_once("://")
        .ok_or_else(|| anyhow!("missing URL authority"))?;
    let suffix = authority_and_target
        .find(['/', '?'])
        .map_or("", |i| &authority_and_target[i..]);
    let target = if suffix.starts_with('/') {
        suffix.into()
    } else {
        format!("/{suffix}")
    };
    if let Some(params) = request["params"].as_object() {
        ensure!(
            params.iter().all(|(name, value)| {
                let mut found = url.query_pairs().filter(|(key, _)| key == name);
                found
                    .next()
                    .is_some_and(|(_, recorded)| value.as_str() == Some(recorded.as_ref()))
                    && found.next().is_none()
            }),
            "request parameter overrides are not reflected in the recorded URL"
        );
    }
    let headers = request["headers"]
        .as_object()
        .or_else(|| e["headers"].as_object())
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.as_str(), v.as_str()?)))
        .collect::<Vec<_>>();
    evaluate(&RecordedRequest {
        method: request["method"].as_str().or_else(|| e["method"].as_str()),
        target: &target,
        headers: &headers,
        body: request["body"].as_str().or_else(|| e["body"].as_str()),
    })
}

fn query_signature(f: &Finding, request: &RecordedRequest<'_>) -> Result<(String, bool)> {
    let param = f.evidence["param"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("no recorded query parameter name"))?;
    let payload = f.evidence["payload"]
        .as_str()
        .filter(|s| s.len() >= 3)
        .ok_or_else(|| anyhow!("no recorded payload signature; refusing an endpoint-only rule"))?;
    let mut encoder = reqwest::Url::parse("http://fixture.invalid/").expect("valid base URL");
    for (index, pair) in request.query().unwrap_or_default().split('&').enumerate() {
        encoder.set_query(Some(pair));
        if encoder
            .query_pairs()
            .any(|(k, v)| k == param && v == payload)
        {
            return Ok((pair.into(), index == 0));
        }
    }
    encoder.set_query(None);
    encoder.query_pairs_mut().append_pair(param, payload);
    Ok((encoder.query().unwrap_or_default().into(), true))
}

fn sigma_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('*', "\\*")
        .replace('?', "\\?")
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

pub fn sigma_for(f: &Finding) -> Result<DetectionRule> {
    with_recorded_request(f, |request| {
        let id = rule_id(f, b"sigma");
        let attck = vec![technique(f.class).to_string()];
        let (signature, first) = query_signature(f, request)?;
        let (query_field, signature) = if first {
            ("cs-uri-query|startswith", signature)
        } else {
            ("cs-uri-query|contains", format!("&{signature}"))
        };
        let content = serde_yaml::to_string(&serde_json::json!({
            "title": format!("melissacyber {:?} on {}", f.class, request.path()),
            "id": id,
            "status": "experimental",
            "description": "Generated from recorded HTTP request fields",
            "logsource": {"category": "webserver"},
            "detection": {
                "selection": {
                    "cs-uri-stem": sigma_escape(request.path()),
                    (query_field): sigma_escape(&signature)
                },
                "condition": "selection"
            },
            "level": "high",
            "tags": attck
        }))?;
        Ok(DetectionRule {
            id,
            finding_id: f.id,
            format: RuleFormat::Sigma,
            attck,
            content,
        })
    })
}

fn hex_content(value: &str) -> String {
    value
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn suricata_for(f: &Finding) -> Result<DetectionRule> {
    with_recorded_request(f, |request| {
        let (signature, first) = query_signature(f, request)?;
        let uri_prefix = format!("{}?", request.path());
        let contents = if first {
            let needle = hex_content(&format!("{uri_prefix}{signature}"));
            format!("content:\"|{needle}|\"; startswith;")
        } else {
            let path = hex_content(&uri_prefix);
            let needle = hex_content(&format!("&{signature}"));
            format!("content:\"|{path}|\"; startswith; content:\"|{needle}|\";")
        };
        let sid = 8_000_000 + (f.id.as_u128() % 999_999) as u32;
        let content = format!(
            "alert http any any -> any any (msg:\"melissacyber finding\"; flow:established,to_server; http.uri.raw; {contents} sid:{sid}; rev:1;)"
        );
        Ok(DetectionRule {
            id: rule_id(f, b"suricata"),
            finding_id: f.id,
            format: RuleFormat::Suricata,
            attck: vec![technique(f.class).to_string()],
            content,
        })
    })
}

/// Evaluate a rule against request evidence without sending network traffic.
pub fn evaluate_rule(rule: &DetectionRule, request: &RecordedRequest<'_>) -> Result<bool> {
    ensure!(
        request.target.starts_with('/')
            && request
                .target
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'#'),
        "expected an origin-form HTTP request target"
    );
    match rule.format {
        RuleFormat::Sigma => sigma_matches(&rule.content, request),
        RuleFormat::Suricata => suricata_matches(&rule.content, request),
        RuleFormat::Yara => bail!("Yara is not an HTTP detection format"),
    }
}
