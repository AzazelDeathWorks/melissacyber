//! Variant analysis (Big Sleep / AFuzz pattern): a verified finding's root
//! cause is hypothesized against the rest of the attack surface — sibling
//! endpoints sharing the same vulnerable input pattern each get a solver.
//!
//! Two layers, mirroring how the real systems work:
//!   - deterministic sibling scan over the knowledge graph (no LLM needed
//!     to enumerate candidates, so it is cheap and total)
//!   - one bounded analyst-model call per scenario tag producing a
//!     one-sentence root cause; falls back to a heuristic so the wave
//!     never blocks on an analyst model
//!
//! Scenario-coverage dedup (AFuzz): a root-cause pattern is investigated
//! once — repeated findings under the same tag do not re-trigger it.

use aegis_gateway::{LlmProvider, Message};
use aegis_kg::node::NodeKind;
use aegis_kg::KnowledgeGraph;
use aegis_validate::{Finding, FindingClass};
use std::sync::Arc;

/// Sink vocabulary per finding class — the deterministic half of the
/// root-cause hypothesis when no analyst model is configured.
fn sink_for(class: FindingClass) -> &'static str {
    match class {
        FindingClass::Sqli | FindingClass::Nosqli => "a database query",
        FindingClass::CmdInjection => "a shell command",
        FindingClass::Ssti => "the template engine",
        FindingClass::Xss => "the HTML/JS rendering context",
        FindingClass::Ssrf => "a server-side request",
        FindingClass::FilePath => "a filesystem path",
        FindingClass::Xxe => "an XML parser",
        FindingClass::Deserialization => "a deserialization sink",
        FindingClass::AuthzIdor => "an object reference checked without authorization",
        FindingClass::FileUpload => "the file-upload handler",
        FindingClass::OpenRedirect => "a redirect target",
        FindingClass::HostHeader => "host-header handling",
        _ => "a security-sensitive sink",
    }
}

/// Deterministic root-cause hypothesis — the fallback when no analyst
/// model is configured and the seed for the analyst prompt.
pub fn heuristic_root_cause(f: &Finding) -> String {
    let param = f.evidence["param"].as_str().unwrap_or("input");
    let payload = f.evidence["payload"].as_str().unwrap_or("");
    let base = format!(
        "user-controlled input in parameter '{param}' reaches {} without sufficient validation or encoding",
        sink_for(f.class)
    );
    if payload.is_empty() {
        base
    } else {
        format!("{base} (confirmed with payload `{payload}`)")
    }
}

/// One bounded analyst call: a one-sentence root cause. Any failure falls
/// back to the heuristic — variant analysis never blocks the engagement.
pub async fn root_cause(provider: Option<Arc<dyn LlmProvider>>, f: &Finding) -> String {
    let heuristic = heuristic_root_cause(f);
    let Some(p) = provider else { return heuristic };
    let prompt = format!(
        "A deterministic validator VERIFIED this security finding:\n\
         class: {:?}\nseverity: {:?}\ntitle: {}\nevidence: {}\n\n\
         In ONE sentence, name the precise root cause — which unvalidated input \
         reaches which sink, and why the check fails. No preamble.",
        f.class,
        f.severity,
        f.title,
        serde_json::to_string(&f.evidence).unwrap_or_default()
    );
    match p.complete(&[Message::user(prompt)], &[]).await {
        Ok(c) if !c.message.content.trim().is_empty() => c
            .message
            .content
            .trim()
            .lines()
            .next()
            .unwrap_or(&heuristic)
            .to_string(),
        _ => heuristic,
    }
}

/// Sibling scan: other KG endpoints that accept a parameter with the same
/// name — the same root cause may repeat there. Deterministic and total.
pub fn sibling_targets(kg: &KnowledgeGraph, url: &str, param: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    if param.is_empty() {
        return out;
    }
    for n in kg.nodes() {
        if n.kind != NodeKind::Endpoint {
            continue;
        }
        let nurl = n.data["url"].as_str().unwrap_or("");
        if nurl.is_empty() || nurl == url {
            continue;
        }
        if let Some(params) = n.data["params"].as_array() {
            if params.iter().any(|p| p.as_str() == Some(param)) {
                out.push((nurl.to_string(), param.to_string()));
            }
        }
    }
    out
}

/// Scenario-coverage dedup tag: one variant wave per (class, param-name)
/// root-cause pattern — repeated findings under the tag don't re-trigger.
pub fn scenario_tag(f: &Finding) -> String {
    let param = f.evidence["param"].as_str().unwrap_or("");
    format!("{:?}:{param}", f.class).to_lowercase()
}

/// Dedup key for a concrete (class, url, param) route already under test.
pub fn seen_key(class: FindingClass, url: &str, param: &str) -> String {
    format!("{class:?}|{url}|{param}").to_lowercase()
}

/// The objective a variant solver is born with.
pub fn variant_objective(root: &str, f: &Finding, url: &str, param: &str) -> String {
    format!(
        "[variant-analysis] A {:?} was verified elsewhere in this scope. Root cause: {}. \
         Check whether the same pattern exists at {url} parameter '{param}': lead with \
         the confirmed payload family, then mutations. If it reproduces, submit via \
         validator_submit with the working request as evidence.",
        f.class, root
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_kg::node::{Node, NodeKind};
    use uuid::Uuid;

    fn finding(class: FindingClass, param: &str) -> Finding {
        Finding {
            id: Uuid::new_v4(),
            class,
            severity: aegis_validate::Severity::High,
            title: "t".into(),
            evidence: serde_json::json!({"url": "http://a/x", "param": param, "payload": "p"}),
            verified: true,
        }
    }

    fn ep(url: &str, params: &[&str]) -> Node {
        Node {
            id: Uuid::new_v4(),
            kind: NodeKind::Endpoint,
            label: url.into(),
            data: serde_json::json!({"url": url, "params": params}),
            provenance: None,
        }
    }

    #[test]
    fn siblings_match_param_name_not_url() {
        let mut kg = KnowledgeGraph::default();
        kg.add_node(ep("http://a/x", &["id", "q"]));
        kg.add_node(ep("http://a/y", &["id"]));
        kg.add_node(ep("http://a/z", &["other"]));
        let sibs = sibling_targets(&kg, "http://a/x", "id");
        assert_eq!(sibs, vec![("http://a/y".to_string(), "id".to_string())]);
    }

    #[test]
    fn scenario_tag_dedups_per_class_param() {
        let a = finding(FindingClass::Sqli, "id");
        let b = finding(FindingClass::Sqli, "id");
        let c = finding(FindingClass::Xss, "id");
        assert_eq!(scenario_tag(&a), scenario_tag(&b));
        assert_ne!(scenario_tag(&a), scenario_tag(&c));
        assert_eq!(scenario_tag(&a), "sqli:id");
    }

    #[test]
    fn heuristic_mentions_sink_and_param() {
        let f = finding(FindingClass::CmdInjection, "host");
        let rc = heuristic_root_cause(&f);
        assert!(rc.contains("'host'"));
        assert!(rc.contains("shell command"));
        assert!(rc.contains('`'));
    }
}
