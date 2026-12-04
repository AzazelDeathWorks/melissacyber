use aegis_blue::*;
use aegis_validate::{Finding, FindingClass, Severity, Verdict};
use serde_json::json;
use uuid::Uuid;

fn verified_sqli() -> (Finding, Verdict) {
    (
        Finding {
            id: Uuid::new_v4(),
            class: FindingClass::Sqli,
            severity: Severity::High,
            title: "sqli in q".into(),
            evidence: json!({
                "request": {"url": "http://t.com/search?q=fixture%27signal", "method": "GET"},
                "param": "q",
                "payload": "fixture'signal",
            }),
            verified: false,
        },
        Verdict::Verified {
            reproduction: "local fixture observation".into(),
        },
    )
}

fn request(target: &str) -> RecordedRequest<'_> {
    RecordedRequest {
        method: Some("GET"),
        target,
        headers: &[],
        body: None,
    }
}

#[test]
fn sigma_rule_generated_and_matches_attack_request() {
    let (f, _) = verified_sqli();
    let rule = sigma_for(&f).unwrap();
    assert!(rule.content.contains("cs-uri-stem: /search"));
    assert!(rule
        .content
        .contains("cs-uri-query|startswith: q=fixture%27signal"));
    assert!(rule.attck.contains(&"attack.t1190".to_string()));
    assert!(evaluate_rule(&rule, &request("/search?q=fixture%27signal")).unwrap());
    assert!(!evaluate_rule(&rule, &request("/other?x=1")).unwrap());
}

#[test]
fn blue_loop_writes_detections_and_report() {
    let dir = std::env::temp_dir().join(format!("aegis-blue-{}", Uuid::new_v4()));
    let entries = vec![verified_sqli()];
    let rep = run_blue(&entries, &dir).unwrap();
    assert_eq!(rep.detections.len(), 2, "sigma + suricata per finding");
    assert_eq!(rep.replays.len(), 1);
    assert!(
        rep.replays[0].alert_fired,
        "sigma must fire on the attack request"
    );
    assert_eq!(rep.replays[0].rules.len(), 2);
    assert!(rep.replays[0]
        .rules
        .iter()
        .all(|r| r.status == DetectionReplayStatus::Matched && r.rule_id.is_some()));
    assert!(
        !rep.replays[0].exploit_blocked,
        "unpatched target: exploit still works"
    );
    assert_eq!(rep.patch_advisories.len(), 1);
    assert!(rep.patch_advisories[0]
        .rationale
        .contains("prepared statements"));
    assert!(dir.join("blue_report.json").exists());
    assert!(std::fs::read_dir(dir.join("detections")).unwrap().count() == 2);
}

#[test]
fn payload_aware_sigma_and_suricata() {
    let (mut f, _) = verified_sqli();
    f.evidence["request"]["url"] = json!("http://t.com/search?page=1&q=fixture%27signal");
    let rule = sigma_for(&f).unwrap();
    let suri = suricata_for(&f).unwrap();
    assert!(suri.content.starts_with("alert http"));
    assert!(suri.content.contains("http.uri.raw"));
    assert!(suri.content.contains("sid:8"));
    for rule in [rule, suri] {
        assert!(evaluate_rule(&rule, &request("/search?page=1&q=fixture%27signal")).unwrap());
        assert!(!evaluate_rule(&rule, &request("/search?page=1&q=shoes")).unwrap());
        assert!(
            !evaluate_rule(&rule, &request("/search?page=1&other_q=fixture%27signal")).unwrap()
        );
        assert!(!evaluate_rule(
            &rule,
            &request("/other?page=1&q=fixture%27signal&path=/search")
        )
        .unwrap());
    }
}

#[test]
fn detection_report_distinguishes_misses_from_missing_evidence() {
    let dir = std::env::temp_dir().join(format!("aegis-blue-{}", Uuid::new_v4()));
    let (mut wrong, verdict) = verified_sqli();
    wrong.evidence["payload"] = json!("wrong-fixture-marker");
    let (mut missing, second_verdict) = verified_sqli();
    missing.evidence.as_object_mut().unwrap().remove("payload");
    let report = run_blue(&[(wrong, verdict), (missing, second_verdict)], &dir).unwrap();
    assert_eq!(report.detections.len(), 2);
    assert!(!report.replays[0].alert_fired);
    assert!(report.replays[0]
        .rules
        .iter()
        .all(|r| r.status == DetectionReplayStatus::NoMatch && r.rule_id.is_some()));
    assert!(!report.replays[1].alert_fired);
    assert!(report.replays[1]
        .rules
        .iter()
        .all(|r| r.status == DetectionReplayStatus::CouldNotEvaluate && r.detail.is_some()));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn parses_multi_selection_sigma_and_rejects_unsupported_conditions() {
    let (f, _) = verified_sqli();
    let mut rule = sigma_for(&f).unwrap();
    rule.content = r#"
detection:
  path:
    cs-uri-stem|startswith: '/sea'
    cs-uri-stem|endswith: 'rch'
  query:
    cs-uri-query|contains|all: ['item=', 'marker']
  body:
    cs-body|contains: 'marker'
  allow:
    http-header-x-status: 'approved'
  condition: path and (query or body) and not allow
"#
    .into();
    let recorded = RecordedRequest {
        method: Some("POST"),
        target: "/search?item=ordinary",
        headers: &[],
        body: Some("fixture-marker"),
    };
    assert!(evaluate_rule(&rule, &recorded).unwrap());
    assert!(evaluate_rule(&rule, &request("/search?item=marker")).unwrap());
    assert!(!evaluate_rule(&rule, &request("/search?item=ordinary")).unwrap());
    let approved = RecordedRequest {
        headers: &[("X-Status", "APPROVED")],
        ..recorded
    };
    assert!(!evaluate_rule(&rule, &approved).unwrap());
    rule.content = rule.content.replace("not allow", "not unknown");
    assert!(evaluate_rule(&rule, &approved).is_err());
}

#[test]
fn parses_multi_content_suricata_and_rejects_unsupported_options() {
    let (f, _) = verified_sqli();
    let mut rule = suricata_for(&f).unwrap();
    rule.content = r#"alert http any any -> any any (msg:"fixture"; flow:established,to_server;
        http.method; content:"post"; nocase; http.uri.raw; content:"/search?"; startswith;
        http.request_body; content:"fixture\;|20|marker"; sid:8; rev:1;)"#
        .into();
    let recorded = RecordedRequest {
        method: Some("POST"),
        target: "/search?item=ordinary",
        headers: &[],
        body: Some("fixture; marker"),
    };
    assert!(evaluate_rule(&rule, &recorded).unwrap());
    let without_body = RecordedRequest {
        body: None,
        ..recorded
    };
    assert!(!evaluate_rule(&rule, &without_body).unwrap());
    rule.content = rule.content.replace("sid:8;", "distance:1; sid:8;");
    assert!(evaluate_rule(&rule, &without_body).is_err());
}

#[tokio::test]
async fn patch_verify_retests_validators() {
    // No validators registered → cannot retest, so the fix is honestly
    // reported as NOT verified-blocked (never a false "patch works").
    use aegis_validate::ValidatorRegistry;
    let entries = vec![verified_sqli()];
    let reg = ValidatorRegistry::default();
    let out = verify_patches(&entries, &reg).await;
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].status, PatchStatus::CouldNotRetest);
    assert!(!out[0].exploit_blocked());
    assert!(out[0].detail.contains("cannot retest"));
}

#[tokio::test]
async fn patch_verify_transport_failure_is_inconclusive() {
    use aegis_sandbox::Allowlist;
    use aegis_validate::{ProbeClient, ReplayValidator, ValidatorRegistry};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });

    let (mut finding, verdict) = verified_sqli();
    finding.class = FindingClass::Other;
    finding.evidence = json!({"url": format!("http://{addr}/"), "expect": "fixture-marker"});
    let mut registry = ValidatorRegistry::default();
    registry.register(std::sync::Arc::new(ReplayValidator {
        probe: ProbeClient::new(None)
            .unwrap()
            .with_allow(Allowlist::new(&["127.0.0.1".into()])),
    }));

    let out = verify_patches(&[(finding, verdict)], &registry).await;
    server.abort();
    assert_eq!(out[0].status, PatchStatus::Inconclusive);
    assert!(!out[0].exploit_blocked());
}
