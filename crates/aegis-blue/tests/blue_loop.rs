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
            evidence: json!({"url": "http://t.com/search", "param": "q"}),
            verified: false,
        },
        Verdict::Verified { reproduction: "GET /search?q=1'".into() },
    )
}

#[test]
fn sigma_rule_generated_and_matches_attack_request() {
    let (f, _) = verified_sqli();
    let rule = sigma_for(&f);
    assert!(rule.content.contains("cs-uri|contains: '/search'"));
    assert!(rule.content.contains("cs-uri-query|contains: 'q'"));
    assert!(rule.attck.contains(&"attack.t1190".to_string()));
    assert!(sigma_matches(&rule, "http://t.com/search?q=1'"));
    assert!(!sigma_matches(&rule, "http://t.com/other?x=1"));
}

#[test]
fn blue_loop_writes_detections_and_report() {
    let dir = std::env::temp_dir().join(format!("aegis-blue-{}", Uuid::new_v4()));
    let entries = vec![verified_sqli()];
    let rep = run_blue(&entries, &dir).unwrap();
    assert_eq!(rep.detections.len(), 2, "sigma + suricata per finding");
    assert_eq!(rep.replays.len(), 1);
    assert!(rep.replays[0].alert_fired, "sigma must fire on the attack request");
    assert!(!rep.replays[0].exploit_blocked, "unpatched target: exploit still works");
    assert_eq!(rep.patch_advisories.len(), 1);
    assert!(rep.patch_advisories[0].rationale.contains("prepared statements"));
    assert!(dir.join("blue_report.json").exists());
    assert!(std::fs::read_dir(dir.join("detections")).unwrap().count() == 2);
}

#[test]
fn payload_aware_sigma_and_suricata() {
    // A finding carrying its real payload: the sigma rule must pin it, and
    // the suricata rule must be syntactically anchored on path + payload.
    let (mut f, _) = verified_sqli();
    f.evidence["payload"] = json!("1' OR '1'='1");
    let rule = sigma_for(&f);
    assert!(rule.content.contains("1'' OR ''1''=''1"), "yaml quote escaping");
    // Reconstructed attack carries the payload → fires; benign traffic to
    // the same endpoint without the payload does NOT.
    assert!(sigma_matches(&rule, "http://t.com/search?q=1' OR '1'='1"));
    assert!(!sigma_matches(&rule, "http://t.com/search?q=shoes"));
    let suri = suricata_for(&f);
    assert!(suri.content.starts_with("alert http"));
    assert!(suri.content.contains("/search"));
    assert!(suri.content.contains("sid:8"));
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
        probe: ProbeClient::new(None).unwrap().with_allow(Allowlist::new(&["127.0.0.1".into()])),
    }));

    let out = verify_patches(&[(finding, verdict)], &registry).await;
    server.abort();
    assert_eq!(out[0].status, PatchStatus::Inconclusive);
    assert!(!out[0].exploit_blocked());
}
