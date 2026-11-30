//! IDOR validator against the gauntlet lab (/orders/<id> — REST object id
//! in the path, no query string). Evidence shaped exactly as solvers
//! submit it: no `in` field, object id inside the URL path.

use aegis_sandbox::Allowlist;
use aegis_validate::validator::Validator;
use aegis_validate::verdict::Verdict;
use aegis_validate::web2::IdorValidator;
use aegis_validate::{Finding, FindingClass, ProbeClient, Severity};


/// Environment gate: these are live-lab/integration tests. When the
/// dependency is absent (CI runner without labs/Chrome) the test skips
/// instead of failing — a red CI that means "environment", not "code",
/// trains everyone to ignore CI.
fn lab_up(port: u16) -> bool {
    use std::net::TcpStream;
    use std::time::Duration;
    let addr = format!("127.0.0.1:{port}").parse().unwrap();
    TcpStream::connect_timeout(&addr, Duration::from_millis(400)).is_ok()
}

#[tokio::test]
async fn idor_path_object_id_verifies() {
    if !lab_up(8897) {
        eprintln!("skip: gauntlet lab not on :8897");
        return;
    }
    let probe = ProbeClient::new(None)
        .unwrap()
        .with_allow(Allowlist::new(&["127.0.0.1".into(), "localhost".into()]));
    let v = IdorValidator { probe };
    let f = Finding {
        id: uuid::Uuid::new_v4(),
        class: FindingClass::AuthzIdor,
        severity: Severity::Medium,
        title: "idor on /orders".into(),
        evidence: serde_json::json!({
            "expect": "bob: 1x gadget (PRIVATE)",
            "param": "id",
            "payload": "1002",
            "request": {
                "method": "GET",
                "url": "http://127.0.0.1:8897/orders/1002",
                "params": {},
                "headers": {},
                "body": ""
            }
        }),
        verified: false,
    };
    let verdict = v.validate(&f).await;
    assert!(
        matches!(verdict, Verdict::Verified { .. }),
        "expected IDOR verified, got {verdict:?}"
    );
}
