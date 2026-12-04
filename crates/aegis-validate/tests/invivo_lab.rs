//! Live-lab test for T5 in-vivo fuzzing — requires lab/gauntlet_app.py
//! on :8897 (same convention as idor_lab/ssrf_lab tests).
use aegis_sandbox::Allowlist;
use aegis_validate::invivo::invivo_fuzz;
use aegis_validate::probe::ProbeClient;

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
async fn invivo_finds_sqli_error_on_gauntlet() {
    if !lab_up(8897) {
        eprintln!("skip: gauntlet lab not on :8897");
        return;
    }
    let probe = ProbeClient::new(None).unwrap().with_allow(Allowlist::new(&[
        "127.0.0.1".to_string(),
        "localhost".to_string(),
    ]));
    // gauntlet /item?id= concatenates raw — the boolean exploit input
    // returns the full table (200 JSON) while the benign baseline errors
    // (500 sqlite). That structural inversion IS the exploit signal.
    let inputs = vec![
        "1 OR 1=1".to_string(),
        "' OR '1'='1".to_string(),
        "aegisbenign00".to_string(),
    ];
    let anomalies = invivo_fuzz(&probe, "http://127.0.0.1:8897/item", "id", &inputs, 6).await;
    assert!(
        anomalies
            .iter()
            .any(|a| a.input.contains("OR") && a.confirmed),
        "the exploit-shaped input must produce a confirmed anomaly, got: {anomalies:?}"
    );
    // the benign input itself must NOT be an anomaly — volume w/o meaning
    assert!(!anomalies.iter().any(|a| a.input == "aegisbenign00"));
}
