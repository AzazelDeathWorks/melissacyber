//! Live-lab test for T5 in-vivo fuzzing — requires lab/gauntlet_app.py
//! on :8897 (same convention as idor_lab/ssrf_lab tests).
use aegis_validate::invivo::invivo_fuzz;
use aegis_validate::probe::ProbeClient;
use aegis_sandbox::Allowlist;

#[tokio::test]
async fn invivo_finds_sqli_error_on_gauntlet() {
    let probe = ProbeClient::new(None)
        .unwrap()
        .with_allow(Allowlist::new(&["127.0.0.1".to_string(), "localhost".to_string()]));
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
        anomalies.iter().any(|a| a.input.contains("OR") && a.confirmed),
        "the exploit-shaped input must produce a confirmed anomaly, got: {anomalies:?}"
    );
    // the benign input itself must NOT be an anomaly — volume w/o meaning
    assert!(!anomalies.iter().any(|a| a.input == "aegisbenign00"));
}
