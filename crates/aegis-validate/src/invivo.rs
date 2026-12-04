//! In-vivo reachability fuzzing (T5): classic fuzzers can't reach deep
//! application states — the interesting endpoints sit behind auth flows
//! and multi-step session setup. But the agent already GOT there: the
//! probe carries the session store, so fuzzing from that position closes
//! the reachability gap. Judged by the T4 semantic oracle, replayed once
//! for confirmation — an anomaly that doesn't reproduce stays unconfirmed.

use crate::probe::ProbeClient;
use crate::state_diff::{diff, shape_of, significant, ResponseShape};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anomaly {
    pub url: String,
    pub param: String,
    pub input: String,
    pub confirmed: bool,
    pub evidence: String,
}

/// Pure classification: does this response diverge from the benign
/// baseline in a way worth a solver's time? Returns the reason.
pub fn classify(
    baseline: &ResponseShape,
    status: u16,
    headers: &[(String, String)],
    body: &str,
) -> Option<String> {
    // hard error signals first — they don't need structural comparison
    for marker in [
        "SQL syntax",
        "ORA-",
        "PostgreSQL",
        "Traceback (most recent",
        "NullPointerException",
        "stack trace",
        "root:x:0:0",
    ] {
        if body.contains(marker) {
            return Some(format!("error marker '{marker}' in response"));
        }
    }
    if status >= 500 && baseline.status < 500 {
        return Some(format!(
            "server error {status} vs baseline {}",
            baseline.status
        ));
    }
    let shape = shape_of(status, headers, body);
    let d = diff(baseline, &shape);
    if significant(&d) {
        return Some(format!(
            "state-diff: {:.0}% structural divergence from benign baseline",
            d.exclusive_ratio * 100.0
        ));
    }
    None
}

/// Dedup key: two anomalies with the same structural outcome are one
/// anomaly — the count of UNIQUE behaviors matters, not input volume.
pub fn dedup_key(status: u16, headers: &[(String, String)], body: &str) -> String {
    shape_key(&shape_of(status, headers, body))
}

fn shape_key(shape: &ResponseShape) -> String {
    format!(
        "{}:{:?}:{}",
        shape.status, shape.content_type, shape.skeleton
    )
}

/// Fuzz `param` on `url` from the probe's current session position.
/// `budget` caps requests — in-vivo fuzzing is surgical, not volumetric.
pub async fn invivo_fuzz(
    probe: &ProbeClient,
    url: &str,
    param: &str,
    inputs: &[String],
    budget: usize,
) -> Vec<Anomaly> {
    let benign: HashMap<String, String> = [(param.to_string(), "aegisbenign00".to_string())].into();
    let Ok(base) = probe.get(url, &benign).await else {
        return vec![];
    };
    let baseline = shape_of(base.status, &base.headers, &base.body);

    let mut out: Vec<Anomaly> = vec![];
    let mut seen = std::collections::HashSet::new();
    let mut replayed = std::collections::HashSet::new();
    for input in inputs.iter().take(budget) {
        let params: HashMap<String, String> = [(param.to_string(), input.clone())].into();
        let Ok(r) = probe.get(url, &params).await else {
            continue;
        };
        let Some(reason) = classify(&baseline, r.status, &r.headers, &r.body) else {
            continue;
        };
        let shape = shape_of(r.status, &r.headers, &r.body);
        if !seen.insert(shape_key(&shape)) {
            continue;
        }
        // Keep the original replay budget even when reports distinguish more shapes.
        let replay_slot = (shape.status, shape.content_type, shape.skeleton.len());
        let confirmed = if replayed.insert(replay_slot) {
            match probe.get(url, &params).await {
                Ok(r2) => {
                    classify(&baseline, r2.status, &r2.headers, &r2.body).as_deref()
                        == Some(reason.as_str())
                }
                Err(_) => false,
            }
        } else {
            false
        };
        out.push(Anomaly {
            url: url.to_string(),
            param: param.to_string(),
            input: input.clone(),
            confirmed,
            evidence: reason,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_sandbox::Allowlist;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn reporting_distinguishes_same_size_shapes_without_extra_replays() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let mut requests = Vec::new();
        let server = async {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                requests.push(line.trim_end().to_string());
                loop {
                    line.clear();
                    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let (status, body) = match requests.len() {
                    1 => ("200 OK", r#"{"ok":1}"#),
                    2 => ("500 Internal Server Error", r#"{"a":1}"#),
                    3 => ("502 Bad Gateway", r#"{"a":1}"#),
                    _ => ("500 Internal Server Error", r#"{"b":1}"#),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream
                    .get_mut()
                    .write_all(response.as_bytes())
                    .await
                    .unwrap();
            }
        };
        let probe = ProbeClient::new(None)
            .unwrap()
            .with_allow(Allowlist::new(&["127.0.0.1".into()]));
        let inputs = ["alpha".into(), "beta".into()];
        let anomalies = tokio::select! {
            anomalies = invivo_fuzz(&probe, &url, "item", &inputs, 2) => anomalies,
            () = server => unreachable!(),
        };
        assert_eq!(
            requests,
            [
                "GET /?item=aegisbenign00 HTTP/1.1",
                "GET /?item=alpha HTTP/1.1",
                "GET /?item=alpha HTTP/1.1",
                "GET /?item=beta HTTP/1.1",
            ]
        );
        assert_eq!(anomalies.len(), 2);
        assert!(anomalies.iter().all(|a| !a.confirmed));
    }

    fn base() -> ResponseShape {
        shape_of(
            200,
            &[("content-type".into(), "text/html".into())],
            "<html><body><p>ok</p></body></html>",
        )
    }

    #[test]
    fn reflection_alone_is_not_anomalous() {
        // the T4 invariant: benign-shaped responses that merely reflect
        // input do not raise anomalies — volume without meaning is noise
        let body = "<html><body><p>results for aegisbenign00</p></body></html>";
        assert!(classify(
            &base(),
            200,
            &[("content-type".into(), "text/html".into())],
            body
        )
        .is_none());
    }

    #[test]
    fn sql_error_is_anomalous() {
        let body = "<html><body>You have an error in your SQL syntax near</body></html>";
        assert!(classify(&base(), 200, &[], body).is_some());
    }

    #[test]
    fn server_error_vs_healthy_baseline_is_anomalous() {
        assert!(classify(&base(), 500, &[], "oops").is_some());
        // but a baseline that already 500s makes 500 normal
        let sick = shape_of(500, &[], "oops");
        assert!(classify(&sick, 500, &[], "oops").is_none());
    }

    #[test]
    fn structural_shift_is_anomalous() {
        let shifted = "<html><body><table><tr><td>1</td></tr><tr><td>2</td></tr></table><ul><li>a</li></ul><div><span>x</span></div><form><input></form><script>var x;</script></body></html>";
        assert!(classify(
            &base(),
            200,
            &[("content-type".into(), "text/html".into())],
            shifted
        )
        .is_some());
    }
}
