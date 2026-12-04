//! Generic deterministic replay validator — covers FindingClass::Other
//! (custom exploit chains, auth-forged sinks, eval RCE, flag capture).
//!
//! Evidence shape:
//!   { "request": {"method","url","headers":{...},"body"},
//!     "expect": "<marker>" }
//! Require a marker present on replay and absent from an equivalent
//! control that differs only in the documented query value.

use crate::finding::{Finding, FindingClass};
use crate::probe::ProbeClient;
use crate::validator::Validator;
use crate::verdict::Verdict;

pub struct ReplayValidator {
    pub probe: ProbeClient,
}

#[async_trait::async_trait]
impl Validator for ReplayValidator {
    fn class(&self) -> FindingClass {
        FindingClass::Other
    }

    async fn validate(&self, f: &Finding) -> Verdict {
        crate::validator::confirm_generic_replay(&self.probe, f).await
    }
}

/// The generic marker-replay check bound to a specific class — used to
/// cover classes that have no dedicated validator yet (Authn, Nosqli,
/// Smuggling, Crypto, Crash) instead of dropping those findings.
pub struct ClassBoundReplayValidator {
    pub probe: ProbeClient,
    pub cls: FindingClass,
}

#[async_trait::async_trait]
impl Validator for ClassBoundReplayValidator {
    fn class(&self) -> FindingClass {
        self.cls
    }
    async fn validate(&self, f: &Finding) -> Verdict {
        match crate::validator::confirm_generic_replay(&self.probe, f).await {
            Verdict::Verified { reproduction } => Verdict::Verified {
                reproduction: format!(
                    "{reproduction} (generic replay — no dedicated {:?} validator)",
                    self.cls
                ),
            },
            verdict => verdict,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Severity;
    use aegis_sandbox::Allowlist;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn generic_replay_rejects_normal_html_validation_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buf = [0; 512];
                while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap();
                    assert_ne!(n, 0);
                    request.extend_from_slice(&buf[..n]);
                }
                let line = String::from_utf8(request)
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap()
                    .to_string();
                let (status, mime, body) = if line.contains("item=aegisbenign00") {
                    ("200 OK", "application/json", r#"{"item":"valid"}"#)
                } else {
                    (
                        "400 Bad Request",
                        "text/html",
                        "<html><body><p>Invalid input</p></body></html>",
                    )
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                requests.push(line);
            }
            requests
        });
        let f = Finding {
            id: uuid::Uuid::new_v4(),
            class: FindingClass::Other,
            severity: Severity::Info,
            title: "ordinary validation response".into(),
            evidence: json!({"url": format!("http://{addr}/?item=invalid"), "param": "item", "expect": "fixture-marker"}),
            verified: false,
        };
        let validator = ReplayValidator {
            probe: ProbeClient::new(None)
                .unwrap()
                .with_allow(Allowlist::new(&["127.0.0.1".into()])),
        };
        assert!(matches!(
            validator.validate(&f).await,
            Verdict::Rejected { .. }
        ));
        let requests = server.await.unwrap();
        assert!(requests[0].contains("item=invalid"));
        assert!(requests[1].contains("item=aegisbenign00"));
    }
}
