//! One fixed read-only evaluation. There is no tool registry or model in this route.
use aegis_evidence::bundle::{self, Observation, WebEvent, CASE, TARGET};
use aegis_sandbox::Allowlist;
use aegis_scope::{Scope, TargetKind};
use anyhow::{ensure, Context, Result};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub fn timestamp() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn fixture_port(value: &str) -> Result<u16> {
    let raw = value
        .strip_prefix("http://127.0.0.1:")
        .context("expected exact IPv4 loopback HTTP origin with an explicit port")?;
    let raw = raw.strip_suffix('/').unwrap_or(raw);
    let port: u16 = raw.parse().context("invalid fixture port")?;
    ensure!(port > 0 && raw == port.to_string(), "invalid fixture port");
    Ok(port)
}

pub async fn run(scope_path: &Path, out: &Path, timeout_secs: u64) -> Result<()> {
    let scope_bytes = std::fs::read(scope_path)?;
    let scope: Scope = serde_yaml::from_slice(&scope_bytes)?;
    let started = timestamp()?;
    scope.roe.require_authorization(started / 1000)?;
    ensure!(
        !scope.roe.hitl_required && scope.roe.rate_limit_rps > 0,
        "case requires unattended read-only authorization and a positive request rate"
    );
    let [fixture] = scope.targets.as_slice() else {
        anyhow::bail!("case requires exactly one fixture");
    };
    ensure!(
        matches!(fixture.kind, TargetKind::WebApp),
        "expected web_app scope"
    );
    let port = fixture_port(&fixture.value)?;
    let origin = format!("http://127.0.0.1:{port}");
    ensure!(
        Allowlist::new(&scope.egress_allow).allows("127.0.0.1"),
        "scope prohibits fixture"
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(if timeout_secs == 0 {
            5
        } else {
            timeout_secs.min(5)
        }))
        .build()?;
    let mut response = client.get(format!("{origin}{TARGET}")).send().await?;
    let status = response.status().as_u16();
    let mut values = response.headers().get_all("x-content-type-options").iter();
    let nosniff = values
        .next()
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"nosniff"))
        && values.next().is_none();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            body.len() + chunk.len() <= 4096,
            "unexpected fixture body size"
        );
        body.extend_from_slice(&chunk);
    }
    let obs = Observation {
        engagement_id: uuid::Uuid::new_v4(),
        authorization_sha256: bundle::sha256(&scope_bytes),
        fixture_port: port,
        started_unix_ms: started,
        finished_unix_ms: timestamp()?,
        event: WebEvent {
            method: "GET".into(),
            request_target: TARGET.into(),
            status,
            nosniff,
        },
        body_sha256: bundle::sha256(&body),
    };
    bundle::publish(out, &obs)?;
    println!("{CASE} completed, evidence at {}", out.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::fixture_port;

    #[test]
    fn fixture_origin_requires_a_literal_loopback_and_explicit_port() {
        assert_eq!(fixture_port("http://127.0.0.1:80").unwrap(), 80);
        assert_eq!(fixture_port("http://127.0.0.1:80/").unwrap(), 80);
        assert_eq!(fixture_port("http://127.0.0.1:65535").unwrap(), 65535);
        for invalid in [
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:080",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:80/catalog",
            "http://127.0.0.1:80/?x=1",
            "http://127.0.0.1:80@localhost",
            "http://localhost:80",
            "http://[::1]:80",
            "https://127.0.0.1:80",
        ] {
            assert!(fixture_port(invalid).is_err(), "{invalid}");
        }
    }
}
