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
    let url = reqwest::Url::parse(&fixture.value)?;
    let port = url.port().context("explicit fixture port required")?;
    let origin = format!("http://127.0.0.1:{port}");
    ensure!(
        port > 0 && (fixture.value == origin || fixture.value == format!("{origin}/")),
        "expected exact IPv4 loopback HTTP origin"
    );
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
