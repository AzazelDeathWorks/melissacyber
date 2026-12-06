//! Version 1 evidence for the fixed laboratory response-header evaluation.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io::Read, path::Path};
use uuid::Uuid;

pub const CASE: &str = "response-headers";
pub const TARGET: &str = "/search?q=catalog";
pub const BODY_HASH: &str = "e70aa8d8858a167696ddcb1952192fcff206bc2182f119b157835b4216e27c0c";

pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebEvent {
    pub method: String,
    pub request_target: String,
    pub status: u16,
    pub nosniff: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub engagement_id: Uuid,
    pub authorization_sha256: String,
    pub fixture_port: u16,
    pub started_unix_ms: u64,
    pub finished_unix_ms: u64,
    pub event: WebEvent,
    pub body_sha256: String,
}

impl Observation {
    fn report(&self) -> Result<serde_json::Value> {
        ensure!(
            !self.engagement_id.is_nil() && self.fixture_port > 0,
            "invalid engagement or port"
        );
        ensure!(
            self.started_unix_ms > 0 && self.started_unix_ms <= self.finished_unix_ms,
            "invalid timestamps"
        );
        ensure!(
            self.authorization_sha256.len() == 64
                && self
                    .authorization_sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "invalid authorization digest"
        );
        ensure!(
            self.event.method == "GET" && self.event.request_target == TARGET,
            "unexpected test case request"
        );
        ensure!(
            self.event.status == 200 && self.body_sha256 == BODY_HASH,
            "fixture failed functional check"
        );
        Ok(serde_json::json!({
            "case":CASE,"fixture":"lab/vulnerable_app.py","origin":format!("http://127.0.0.1:{}",self.fixture_port),
            "engagement_id":self.engagement_id,"execution":"completed","source":"observed_http",
            "validator":"x-content-type-options","outcome":if self.event.nosniff {"compliant"} else {"missing_or_invalid"},
            "functional_regression":"passed","reproduction":"single_observation","model_explanation":null
        }))
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    tool_version: String,
    artifacts: BTreeMap<String, String>,
}

pub fn publish(dir: &Path, obs: &Observation) -> Result<()> {
    let report = serde_json::to_vec_pretty(&obs.report()?)?;
    fs::create_dir(dir).context("evidence destination must be new")?;
    let mut artifacts = BTreeMap::new();
    for (name, bytes) in [
        ("observation.json", serde_json::to_vec_pretty(obs)?),
        ("report.json", report),
    ] {
        fs::write(dir.join(name), &bytes)?;
        artifacts.insert(name.to_owned(), sha256(&bytes));
    }
    // An interrupted publisher cannot leave a complete manifest for partial data.
    let manifest = Manifest {
        schema_version: 1,
        tool_version: env!("CARGO_PKG_VERSION").into(),
        artifacts,
    };
    let tmp = dir.join("manifest.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(&manifest)?)?;
    fs::rename(tmp, dir.join("manifest.json"))?;
    verify(dir)?;
    Ok(())
}

fn read(dir: &Path, name: &str) -> Result<Vec<u8>> {
    let path = dir.join(name);
    ensure!(
        fs::symlink_metadata(&path)?.is_file(),
        "expected regular artifact {name}"
    );
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "expected regular artifact {name}"
    );
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 65536, "oversized artifact {name}");
    Ok(bytes)
}

/// Check a closed set of filenames and rederive the report from the observed exchange.
pub fn verify(dir: &Path) -> Result<Observation> {
    Ok(verify_with_digest(dir)?.0)
}

pub fn verify_with_digest(dir: &Path) -> Result<(Observation, String)> {
    Snapshot::load(dir)?.verify()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    manifest: String,
    observation: String,
    report: String,
}

impl Snapshot {
    pub fn load(dir: &Path) -> Result<Self> {
        ensure!(
            fs::symlink_metadata(dir)?.is_dir(),
            "expected a bundle directory"
        );
        let text = |name| -> Result<String> { Ok(String::from_utf8(read(dir, name)?)?) };
        Ok(Self {
            manifest: text("manifest.json")?,
            observation: text("observation.json")?,
            report: text("report.json")?,
        })
    }

    pub fn verify(&self) -> Result<(Observation, String)> {
        let m: Manifest = serde_json::from_str(&self.manifest)?;
        ensure!(
            m.schema_version == 1 && !m.tool_version.trim().is_empty() && m.artifacts.len() == 2,
            "unsupported or incomplete manifest"
        );
        for (name, content) in [
            ("report.json", &self.report),
            ("observation.json", &self.observation),
        ] {
            ensure!(
                m.artifacts.get(name) == Some(&sha256(content.as_bytes())),
                "digest mismatch for {name}"
            );
        }
        let obs: Observation = serde_json::from_str(&self.observation)?;
        let report: serde_json::Value = serde_json::from_str(&self.report)?;
        ensure!(
            obs.report()? == report,
            "report disagrees with observed exchange"
        );
        Ok((obs, sha256(self.manifest.as_bytes())))
    }
}
