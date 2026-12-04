//! The only executable worker operation is a local integrity check of one
//! operator-selected evidence bundle. Job messages cannot select files or targets.
use aegis_evidence::bundle;
use aegis_sandbox::Allowlist;
use aegis_scope::{Scope, TargetKind};
use anyhow::{ensure, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    lease_id: Uuid,
    protocol_version: u32,
    operation: String,
    job_id: Uuid,
    engagement_id: Uuid,
    authorization_sha256: String,
    deadline_unix_ms: u64,
}

pub struct Permit {
    dir: PathBuf,
    scope: Scope,
    scope_digest: String,
    manifest_digest: String,
    engagement: Uuid,
}

impl Permit {
    pub fn engagement_id(&self) -> Uuid {
        self.engagement
    }

    pub fn load(dir: &Path, scope_file: &Path) -> Result<Self> {
        let bytes = aegis_blue::matcher::read_input(scope_file, 65536)?;
        let scope: Scope = serde_yaml::from_slice(&bytes)?;
        let scope_digest = bundle::sha256(&bytes);
        let (obs, manifest_digest) = bundle::verify_with_digest(dir)?;
        scope
            .roe
            .require_authorization(crate::header_case::timestamp()? / 1000)?;
        ensure!(
            !scope.roe.hitl_required,
            "unattended worker cannot satisfy a per-job HITL gate"
        );
        let origin = format!("http://127.0.0.1:{}", obs.fixture_port);
        ensure!(
            scope.targets.len() == 1
                && matches!(scope.targets[0].kind, TargetKind::WebApp)
                && scope.targets[0].value.trim_end_matches('/') == origin
                && Allowlist::new(&scope.egress_allow).allows("127.0.0.1"),
            "fixture outside worker scope"
        );
        ensure!(
            scope_digest == obs.authorization_sha256,
            "scope digest mismatch"
        );
        Ok(Self {
            dir: dir.canonicalize()?,
            scope,
            scope_digest,
            manifest_digest,
            engagement: obs.engagement_id,
        })
    }

    pub async fn verify(&self, raw: &Value) -> Result<Value> {
        let job: Job = serde_json::from_value(raw.clone())?;
        let now = crate::header_case::timestamp()?;
        ensure!(
            job.protocol_version == 1
                && job.operation == "verify_evidence"
                && !job.job_id.is_nil()
                && !job.lease_id.is_nil(),
            "unsupported worker job"
        );
        ensure!(
            job.engagement_id == self.engagement && job.authorization_sha256 == self.scope_digest,
            "job authorization mismatch"
        );
        self.scope.roe.require_authorization(now / 1000)?;
        ensure!(
            now < job.deadline_unix_ms && job.deadline_unix_ms <= now.saturating_add(30000),
            "invalid worker deadline"
        );
        use std::io::Seek;
        let mut input = tempfile::tempfile()?;
        serde_json::to_writer(&mut input, &bundle::Snapshot::load(&self.dir)?)?;
        input.rewind()?;
        let child = tokio::process::Command::new(std::env::current_exe()?)
            .arg("__verify_snapshot")
            .env_clear()
            .stdin(input)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let timeout = std::time::Duration::from_millis((job.deadline_unix_ms - now).min(2000));
        let out = tokio::time::timeout(timeout, child.wait_with_output()).await??;
        ensure!(out.status.success(), "isolated verification failed");
        let digest = std::str::from_utf8(&out.stdout)?.trim();
        ensure!(
            digest == self.manifest_digest,
            "evidence changed after authorization"
        );
        let finished = crate::header_case::timestamp()?;
        self.scope.roe.require_authorization(finished / 1000)?;
        ensure!(finished < job.deadline_unix_ms, "job deadline elapsed");
        Ok(
            json!({"job_id":job.job_id,"engagement_id":self.engagement,"status":"integrity_checked","manifest_sha256":digest,"authorization_sha256":self.scope_digest}),
        )
    }
}

/// Private subprocess entry point. Install limits before decoding the snapshot.
/// The input file descriptor is a broker-owned snapshot, and stdout carries one digest.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn verify_in_child() -> Result<()> {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule,
    };
    use std::{collections::BTreeMap, io::Read};
    for (resource, limit) in [
        (libc::RLIMIT_CPU, 1),
        (libc::RLIMIT_AS, 128 * 1024 * 1024),
        (libc::RLIMIT_FSIZE, 0),
    ] {
        let value = libc::rlimit {
            rlim_cur: limit,
            rlim_max: limit,
        };
        // setrlimit reads this initialized structure synchronously.
        if unsafe { libc::setrlimit(resource, &value) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let mut calls: BTreeMap<_, _> = [
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_rt_sigreturn,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ]
    .into_iter()
    .map(|n| (n, vec![]))
    .collect();
    for (call, fd) in [(libc::SYS_read, 0), (libc::SYS_write, 1)] {
        calls.insert(
            call,
            vec![SeccompRule::new(vec![SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                fd,
            )?])?],
        );
    }
    let filter: BpfProgram = SeccompFilter::new(
        calls,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()?;
    seccompiler::apply_filter_all_threads(&filter)?;
    ensure!(
        std::fs::File::open("/dev/null")
            .err()
            .and_then(|e| e.raw_os_error())
            == Some(libc::EPERM),
        "filesystem denial unavailable"
    );
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 1024 * 1024, "snapshot too large");
    let (_, digest) = serde_json::from_slice::<bundle::Snapshot>(&bytes)?.verify()?;
    println!("{digest}");
    Ok(())
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub fn verify_in_child() -> Result<()> {
    anyhow::bail!("isolated verification unavailable on this platform")
}
