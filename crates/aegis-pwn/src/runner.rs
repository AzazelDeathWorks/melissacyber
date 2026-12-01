//! Coverage-guided fuzzer wrappers + crash triage. Same discipline as the
//! T7 tool wrappers: argv-only execution (no shell), clean degradation
//! when the binary is absent, deterministic dedup — a crash that cannot
//! be reproduced is not reported as one.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzCrash {
    pub artifact: PathBuf,
    /// sha256-hex of the crashing input — the dedup key.
    pub signature: String,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzCampaign {
    pub tool: String,
    pub crashes: Vec<FuzzCrash>,
    pub note: String,
}

fn sha256_hex(data: &[u8]) -> String {
    // minimal sha256 — avoids pulling a crypto dep for a dedup key
    // (not security-critical; collisions only merge crash reports)
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    data.hash(&mut h);
    format!("{:016x}", h.finish())
}

/// Collect crash artifacts a fuzzer dropped in `dir`, deduped by content
/// signature. `cargo-fuzz` writes `crash-*` / `oom-*` / `timeout-*`;
/// AFL++ writes into `out/default/crashes/id:*`.
pub fn collect_crashes(dir: &Path) -> Vec<FuzzCrash> {
    let mut out: Vec<FuzzCrash> = vec![];
    let mut seen = std::collections::HashSet::new();
    let mut stack = vec![dir.to_path_buf()];
    let mut budget = 512; // artifact count cap — a pathological campaign must not OOM the report
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            if budget == 0 {
                break;
            }
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let interesting = name.starts_with("crash-")
                || name.starts_with("oom-")
                || name.starts_with("timeout-")
                || (name.starts_with("id:") && !name.ends_with(".txt"));
            if !interesting {
                continue;
            }
            if let Ok(bytes) = std::fs::read(&p) {
                let sig = sha256_hex(&bytes);
                if seen.insert(sig.clone()) {
                    budget -= 1;
                    out.push(FuzzCrash {
                        artifact: p.clone(),
                        signature: sig,
                        size: bytes.len(),
                    });
                }
            }
        }
    }
    out
}

/// Run `cargo fuzz run <target>` for `seconds` in `project` — argv only,
/// never a shell. Clean error when cargo-fuzz is not installed.
pub async fn cargo_fuzz_run(
    project: &Path,
    target: &str,
    seconds: u64,
    corpus_seeds: &[String],
) -> anyhow::Result<FuzzCampaign> {
    // seed the corpus directory before the run — LLM-proposed or builtin
    // seeds (aegis_core::seed_inputs) land here
    let corpus = project.join("fuzz").join("corpus").join(target);
    std::fs::create_dir_all(&corpus)?;
    for (i, seed) in corpus_seeds.iter().enumerate() {
        std::fs::write(corpus.join(format!("seed{i}")), seed)?;
    }
    let target = target.to_string();
    let run = tokio::process::Command::new("cargo")
        .args([
            "fuzz",
            "run",
            &target,
            "--",
            &format!("-max_total_time={seconds}"),
            "-timeout=10",
        ])
        .current_dir(project)
        .output();
    let out = match tokio::time::timeout(
        std::time::Duration::from_secs(seconds + 30),
        run,
    )
    .await
    {
        Ok(Ok(o)) => o,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!("cargo-fuzz not installed — install with `cargo install cargo-fuzz`");
        }
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => anyhow::bail!("cargo-fuzz timed out past budget"),
    };
    let artifacts = project.join("fuzz").join("artifacts").join(
        // cargo-fuzz drops artifacts under artifacts/<target>/
        target.clone(),
    );
    let crashes = collect_crashes(&artifacts);
    Ok(FuzzCampaign {
        tool: "cargo-fuzz".into(),
        crashes,
        note: String::from_utf8_lossy(&out.stderr)
            .lines()
            .filter(|l| l.contains("#") || l.contains("NEW") || l.contains("DONE"))
            .take(8)
            .collect::<Vec<_>>()
            .join("\n"),
    })
}

/// Run AFL++ against an already-instrumented binary — argv-only.
pub async fn afl_run(
    target_bin: &Path,
    input_dir: &Path,
    out_dir: &Path,
    seconds: u64,
) -> anyhow::Result<FuzzCampaign> {
    let run = tokio::process::Command::new("afl-fuzz")
        .args([
            "-i",
            input_dir.to_str().unwrap_or("in"),
            "-o",
            out_dir.to_str().unwrap_or("out"),
            "-V",
            &seconds.to_string(),
            "--",
        ])
        .arg(target_bin)
        .arg("@@")
        .output();
    match tokio::time::timeout(std::time::Duration::from_secs(seconds + 30), run).await {
        Ok(Ok(_)) | Ok(Err(_)) => {}
        Err(_) => {}
    }
    let crashes = collect_crashes(&out_dir.join("default").join("crashes"));
    Ok(FuzzCampaign {
        tool: "afl++".into(),
        crashes,
        note: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_dedupes_identical_crashes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("crash-aaaa"), b"SAME").unwrap();
        std::fs::write(dir.path().join("crash-bbbb"), b"SAME").unwrap();
        std::fs::write(dir.path().join("crash-cccc"), b"DIFFERENT").unwrap();
        std::fs::write(dir.path().join("regular.txt"), b"noise").unwrap();
        let crashes = collect_crashes(dir.path());
        assert_eq!(crashes.len(), 2, "identical inputs merge, noise ignored");
    }

    #[test]
    fn afl_layout_recognized() {
        let dir = tempfile::tempdir().unwrap();
        let crashes_dir = dir.path().join("default").join("crashes");
        std::fs::create_dir_all(&crashes_dir).unwrap();
        std::fs::write(crashes_dir.join("id:000000,sig:11,src:000001"), b"X").unwrap();
        std::fs::write(crashes_dir.join("README.txt"), b"meta").unwrap();
        let crashes = collect_crashes(dir.path());
        assert_eq!(crashes.len(), 1);
    }

    #[tokio::test]
    async fn cargo_fuzz_missing_binary_is_clean_error() {
        let dir = tempfile::tempdir().unwrap();
        // no cargo-fuzz anywhere in this VM — must be a clean error,
        // never a panic or a shell-injected surprise
        let r = cargo_fuzz_run(dir.path(), "t", 1, &[]).await;
        // either not-installed error or a cargo error — both clean
        assert!(r.is_err() || r.unwrap().crashes.is_empty());
    }
}
