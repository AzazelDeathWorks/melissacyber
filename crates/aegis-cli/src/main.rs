//! melissacyber — open-source AI security harness.
//! Built by the hydralabs deathworks ekibi.
//!
//! See `docs/design.md` for the architecture.

use aegis_cli::{atomic, init_wizard, run_pipeline, BackendArg, ModeArg};

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "aegis",
    about = "melissacyber — AI security harness by hydralabs deathworks ekibi",
    version
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Interactive setup: scope, ROE, budget, backend -> scope.yaml
    Init {
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Run an engagement end to end.
    Run {
        #[arg(long)]
        scope: PathBuf,
        #[arg(long, value_enum, default_value_t = ModeArg::Red)]
        mode: ModeArg,
        /// Fixed, read-only loopback fixture evaluation.
        #[arg(long, value_parser=["response-headers"], conflicts_with_all=["deep","mock","resume","fuzz_cmd","patch_cmd","hitl","mode","backend","budget","max_agents","max_parallel","samples"])]
        case: Option<String>,
        /// Aegis deep mode: LLM-guided fuzzing + code audit.
        #[arg(long)]
        deep: bool,
        /// USD spend cap.
        #[arg(long, default_value_t = 20.0)]
        budget: f64,
        /// Agent count cap.
        #[arg(long, default_value_t = 128)]
        max_agents: usize,
        /// Max parallel agents.
        #[arg(long, default_value_t = 8)]
        max_parallel: usize,
        /// Sandbox backend.
        #[arg(long, value_enum, default_value_t = BackendArg::Docker)]
        backend: BackendArg,
        /// Human-in-the-loop gates for dangerous actions.
        #[arg(long)]
        hitl: bool,
        /// Deep-mode fuzz command template; '@@' is replaced by each input.
        #[arg(long)]
        fuzz_cmd: Option<String>,
        /// Legacy in-place patch option. Refused before starting an engagement.
        #[arg(long)]
        patch_cmd: Option<String>,
        /// Use the scripted mock provider (tests / demos, no API key).
        #[arg(long)]
        mock: bool,
        /// Engagement output dir.
        #[arg(long)]
        artifacts_dir: Option<PathBuf>,
        /// Sampling: solver variants per objective (sampling-and-verify).
        #[arg(long, default_value_t = 1)]
        samples: usize,
        /// Wall-clock cap for the whole engagement, seconds (0 = none).
        #[arg(long, default_value_t = 0)]
        timeout_secs: u64,
        /// Resume: restore KG + dedup keys from the artifacts dir of an
        /// earlier run and skip discovery.
        #[arg(long)]
        resume: bool,
    },
    /// Interactive copilot mode: you drive, the harness executes + validates.
    /// Decide a pending HITL action (approve by default, --deny to refuse).
    Gate {
        /// Approvals dir (engagements/<id>/approvals).
        #[arg(long)]
        dir: PathBuf,
        /// Pending id from the [hitl] PENDING line.
        #[arg(long)]
        id: String,
        #[arg(long)]
        deny: bool,
    },
    Copilot {
        #[arg(long)]
        scope: PathBuf,
    },
    /// Serve melissacyber as an MCP server for other agents.
    Serve {
        #[arg(long)]
        mcp: bool,
        /// Durable controller for offline evidence verification jobs.
        #[arg(long, conflicts_with = "mcp", requires_all = ["token", "worker_engagement"])]
        evidence_queue: Option<PathBuf>,
        /// Engagement authorized by AEGIS_EVIDENCE_WORKER_TOKEN on an evidence controller.
        #[arg(long, requires = "evidence_queue")]
        worker_engagement: Option<uuid::Uuid>,
        #[arg(long, default_value_t = 7420)]
        port: u16,
        /// Bind address (default 127.0.0.1 — auth token required for 0.0.0.0).
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// Operator bearer for evidence mode; client bearer for legacy MCP.
        #[arg(long)]
        token: Option<String>,
    },
    /// Poll as a worker. Optionally authorize integrity checks for a single local bundle.
    Worker {
        /// Controller base URL. Set AEGIS_CONTROLLER_TOKEN for bearer authentication.
        #[arg(long)]
        controller: Option<String>,
        #[arg(long, requires = "scope")]
        evidence_dir: Option<PathBuf>,
        #[arg(long, requires = "evidence_dir")]
        scope: Option<PathBuf>,
    },
    /// Run a benchmark suite (AutoPenBench / CVE-Bench / Cybench adapters).
    Bench {
        #[arg(long)]
        suite: String,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Evaluate a local detection rule against a verified bundle or JSONL events.
    Replay {
        #[arg(long, required_unless_present = "events", conflicts_with = "events")]
        engagement: Option<PathBuf>,
        #[arg(long, required_unless_present = "engagement")]
        events: Option<PathBuf>,
        #[arg(long)]
        rule: PathBuf,
    },
    /// Produce a source repair from a verified response-header finding.
    ProposePatch {
        #[arg(long)]
        evidence: PathBuf,
        #[arg(long)]
        source_root: PathBuf,
    },
    /// Compare the observed security header and catalog behavior across a candidate.
    VerifyPatch {
        #[arg(long)]
        before: PathBuf,
        #[arg(long)]
        after: PathBuf,
    },
    /// Verify the digests, case identity and outcome of a bounded evaluation bundle.
    VerifyEvidence { dir: PathBuf },
    /// Render a report from an engagement's artifacts.
    Report {
        #[arg(long)]
        engagement: String,
        #[arg(long, default_value = "markdown")]
        format: String,
    },
    /// Manage domain packs and validator kits.
    Pack {
        #[command(subcommand)]
        sub: PackCmd,
    },
    /// Attacker-vs-defender self-play (Faz 4).
    Arena {
        #[arg(long)]
        rounds: usize,
        /// Live lab target URL — attacks are replayed over HTTP and judged
        /// by the semantic state-diff oracle instead of the stand-in.
        #[arg(long)]
        target: Option<String>,
    },
    /// Show what the RLVR policy has learned (best strategy per class).
    Policy,
    /// Static sink scan of a source tree (T3 program analysis); with
    /// --harness also writes fuzz harness templates for supported sinks.
    PwnScan {
        /// Source directory to scan.
        dir: std::path::PathBuf,
        /// Write harness templates next to the scan report.
        #[arg(long)]
        harness: bool,
    },
    /// Delta retest on change (CI).
    Watch {
        #[arg(long)]
        repo: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum PackCmd {
    List,
    /// Install a pack from a git URL or local directory into packs/.
    Install {
        source: String,
    },
    New {
        name: String,
    },
    /// Remove an installed pack.
    Remove {
        name: String,
    },
    /// Import a MITRE Atomic Red Team YAML as a purple playbook.
    ImportAtomic {
        file: std::path::PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__verify_snapshot")) {
        return aegis_cli::evidence_worker::verify_in_child();
    }
    #[cfg(unix)]
    let umask = unsafe {
        // SAFETY: The process is still single-threaded, before the Tokio runtime.
        let mask = libc::umask(0);
        libc::umask(mask);
        mask
    };
    run_cli(
        #[cfg(unix)]
        umask,
    )
}

#[tokio::main]
async fn run_cli(#[cfg(unix)] umask: libc::mode_t) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init { target, out } => init_wizard::run(target, out).await?,
        Cmd::Gate { dir, id, deny } => {
            let decision = if deny { "deny" } else { "approve" };
            use std::io::Write;
            let id = uuid::Uuid::parse_str(&id)?;
            anyhow::ensure!(
                dir.join(format!("pending-{id}.json")).is_file(),
                "unknown approval request"
            );
            let mut pending = tempfile::NamedTempFile::new_in(&dir)?;
            pending.write_all(decision.as_bytes())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                pending
                    .as_file()
                    .set_permissions(std::fs::Permissions::from_mode(0o644 & !(umask as u32)))?;
            }
            pending.persist_noclobber(dir.join(format!("{id}.decision")))?;
            println!("{decision}: {id}");
        }
        Cmd::ProposePatch {
            evidence,
            source_root,
        } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&aegis_blue::patch::propose_header_patch(
                    &evidence,
                    &source_root
                )?)?
            );
        }
        Cmd::VerifyPatch { before, after } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&aegis_blue::patch_verify::verify_header_patch(
                    &before, &after
                )?)?
            );
        }
        Cmd::VerifyEvidence { dir } => {
            let observation = aegis_evidence::bundle::verify(&dir)?;
            println!(
                "verified evidence for engagement {}",
                observation.engagement_id
            );
        }
        Cmd::Run {
            case: Some(_),
            scope,
            artifacts_dir,
            timeout_secs,
            ..
        } => {
            let out =
                artifacts_dir.ok_or_else(|| anyhow::anyhow!("--case requires --artifacts-dir"))?;
            aegis_cli::header_case::run(&scope, &out, timeout_secs).await?;
        }
        Cmd::Run {
            case: None,
            scope,
            mode,
            deep,
            budget,
            max_agents,
            max_parallel,
            backend,
            hitl,
            mock,
            artifacts_dir,
            samples,
            fuzz_cmd,
            patch_cmd,
            timeout_secs,
            resume,
        } => {
            run_pipeline::run(run_pipeline::RunArgs {
                scope,
                mode,
                deep,
                budget,
                max_agents,
                max_parallel,
                backend,
                hitl,
                mock,
                artifacts_dir,
                samples,
                fuzz_cmd,
                patch_cmd,
                timeout_secs,
                resume,
            })
            .await?
        }
        Cmd::Copilot { scope } => {
            anyhow::bail!("interactive copilot is unavailable for {}", scope.display());
        }
        Cmd::Serve {
            evidence_queue: Some(path),
            worker_engagement,
            port,
            bind,
            token,
            ..
        } => {
            let addr = std::net::SocketAddr::new(bind.parse()?, port);
            anyhow::ensure!(
                addr.ip().is_loopback(),
                "evidence queue must bind to loopback"
            );
            let worker_token = std::env::var("AEGIS_EVIDENCE_WORKER_TOKEN")
                .map_err(|_| anyhow::anyhow!("AEGIS_EVIDENCE_WORKER_TOKEN is required"))?;
            let queue = aegis_mcp::evidence_queue::EvidenceQueue::open(&path)?;
            aegis_mcp::server::serve_evidence(
                std::sync::Arc::new(queue),
                addr,
                token.expect("required by clap"),
                worker_token,
                worker_engagement.expect("required by clap"),
            )
            .await?;
        }
        Cmd::Serve {
            evidence_queue: None,
            mcp,
            port,
            bind,
            token,
            ..
        } => run_pipeline::serve(port, mcp, &bind, token).await?,
        Cmd::Worker {
            controller,
            evidence_dir,
            scope,
        } => {
            let permit = evidence_dir
                .zip(scope)
                .map(|(dir, scope)| aegis_cli::evidence_worker::Permit::load(&dir, &scope))
                .transpose()?;
            run_pipeline::worker_with_permit(controller, permit).await?
        }
        Cmd::Bench { suite, limit } => {
            anyhow::bail!("unsupported benchmark suite {suite} (limit {limit:?}); the offline fixture harness is scripts/wave_c.py");
        }
        Cmd::Replay {
            engagement,
            events,
            rule,
        } => {
            use aegis_blue::matcher::{read_input, CompiledRule, WebEvent};
            let compiled = CompiledRule::from_file(&rule)?;
            let events = if let Some(dir) = engagement {
                vec![aegis_evidence::bundle::verify(&dir)?.event]
            } else {
                let data = read_input(&events.expect("clap requires an input"), 4 * 1024 * 1024)?;
                std::str::from_utf8(&data)?
                    .lines()
                    .map(serde_json::from_str::<WebEvent>)
                    .collect::<Result<Vec<_>, _>>()?
            };
            anyhow::ensure!(!events.is_empty(), "empty replay dataset");
            for event in &events {
                println!("{}", serde_json::to_string(&compiled.evaluate(event)?)?);
            }
        }
        Cmd::Report { engagement, format } => {
            anyhow::bail!("unsupported standalone {format} report for {engagement}");
        }
        Cmd::Pack { sub } => match sub {
            PackCmd::List => run_pipeline::pack_list(),
            PackCmd::Install { source } => run_pipeline::pack_install(&source),
            PackCmd::New { name } => run_pipeline::pack_new(&name),
            PackCmd::Remove { name } => run_pipeline::pack_remove(&name),
            PackCmd::ImportAtomic { file } => {
                let doc = atomic::import_atomic_yaml(&std::fs::read_to_string(&file)?)?;
                let out = file.with_extension("playbook.json");
                std::fs::write(&out, serde_json::to_string_pretty(&doc)?)?;
                println!(
                    "imported {} step(s) -> {}",
                    doc["steps"].as_array().map(|s| s.len()).unwrap_or(0),
                    out.display()
                );
            }
        },
        Cmd::Arena { rounds, target } => run_pipeline::arena(rounds, target).await?,
        Cmd::PwnScan { dir, harness } => {
            let hits = aegis_pwn::scan_tree(&dir);
            println!("{}", aegis_pwn::summarize(&hits));
            if harness {
                let mut written = 0;
                for h in &hits {
                    if let Some(t) = aegis_pwn::harness_for(h) {
                        let out = dir.join(format!("aegis_{}", t.filename));
                        std::fs::write(&out, &t.source)?;
                        println!("harness -> {} (todo: {})", out.display(), t.todo);
                        written += 1;
                    }
                }
                if written == 0 {
                    println!("no harnessable sinks (rust/c/cpp memory or format-string sinks)");
                }
            }
        }
        Cmd::Policy => {
            let sop =
                aegis_knowledge::selfop::SelfOp::load(&aegis_knowledge::selfop::default_path());
            print!("{}", sop.policy_report());
        }
        Cmd::Watch { repo } => {
            anyhow::bail!("watch is unavailable for {repo:?}");
        }
    }
    Ok(())
}
