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
        /// Operator patch command for blue/purple mode: applied before the
        /// validator re-test that verifies the fix (T11).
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
        #[arg(long, default_value_t = 7420)]
        port: u16,
        /// Bind address (default 127.0.0.1 — auth token required for 0.0.0.0).
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// Bearer token clients must send (required when binding non-local).
        #[arg(long)]
        token: Option<String>,
    },
    /// Poll as a distributed worker; jobs are refused until policy enforcement is wired.
    Worker {
        /// Controller base URL. Set AEGIS_CONTROLLER_TOKEN for bearer authentication.
        #[arg(long)]
        controller: Option<String>,
    },
    /// Run a benchmark suite (AutoPenBench / CVE-Bench / Cybench adapters).
    Bench {
        #[arg(long)]
        suite: String,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Replay a recorded engagement trace for purple/blue validation.
    Replay {
        #[arg(long)]
        engagement: String,
    },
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
    Install { source: String },
    New { name: String },
    /// Remove an installed pack.
    Remove { name: String },
    /// Import a MITRE Atomic Red Team YAML as a purple playbook.
    ImportAtomic { file: std::path::PathBuf },
}


#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init { target, out } => init_wizard::run(target, out).await?,
        Cmd::Gate { dir, id, deny } => {
            let decision = if deny { "deny" } else { "approve" };
            std::fs::create_dir_all(&dir)?;
            std::fs::write(dir.join(format!("{id}.decision")), decision)?;
            println!("{decision}: {id}");
        }
        Cmd::Run {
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
            println!("copilot mode — interactive shell over {}", scope.display());
            println!("(Faz 2 deliverable; run `aegis run` for the autonomous path)");
        }
        Cmd::Serve { mcp, port, bind, token } => {
            run_pipeline::serve(port, mcp, &bind, token).await?
        }
        Cmd::Worker { controller } => {
            run_pipeline::worker(controller).await?
        }
        Cmd::Bench { suite, limit } => {
            println!("bench {suite} limit={limit:?} — adapters land with Faz 1 tests");
        }
        Cmd::Replay { engagement } => {
            println!("replay engagement {engagement} (Faz 2)");
        }
        Cmd::Report { engagement, format } => {
            println!("report {engagement} -> {format}");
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
                println!("imported {} step(s) -> {}", doc["steps"].as_array().map(|s| s.len()).unwrap_or(0), out.display());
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
            let sop = aegis_knowledge::selfop::SelfOp::load(&aegis_knowledge::selfop::default_path());
            print!("{}", sop.policy_report());
        }
        Cmd::Watch { repo } => {
            println!("watch {repo:?} — delta retest on change (Faz 3)");
        }
    }
    Ok(())
}
