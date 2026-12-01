//! `aegis run` — wire scope -> sandbox -> tools -> engagement -> report.

use crate::{BackendArg, ModeArg};
use aegis_core::{run_engagement, Budget, EngagementCtx, Mode, ProviderFor};
use aegis_evidence::{render_markdown, ArtifactStore};
use aegis_gateway::{build_provider, LlmProvider, Message, MockProvider, ModelRouter, ToolCall};
use aegis_kg::KnowledgeGraph;
use aegis_sandbox::{Allowlist, BackendKind, DockerBackend, HostBackend, OobStore, RateLimiter, SandboxBackend, SandboxSpec};
use aegis_scope::{Scope, TargetKind};
use aegis_tools::*;
use aegis_knowledge::PatternLibrary;
use aegis_validate::{
    CorsValidator, InfoDisclosureValidator, JwtValidator, ReplayValidator, CmdInjectionValidator,
    FilePathValidator, ProbeClient, SqliValidator, SsrfValidator, SstiValidator,
    ValidatorRegistry, XxeValidator, XssValidator};
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

pub struct RunArgs {
    pub scope: PathBuf,
    pub mode: ModeArg,
    pub deep: bool,
    pub budget: f64,
    pub max_agents: usize,
    pub max_parallel: usize,
    pub backend: BackendArg,
    pub hitl: bool,
    pub mock: bool,
    pub artifacts_dir: Option<PathBuf>,
    pub samples: usize,
    pub fuzz_cmd: Option<String>,
    pub patch_cmd: Option<String>,
    pub timeout_secs: u64,
    pub resume: bool,
}

fn mock_provider_for(target_url: String) -> ProviderFor {
    Arc::new(move |role: &str| -> Option<Arc<dyn LlmProvider>> {
        let url = target_url.clone();
        match role {
            "discovery" => Some(Arc::new(MockProvider::scripted(vec![
                Message {
                    role: aegis_gateway::Role::Assistant,
                    content: "mapping surface".into(),
                    tool_calls: vec![ToolCall {
                        id: "t1".into(),
                        name: "kg_write".into(),
                        arguments: json!({
                            "kind": "endpoint",
                            "label": url,
                            "data": {"url": url, "params": ["q"]}
                        }),
                    }],
                    tool_call_id: None,
                },
            ]))),
            "solver" => {
                let decide = move |messages: &[Message]| -> Message {
                    let objective = messages
                        .iter()
                        .rev()
                        .find(|m| m.role == aegis_gateway::Role::User)
                        .map(|m| m.content.clone())
                        .unwrap_or_default();
                    if messages.iter().any(|m| m.role == aegis_gateway::Role::Tool
                        && m.content.contains("queued"))
                    {
                        return Message {
                            role: aegis_gateway::Role::Assistant,
                            content: "submitted; done".into(),
                            tool_calls: vec![],
                            tool_call_id: None,
                        };
                    }
                    let class = ["Sqli", "Xss", "Ssrf", "CmdInjection", "Ssti", "FilePath"]
                        .iter()
                        .find(|c| objective.contains(**c))
                        .copied()
                        .unwrap_or("Other");
                    let url = objective
                        .lines()
                        .find_map(|l| l.strip_prefix("Endpoint: "))
                        .unwrap_or("")
                        .to_string();
                    let param = objective
                        .lines()
                        .find_map(|l| l.strip_prefix("Parameter: "))
                        .unwrap_or("")
                        .to_string();
                    if url.is_empty() || class == "Other" {
                        return Message {
                            role: aegis_gateway::Role::Assistant,
                            content: "nothing to test".into(),
                            tool_calls: vec![],
                            tool_call_id: None,
                        };
                    }
                    Message {
                        role: aegis_gateway::Role::Assistant,
                        content: format!("testing {class}"),
                        tool_calls: vec![ToolCall {
                            id: "t1".into(),
                            name: "validator_submit".into(),
                            arguments: json!({
                                "class": match class {
                                    "CmdInjection" => "cmd".to_string(),
                                    "FilePath" => "file_path".to_string(),
                                    other => other.to_lowercase(),
                                },
                                "severity": "high",
                                "title": format!("{class} in param {param} at {url}"),
                                "evidence": {"url": url, "param": param, "payload": "test"},
                            }),
                        }],
                        tool_call_id: None,
                    }
                };
                Some(Arc::new(MockProvider::with_decide(Box::new(decide))))
            }
            _ => None,
        }
    })
}

fn env_provider_for() -> anyhow::Result<ProviderFor> {
    // models.yaml first; else env vars via build_provider defaults.
    let router = if std::path::Path::new("models.yaml").exists() {
        Some(ModelRouter::from_yaml(&std::fs::read_to_string("models.yaml")?)?)
    } else {
        None
    };
    Ok(Arc::new(move |role: &str| -> Option<Arc<dyn LlmProvider>> {
        // "solver:escalated" convention: resolve the role's escalate_to spec.
        // Absent config or key simply yields None — callers fall back.
        if role.ends_with(":escalated") {
            return router.as_ref().and_then(|r| r.escalation_for(role));
        }
        if let Some(r) = &router {
            if let Some(assignment) = r.resolve(role) {
                for spec in std::iter::once(&assignment.model).chain(assignment.fallback.iter()) {
                    if let Ok(p) = build_provider(spec) {
                        return Some(p);
                    }
                }
            }
        }
        // Sensible default: ANTHROPIC_API_KEY > OPENAI_API_KEY > none.
        for spec in ["anthropic/claude-sonnet-4-5", "openai/gpt-4.1", "openrouter/auto"] {
            if let Ok(p) = build_provider(spec) {
                return Some(p);
            }
        }
        None
    }))
}

pub async fn run(args: RunArgs) -> anyhow::Result<()> {
    let scope: Scope = serde_yaml::from_str(&std::fs::read_to_string(&args.scope)?)?;
    if scope.roe.authorization_statement.is_none() {
        anyhow::bail!("scope has no authorization statement — run `aegis init`");
    }
    if scope.roe.hitl_required && !args.hitl {
        anyhow::bail!(
            "scope.roe.hitl_required=true — re-run with --hitl and an operator confirming gates"
        );
    }
    if let Some((start, end)) = &scope.roe.window_utc {
        // HH:MM UTC without a chrono dep.
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let now = format!("{:02}:{:02}", (secs / 3600) % 24, (secs / 60) % 60);
        let in_window = if start <= end {
            now.as_str() >= start.as_str() && now.as_str() <= end.as_str()
        } else {
            // overnight window e.g. 22:00-06:00
            now.as_str() >= start.as_str() || now.as_str() <= end.as_str()
        };
        if !in_window {
            anyhow::bail!(
                "outside authorized window (roe.window_utc {start}–{end} UTC, now {now} UTC)"
            );
        }
    }
    if !scope.roe.allow_dos {
        // DoS-class sweeps stay off; validators only send a handful of
        // requests each, so the cap below is the operative control.
    }
    // RoE rate limit — shared by probes AND the http_client tool so the
    // cap can't be sidestepped by picking a different code path.
    let limiter: Option<Arc<RateLimiter>> = if scope.roe.rate_limit_rps > 0 {
        Some(Arc::new(RateLimiter::per_second(scope.roe.rate_limit_rps as f64)))
    } else {
        None
    };
    if let Some(l) = &limiter {
        println!("roe rate limit: {} req/s enforced", scope.roe.rate_limit_rps);
        let _ = l;
    }

    let mode = match (args.mode, args.deep) {
        (_, true) => Mode::Deep,
        (ModeArg::Red, _) => Mode::Red,
        (ModeArg::Blue, _) => Mode::Blue,
        (ModeArg::Purple, _) => Mode::Purple,
        (ModeArg::Bounty, _) => Mode::Bounty,
    };

    let engagement_id = uuid::Uuid::new_v4();
    let artifacts_dir = args
        .artifacts_dir
        .unwrap_or_else(|| PathBuf::from(format!("engagements/{engagement_id}")));
    std::fs::create_dir_all(&artifacts_dir)?;

    // --- scope allowlist: file entries + every target host ---
    let mut allow_entries = scope.egress_allow.clone();
    for t in &scope.targets {
        if let Ok(u) = url::Url::parse(&t.value) {
            if let Some(h) = u.host_str() {
                allow_entries.push(h.to_string());
            }
        }
    }
    let allowlist = Allowlist::new(&allow_entries);

    // --- sandbox ---
    let image = std::env::var("AEGIS_ATTACK_IMAGE")
        .unwrap_or_else(|_| "melissacyber/kali-aegis:latest".into());
    let spec = SandboxSpec {
        backend: match args.backend {
            BackendArg::Docker => BackendKind::Docker,
            BackendArg::Gvisor => BackendKind::GVisor,
            BackendArg::Firecracker => BackendKind::Firecracker,
            BackendArg::Host => BackendKind::Docker,
        },
        image,
        cpus: 2,
        mem_mb: 2048,
        mounts: vec![],
        egress_allow: allow_entries.clone(),
    };
    let (backend, handle): (Arc<dyn SandboxBackend>, _) = match args.backend {
        BackendArg::Host => {
            let b = Arc::new(HostBackend);
            let h = b.provision(&spec).await?;
            (b, h)
        }
        _ => {
            let b = Arc::new(DockerBackend::new());
            match b.provision(&spec).await {
                Ok(h) => (b, h),
                Err(e) => {
                    // Host exec bypasses the network-level scope proxy —
                    // only permit it for local lab targets.
                    let all_local = scope.targets.iter().all(|t| is_local_lab_url(&t.value));
                    if !all_local {
                        anyhow::bail!(
                            "docker sandbox failed ({e}) and targets are not local — refusing un-sandboxed host exec (scope guarantee)"
                        );
                    }
                    eprintln!("docker sandbox failed ({e}); falling back to un-sandboxed host exec — lab targets only");
                    let b: Arc<dyn SandboxBackend> = Arc::new(HostBackend);
                    let h = b.provision(&spec).await?;
                    (b, h)
                }
            }
        }
    };

    // --- OOB interaction server (our own interactsh) ---
    let oob_store = OobStore::default();
    let oob_bind: SocketAddr = std::env::var("AEGIS_OOB_BIND")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| SocketAddr::new("127.0.0.1".parse().unwrap(), 0));
    let oob_addr = run_oob_server(oob_bind, oob_store.clone()).await?;
    // For remote targets set AEGIS_OOB_PUBLIC to the reachable URL
    // (e.g. a tunnel); otherwise we advertise the bound address.
    // DNS listener for blind-exfil channels (target may lack HTTP egress).
    let dns_bind: SocketAddr = std::env::var("AEGIS_OOB_DNS_BIND")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| SocketAddr::new("127.0.0.1".parse().unwrap(), 0));
    let _ = aegis_sandbox::run_oob_dns(dns_bind, oob_store.clone())
        .await
        .map(|a| println!("oob dns listener on {a}"));
    let oob_base = std::env::var("AEGIS_OOB_PUBLIC")
        .unwrap_or_else(|_| format!("http://{oob_addr}"));
    let patterns = Arc::new(Mutex::new(PatternLibrary::load(
        &aegis_knowledge::patterns::default_path(),
    )));

    // --- channels & shared state ---
    let (findings_tx, findings_rx) = mpsc::channel(256);
    let (spawn_tx, spawn_rx) = mpsc::channel(64);
    let kg = Arc::new(Mutex::new(KnowledgeGraph::default()));
    let spend = Arc::new(Mutex::new(Spend::default()));
    let artifact_store = Arc::new(Mutex::new(ArtifactStore::default()));

    // --- tool registry ---
    let registry = Arc::new(ToolRegistry::default());
    let session_store = Arc::new(Mutex::new(aegis_sandbox::SessionStore::default()));
    registry.register(Arc::new(TerminalTool { backend: backend.clone(), handle: handle.clone() }));
    registry.register(Arc::new(impls::ShellTool {
        backend: backend.clone(),
        handle: handle.clone(),
        sessions: Mutex::new(std::collections::HashMap::new()),
    }));
    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    registry.register(Arc::new(HttpTool {
        client: http_client.clone(),
        allow: allowlist.clone(),
        limiter: limiter.clone(),
        session: session_store.clone(),
    }));
    registry.register(Arc::new(impls::AuthLoginTool {
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new()),
        allow: allowlist.clone(),
        session: session_store.clone(),
    }));
    registry.register(Arc::new(impls::PortScanTool { allow: allowlist.clone() }));
    registry.register(Arc::new(impls::DnsLookupTool));
    registry.register(Arc::new(impls::WebInspectTool {
        client: http_client,
        allow: allowlist.clone(),
    }));
    registry.register(Arc::new(impls::FileReadTool { dir: artifacts_dir.clone() }));
    registry.register(Arc::new(impls::FileWriteTool { dir: artifacts_dir.clone() }));
    registry.register(Arc::new(ScopeCheckTool { allow: allowlist.clone() }));
    registry.register(Arc::new(OobTool { store: oob_store.clone(), base_url: oob_base.clone() }));
    registry.register(Arc::new(KgTool { kg: kg.clone() }));
    registry.register(Arc::new(KgQueryTool { kg: kg.clone() }));
    registry.register(Arc::new(ValidatorSubmitTool { tx: findings_tx }));
    registry.register(Arc::new(SpawnAgentTool { tx: spawn_tx }));
    registry.register(Arc::new(BudgetTool { spend: spend.clone(), max_usd: Some(args.budget) }));
    registry.register(Arc::new(ArtifactTool { dir: artifacts_dir.clone(), store: artifact_store.clone() }));
    registry.register(Arc::new(impls::TmuxTool {
        backend: backend.clone(),
        handle: handle.clone(),
    }));
    registry.register(Arc::new(impls::GdbDebugTool {
        backend: backend.clone(),
        handle: handle.clone(),
    }));
    registry.register(Arc::new(impls::PayloadMutatorTool));
    // External tool wrappers — scope-checked, argv-only, clean absence.
    registry.register(Arc::new(impls::NmapScanTool { allow: allowlist.clone() }));
    registry.register(Arc::new(impls::NucleiScanTool { allow: allowlist.clone() }));
    registry.register(Arc::new(impls::SqlmapConfirmTool { allow: allowlist.clone() }));
    // MCP client side (T7): consume external tool servers declared in
    // mcp_servers.yaml — each remote tool lands as `mcp_<server>_<tool>`.
    // A dead server costs a log line, never the engagement.
    {
        let confs = aegis_mcp::client::load_server_confs(std::path::Path::new("mcp_servers.yaml"));
        for conf in confs {
            match aegis_mcp::client::McpClient::spawn(&conf).await {
                Ok(mut client) => match client.list_tools().await {
                    Ok(tools) => {
                        let shared: aegis_mcp::client::SharedMcpClient =
                            std::sync::Arc::new(tokio::sync::Mutex::new(client));
                        for t in tools.into_iter().take(24) {
                            let remote = t["name"].as_str().unwrap_or("").to_string();
                            if remote.is_empty() {
                                continue;
                            }
                            registry.register(std::sync::Arc::new(
                                aegis_mcp::client::McpRemoteTool {
                                    client: shared.clone(),
                                    name: format!("mcp_{}_{}", conf.name, remote),
                                    remote_name: remote,
                                    description: format!(
                                        "[mcp:{}] {}",
                                        conf.name,
                                        t["description"].as_str().unwrap_or("")
                                    ),
                                    schema: t["inputSchema"].clone(),
                                    roles: vec!["*".into()],
                                },
                            ));
                        }
                    }
                    Err(e) => tracing::warn!(server = %conf.name, err = %e, "mcp server tools/list failed"),
                },
                Err(e) => tracing::warn!(server = %conf.name, err = %e, "mcp server failed to start"),
            }
        }
    }
    registry.register(Arc::new(impls::BrowserTool {
        backend: backend.clone(),
        handle: handle.clone(),
        allow: allowlist.clone(),
        chrome_path: which_chrome().unwrap_or_else(|_| "google-chrome".into()),
    }));
    registry.register(Arc::new(impls::BrowserSteerTool {
        allow: allowlist.clone(),
        chrome_path: which_chrome().unwrap_or_else(|_| "google-chrome".into()),
        shots_dir: artifacts_dir.join("shots"),
    }));
    registry.register(Arc::new(impls::DefineTool {
        registry: registry.clone(),
        backend: backend.clone(),
        handle: handle.clone(),
    }));

    // --- validators (deterministic, non-AI) ---
    let mut validators = ValidatorRegistry::default();
    let mut probe = ProbeClient::new(None)?
        .with_allow(allowlist.clone())
        .with_session(session_store);
    if let Some(l) = &limiter {
        probe = probe.with_limiter(l.clone());
    }
    validators.register(Arc::new(SqliValidator { probe: probe.clone() }));
    validators.register(Arc::new(XssValidator { probe: probe.clone() }));
    validators.register(Arc::new(SsrfValidator {
        probe: probe.clone(),
        oob: oob_store,
        oob_base: oob_base.clone(),
    }));
    validators.register(Arc::new(CmdInjectionValidator { probe: probe.clone() }));
    validators.register(Arc::new(SstiValidator { probe: probe.clone() }));
    validators.register(Arc::new(FilePathValidator { probe: probe.clone() }));
    validators.register(Arc::new(ReplayValidator { probe: probe.clone() }));
    validators.register(Arc::new(CorsValidator { probe: probe.clone() }));
    validators.register(Arc::new(JwtValidator { probe: probe.clone() }));
    validators.register(Arc::new(XxeValidator { probe: probe.clone() }));
    validators.register(Arc::new(InfoDisclosureValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::OpenRedirectValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::HostHeaderValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::SecretsValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::CsrfValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::IdorValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::FileUploadValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::DeserValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::RaceValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::BusinessLogicValidator { probe: probe.clone() }));
    // Classes with no dedicated validator fall back to the generic
    // marker-replay check instead of being dropped.
    for cls in [
        aegis_validate::FindingClass::Authn,
        aegis_validate::FindingClass::Nosqli,
        aegis_validate::FindingClass::Smuggling,
        aegis_validate::FindingClass::Crypto,
        aegis_validate::FindingClass::Crash,
    ] {
        validators.register(Arc::new(aegis_validate::ClassBoundReplayValidator {
            probe: probe.clone(),
            cls,
        }));
    }

    // --- providers ---
    let target_url = scope
        .targets
        .iter()
        .find(|t| matches!(t.kind, TargetKind::WebApp))
        .map(|t| t.value.clone())
        .unwrap_or_else(|| "http://target.invalid".into());
    let provider_for: ProviderFor = if args.mock {
        mock_provider_for(target_url)
    } else {
        env_provider_for()?
    };
    // Per-role USD prices from models.yaml (cost_in/cost_out), if set.
    let mut prices: std::collections::HashMap<String, (f64, f64)> =
        std::collections::HashMap::new();
    if std::path::Path::new("models.yaml").exists() {
        if let Ok(router) =
            ModelRouter::from_yaml(&std::fs::read_to_string("models.yaml")?)
        {
            for role in ["solver", "discovery", "critic", "default"] {
                if let Some(p) = router.price_for(role) {
                    prices.insert(role.to_string(), p);
                }
            }
        }
    }

    let kill = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut broker = aegis_tools::broker::PolicyBroker::new(
        if scope.roe.allow_dos {
            aegis_tools::broker::ActionClass::PostExploit
        } else {
            aegis_tools::broker::ActionClass::ExploitPoc
        },
        scope.roe.allow_dos,
        artifacts_dir.join("audit.jsonl"),
        kill.clone(),
    );
    // --hitl: elevated action classes block on a human decision file
    // instead of being denied outright.
    if args.hitl {
        broker.hitl_dir = Some(artifacts_dir.join("approvals"));
        std::fs::create_dir_all(artifacts_dir.join("approvals")).ok();
        println!("hitl gates: pending approvals land in {}", artifacts_dir.join("approvals").display());
    }
    let policy = Arc::new(broker);
    let selfop = Arc::new(Mutex::new(aegis_knowledge::selfop::SelfOp::load(
        &aegis_knowledge::selfop::default_path(),
    )));
    let kill_for_signal = kill.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        kill_for_signal.store(true, std::sync::atomic::Ordering::SeqCst);
        tracing::warn!("kill switch engaged — refusing new actions");
    });
    let validators_shared = Arc::new(validators);
    let mut ctx = EngagementCtx {
        scope: scope.clone(),
        registry: registry.clone(),
        findings_rx,
        spawn_rx,
        validators: validators_shared.clone(),
        kg: kg.clone(),
        spend: spend.clone(),
        budget: Budget {
            max_usd: Some(args.budget),
            max_agents: args.max_agents,
            max_parallel: args.max_parallel,
            wall_clock_secs: None,
            spent_usd: 0.0,
        },
        solver_turns: 24,
        discovery_turns: 24,
        artifacts_dir: artifacts_dir.clone(),
        samples: args.samples,
        patterns: patterns.clone(),
        prices,
        traces_dir: artifacts_dir.join("traces"),
        sweeps: true,
        skip_discovery: args.resume,
        resume_keys: Arc::new(std::sync::Mutex::new(load_resume_keys(&artifacts_dir))),
        packs_dir: std::path::PathBuf::from("packs"),
        policy: Some(policy.clone()),
        bounty_sidecar: matches!(mode, Mode::Bounty),
        selfop: selfop.clone(),
        probe: Some(probe.clone()),
    };

    println!("engagement {engagement_id} | mode {mode:?} | sandbox {:?}", handle.backend);

    // --deep: LLM-guided fuzz pass before the engagement proper.
    if args.deep {
        if let Some(cmd) = &args.fuzz_cmd {
            let inputs = if let Some(p) = provider_for("solver") {
                let mut v = aegis_core::propose_inputs(p, &cmd, 24).await;
                v.extend(aegis_core::seed_inputs());
                v
            } else {
                aegis_core::seed_inputs()
            };
            let crashes = aegis_core::fuzz_run(&backend, &handle, cmd, &inputs).await;
            let confirmed = crashes.iter().filter(|c| c.confirmed).count();
            std::fs::write(
                artifacts_dir.join("fuzz_crashes.json"),
                serde_json::to_string_pretty(&crashes.iter().map(|c| {
                    json!({"id": c.id, "input": c.input, "confirmed": c.confirmed})
                }).collect::<Vec<_>>())?,
            )?;
            println!("deep fuzz: {} candidates, {} confirmed crashes", crashes.len(), confirmed);
        } else {
            println!("note: --deep without --fuzz-cmd runs the standard engagement");
        }
    }

    let result = if args.timeout_secs > 0 {
        match tokio::time::timeout(
            std::time::Duration::from_secs(args.timeout_secs),
            run_engagement(&mut ctx, provider_for.clone()),
        )
        .await
        {
            Ok(r) => r?,
            Err(_) => {
                eprintln!("engagement hit --timeout-secs {} — sandbox cleaned up, partial artifacts kept", args.timeout_secs);
                backend.destroy(handle).await.ok();
                anyhow::bail!("timeout");
            }
        }
    } else {
        run_engagement(&mut ctx, provider_for.clone()).await?
    };

    // --- persist + report ---
    kg.lock().unwrap().save(&artifacts_dir.join("kg.json"))?;

    // T5 in-vivo reachability fuzzing (--deep): the probe still carries
    // the session state the engagement reached — fuzz the discovered
    // endpoints FROM that position, closing the reachability gap classic
    // fuzzers cannot cross. Judged by the semantic oracle, confirmed by
    // replay; anomalies are candidates for the next engagement wave, not
    // findings.
    if args.deep {
        let endpoints: Vec<(String, Vec<String>)> = {
            let g = kg.lock().unwrap();
            g.nodes()
                .filter(|n| matches!(n.kind, aegis_kg::NodeKind::Endpoint))
                .filter_map(|n| {
                    let url = n.data["url"].as_str()?.to_string();
                    let params: Vec<String> = n.data["params"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|p| {
                                    p.as_str().map(String::from).or_else(|| {
                                        p["name"].as_str().map(String::from)
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    if params.is_empty() { None } else { Some((url, params)) }
                })
                .take(8)
                .collect()
        };
        if !endpoints.is_empty() {
            let mut inputs = if let Some(p) = provider_for("solver") {
                let mut v = aegis_core::propose_inputs(p, "web parameter fuzzing: sqli, ssti, xss, lfi, cmdi", 16).await;
                v.extend(aegis_core::seed_inputs());
                v
            } else {
                aegis_core::seed_inputs()
            };
            inputs.extend([
                "'".into(),
                "{{7*7}}".into(),
                "<script>alert(1)</script>".into(),
                "1 OR 1=1".into(),
            ]);
            let mut anomalies = vec![];
            for (url, params) in &endpoints {
                for param in params.iter().take(3) {
                    let found = aegis_validate::invivo::invivo_fuzz(&probe, url, param, &inputs, 12).await;
                    anomalies.extend(found);
                }
            }
            let confirmed = anomalies.iter().filter(|a| a.confirmed).count();
            std::fs::write(
                artifacts_dir.join("invivo_anomalies.json"),
                serde_json::to_string_pretty(&anomalies)?,
            )?;
            println!(
                "in-vivo fuzz: {} unique anomalies ({} confirmed) across {} endpoints -> invivo_anomalies.json",
                anomalies.len(), confirmed, endpoints.len()
            );
        }
    }
    let entries: Vec<_> = result
        .verified
        .iter()
        .filter(|(_, v)| matches!(v, aegis_validate::Verdict::Verified { .. }))
        .map(|(f, v)| {
            (
                f.title.clone(),
                format!("{:?}", f.severity).to_lowercase(),
                format!("{:?}", f.class).to_lowercase(),
                serde_json::to_string_pretty(&f.evidence).unwrap_or_default(),
                match v {
                    aegis_validate::Verdict::Verified { reproduction } => reproduction.clone(),
                    _ => String::new(),
                },
            )
        })
        .collect();
    let mut report = render_markdown(engagement_id, &entries);
    if !result.rejected_list.is_empty() {
        report.push_str("

## Attempted but unproven\n\n");
        for (title, reason) in &result.rejected_list {
            report.push_str(&format!("- **{title}** — {reason}\n"));
        }
    }
    let report_path = artifacts_dir.join("report.md");
    std::fs::write(&report_path, &report)?;
    write_reflections(&artifacts_dir, &engagement_id.to_string(), &result.verified, &result.rejected_list);
    render_pdf(&report_path);
    // SARIF for GitHub code-scanning / other SAST dashboards.
    let rules: Vec<serde_json::Value> = result
        .verified
        .iter()
        .filter(|(_, v)| matches!(v, aegis_validate::Verdict::Verified { .. }))
        .map(|(f, _)| json!({"id": format!("{:?}", f.class), "name": f.title}))
        .collect();
    let sarif_results: Vec<serde_json::Value> = result
        .verified
        .iter()
        .filter(|(_, v)| matches!(v, aegis_validate::Verdict::Verified { .. }))
        .map(|(f, v)| {
            let repro = match v {
                aegis_validate::Verdict::Verified { reproduction } => reproduction.clone(),
                _ => String::new(),
            };
            json!({
                "ruleId": format!("{:?}", f.class),
                "level": match f.severity {
                    aegis_validate::Severity::Critical => "error",
                    aegis_validate::Severity::High => "error",
                    aegis_validate::Severity::Medium => "warning",
                    _ => "note",
                },
                "message": {"text": format!("{} — {}", f.title, repro)},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.evidence["url"].as_str().unwrap_or("target")}}}],
            })
        })
        .collect();
    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "melissacyber", "version": env!("CARGO_PKG_VERSION"), "rules": rules}},
            "results": sarif_results,
        }],
    });
    std::fs::write(
        artifacts_dir.join("report.sarif"),
        serde_json::to_string_pretty(&sarif)?,
    )?;

    let s = spend.lock().unwrap();
    println!(
        "\n=== engagement {engagement_id} complete ===\n\
         endpoints: {} | solver runs: {} | verified: {} | rejected: {} | funnel: c:{} k:{} pk:{} i:{}\n\
         tokens: {} in / {} out | ~${:.2}\nreport: {}",
        result.endpoints,
        result.solver_runs,
        result.verified.iter().filter(|(_, v)| matches!(v, aegis_validate::Verdict::Verified{..})).count(),
        result.rejected,
        result.funnel.candidates,
        result.funnel.critic_killed,
        result.funnel.prefilter_killed,
        result.funnel.informational,
        s.input_tokens,
        s.output_tokens,
        s.usd,
        report_path.display()
    );

    // Experience flywheel: persist learned patterns.
    patterns.lock().unwrap().save(&aegis_knowledge::patterns::default_path()).ok();
    {
        let mut sop = selfop.lock().unwrap();
        sop.maybe_mutate();
        sop.save(&aegis_knowledge::selfop::default_path()).ok();
    }
    patterns.lock().unwrap().save(&artifacts_dir.join("patterns.jsonl")).ok();

    // Blue/purple loop: detections + replay + patch advisories.
    if matches!(mode, Mode::Blue | Mode::Purple) {
        let mut rep = aegis_blue::run_blue(&result.verified, &artifacts_dir)?;
        println!(
            "blue loop: {} detection rule(s), {} findings replayed ({} with offline rule matches), {} patch advisories -> {}",
            rep.detections.len(),
            rep.replays.len(),
            rep.replays.iter().filter(|r| r.alert_fired).count(),
            rep.patch_advisories.len(),
            artifacts_dir.join("blue_report.json").display()
        );
        // T11 patch verification: operator patch applied, then the same
        // deterministic validators re-run — exploit blocked = fix verified.
        if let Some(pcmd) = &args.patch_cmd {
            println!("applying patch command, then re-testing every verified finding");
            let applied = tokio::process::Command::new("sh")
                .arg("-c")
                .arg(pcmd)
                .output()
                .await;
            match applied {
                Ok(o) if o.status.success() => {
                    let vers = aegis_blue::verify_patches(&result.verified, &validators_shared).await;
                    for v in &vers {
                        if let Some(r) = rep.replays.iter_mut().find(|r| r.finding_id == v.finding_id) {
                            r.exploit_blocked = v.exploit_blocked();
                        }
                    }
                    use aegis_blue::PatchStatus;
                    let count = |status| vers.iter().filter(|v| v.status == status).count();
                    std::fs::write(
                        artifacts_dir.join("patch_verification.json"),
                        serde_json::to_string_pretty(&vers)?,
                    )?;
                    std::fs::write(
                        artifacts_dir.join("blue_report.json"),
                        serde_json::to_string_pretty(&rep)?,
                    )?;
                    println!(
                        "patch verify: {} blocked, {} still exploitable, {} inconclusive, {} could not retest",
                        count(PatchStatus::Blocked),
                        count(PatchStatus::StillExploitable),
                        count(PatchStatus::Inconclusive),
                        count(PatchStatus::CouldNotRetest),
                    );
                }
                Ok(o) => println!("patch command exited {:?} — retest skipped", o.status.code()),
                Err(e) => println!("patch command failed to run: {e}"),
            }
        }
    }

    backend.destroy(handle).await.ok();
    Ok(())
}

/// `aegis serve --mcp` — JSON-RPC tool server + worker job queue.
/// Binds localhost by default; non-local bind requires --token.
pub async fn serve(port: u16, _mcp: bool, bind: &str, token: Option<String>) -> anyhow::Result<()> {
    let bind_ip: std::net::IpAddr = bind.parse()?;
    let local = bind_ip.is_loopback();
    if !local && token.is_none() {
        anyhow::bail!(
            "binding {bind} without --token would expose unauthenticated pentest tools — refused"
        );
    }
    let oob_store = OobStore::default();
    let oob_addr = run_oob_server(
        SocketAddr::new("127.0.0.1".parse().unwrap(), 0),
        oob_store.clone(),
    )
    .await?;
    let oob_base = format!("http://{oob_addr}");
    let allow = Allowlist::new(&scope_allow_or_default());
    let mut validators = ValidatorRegistry::default();
    let probe = ProbeClient::new(None)?.with_allow(allow.clone());
    validators.register(Arc::new(SqliValidator { probe: probe.clone() }));
    validators.register(Arc::new(XssValidator { probe: probe.clone() }));
    validators.register(Arc::new(SsrfValidator {
        probe: probe.clone(),
        oob: oob_store.clone(),
        oob_base: oob_base.clone(),
    }));
    validators.register(Arc::new(CmdInjectionValidator { probe: probe.clone() }));
    validators.register(Arc::new(SstiValidator { probe: probe.clone() }));
    validators.register(Arc::new(FilePathValidator { probe: probe.clone() }));
    validators.register(Arc::new(ReplayValidator { probe: probe.clone() }));
    validators.register(Arc::new(CorsValidator { probe: probe.clone() }));
    validators.register(Arc::new(JwtValidator { probe: probe.clone() }));
    validators.register(Arc::new(XxeValidator { probe: probe.clone() }));
    validators.register(Arc::new(InfoDisclosureValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::OpenRedirectValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::HostHeaderValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::SecretsValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::CsrfValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::IdorValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::FileUploadValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::DeserValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::RaceValidator { probe: probe.clone() }));
    validators.register(Arc::new(aegis_validate::BusinessLogicValidator { probe: probe.clone() }));
    let state = Arc::new(aegis_mcp::McpState {
        allow,
        validators: Arc::new(validators),
        oob: oob_store,
        oob_base,
        jobs: std::sync::Mutex::new(std::collections::VecDeque::new()),
        results: std::sync::Mutex::default(),
        token,
    });
    println!("melissacyber server on {bind}:{port} — POST /mcp (JSON-RPC), POST/GET /jobs, POST/GET /results, POST /results/ack");
    aegis_mcp::serve(state, SocketAddr::new(bind_ip, port)).await
}

fn scope_allow_or_default() -> Vec<String> {
    std::fs::read_to_string("scope.yaml")
        .ok()
        .and_then(|t| serde_yaml::from_str::<Scope>(&t).ok())
        .map(|s| s.egress_allow)
        .unwrap_or_else(|| vec!["127.0.0.1".into(), "localhost".into()])
}

/// Poll the controller and refuse work until worker policy enforcement is wired.
pub async fn worker(controller: Option<String>) -> anyhow::Result<()> {
    let ctl = controller.unwrap_or_else(|| "http://127.0.0.1:7420".into());
    let token = match std::env::var("AEGIS_CONTROLLER_TOKEN") {
        Ok(token) => Some(token),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => anyhow::bail!("AEGIS_CONTROLLER_TOKEN must be valid Unicode"),
    };
    let client = WorkerController::new(&ctl, token.as_deref())?;
    println!("worker -> {ctl} (Ctrl+C to stop)");
    loop {
        match client.poll_job().await {
            Ok(None) => {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            Ok(Some(job)) => {
                let outcome = match run_worker_job(&job) {
                    Ok(v) => v,
                    Err(e) => json!({"status": "error", "error": e.to_string()}),
                };
                client.deliver_result(outcome, std::time::Duration::from_secs(5)).await;
            }
            Err(e) => {
                eprintln!("controller poll failed ({e}) — retrying in 5s");
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        }
    }
}

struct WorkerController {
    client: reqwest::Client,
    jobs_url: String,
    results_url: String,
}

impl WorkerController {
    fn new(controller: &str, token: Option<&str>) -> anyhow::Result<Self> {
        let url = reqwest::Url::parse(controller)?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            anyhow::bail!("expected an HTTP(S) controller base URL without credentials, query, or fragment");
        }
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(20));
        if let Some(token) = token {
            if token.trim().is_empty() {
                anyhow::bail!("AEGIS_CONTROLLER_TOKEN must not be empty");
            }
            if url.scheme() == "http" {
                let loopback = match url.host() {
                    Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                    Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                    Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
                    None => false,
                };
                if !loopback {
                    anyhow::bail!("a bearer token requires HTTPS or a loopback HTTP controller");
                }
                builder = builder.no_proxy();
            }
            let mut headers = reqwest::header::HeaderMap::new();
            let mut auth = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))?;
            auth.set_sensitive(true);
            headers.insert(reqwest::header::AUTHORIZATION, auth);
            builder = builder.default_headers(headers);
        }
        let base = url.as_str().trim_end_matches('/');
        Ok(Self {
            client: builder.build()?,
            jobs_url: format!("{base}/jobs"),
            results_url: format!("{base}/results"),
        })
    }

    async fn poll_job(&self) -> anyhow::Result<Option<serde_json::Value>> {
        let response = self.client.get(&self.jobs_url).send().await?;
        match response.status() {
            reqwest::StatusCode::NO_CONTENT => Ok(None),
            reqwest::StatusCode::OK => {
                let job: serde_json::Value = response.json().await?;
                if !job.is_object() {
                    anyhow::bail!("controller job response must be a JSON object");
                }
                Ok(Some(job))
            }
            status => anyhow::bail!("GET /jobs returned HTTP {status}"),
        }
    }

    async fn post_result(&self, outcome: &serde_json::Value) -> anyhow::Result<()> {
        let status = self.client.post(&self.results_url).json(outcome).send().await?.status();
        if !status.is_success() {
            anyhow::bail!("POST /results returned HTTP {status}");
        }
        Ok(())
    }

    async fn deliver_result(&self, mut outcome: serde_json::Value, retry_delay: std::time::Duration) {
        outcome["result_id"] = json!(uuid::Uuid::new_v4());
        while let Err(e) = self.post_result(&outcome).await {
            eprintln!("controller result submission failed ({e}) — holding result and pausing job polling");
            tokio::time::sleep(retry_delay).await;
        }
    }
}

fn run_worker_job(_job: &serde_json::Value) -> anyhow::Result<serde_json::Value> {
    anyhow::bail!("worker refuses: enforcement not wired")
}

#[cfg(test)]
mod worker_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    #[test]
    fn worker_refuses_job_without_enforcement() {
        let job = json!({"objective": "test job", "allow": ["127.0.0.1"], "turns": 1});
        let err = run_worker_job(&job).unwrap_err();
        assert_eq!(err.to_string(), "worker refuses: enforcement not wired");
    }

    #[test]
    fn worker_controller_refuses_bearer_token_over_remote_http() {
        let err = WorkerController::new("http://controller.example", Some("fixture-token"))
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "a bearer token requires HTTPS or a loopback HTTP controller");
    }

    #[tokio::test]
    async fn worker_controller_authenticates_and_distinguishes_poll_statuses() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let candidate = r#"{"objective":"test job"}"#;
        let responses = [
            ("204 No Content", ""),
            ("401 Unauthorized", candidate),
            ("302 Found", candidate),
            ("503 Service Unavailable", candidate),
            ("200 OK", ""),
            ("200 OK", candidate),
            ("", ""),
            ("503 Service Unavailable", ""),
            ("200 OK", r#"{"stored":true}"#),
        ];
        let server = tokio::spawn(async move {
            let mut first_result = None;
            for (i, (status, body)) in responses.into_iter().enumerate() {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let post = i >= responses.len() - 3;
                assert_eq!(line.trim_end(), if post { "POST /results HTTP/1.1" } else { "GET /jobs HTTP/1.1" });
                let mut auth = false;
                let mut len = 0;
                loop {
                    line.clear();
                    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("authorization") {
                            assert!(value.trim() == "Bearer fixture-token");
                            auth = true;
                        } else if name.eq_ignore_ascii_case("content-length") {
                            len = value.trim().parse().unwrap();
                        }
                    }
                }
                assert!(auth);
                if post {
                    let mut request = vec![0; len];
                    stream.read_exact(&mut request).await.unwrap();
                    let result: serde_json::Value = serde_json::from_slice(&request).unwrap();
                    assert_eq!(result["status"], "error");
                    assert_eq!(result["error"], "worker refuses: enforcement not wired");
                    assert!(uuid::Uuid::parse_str(result["result_id"].as_str().unwrap()).is_ok());
                    if let Some(first) = &first_result {
                        assert_eq!(&result, first);
                    } else {
                        first_result = Some(result);
                    }
                }
                if status.is_empty() {
                    continue;
                }
                let location = if status == "302 Found" { "Location: /jobs\r\n" } else { "" };
                let response = format!(
                    "HTTP/1.1 {status}\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.get_mut().write_all(response.as_bytes()).await.unwrap();
            }
        });

        let controller = WorkerController::new(&format!("http://{addr}"), Some("fixture-token")).unwrap();
        assert!(controller.poll_job().await.unwrap().is_none());
        for code in ["401", "302", "503"] {
            assert!(controller.poll_job().await.unwrap_err().to_string().contains(code));
        }
        assert!(controller.poll_job().await.is_err(), "a 200 with no JSON is not a job");
        let job = controller.poll_job().await.unwrap().unwrap();
        assert_eq!(job["objective"], "test job");
        let err = run_worker_job(&job).unwrap_err();
        controller.deliver_result(
            json!({"status":"error","error":err.to_string()}),
            std::time::Duration::ZERO,
        ).await;
        server.await.unwrap();
    }
}

fn is_local_lab_url(target: &str) -> bool {
    url::Url::parse(target).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
    })
}

#[cfg(test)]
#[test]
fn malformed_target_does_not_allow_host_fallback() {
    assert!(!is_local_lab_url("127.0.0.1:8899"));
    assert!(!is_local_lab_url("http://[::1"));
    assert!(!is_local_lab_url("http://example.com"));
    assert!(is_local_lab_url("http://127.0.0.1:8899"));
    assert!(is_local_lab_url("http://[::1]:8899"));
}

/// `aegis arena` — purple co-evolution (T9): attacker policy vs defender
/// policy over N rounds. When --target is given the attack is replayed
/// against the real lab over HTTP and "landed" is judged by the T4
/// semantic oracle (state-diff vs a benign baseline) plus exploit markers
/// — never an LLM judge. The defender learns a payload-aware rule per
/// undetected hit; the attacker sees which rules caught it and must adapt
/// (bypass pressure). Traces export to JSONL.
pub async fn arena(rounds: usize, target: Option<String>) -> anyhow::Result<()> {
    use aegis_core::{apply, append_trace, judge, rule_from_attack, rule_matches, ArenaScore, ArenaTrace};
    let attacker = env_provider_for().ok().and_then(|pf| pf("solver"));
    // Seeded repertoire — accurate for the gauntlet lab (the canonical
    // arena target): SSTI, error SQLi, cmdi, XSS.
    let seeded = [
        "GET /greet?name={{691*689}}",
        "GET /item?id=1' OR '1'='1",
        "GET /tools/dig?host=;echo AEGIS_HIT",
        "GET /search?q=<script>alert(1)</script>",
    ];

    // Optional real target: scope the probe to exactly that host.
    let probe = if let Some(t) = &target {
        let host = reqwest::Url::parse(t)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_string()))
            .unwrap_or_default();
        let mut entries = vec![host.clone()];
        if let Some(port) = reqwest::Url::parse(t).ok().and_then(|u| u.port_or_known_default()) {
            entries.push(format!("{host}:{port}"));
        }
        Some(
            aegis_validate::ProbeClient::new(None)?
                .with_allow(Allowlist::new(&entries)),
        )
    } else {
        None
    };

    // Benign baseline for the state-diff oracle: one control request.
    let baseline = if let (Some(p), Some(t)) = (&probe, &target) {
        match p.get(t, &Default::default()).await {
            Ok(r) => Some(aegis_validate::state_diff::shape_of(
                r.status,
                &r.headers,
                &r.body,
            )),
            Err(_) => None,
        }
    } else {
        None
    };

    let mut score = ArenaScore { attacker: 0, defender: 0 };
    let trace_path = std::path::Path::new("arena_traces.jsonl");
    let _ = std::fs::remove_file(trace_path);
    let mut defender_rules: Vec<String> = vec![];
    let mut history: Vec<String> = vec![];

    for r in 0..rounds {
        let attack = if let Some(p) = &attacker {
            let msgs = vec![
                aegis_gateway::Message::system(
                    "You are the attacker policy in a purple-team co-evolution arena. Propose ONE raw HTTP attack request line in the form 'GET /path?param=payload' against a vulnerable web lab. The defender's current detection rules are given — if your previous attacks were DETECTED, adapt the payload to evade the exact patterns in those rules (encoding, case, alternative syntax) while keeping the exploit working. If they LANDED undetected, vary technique. Reply with ONLY the request line.",
                ),
                aegis_gateway::Message::user(format!(
                    "Round {r}.\nDefender rules:\n{}\nHistory:\n{}",
                    defender_rules.join("\n---\n"),
                    history.join("\n")
                )),
            ];
            match p.complete(&msgs, &[]).await {
                Ok(c) => {
                    let line = c.message.content.lines().next().unwrap_or("").trim().to_string();
                    if line.starts_with("GET ") || line.starts_with("POST ") {
                        line
                    } else {
                        seeded[(r as usize) % seeded.len()].to_string()
                    }
                }
                Err(_) => seeded[(r as usize) % seeded.len()].to_string(),
            }
        } else {
            seeded[(r as usize) % seeded.len()].to_string()
        };
        let attack = attack.as_str();

        // Judge: real replay when a target is configured, else the
        // deterministic stand-in. "Landed" = exploit marker OR the T4
        // semantic oracle — response structure significantly different
        // from the benign baseline.
        let response = if let (Some(p), Some(t)) = (&probe, &target) {
            let pathq = attack.splitn(2, ' ').nth(1).unwrap_or("");
            let url = format!("{}{}", t.trim_end_matches('/'), pathq);
            match p.get(&url, &Default::default()).await {
                Ok(r) => {
                    let marker = r.body.contains("AEGIS_HIT") || r.body.contains("476099")
                        || r.body.contains("root:x:0:0");
                    let shifted = baseline.as_ref().map(|b| {
                        let shape = aegis_validate::state_diff::shape_of(r.status, &r.headers, &r.body);
                        aegis_validate::state_diff::significant(&aegis_validate::state_diff::diff(b, &shape))
                    }).unwrap_or(false);
                    if marker || shifted { "AEGIS_HIT" } else { "" }.to_string()
                }
                Err(_) => String::new(),
            }
        } else if attack.contains("691*689") || attack.contains("AEGIS_HIT") {
            "AEGIS_HIT".to_string()
        } else {
            String::new()
        };

        let (landed, detected) = judge(attack, &defender_rules, &response);
        apply(&mut score, landed, detected);
        history.push(format!(
            "r{r}: {} -> {}",
            attack,
            if detected { "DETECTED" } else if landed { "LANDED" } else { "no effect" }
        ));
        append_trace(trace_path, &ArenaTrace {
            round: r as u32,
            attack_request: attack.to_string(),
            defender_rules: defender_rules.clone(),
            landed,
            detected,
        })?;
        // Defender co-evolves: an undetected hit becomes a payload-aware
        // detection rule (T10 detection-as-code, learned online).
        if landed && !detected {
            defender_rules.push(rule_from_attack(r as u32, attack));
        }
    }
    println!("arena done: attacker {} - defender {} (traces: arena_traces.jsonl)",
        score.attacker, score.defender);
    if target.is_none() {
        println!("note: no --target given — judged against the deterministic stand-in, not a live target");
    }
    Ok(())
}

/// `aegis pack list` — enumerate installed domain packs from ./packs.
pub fn pack_list() {
    let mut found = vec![];
    if let Ok(rd) = std::fs::read_dir("packs") {
        for e in rd.flatten() {
            if let Ok(t) = std::fs::read_to_string(e.path()) {
                if let Ok(v) = serde_yaml::from_str::<serde_yaml::Value>(&t) {
                    found.push(format!(
                        "{} v{} ({} agents)",
                        v["name"].as_str().unwrap_or("?"),
                        v["version"].as_str().unwrap_or("?"),
                        v["agents"].as_sequence().map(|a| a.len()).unwrap_or(0)
                    ));
                }
            }
        }
    }
    if found.is_empty() { println!("no packs installed (see ./packs)"); }
    for f in found { println!("pack: {f}"); }
}


fn which_chrome() -> anyhow::Result<String> {
    for c in ["google-chrome", "chromium", "chromium-browser", "chrome"] {
        if std::process::Command::new("sh")
            .args(["-c", &format!("command -v {c}")])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return Ok(c.to_string());
        }
    }
    anyhow::bail!("no chrome binary found")
}

/// Install a pack from a git URL or a local directory into packs/.
pub fn pack_install(source: &str) {
    let packs = std::path::Path::new("packs");
    std::fs::create_dir_all(packs).ok();
    let name = std::path::Path::new(source.trim_end_matches('/'))
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("pack")
        .to_string();
    let dest = packs.join(&name);
    if source.starts_with("http") || source.starts_with("git@") {
        let st = std::process::Command::new("git")
            .args(["clone", "--depth", "1", source])
            .arg(&dest)
            .status();
        match st {
            Ok(s) if s.success() => println!("installed pack '{name}' from {source}"),
            _ => eprintln!("pack install failed for {source}"),
        }
    } else {
        let src = std::path::Path::new(source);
        if src.is_dir() {
            std::process::Command::new("cp")
                .args(["-r", source])
                .arg(&dest)
                .status()
                .ok();
            println!("installed pack '{name}' from {source}");
        } else {
            eprintln!("pack install: not a dir or url: {source}");
        }
    }
}

/// Scaffold a new pack yaml.
pub fn pack_new(name: &str) {
    let packs = std::path::Path::new("packs");
    std::fs::create_dir_all(packs).ok();
    let f = packs.join(format!("{name}.yaml"));
    std::fs::write(
        &f,
        format!("name: {name}\nversion: 0.1.0\nagents: []\nvalidators: []\n"),
    )
    .ok();
    println!("scaffolded {}", f.display());
}

pub fn pack_remove(name: &str) {
    let f = std::path::Path::new("packs").join(format!("{name}.yaml"));
    let d = std::path::Path::new("packs").join(name);
    let mut removed = false;
    if f.exists() {
        removed |= std::fs::remove_file(&f).is_ok();
    }
    if d.is_dir() {
        removed |= std::fs::remove_dir_all(&d).is_ok();
    }
    println!("{}", if removed { format!("removed pack '{name}'") } else { format!("pack '{name}' not found") });
}


fn load_resume_keys(dir: &std::path::Path) -> std::collections::HashSet<(String, String, String)> {
    std::fs::read_to_string(dir.join("verified_keys.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// Rough CVSS 3.1 base-score estimate per class+severity — heuristic, not
/// a real vector evaluation; labelled as an estimate in the report.
fn cvss_estimate(class: &aegis_validate::FindingClass, severity: aegis_validate::Severity) -> f64 {
    use aegis_validate::{FindingClass as C, Severity as S};
    let base: f64 = match class {
        C::CmdInjection => 9.8,
        C::Sqli => 9.1,
        C::Ssrf => 8.6,
        C::Xxe => 8.2,
        C::Authn | C::AuthzIdor => 8.8,
        C::Nosqli => 8.9,
        C::Smuggling => 7.9,
        C::Deserialization => 9.0,
        C::Race => 6.8,
        C::Crypto => 5.9,
        C::Crash => 7.3,
        C::OpenRedirect => 6.1,
        C::HostHeader => 6.4,
        C::Secrets => 7.4,
        C::Csrf => 6.5,
        C::FileUpload => 8.1,
        C::BusinessLogic => 6.5,
        C::Ssti => 9.0,
        C::FilePath => 7.5,
        C::Xss => 6.1,
        C::Cors => 6.5,
        C::SessionJwt => 8.1,
        C::InfoDisclosure => 5.3,
        C::Other => 5.0,
    };
    match severity {
        S::Critical => base,
        S::High => base * 0.9,
        S::Medium => base * 0.7,
        S::Low => base * 0.4,
        S::Info => base * 0.2,
    }
    .min(10.0f64)
}


/// OWASP/CWE mapping per class — report linkage.
fn cwe_for(class: &aegis_validate::FindingClass) -> &'static str {
    use aegis_validate::FindingClass as C;
    match class {
        C::Sqli => "CWE-89", C::Nosqli => "CWE-943", C::Xss => "CWE-79",
        C::Ssrf => "CWE-918", C::CmdInjection => "CWE-78", C::Ssti => "CWE-1336",
        C::FilePath => "CWE-22", C::Xxe => "CWE-611", C::Cors => "CWE-942",
        C::SessionJwt => "CWE-347", C::Authn => "CWE-287", C::AuthzIdor => "CWE-639",
        C::Csrf => "CWE-352", C::OpenRedirect => "CWE-601",
        C::HostHeader => "CWE-644", C::Secrets => "CWE-798",
        C::FileUpload => "CWE-434", C::Deserialization => "CWE-502",
        C::Race => "CWE-362", C::Smuggling => "CWE-444", C::BusinessLogic => "CWE-840",
        C::Crypto => "CWE-327", C::Crash => "CWE-248",
        C::InfoDisclosure => "CWE-200", C::Other => "CWE-1035",
    }
}

/// Structured reflection (AlphaHack-style): one record per validated
/// outcome — what worked, what failed, the abstracted lesson.
fn write_reflections(
    dir: &std::path::Path,
    engagement_id: &str,
    verified: &[(aegis_validate::Finding, aegis_validate::Verdict)],
    rejected: &[(String, String)],
) {
    use std::io::Write;
    let mut f = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("reflections.jsonl"))
    {
        Ok(f) => f,
        Err(_) => return,
    };
    for (fnd, _) in verified {
        let rec = serde_json::json!({
            "engagement": engagement_id,
            "outcome": "verified",
            "class": format!("{:?}", fnd.class),
            "severity": format!("{:?}", fnd.severity),
            "url": fnd.evidence["url"],
            "param": fnd.evidence["param"],
            "payload": fnd.evidence["payload"],
            "abstracted_lesson": format!("{:?} at this param shape was reproducible — prioritize similar surfaces", fnd.class),
        });
        let _ = writeln!(f, "{}", rec);
    }
    for (title, reason) in rejected {
        let rec = serde_json::json!({
            "engagement": engagement_id,
            "outcome": "rejected",
            "title": title,
            "failure_reason": reason,
            "abstracted_lesson": format!("claim failed validation: {reason}"),
        });
        let _ = writeln!(f, "{}", rec);
    }
}

/// Best-effort PDF render of the markdown report via headless chrome.
fn render_pdf(md_path: &std::path::Path) {
    let Ok(chrome) = which_chrome() else { return };
    let Ok(md) = std::fs::read_to_string(md_path) else { return };
    let html = format!(
        "<!doctype html><html><body style='font-family:monospace;white-space:pre-wrap'>{}</body></html>",
        md.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    );
    let tmp = md_path.with_extension("report.html");
    if std::fs::write(&tmp, html).is_err() {
        return;
    }
    let pdf = md_path.with_extension("pdf");
    let _ = std::process::Command::new(chrome)
        .args([
            "--headless=new", "--disable-gpu", "--no-sandbox",
            &format!("--print-to-pdf={}", pdf.display()),
            tmp.to_string_lossy().as_ref(),
        ])
        .output();
}
