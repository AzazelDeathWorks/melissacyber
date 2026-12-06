//! Policy broker — the single pipe every tool call flows through:
//!
//! tool_call → kill-switch check → risk classify → approval gate →
//! secret-slot injection → dispatch → hash-chained audit.
//!
//! The model never sees credentials (`$slot:NAME` resolved here), and no
//! action above the approved risk class runs — prompt can't bypass it.

use crate::spec::{Tool, ToolError, ToolOutput};
use serde_json::Value;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ActionClass {
    Passive = 0,
    Active,
    ExploitPoc,
    ExploitDestructive,
    PostExploit,
    Admin,
}

impl ActionClass {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Passive => "passive",
            Self::Active => "active",
            Self::ExploitPoc => "exploit-poc",
            Self::ExploitDestructive => "exploit-destructive",
            Self::PostExploit => "post-exploit",
            Self::Admin => "admin",
        }
    }
}

/// Risk class of each tool — name-based, deterministic.
pub fn classify(tool_name: &str) -> ActionClass {
    match tool_name {
        "scope_check" | "budget" | "kg_read" | "kg_write" | "file_read" | "dns_lookup"
        | "report" | "web_inspect" | "browser" => ActionClass::Passive,
        "http_client" | "oob_canary" | "portscan" | "auth_login" | "file_write" => {
            ActionClass::Active
        }
        "terminal" | "shell" | "tmux" | "define_tool" | "submit_finding" => ActionClass::ExploitPoc,
        "spawn_agent" | "gdb_debug" => ActionClass::PostExploit,
        _ => ActionClass::Admin,
    }
}

/// Circuit breaker — pauses dispatch when the target degrades
/// (consecutive transport failures), then half-opens.
pub struct HealthMonitor {
    consecutive_failures: AtomicU64,
    open_until_ms: AtomicU64,
}

impl HealthMonitor {
    pub fn new() -> Self {
        Self {
            consecutive_failures: AtomicU64::new(0),
            open_until_ms: AtomicU64::new(0),
        }
    }
    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }
    pub fn circuit_open(&self) -> bool {
        Self::now_ms() < self.open_until_ms.load(Ordering::SeqCst)
    }
    pub fn record_failure(&self) {
        let n = self.consecutive_failures.fetch_add(1, Ordering::SeqCst) + 1;
        if n >= 8 {
            // trip: cool down for ~30s
            self.open_until_ms
                .store(Self::now_ms() + 30_000, Ordering::SeqCst);
            self.consecutive_failures.store(0, Ordering::SeqCst);
            tracing::warn!("health monitor: circuit open — target degraded, pausing 30s");
        }
    }
    pub fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::SeqCst);
    }
}

pub struct PolicyBroker {
    /// Highest auto-approved class; above needs explicit scope opt-in.
    pub max_auto_class: ActionClass,
    /// Destructive/post-exploit allowed via scope flags (allow_dos etc).
    pub allow_destructive: bool,
    /// kill switch — Phase1: new actions refuse instantly.
    pub kill: Arc<AtomicBool>,
    /// secret slots: model writes "$slot:NAME", broker resolves.
    secrets: HashMap<String, String>,
    /// hash-chained audit log path (audit.jsonl).
    audit_path: PathBuf,
    prev_hash: Mutex<String>,
    pub health: HealthMonitor,
    /// approval-channel error text keeps the model informed.
    pub approvals_note: String,
    /// Human-in-the-loop gate dir: pending-<id>.json is written, the broker
    /// blocks until <id>.decision ("approve"/"deny") appears or times out.
    pub hitl_dir: Option<PathBuf>,
    /// How long a gated action waits for a human decision (ms).
    pub hitl_timeout_ms: u64,
}

impl PolicyBroker {
    pub fn new(
        max_auto_class: ActionClass,
        allow_destructive: bool,
        audit_path: PathBuf,
        kill: Arc<AtomicBool>,
    ) -> Self {
        let secrets = std::env::vars()
            .filter(|(k, _)| k.starts_with("AEGIS_SLOT_"))
            .map(|(k, v)| (k["AEGIS_SLOT_".len()..].to_string(), v))
            .collect();
        Self {
            max_auto_class,
            allow_destructive,
            kill,
            secrets,
            audit_path,
            prev_hash: Mutex::new("genesis".into()),
            health: HealthMonitor::new(),
            approvals_note: "action blocked by policy gate".into(),
            hitl_dir: None,
            hitl_timeout_ms: 180_000,
        }
    }

    /// Block until a human writes `<id>.decision` in the HITL dir, the kill
    /// switch trips, or the wait times out. Returns true when approved.
    async fn await_human(
        &self,
        role: &str,
        tool: &str,
        args: &Value,
        class: ActionClass,
    ) -> Result<bool, ToolError> {
        let Some(dir) = &self.hitl_dir else {
            return Ok(false);
        };
        if std::fs::create_dir_all(dir).is_err() {
            return Ok(false);
        }
        let id = uuid::Uuid::new_v4().to_string();
        let req_path = dir.join(format!("pending-{id}.json"));
        let request =
            serde_json::json!({"id":id,"role":role,"tool":tool,"class":class.name(),"args":args});
        if std::fs::write(&req_path, request.to_string()).is_err() {
            return Ok(false);
        }
        eprintln!(
            "[hitl] PENDING {class:?} {tool} — decide: aegis gate --dir {} --id {id}",
            dir.display()
        );
        let decision_path = dir.join(format!("{id}.decision"));
        let start = std::time::Instant::now();
        loop {
            if self.kill.load(Ordering::SeqCst) {
                return Ok(false);
            }
            match std::fs::read_to_string(&decision_path) {
                Ok(d) => {
                    let ok = d.trim().eq_ignore_ascii_case("approve");
                    self.audit(
                        role,
                        tool,
                        class,
                        if ok { "hitl_approved" } else { "hitl_denied" },
                    );
                    return Ok(ok);
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => {
                    let message = if error.kind() == ErrorKind::PermissionDenied {
                        format!(
                            "approval decision '{}' is unreadable by this account ({error}); ensure the approvals directory is accessible and the decision file is readable by the engagement account",
                            decision_path.display()
                        )
                    } else {
                        format!(
                            "could not read approval decision '{}': {error}",
                            decision_path.display()
                        )
                    };
                    self.audit(role, tool, class, "hitl_read_error");
                    eprintln!("[hitl] {message}");
                    return Err(ToolError::Policy(message));
                }
            }
            if start.elapsed().as_millis() as u64 > self.hitl_timeout_ms {
                self.audit(role, tool, class, "hitl_timeout");
                return Ok(false);
            }
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        }
    }

    /// Inject "$slot:NAME" values into args recursively — model never sees
    /// the secret, the tool receives the real value.
    fn resolve_slots(&self, v: &mut Value) {
        match v {
            Value::String(s) => {
                if let Some(name) = s.strip_prefix("$slot:") {
                    if let Some(real) = self.secrets.get(name) {
                        *s = real.clone();
                    }
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.resolve_slots(x)),
            Value::Object(o) => o.values_mut().for_each(|x| self.resolve_slots(x)),
            _ => {}
        }
    }

    fn audit(&self, role: &str, tool: &str, class: ActionClass, verdict: &str) {
        use std::io::Write;
        let entry = serde_json::json!({
            "ts": HealthMonitor::now_ms(),
            "role": role, "tool": tool,
            "class": class.name(), "verdict": verdict,
        });
        let body = entry.to_string();
        let mut prev = self.prev_hash.lock().unwrap();
        let prev_hash = prev.clone();
        let chained = format!("{}|{}", prev_hash, body);
        let hash = format!("{:x}", {
            use std::collections::hash_map::DefaultHasher;
            use std::hash::{Hash, Hasher};
            let mut h = DefaultHasher::new();
            chained.hash(&mut h);
            h.finish()
        });
        *prev = hash.clone();
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.audit_path)
        {
            let _ = writeln!(
                f,
                "{}",
                serde_json::json!({"seq_hash": hash, "prev_hash": prev_hash, "entry": entry})
            );
        }
    }

    /// The one dispatch path. Returns tool error for policy denials so the
    /// agent learns the gate exists rather than the call silently failing.
    pub async fn dispatch(
        &self,
        tool: &Arc<dyn Tool>,
        mut args: Value,
        role: &str,
    ) -> Result<ToolOutput, ToolError> {
        let class = classify(&tool.spec().name);

        // Phase-1 kill switch: refuse every new action immediately.
        if self.kill.load(Ordering::SeqCst) {
            self.audit(role, &tool.spec().name, class, "killed");
            return Err(ToolError::Policy(
                self.approvals_note.clone() + " (kill switch engaged)",
            ));
        }
        // Circuit breaker.
        if self.health.circuit_open() {
            self.audit(role, &tool.spec().name, class, "circuit_open");
            return Err(ToolError::Policy(
                "health monitor: target degraded, retry later".into(),
            ));
        }
        // Approval gate: above auto class needs the destructive opt-in.
        if class > self.max_auto_class
            && (self.hitl_dir.is_some()
                || !(self.allow_destructive && class <= ActionClass::PostExploit))
        {
            // HITL path: a human can approve elevated actions at runtime.
            if self.hitl_dir.is_some() {
                if !self
                    .await_human(role, &tool.spec().name, &args, class)
                    .await?
                {
                    return Err(ToolError::Policy(format!(
                        "action class '{}' denied by operator",
                        class.name()
                    )));
                }
            } else {
                self.audit(role, &tool.spec().name, class, "denied");
                return Err(ToolError::Policy(format!(
                    "action class '{}' requires approval (set scope allow flags)",
                    class.name()
                )));
            }
        }

        self.resolve_slots(&mut args);
        let result = tool.call(args).await;
        match &result {
            Ok(_) => {
                self.health.record_success();
                self.audit(role, &tool.spec().name, class, "ok");
            }
            Err(ToolError::Sandbox(_)) | Err(ToolError::Net(_)) => {
                self.health.record_failure();
                self.audit(role, &tool.spec().name, class, "tool_error");
            }
            Err(_) => {
                self.audit(role, &tool.spec().name, class, "tool_error");
            }
        }
        result
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    #[tokio::test]
    async fn unreadable_hitl_decision_fails_before_timeout() {
        let uid = std::process::Command::new("id").arg("-u").output().unwrap();
        assert!(uid.status.success());
        if uid.stdout.trim_ascii() == b"0" {
            eprintln!("skip: root can read files with mode 000");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let mut broker = PolicyBroker::new(
            ActionClass::Passive,
            false,
            dir.path().join("audit.jsonl"),
            Arc::new(AtomicBool::new(false)),
        );
        broker.hitl_dir = Some(dir.path().to_owned());

        let args = Value::Null;
        let (result, decision) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                biased;
                broker.await_human("operator", "http_client", &args, ActionClass::Active),
                async {
                    let pending = std::fs::read_dir(dir.path()).unwrap().next().unwrap().unwrap();
                    let name = pending.file_name().into_string().unwrap();
                    let id = name.strip_prefix("pending-").unwrap().strip_suffix(".json").unwrap();
                    let decision = dir.path().join(format!("{id}.decision"));
                    let mut staged = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
                    std::io::Write::write_all(&mut staged, b"approve").unwrap();
                    staged.as_file().set_permissions(std::fs::Permissions::from_mode(0o000)).unwrap();
                    staged.persist_noclobber(&decision).unwrap();
                    decision
                }
            )
        })
        .await
        .expect("broker should fail immediately rather than wait for its decision timeout");
        let Err(ToolError::Policy(message)) = result else {
            panic!("expected a decision-read policy error, got {result:?}");
        };
        assert!(message.contains(decision.to_str().unwrap()), "{message}");
        assert!(message.contains("unreadable by this account"), "{message}");
        assert!(
            message.contains("readable by the engagement account"),
            "{message}"
        );
    }
}
