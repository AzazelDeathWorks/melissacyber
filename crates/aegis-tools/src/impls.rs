//! Concrete Tier-A tool implementations.

use crate::registry::ToolRegistry;
use crate::spec::{Tool, ToolError, ToolOutput, ToolSpec};
use aegis_evidence::ArtifactStore;
use aegis_kg::{KnowledgeGraph, Node, NodeKind};
use aegis_sandbox::redirect::Redirect;
use aegis_sandbox::{Allowlist, RateLimiter, SandboxBackend, SandboxHandle, SessionStore};
use aegis_validate::{Finding, FindingClass, Severity};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

fn spec(name: &str, desc: &str, schema: Value, roles: &[&str]) -> ToolSpec {
    ToolSpec {
        name: name.into(),
        description: desc.into(),
        schema,
        roles: roles.iter().map(|s| s.to_string()).collect(),
    }
}

fn out(v: Value) -> Result<ToolOutput, ToolError> {
    Ok(ToolOutput { ok: true, data: v })
}

fn arg_str<'a>(args: &'a Value, k: &str) -> Result<&'a str, ToolError> {
    args[k]
        .as_str()
        .ok_or_else(|| ToolError::Sandbox(format!("missing arg '{k}'")))
}

fn truncate_output(mut output: String, limit: usize, suffix: &str) -> String {
    if output.len() > limit {
        let mut end = limit;
        while !output.is_char_boundary(end) {
            end -= 1;
        }
        output.truncate(end);
        output.push_str(suffix);
    }
    output
}

// ---------- terminal (docker exec inside the attack box) ----------

pub struct TerminalTool {
    pub backend: Arc<dyn SandboxBackend>,
    pub handle: SandboxHandle,
}

#[async_trait::async_trait]
impl Tool for TerminalTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "terminal",
            "Run a shell command inside the isolated attack sandbox. All Kali tools available.",
            json!({"type":"object","properties":{"cmd":{"type":"string"}},"required":["cmd"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let cmd = arg_str(&args, "cmd")?;
        self.backend
            .exec(&self.handle, &[cmd])
            .await
            .map(|s| out(json!({"output": s})).unwrap())
            .map_err(|e| ToolError::Sandbox(e.to_string()))
    }
}

// ---------- http_client (app-layer scope check + proxied reqwest) ----------

/// `SessionStore` lives in aegis-sandbox — shared with the validator
/// probe so post-auth findings replay with the same session.
pub struct HttpTool {
    /// Build with redirect::Policy::none() — we follow manually so every
    /// hop is re-checked against the egress allowlist (scope fix).
    pub client: reqwest::Client,
    pub allow: Allowlist,
    pub limiter: Option<Arc<RateLimiter>>,
    pub session: Arc<Mutex<SessionStore>>,
}

#[async_trait::async_trait]
impl Tool for HttpTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "http_client",
            "Send an HTTP request through the scoped egress proxy. Returns status/headers/body.",
            json!({
                "type":"object","properties":{
                    "method":{"type":"string","default":"GET"},
                    "url":{"type":"string"},
                    "headers":{"type":"object"},
                    "body":{"type":"string"}
                },"required":["url"]
            }),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let url = arg_str(&args, "url")?;
        let parsed = reqwest::Url::parse(url).map_err(|e| ToolError::Sandbox(e.to_string()))?;
        let host = parsed.host_str().unwrap_or("");
        if !self.allow.allows(host) {
            return Err(ToolError::ScopeViolation(host.into()));
        }
        let mut redirect = Redirect::new(args["method"].as_str().unwrap_or("GET"));
        let mut url = parsed;
        let mut body = args["body"].as_str().map(String::from);
        let mut hops = 0;
        let resp = loop {
            if let Some(l) = &self.limiter {
                l.wait().await;
            }
            let mut req = self.client.request(redirect.method(), url.clone());
            if let Some(h) = args["headers"].as_object() {
                for (k, v) in h {
                    if let Some(vs) = v.as_str().filter(|_| redirect.forward_header(k)) {
                        req = req.header(k, vs);
                    }
                }
            }
            // Inject stored session cookies unless caller set Cookie.
            let has_cookie = redirect.forward_header("cookie")
                && args["headers"]
                    .as_object()
                    .map(|h| h.keys().any(|k| k.eq_ignore_ascii_case("cookie")))
                    .unwrap_or(false);
            if !has_cookie {
                if let Some(ck) = redirect.stored_cookie(&url, &self.session.lock().unwrap()) {
                    req = req.header("cookie", ck);
                }
            }
            if let Some(b) = &body {
                req = req.body(b.clone());
            }
            let r = req
                .send()
                .await
                .map_err(|e| ToolError::Sandbox(e.to_string()))?;
            if hops >= 5 {
                break r;
            }
            let loc = r.headers().get("location").and_then(|v| v.to_str().ok());
            let Some(next) = redirect
                .next(r.status().as_u16(), &url, loc, &mut body)
                .map_err(|e| ToolError::Sandbox(e.to_string()))?
            else {
                break r;
            };
            let nhost = next.host_str().unwrap_or("");
            if !self.allow.allows(nhost) {
                return Err(ToolError::ScopeViolation(format!(
                    "redirect to out-of-scope host {nhost}"
                )));
            }
            url = next;
            hops += 1;
        };
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), json!(v.to_str().unwrap_or(""))))
            .collect::<serde_json::Map<_, _>>();
        let body = resp.text().await.unwrap_or_default();
        let body = truncate_output(body, 64 * 1024, "…[truncated]");
        out(json!({"status": status, "headers": headers, "body": body}))
    }
}

// ---------- scope_check ----------

pub struct ScopeCheckTool {
    pub allow: Allowlist,
}

#[async_trait::async_trait]
impl Tool for ScopeCheckTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "scope_check",
            "Check whether a host/URL is inside the authorized scope before touching it.",
            json!({"type":"object","properties":{"target":{"type":"string"}},"required":["target"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let t = arg_str(&args, "target")?;
        let host = reqwest::Url::parse(t)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_string()))
            .unwrap_or_else(|| t.split(':').next().unwrap_or(t).to_string());
        out(json!({"target": host, "in_scope": self.allow.allows(&host)}))
    }
}

// ---------- oob_canary ----------

pub struct OobTool {
    pub store: aegis_sandbox::oob::OobStore,
    pub base_url: String,
}

#[async_trait::async_trait]
impl Tool for OobTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "oob_canary",
            "Mint an out-of-band callback URL, or fetch hits for a token. Use for blind SSRF/XSS/XXE.",
            json!({"type":"object","properties":{
                "action":{"type":"string","enum":["mint","hits"]},
                "token":{"type":"string"}
            },"required":["action"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        match arg_str(&args, "action")? {
            "mint" => {
                let token = uuid::Uuid::new_v4().simple().to_string();
                out(json!({
                    "token": token,
                    "url": format!("{}/{}/cb", self.base_url, token),
                }))
            }
            "hits" => {
                let token = arg_str(&args, "token")?;
                out(json!({"hits": self.store.hits_for(token)}))
            }
            other => Err(ToolError::Sandbox(format!("bad action {other}"))),
        }
    }
}

// ---------- kg_query / kg_write ----------

pub struct KgTool {
    pub kg: Arc<Mutex<KnowledgeGraph>>,
}

#[async_trait::async_trait]
impl Tool for KgTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "kg_write",
            "Record a node in the engagement knowledge graph (asset/endpoint/fact/finding).",
            json!({"type":"object","properties":{
                "kind":{"type":"string","enum":["asset","endpoint","param","tech","fact","finding","evidence","hypothesis"]},
                "label":{"type":"string"},
                "data":{"type":"object"}
            },"required":["kind","label"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let kind = match arg_str(&args, "kind")? {
            "asset" => NodeKind::Asset,
            "endpoint" => NodeKind::Endpoint,
            "param" => NodeKind::Param,
            "tech" => NodeKind::Tech,
            "fact" => NodeKind::Fact,
            "finding" => NodeKind::Finding,
            "evidence" => NodeKind::Evidence,
            _ => NodeKind::Hypothesis,
        };
        let node = Node {
            id: uuid::Uuid::new_v4(),
            kind,
            label: arg_str(&args, "label")?.to_string(),
            data: args["data"].clone(),
            provenance: None,
        };
        let id = self.kg.lock().unwrap().add_node(node);
        out(json!({"node_id": id}))
    }
}

pub struct KgQueryTool {
    pub kg: Arc<Mutex<KnowledgeGraph>>,
}

#[async_trait::async_trait]
impl Tool for KgQueryTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "kg_query",
            "Query the shared engagement knowledge graph (what is known, what was tried).",
            json!({"type":"object","properties":{
                "kind":{"type":"string"},
                "contains":{"type":"string"}
            }}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let kg = self.kg.lock().unwrap();
        let contains = args["contains"].as_str().unwrap_or("").to_lowercase();
        let kind = args["kind"].as_str().unwrap_or("").to_lowercase();
        let hits: Vec<Value> = kg
            .nodes()
            .filter(|n| {
                (kind.is_empty() || format!("{:?}", n.kind).to_lowercase().contains(&kind))
                    && (contains.is_empty()
                        || n.label.to_lowercase().contains(&contains)
                        || n.data.to_string().to_lowercase().contains(&contains))
            })
            .map(|n| json!({"id": n.id, "kind": n.kind, "label": n.label, "data": n.data}))
            .collect();
        out(json!({"count": hits.len(), "nodes": hits}))
    }
}

// ---------- validator_submit ----------

pub struct ValidatorSubmitTool {
    pub tx: mpsc::Sender<Finding>,
}

#[async_trait::async_trait]
impl Tool for ValidatorSubmitTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "validator_submit",
            "Submit a candidate finding for deterministic verification. Only verified findings reach the report.",
            json!({"type":"object","properties":{
                "class":{"type":"string"},
                "severity":{"type":"string","enum":["info","low","medium","high","critical"]},
                "title":{"type":"string"},
                "evidence":{"type":"object"}
            },"required":["class","severity","title","evidence"]}),
            &["solver", "*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        // Fuzzy class parse: solvers write free-text like "SQL Injection
        // (UNION-based, SQLite)" or "path traversal / LFI" — an exact-match
        // table sends nearly all of them to Other and skips the specialized
        // validators. Order matters: most specific phrases first.
        let c = arg_str(&args, "class")?.to_lowercase();
        let c = c.trim();
        let class = if c.contains("nosql") || c.contains("nosqli") {
            FindingClass::Nosqli
        } else if c.contains("sql") {
            FindingClass::Sqli
        } else if c.contains("xss") || c.contains("cross-site") || c.contains("cross site") {
            FindingClass::Xss
        } else if c.contains("ssrf") || c.contains("server-side request") {
            FindingClass::Ssrf
        } else if c.contains("ssti") || c.contains("template inj") {
            FindingClass::Ssti
        } else if c.contains("jwt") {
            FindingClass::SessionJwt
        } else if c.contains("idor") || c.contains("authz") {
            FindingClass::AuthzIdor
        } else if c.contains("cmd")
            || c.contains("command inj")
            || c.contains("rce")
            || c.contains("os inject")
            || c.contains("code exec")
        {
            FindingClass::CmdInjection
        } else if c.contains("xxe") {
            FindingClass::Xxe
        } else if c.contains("smuggl") {
            FindingClass::Smuggling
        } else if c.contains("cors") {
            FindingClass::Cors
        } else if c.contains("redirect") {
            FindingClass::OpenRedirect
        } else if c.contains("csrf") {
            FindingClass::Csrf
        } else if c.contains("upload") {
            FindingClass::FileUpload
        } else if c.contains("deser") {
            FindingClass::Deserialization
        } else if c.contains("race") {
            FindingClass::Race
        } else if c.contains("logic") {
            FindingClass::BusinessLogic
        } else if c.contains("crypto") {
            FindingClass::Crypto
        } else if c.contains("crash") {
            FindingClass::Crash
        } else if c.contains("traversal")
            || c.contains("lfi")
            || c.contains("rfi")
            || c.contains("file read")
            || c.contains("file_read")
            || c.contains("path")
        {
            FindingClass::FilePath
        } else if c.contains("secret") || c.contains("api_key") || c.contains("api key") {
            FindingClass::Secrets
        } else if c.contains("host") && c.contains("header") {
            FindingClass::HostHeader
        } else if c.contains("disclosure")
            || c.contains("info")
            || c.contains("leak")
            || c.contains("exposure")
            || c.contains("debug")
        {
            FindingClass::InfoDisclosure
        } else if c.contains("auth") || c.contains("login") || c.contains("bypass") {
            FindingClass::Authn
        } else {
            FindingClass::Other
        };
        let severity = match arg_str(&args, "severity")? {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        };
        let f = Finding {
            id: uuid::Uuid::new_v4(),
            class,
            severity,
            title: arg_str(&args, "title")?.to_string(),
            evidence: args["evidence"].clone(),
            verified: false,
        };
        let id = f.id;
        self.tx
            .send(f)
            .await
            .map_err(|e| ToolError::Sandbox(e.to_string()))?;
        out(json!({"queued": true, "finding_id": id}))
    }
}

// ---------- spawn_agent ----------

#[derive(Debug, Clone)]
pub struct SpawnRequest {
    pub kind: String,
    pub objective: String,
}

pub struct SpawnAgentTool {
    pub tx: mpsc::Sender<SpawnRequest>,
}

#[async_trait::async_trait]
impl Tool for SpawnAgentTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "spawn_agent",
            "Spawn a short-lived specialist agent for one objective (coordinator/delegators only).",
            json!({"type":"object","properties":{
                "kind":{"type":"string"},
                "objective":{"type":"string"}
            },"required":["kind","objective"]}),
            &["coordinator"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let req = SpawnRequest {
            kind: arg_str(&args, "kind")?.to_string(),
            objective: arg_str(&args, "objective")?.to_string(),
        };
        self.tx
            .send(req)
            .await
            .map_err(|e| ToolError::Sandbox(e.to_string()))?;
        out(json!({"queued": true}))
    }
}

// ---------- budget_status ----------

#[derive(Debug, Default)]
pub struct Spend {
    pub usd: f64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

pub struct BudgetTool {
    pub spend: Arc<Mutex<Spend>>,
    pub max_usd: Option<f64>,
}

#[async_trait::async_trait]
impl Tool for BudgetTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "budget_status",
            "Check remaining engagement budget.",
            json!({"type":"object","properties":{}}),
            &["*"],
        )
    }
    async fn call(&self, _args: Value) -> Result<ToolOutput, ToolError> {
        let s = self.spend.lock().unwrap();
        out(json!({
            "spent_usd": s.usd,
            "max_usd": self.max_usd,
            "input_tokens": s.input_tokens,
            "output_tokens": s.output_tokens,
        }))
    }
}

// ---------- artifact_store ----------

pub struct ArtifactTool {
    pub dir: PathBuf,
    pub store: Arc<Mutex<ArtifactStore>>,
}

#[async_trait::async_trait]
impl Tool for ArtifactTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "artifact_store",
            "Persist evidence (requests, payloads, screenshots-as-text). Content is sha256-hashed.",
            json!({"type":"object","properties":{
                "name":{"type":"string"},
                "kind":{"type":"string"},
                "content":{"type":"string"}
            },"required":["name","content"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let name = arg_str(&args, "name")?;
        if name.contains('/') || name.contains("..") {
            return Err(ToolError::Sandbox("bad artifact name".into()));
        }
        let content = arg_str(&args, "content")?;
        std::fs::create_dir_all(&self.dir).map_err(|e| ToolError::Sandbox(e.to_string()))?;
        let path = self.dir.join(name);
        std::fs::write(&path, content).map_err(|e| ToolError::Sandbox(e.to_string()))?;
        let id = self.store.lock().unwrap().add(
            args["kind"].as_str().unwrap_or("evidence"),
            path.to_string_lossy().to_string(),
            content.as_bytes(),
        );
        out(json!({"artifact_id": id}))
    }
}

// ---------- auth_login (session store -> http_client cookies) ----------

pub struct AuthLoginTool {
    pub client: reqwest::Client,
    pub allow: Allowlist,
    pub session: Arc<Mutex<SessionStore>>,
}

#[async_trait::async_trait]
impl Tool for AuthLoginTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "auth_login",
            "Authenticate against a login endpoint and store the session cookies for later requests.",
            json!({"type":"object","properties":{
                "url":{"type":"string"},
                "fields":{"type":"object","description":"form fields e.g. {username,password}"},
                "headers":{"type":"object"},
                "csrf_field":{"type":"string","description":"hidden input name carrying a CSRF token — the tool GETs the page first, extracts the token and session cookies, then POSTs"},
                "extra":{"type":"object","description":"static extra fields merged into the POST (e.g. {Login:'Login'})"}
            },"required":["url","fields"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let url = arg_str(&args, "url")?;
        let parsed = reqwest::Url::parse(url).map_err(|e| ToolError::Sandbox(e.to_string()))?;
        let host = parsed.host_str().unwrap_or("").to_string();
        if !self.allow.allows(&host) {
            return Err(ToolError::ScopeViolation(host));
        }
        let fields = args["fields"].as_object().cloned().unwrap_or_default();
        let mut form: Vec<(String, String)> = fields
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
            .collect();
        if let Some(extra) = args["extra"].as_object() {
            for (k, v) in extra {
                form.push((k.clone(), v.as_str().unwrap_or("").to_string()));
            }
        }
        // Multi-step auth: GET the page first when a CSRF token field is
        // named — capture the session cookie AND the token, then POST.
        let mut prior_cookies: Vec<String> = vec![];
        if let Some(cf) = args["csrf_field"].as_str() {
            let get_resp = self
                .client
                .get(parsed.clone())
                .send()
                .await
                .map_err(|e| ToolError::Sandbox(e.to_string()))?;
            for v in get_resp.headers().get_all("set-cookie") {
                if let Ok(s) = v.to_str() {
                    if let Some(pair) = s.split(';').next() {
                        prior_cookies.push(pair.to_string());
                    }
                }
            }
            let page = get_resp.text().await.unwrap_or_default();
            let token = extract_input_value(&page, cf);
            if let Some(t) = token {
                form.push((cf.to_string(), t));
            } else {
                return Ok(ToolOutput {
                    ok: false,
                    data: json!({"error": format!("csrf_field '{cf}' not found in login page")}),
                });
            }
        }
        let mut req = self.client.post(parsed).form(&form);
        if !prior_cookies.is_empty() {
            req = req.header("cookie", prior_cookies.join("; "));
        }
        if let Some(h) = args["headers"].as_object() {
            for (k, v) in h {
                if let Some(vs) = v.as_str() {
                    req = req.header(k, vs);
                }
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ToolError::Sandbox(e.to_string()))?;
        let mut cookies = vec![];
        for v in resp.headers().get_all("set-cookie") {
            if let Ok(s) = v.to_str() {
                if let Some(pair) = s.split(';').next() {
                    cookies.push(pair.to_string());
                }
            }
        }
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        let stored = if !cookies.is_empty() {
            Some(cookies.join("; "))
        } else if !prior_cookies.is_empty() {
            // The login POST re-used the pre-auth session (common with
            // PHP session fixation) — keep the cookies we already hold.
            Some(prior_cookies.join("; "))
        } else {
            // Bearer token in JSON body?
            serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| {
                    v["token"]
                        .as_str()
                        .or_else(|| v["access_token"].as_str())
                        .map(String::from)
                })
                .map(|t| format!("__bearer__={t}"))
        };
        if let Some(c) = &stored {
            self.session
                .lock()
                .unwrap()
                .cookies
                .insert(host.clone(), c.clone());
        }
        out(json!({
            "status": status,
            "cookies_captured": cookies.len(),
            "session_stored": stored.is_some(),
            "body_preview": &body[..body.len().min(2000)],
        }))
    }
}

/// Pull `value="..."` out of the `<input ... name="FIELD" ...>` tag in
/// an HTML page (either attribute order, single or double quotes).
fn extract_input_value(page: &str, field: &str) -> Option<String> {
    for tag in page.split('<').skip(1) {
        let tag = tag.split('>').next().unwrap_or("");
        if !(tag.trim_start().to_ascii_lowercase().starts_with("input")
            && (tag.contains(&format!("name=\"{field}\""))
                || tag.contains(&format!("name='{field}'"))))
        {
            continue;
        }
        for attr in ["value=\"", "value='"] {
            if let Some(rest) = tag.split(attr).nth(1) {
                let q = attr.chars().last().unwrap();
                if let Some(end) = rest.find(q) {
                    return Some(rest[..end].to_string());
                }
            }
        }
        return Some(String::new());
    }
    None
}

// ---------- shell (persistent session: cwd + env survive calls) ----------

pub struct ShellState {
    pub cwd: String,
    pub env: HashMap<String, String>,
}

pub struct ShellTool {
    pub backend: Arc<dyn SandboxBackend>,
    pub handle: SandboxHandle,
    pub sessions: Mutex<HashMap<String, ShellState>>,
}

#[async_trait::async_trait]
impl Tool for ShellTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "shell",
            "Persistent interactive shell in the sandbox. cwd and env survive across calls (use session id to keep state; msfconsole-style tools via terminal if needed).",
            json!({"type":"object","properties":{
                "cmd":{"type":"string"},
                "session":{"type":"string","default":"main"}
            },"required":["cmd"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let cmd = arg_str(&args, "cmd")?.to_string();
        let sid = args["session"].as_str().unwrap_or("main").to_string();
        let trimmed = cmd.trim();
        // State-changing builtins + wrapped command computed under the
        // lock; the guard is dropped before the sandbox await (Send).
        enum Act {
            Reply(Value),
            Exec(String),
        }
        let act = {
            let mut sessions = self.sessions.lock().unwrap();
            let st = sessions.entry(sid.clone()).or_insert_with(|| ShellState {
                cwd: "/work".into(),
                env: HashMap::new(),
            });
            if let Some(rest) = trimmed.strip_prefix("cd ") {
                let dir = rest.trim();
                if dir.starts_with('/') {
                    st.cwd = dir.to_string();
                } else {
                    st.cwd = format!("{}/{}", st.cwd.trim_end_matches('/'), dir);
                }
                Act::Reply(json!({"cwd": st.cwd}))
            } else if let Some(rest) = trimmed.strip_prefix("export ") {
                if let Some((k, v)) = rest.trim().split_once('=') {
                    st.env.insert(k.trim().to_string(), v.trim().to_string());
                    Act::Reply(json!({"set": k.trim()}))
                } else {
                    Act::Reply(json!({"error": "bad export"}))
                }
            } else if let Some(rest) = trimmed.strip_prefix("unset ") {
                st.env.remove(rest.trim());
                Act::Reply(json!({"unset": rest.trim()}))
            } else if trimmed == "env" || trimmed == "pwd" {
                Act::Reply(json!({"cwd": st.cwd, "env": st.env}))
            } else {
                let env_prefix = st
                    .env
                    .iter()
                    .map(|(k, v)| format!("{}={} ", k, v.replace('\'', "'\\''")))
                    .collect::<String>();
                Act::Exec(format!("cd '{}' && {}{}", st.cwd, env_prefix, trimmed))
            }
        };
        let wrapped = match act {
            Act::Reply(v) => return out(v),
            Act::Exec(w) => w,
        };
        self.backend
            .exec(&self.handle, &[&wrapped])
            .await
            .map(|o| out(json!({"output": o, "session": sid})).unwrap())
            .map_err(|e| ToolError::Sandbox(e.to_string()))
    }
}

// ---------- portscan (native TCP connect, scope-checked) ----------

pub struct PortScanTool {
    pub allow: Allowlist,
}

#[async_trait::async_trait]
impl Tool for PortScanTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "portscan",
            "TCP-connect scan of common ports on an in-scope host.",
            json!({"type":"object","properties":{
                "host":{"type":"string"},
                "ports":{"type":"string","description":"comma list; default top 24"}
            },"required":["host"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let host = arg_str(&args, "host")?;
        if !self.allow.allows(host) {
            return Err(ToolError::ScopeViolation(host.into()));
        }
        let ports: Vec<u16> = args["ports"]
            .as_str()
            .map(|s| s.split(',').filter_map(|p| p.trim().parse().ok()).collect())
            .unwrap_or_else(|| {
                vec![
                    21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 1433, 1521, 3306,
                    3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200,
                ]
            });
        let mut open = vec![];
        for p in ports {
            let addr = format!("{host}:{p}");
            if let Ok(Ok(_)) = tokio::time::timeout(
                std::time::Duration::from_millis(800),
                tokio::net::TcpStream::connect(addr),
            )
            .await
            {
                open.push(p);
            }
        }
        out(json!({"host": host, "open": open}))
    }
}

// ---------- dns_lookup ----------

pub struct DnsLookupTool;

#[async_trait::async_trait]
impl Tool for DnsLookupTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "dns_lookup",
            "Resolve a hostname to its IP addresses.",
            json!({"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let host = arg_str(&args, "host")?;
        let ips: Vec<String> = tokio::net::lookup_host(format!("{host}:0"))
            .await
            .map(|it| it.map(|a| a.ip().to_string()).collect())
            .map_err(|e| ToolError::Sandbox(e.to_string()))?;
        out(json!({"host": host, "ips": ips}))
    }
}

// ---------- web_inspect (lightweight page analysis; no headless) ----------

pub struct WebInspectTool {
    pub client: reqwest::Client,
    pub allow: Allowlist,
}

#[async_trait::async_trait]
impl Tool for WebInspectTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "web_inspect",
            "Fetch a page and extract links, forms (action+inputs), script srcs, comments — surface for endpoint discovery.",
            json!({"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let url = arg_str(&args, "url")?;
        let parsed = reqwest::Url::parse(url).map_err(|e| ToolError::Sandbox(e.to_string()))?;
        let host = parsed.host_str().unwrap_or("");
        if !self.allow.allows(host) {
            return Err(ToolError::ScopeViolation(host.into()));
        }
        let html = self
            .client
            .get(parsed)
            .send()
            .await
            .map_err(|e| ToolError::Sandbox(e.to_string()))?
            .text()
            .await
            .unwrap_or_default();
        let grab = |attr: &str| -> Vec<String> {
            let mut v = vec![];
            for m in html.match_indices(&format!("{attr}=\"")) {
                let rest = &html[m.0 + attr.len() + 2..];
                if let Some(end) = rest.find('"') {
                    v.push(rest[..end].to_string());
                }
            }
            v
        };
        let mut inputs = vec![];
        for m in html.match_indices("name=\"") {
            let rest = &html[m.0 + 6..];
            if let Some(end) = rest.find('"') {
                inputs.push(rest[..end].to_string());
            }
        }
        out(json!({
            "links": grab("href"),
            "scripts": grab("src"),
            "form_actions": grab("action"),
            "input_names": inputs,
        }))
    }
}

// ---------- file ops (confined to the engagement artifacts dir) ----------

pub struct FileReadTool {
    pub dir: PathBuf,
}
pub struct FileWriteTool {
    pub dir: PathBuf,
}

fn confined(dir: &PathBuf, name: &str) -> Result<PathBuf, ToolError> {
    let p = dir.join(name);
    if name.contains("..") {
        return Err(ToolError::ScopeViolation(
            "path escapes artifacts dir".into(),
        ));
    }
    Ok(p)
}

#[async_trait::async_trait]
impl Tool for FileReadTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "file_read",
            "Read a file from the engagement artifacts dir.",
            json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let p = confined(&self.dir, arg_str(&args, "path")?)?;
        std::fs::read_to_string(&p)
            .map(|c| out(json!({"path": p.display().to_string(), "content": c})).unwrap())
            .map_err(|e| ToolError::Sandbox(e.to_string()))
    }
}

#[async_trait::async_trait]
impl Tool for FileWriteTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "file_write",
            "Write a file into the engagement artifacts dir (notes, payloads, scripts).",
            json!({"type":"object","properties":{
                "path":{"type":"string"},"content":{"type":"string"}
            },"required":["path","content"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let p = confined(&self.dir, arg_str(&args, "path")?)?;
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(&p, arg_str(&args, "content")?)
            .map(|_| out(json!({"written": p.display().to_string()})).unwrap())
            .map_err(|e| ToolError::Sandbox(e.to_string()))
    }
}

// ---------- browser (real headless chrome, scope-checked) ----------

pub struct BrowserTool {
    pub backend: Arc<dyn SandboxBackend>,
    pub handle: SandboxHandle,
    pub allow: Allowlist,
    pub chrome_path: String,
}

#[async_trait::async_trait]
impl Tool for BrowserTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "browser",
            "Render a page in headless Chrome — returns final DOM text after JS executes, plus extracted links/forms/inputs. Use for SPA/JS-rendered apps and DOM-XSS checks.",
            json!({"type":"object","properties":{
                "url":{"type":"string"},
                "wait_ms":{"type":"integer","default":3000}
            },"required":["url"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let url = arg_str(&args, "url")?;
        let parsed = reqwest::Url::parse(url).map_err(|e| ToolError::Sandbox(e.to_string()))?;
        let host = parsed.host_str().unwrap_or("");
        if !self.allow.allows(host) {
            return Err(ToolError::ScopeViolation(host.into()));
        }
        let wait = args["wait_ms"].as_u64().unwrap_or(3000);
        // --dump-dom prints the post-JS DOM; virtual-time-budget gives the
        // page time to settle. chrome runs inside the sandbox if the image
        // has it, else the host chrome.
        let cmd = format!(
            "{chrome} --headless=new --disable-gpu --no-sandbox --dump-dom \
             --virtual-time-budget={wait} '{url}' 2>/dev/null",
            chrome = self.chrome_path,
            wait = wait,
            url = url.replace('\'', "'\\''"),
        );
        let dom = self
            .backend
            .exec(&self.handle, &[&cmd])
            .await
            .map_err(|e| ToolError::Sandbox(e.to_string()))?;
        let grab = |attr: &str| -> Vec<String> {
            let mut v = vec![];
            for m in dom.match_indices(&format!("{attr}=\"")) {
                let rest = &dom[m.0 + attr.len() + 2..];
                if let Some(end) = rest.find('"') {
                    v.push(rest[..end].to_string());
                }
            }
            v
        };
        let text: String = {
            // crude tag-strip for readable text
            let mut t = String::new();
            let mut in_tag = false;
            for c in dom.chars() {
                match c {
                    '<' => in_tag = true,
                    '>' => in_tag = false,
                    _ if !in_tag => t.push(c),
                    _ => {}
                }
            }
            t.split_whitespace().collect::<Vec<_>>().join(" ")
        };
        out(json!({
            "dom_len": dom.len(),
            "text_preview": &text[..text.len().min(4000)],
            "links": grab("href"),
            "form_actions": grab("action"),
            "scripts": grab("src"),
            "dom_head": &dom[..dom.len().min(2000)],
        }))
    }
}

// ---------- tmux (true interactive sessions inside the sandbox) ----------

pub struct TmuxTool {
    pub backend: Arc<dyn SandboxBackend>,
    pub handle: SandboxHandle,
}

#[async_trait::async_trait]
impl Tool for TmuxTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "tmux",
            "Interactive terminal session (tmux) in the sandbox: run REPLs like msfconsole/sqlmap/python that need real interaction. action=new_session|send|capture|kill.",
            json!({"type":"object","properties":{
                "action":{"type":"string","enum":["new_session","send","capture","kill"]},
                "session":{"type":"string"},
                "keys":{"type":"string","description":"text to type (send)"},
                "lines":{"type":"integer","default":200}
            },"required":["action","session"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let action = arg_str(&args, "action")?;
        let sess = arg_str(&args, "session")?;
        let esc = |s: &str| s.replace('\'', "'\\''");
        let cmd = match action {
            "new_session" => format!(
                "tmux new-session -d -s '{sess}' && tmux capture-pane -t '{sess}' -p",
                sess = esc(sess)
            ),
            "send" => {
                let keys = esc(arg_str(&args, "keys")?);
                format!(
                    "tmux send-keys -t '{sess}' '{keys}' Enter && sleep 0.4 && tmux capture-pane -t '{sess}' -p",
                    sess = esc(sess)
                )
            }
            "capture" => format!(
                "tmux capture-pane -t '{sess}' -p -S -{lines}",
                sess = esc(sess),
                lines = args["lines"].as_u64().unwrap_or(200)
            ),
            "kill" => format!("tmux kill-session -t '{sess}'", sess = esc(sess)),
            a => return Err(ToolError::Sandbox(format!("bad action {a}"))),
        };
        self.backend
            .exec(&self.handle, &[&cmd])
            .await
            .map(|o| out(json!({"output": o})).unwrap())
            .map_err(|e| ToolError::Sandbox(e.to_string()))
    }
}

// ---------- exploit-craft: gdb debugging + payload mutation ----------

/// Stateful-ish binary debugging via batched GDB commands (pwndbg
/// inside the attack image if present). Breakpoints, regs, mem, stack.
pub struct GdbDebugTool {
    pub backend: Arc<dyn SandboxBackend>,
    pub handle: SandboxHandle,
}

#[async_trait::async_trait]
impl Tool for GdbDebugTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "gdb_debug",
            "Debug a binary in the sandbox with gdb: checksec, disasm, break/run, registers, memory/stack reads. Batch commands per call.",
            json!({"type":"object","properties":{
                "binary":{"type":"string"},
                "commands":{"type":"array","items":{"type":"string"},"description":"gdb commands e.g. ['checksec','b *main','run < input','info registers']"},
                "stdin_file":{"type":"string"}
            },"required":["binary","commands"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let bin = arg_str(&args, "binary")?;
        let cmds = args["commands"]
            .as_array()
            .ok_or_else(|| ToolError::Sandbox("commands must be array".into()))?
            .iter()
            .filter_map(|c| c.as_str().map(String::from))
            .collect::<Vec<_>>();
        let script = cmds.join("\\n").replace('\'', "'\\''");
        let cmd = format!(
            "echo '{script}' > /tmp/gdb-cmds && gdb -q -batch -x /tmp/gdb-cmds '{bin}' 2>&1 | tail -150",
            script = script,
            bin = bin.replace('\'', "'\\''"),
        );
        self.backend
            .exec(&self.handle, &[&cmd])
            .await
            .map(|o| out(json!({"output": o})).unwrap())
            .map_err(|e| ToolError::Sandbox(e.to_string()))
    }
}

/// Deterministic payload mutator — encodings, case tricks, comment
/// injection, unicode, chunked. Pure code; the model gets variants to try.
pub struct PayloadMutatorTool;

#[async_trait::async_trait]
impl Tool for PayloadMutatorTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "payload_mutator",
            "Generate mutated variants of a payload: url/base64/hex/entity encodings, case alternation, comment splitting, double-encoding, null bytes.",
            json!({"type":"object","properties":{
                "payload":{"type":"string"},
                "family":{"type":"string","enum":["encode","split","case","all"],"default":"all"}
            },"required":["payload"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let p = arg_str(&args, "payload")?;
        let mut out_v: Vec<String> = vec![p.to_string()];
        out_v.push(urlencoding(p));
        out_v.push(urlencoding(&urlencoding(p)));
        out_v.push(base64ish(p));
        out_v.push(
            p.chars()
                .map(|c| format!("%{:02x}", c as u32))
                .collect::<String>(),
        );
        out_v.push(case_alt(p));
        out_v.push(
            p.chars()
                .map(|c| format!("&#x{:x};", c as u32))
                .collect::<String>(),
        );
        let p = p.to_string();
        // comment-split for sqli/xss bypass
        if p.contains(' ') {
            out_v.push(p.replace(' ', "/**/"));
            out_v.push(p.replace(' ', "%09"));
            out_v.push(p.replace(' ', "%0a"));
        }
        out_v.push(format!("%00{p}"));
        out_v.push(format!("{p}%00"));
        let dedup: Vec<String> = out_v
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        out(json!({"variants": dedup}))
    }
}

fn urlencoding(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02x}")
            }
        })
        .collect()
}
fn base64ish(s: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in s.as_bytes().chunks(3) {
        let b = [
            c.first().copied().unwrap_or(0),
            c.get(1).copied().unwrap_or(0),
            c.get(2).copied().unwrap_or(0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        for (sh, ok) in [
            (18, true),
            (12, c.len() > 1),
            (6, c.len() > 2),
            (0, c.len() > 3),
        ] {
            if ok {
                o.push(T[((n >> sh) & 63) as usize] as char);
            } else {
                o.push('=');
            }
        }
    }
    o
}
fn case_alt(s: &str) -> String {
    s.chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_lowercase()
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect()
}

// ---------- meta-tooling: agent-authored tools, policy-checked ----------

/// An agent writes a small declarative tool (name + shell template); the
/// broker registers it for this session after schema checks. Commands run
/// in the sandbox like everything else.
pub struct DefineTool {
    pub registry: Arc<ToolRegistry>,
    pub backend: Arc<dyn SandboxBackend>,
    pub handle: SandboxHandle,
}

#[async_trait::async_trait]
impl Tool for DefineTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "define_tool",
            "Author a new tool for this session: {name, description, command_template}. The template runs in the sandbox with {arg} placeholders substituted. Subject to policy review.",
            json!({"type":"object","properties":{
                "name":{"type":"string"},
                "description":{"type":"string"},
                "command_template":{"type":"string"},
                "arg_names":{"type":"array","items":{"type":"string"}}
            },"required":["name","description","command_template"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let name = arg_str(&args, "name")?;
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || name.len() > 40 {
            return Err(ToolError::Sandbox("bad tool name".into()));
        }
        let desc = arg_str(&args, "description")?;
        let tpl = arg_str(&args, "command_template")?;
        // Policy review: no destructive primitives, no network out except
        // through normal channels (curl allowed — egress proxy enforces scope).
        let banned = [
            "rm -rf /",
            ":(){",
            "mkfs",
            "dd if=",
            "shutdown",
            "reboot",
            "kill -9 -1",
            "> /dev/sd",
        ];
        if banned.iter().any(|b| tpl.contains(b)) {
            return Err(ToolError::Policy(
                "template rejected by policy review".into(),
            ));
        }
        let arg_names = args["arg_names"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let tool = DynTool {
            spec: ToolSpec {
                name: name.to_string(),
                description: format!("[agent-authored] {desc}"),
                schema: json!({"type":"object","properties":{}}),
                roles: vec!["*".into()],
            },
            template: tpl.to_string(),
            arg_names,
            backend: self.backend.clone(),
            handle: self.handle.clone(),
        };
        self.registry.register(Arc::new(tool));
        out(json!({"registered": name, "note": "tool available for the rest of this session"}))
    }
}

struct DynTool {
    spec: ToolSpec,
    template: String,
    arg_names: Vec<String>,
    backend: Arc<dyn SandboxBackend>,
    handle: SandboxHandle,
}

#[async_trait::async_trait]
impl Tool for DynTool {
    fn spec(&self) -> ToolSpec {
        self.spec.clone()
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let mut cmd = self.template.clone();
        for n in &self.arg_names {
            let v = args[n].as_str().unwrap_or("");
            cmd = cmd.replace(
                &format!("{{{n}}}"),
                &format!("'{}'", v.replace('\'', "'\\''")),
            );
        }
        self.backend
            .exec(&self.handle, &[&cmd])
            .await
            .map(|o| out(json!({"output": o})).unwrap())
            .map_err(|e| ToolError::Sandbox(e.to_string()))
    }
}

// ---------- browser steering (CDP-driven headless chrome) ----------

/// Real browser control: the agent drives a throwaway headless Chrome via
/// CDP — navigate, click, type, evaluate JS, scroll, screenshot. Unlike the
/// `browser` tool (one-shot DOM render), a session carries a step list
/// executed in order inside ONE live page, enabling login flows, CSRF
/// token submission, and DOM-XSS proof.
pub struct BrowserSteerTool {
    pub allow: Allowlist,
    pub chrome_path: String,
    /// Where screenshots land (engagement artifacts dir).
    pub shots_dir: std::path::PathBuf,
}

fn jsq(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

#[async_trait::async_trait]
impl Tool for BrowserSteerTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "browser_steer",
            "Drive a live headless browser step-by-step (CDP): navigate a url, then click selectors, type into fields, run JS, scroll, screenshot. Returns final DOM+URL and per-step results. Use for login flows, multi-step forms, DOM-XSS.",
            json!({"type":"object","properties":{
                "url":{"type":"string"},
                "wait_ms":{"type":"integer","default":3000},
                "steps":{"type":"array","items":{"type":"object"},
                    "description":"ordered actions: {click:sel}|{type:{selector,text,enter}}|{eval:js}|{wait_ms:n}|{scroll:n}|{shot:name}"}
            },"required":["url"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let url = arg_str(&args, "url")?;
        let host = reqwest::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(String::from))
            .unwrap_or_default();
        if !self.allow.allows(&host) {
            return Err(ToolError::ScopeViolation(host));
        }
        let wait = args["wait_ms"].as_u64().unwrap_or(3000);
        let mut cdp = crate::cdp::Cdp::launch(&self.chrome_path)
            .await
            .map_err(ToolError::Sandbox)?;
        let run = self.run_steps(&mut cdp, url, wait, &args).await;
        cdp.close().await.map_err(ToolError::Sandbox)?;
        let (dom, final_url, results) = run?;
        let text: String = {
            let mut t = String::new();
            let mut in_tag = false;
            for c in dom.chars() {
                match c {
                    '<' => in_tag = true,
                    '>' => in_tag = false,
                    _ if !in_tag => t.push(c),
                    _ => {}
                }
            }
            t.split_whitespace().collect::<Vec<_>>().join(" ")
        };
        // scope-check where the browser ended up
        let end_host = reqwest::Url::parse(&final_url)
            .ok()
            .and_then(|u| u.host_str().map(String::from))
            .unwrap_or_default();
        out(json!({
            "final_url": final_url,
            "in_scope": self.allow.allows(&end_host),
            "steps": results,
            "dom_len": dom.len(),
            "text_preview": &text[..text.len().min(4000)],
            "dom_head": &dom[..dom.len().min(2000)],
        }))
    }
}

impl BrowserSteerTool {
    async fn run_steps(
        &self,
        cdp: &mut crate::cdp::Cdp,
        url: &str,
        wait: u64,
        args: &Value,
    ) -> Result<(String, String, Vec<Value>), ToolError> {
        cdp.navigate(url, wait).await.map_err(ToolError::Sandbox)?;
        let mut results = vec![];
        if let Some(steps) = args["steps"].as_array() {
            for step in steps {
                let r: Value = if let Some(sel) = step["click"].as_str() {
                    let v = cdp
                        .eval(&format!(
                            "(()=>{{const el=document.querySelector({});if(!el)return 'MISSING';el.scrollIntoView({{block:'center'}});el.click();return 'clicked'}})()",
                            jsq(sel)
                        ))
                        .await;
                    json!({"click": sel, "result": v.map_err(|e| serde_json::Value::String(e)).unwrap_or_else(|v| v)})
                } else if let Some(t) = step.get("type") {
                    let sel = t["selector"].as_str().unwrap_or("");
                    let text = t["text"].as_str().unwrap_or("");
                    let enter = t["enter"].as_bool().unwrap_or(false);
                    let submit = if enter {
                        ";const f=el.closest('form');if(f)f.requestSubmit();"
                    } else {
                        ""
                    };
                    let v = cdp
                        .eval(&format!(
                            "(()=>{{const el=document.querySelector({});if(!el)return 'MISSING';el.focus();el.value={};el.dispatchEvent(new Event('input',{{bubbles:true}}));el.dispatchEvent(new Event('change',{{bubbles:true}})){};return 'typed'}})()",
                            jsq(sel), jsq(text), submit
                        ))
                        .await;
                    json!({"type": sel, "result": v.map_err(|e| serde_json::Value::String(e)).unwrap_or_else(|v| v)})
                } else if let Some(js) = step["eval"].as_str() {
                    let v = cdp.eval(js).await;
                    json!({"eval": js, "result": v.map_err(|e| serde_json::Value::String(e)).unwrap_or_else(|v| v)})
                } else if let Some(ms) = step["wait_ms"].as_u64() {
                    tokio::time::sleep(std::time::Duration::from_millis(ms.min(30_000))).await;
                    json!({"wait_ms": ms, "result": "ok"})
                } else if let Some(px) = step["scroll"].as_i64() {
                    let v = cdp.eval(&format!("window.scrollBy(0,{px})")).await;
                    json!({"scroll": px, "result": v.map_err(|e| serde_json::Value::String(e)).unwrap_or_else(|v| v)})
                } else if let Some(name) = step["shot"].as_str() {
                    match cdp.screenshot().await {
                        Ok(png) => {
                            let safe: String = name
                                .chars()
                                .map(|c| {
                                    if c.is_alphanumeric() || c == '-' || c == '_' {
                                        c
                                    } else {
                                        '_'
                                    }
                                })
                                .collect();
                            std::fs::create_dir_all(&self.shots_dir).ok();
                            let path = self.shots_dir.join(format!("{safe}.png"));
                            let ok = std::fs::write(&path, png).is_ok();
                            json!({"shot": name, "saved": ok, "path": path.to_string_lossy()})
                        }
                        Err(e) => json!({"shot": name, "error": e}),
                    }
                } else {
                    json!({"error": "unknown step", "step": step})
                };
                results.push(r);
            }
        }
        let (dom, final_url) = cdp.snapshot().await.map_err(ToolError::Sandbox)?;
        Ok((dom, final_url, results))
    }
}

// ---------- external tool wrappers (nmap / nuclei / sqlmap) ----------
// Standard security tooling behind the same contract as everything else:
// scope-checked target, argv-only invocation (no shell — nothing the model
// writes can ever become a shell command), bounded runtime, capped output.
// A missing binary degrades to a clean error, never a crash.

const EXT_MAX_BYTES: usize = 24 * 1024;

async fn run_ext(bin: &str, args: &[String], timeout_s: u64) -> Result<String, ToolError> {
    let spawn = tokio::process::Command::new(bin).args(args).output();
    let res = match tokio::time::timeout(std::time::Duration::from_secs(timeout_s), spawn).await {
        Ok(r) => r,
        Err(_) => return Err(ToolError::Timeout),
    };
    let out = res.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ToolError::Sandbox(format!(
                "{bin} not installed — install it or use the native tools"
            ))
        } else {
            ToolError::Net(format!("{bin} spawn failed: {e}"))
        }
    })?;
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let tail: String = stderr.chars().take(400).collect();
        s.push_str(&format!("\n[exit {:?}] {}", out.status.code(), tail));
    }
    Ok(truncate_output(s, EXT_MAX_BYTES, "\n...[output truncated]"))
}

fn valid_port_spec(p: &str) -> bool {
    !p.is_empty()
        && p.len() < 200
        && p.chars()
            .all(|c| c.is_ascii_digit() || c == ',' || c == '-')
}

fn valid_word_list(w: &str) -> bool {
    !w.is_empty()
        && w.len() < 200
        && w.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == ',' || c == '-' || c == '_')
}

fn host_of(url: &str) -> Option<String> {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
}

/// nmap service/version scan — beyond the native TCP-connect portscan:
/// service banners, versions, script output.
pub struct NmapScanTool {
    pub allow: Allowlist,
}

#[async_trait::async_trait]
impl Tool for NmapScanTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "nmap_scan",
            "nmap service/version scan of an in-scope host (requires nmap installed). \
             profile=fast: top ports + light version detection; deep: top-1000 + default scripts.",
            json!({"type":"object","properties":{
                "host":{"type":"string"},
                "ports":{"type":"string","description":"nmap port spec e.g. 80,443,8000-8100 (optional)"},
                "profile":{"type":"string","enum":["fast","deep"]}
            },"required":["host"]}),
            &["*"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let host = arg_str(&args, "host")?;
        if !self.allow.allows(host) {
            return Err(ToolError::ScopeViolation(host.into()));
        }
        if host
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':' || c == '/'))
        {
            return Err(ToolError::Sandbox("invalid host characters".into()));
        }
        let deep = args["profile"].as_str() == Some("deep");
        let mut argv: Vec<String> = vec!["-Pn".into(), "-n".into()];
        if let Some(p) = args["ports"].as_str() {
            if !valid_port_spec(p) {
                return Err(ToolError::Sandbox("invalid ports spec".into()));
            }
            argv.push("-p".into());
            argv.push(p.to_string());
        } else if deep {
            argv.push("--top-ports".into());
            argv.push("1000".into());
        } else {
            argv.push("-F".into());
        }
        if deep {
            argv.push("-sC".into());
            argv.push("-sV".into());
        } else {
            argv.push("-sV".into());
            argv.push("--version-light".into());
        }
        argv.push(host.to_string());
        let s = run_ext("nmap", &argv, if deep { 300 } else { 120 }).await?;
        let open: Vec<String> = s
            .lines()
            .filter(|l| l.contains("/tcp") && l.contains("open"))
            .map(|l| l.trim().to_string())
            .collect();
        out(json!({"host": host, "open_services": open, "raw": s}))
    }
}

/// nuclei template scan — hundreds of community vuln templates against
/// one in-scope URL, results parsed into structured findings.
pub struct NucleiScanTool {
    pub allow: Allowlist,
}

#[async_trait::async_trait]
impl Tool for NucleiScanTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "nuclei_scan",
            "Run nuclei template scan against an in-scope URL (requires nuclei installed). \
             Returns structured findings: template, severity, matcher.",
            json!({"type":"object","properties":{
                "url":{"type":"string"},
                "severity":{"type":"string","description":"comma list e.g. high,critical (optional)"},
                "tags":{"type":"string","description":"comma list e.g. cve,sqli (optional)"}
            },"required":["url"]}),
            &["solver", "discovery"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let url = arg_str(&args, "url")?;
        let host = host_of(url).ok_or_else(|| ToolError::Sandbox("invalid url".into()))?;
        if !self.allow.allows(&host) {
            return Err(ToolError::ScopeViolation(host));
        }
        let mut argv: Vec<String> = vec![
            "-u".into(),
            url.to_string(),
            "-jsonl".into(),
            "-silent".into(),
            "-timeout".into(),
            "10".into(),
            "-rl".into(),
            "50".into(),
            "-no-color".into(),
        ];
        if let Some(sev) = args["severity"].as_str() {
            if !valid_word_list(sev) {
                return Err(ToolError::Sandbox("invalid severity list".into()));
            }
            argv.push("-severity".into());
            argv.push(sev.to_string());
        }
        if let Some(tags) = args["tags"].as_str() {
            if !valid_word_list(tags) {
                return Err(ToolError::Sandbox("invalid tags list".into()));
            }
            argv.push("-tags".into());
            argv.push(tags.to_string());
        }
        let s = run_ext("nuclei", &argv, 240).await?;
        let mut findings = vec![];
        for line in s.lines() {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                findings.push(json!({
                    "template": v["template-id"].as_str().unwrap_or(""),
                    "severity": v["info"]["severity"].as_str().unwrap_or(""),
                    "name": v["info"]["name"].as_str().unwrap_or(""),
                    "matched": v["matched-at"].as_str().unwrap_or(""),
                    "matcher": v["matcher-name"].as_str().unwrap_or(""),
                }));
            }
        }
        out(json!({"url": url, "finding_count": findings.len(), "findings": findings}))
    }
}

/// sqlmap confirmation pass — independent engine verification of a SQLi
/// lead. Slow and noisy; bounded hard, meant as confirmation not discovery.
pub struct SqlmapConfirmTool {
    pub allow: Allowlist,
}

#[async_trait::async_trait]
impl Tool for SqlmapConfirmTool {
    fn spec(&self) -> ToolSpec {
        spec(
            "sqlmap_confirm",
            "Confirm a SQLi lead with sqlmap against an in-scope GET-param URL (requires sqlmap). \
             Independent-engine confirmation — strong evidence for the validator.",
            json!({"type":"object","properties":{
                "url":{"type":"string","description":"url with the injectable query param"},
                "param":{"type":"string","description":"restrict testing to one param (optional)"}
            },"required":["url"]}),
            &["solver"],
        )
    }
    async fn call(&self, args: Value) -> Result<ToolOutput, ToolError> {
        let url = arg_str(&args, "url")?;
        let host = host_of(url).ok_or_else(|| ToolError::Sandbox("invalid url".into()))?;
        if !self.allow.allows(&host) {
            return Err(ToolError::ScopeViolation(host));
        }
        let mut argv: Vec<String> = vec![
            "-u".into(),
            url.to_string(),
            "--batch".into(),
            "--level".into(),
            "2".into(),
            "--risk".into(),
            "1".into(),
            "--smart".into(),
            "-v".into(),
            "0".into(),
            "--disable-color".into(),
        ];
        if let Some(p) = args["param"].as_str() {
            if !valid_word_list(p) {
                return Err(ToolError::Sandbox("invalid param".into()));
            }
            argv.push("-p".into());
            argv.push(p.to_string());
        }
        let s = run_ext("sqlmap", &argv, 240).await?;
        let vulnerable = s.contains("is vulnerable");
        let evidence: Vec<String> = s
            .lines()
            .filter(|l| {
                l.contains("is vulnerable")
                    || l.contains("Type:")
                    || l.contains("Payload:")
                    || l.contains("injectable")
            })
            .map(|l| l.trim().to_string())
            .take(20)
            .collect();
        out(json!({"url": url, "vulnerable": vulnerable, "evidence": evidence}))
    }
}

#[cfg(test)]
mod tests {
    use super::{extract_input_value, truncate_output, EXT_MAX_BYTES};

    #[test]
    fn output_limits_respect_utf8_boundaries() {
        for limit in [EXT_MAX_BYTES, 64 * 1024] {
            let prefix = "a".repeat(limit - 1);
            let output = format!("{prefix}é");
            assert_eq!(
                truncate_output(output, limit, "[truncated]"),
                format!("{prefix}[truncated]")
            );
            let exact = "a".repeat(limit);
            assert_eq!(truncate_output(exact.clone(), limit, "[truncated]"), exact);
        }
    }

    #[test]
    fn csrf_token_extracted_both_attr_orders() {
        let a = r#"<form><input type="hidden" name="user_token" value="abc123"/></form>"#;
        assert_eq!(
            extract_input_value(a, "user_token").as_deref(),
            Some("abc123")
        );
        let b = r#"<input value='tok99' name='user_token' type='hidden'>"#;
        assert_eq!(
            extract_input_value(b, "user_token").as_deref(),
            Some("tok99")
        );
        let c = r#"<input type="hidden" name="other" value="x">"#;
        assert_eq!(extract_input_value(c, "user_token"), None);
    }
}
