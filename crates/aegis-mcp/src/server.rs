//! `aegis serve --mcp` — exposes the harness to external agents over
//! MCP-flavored JSON-RPC/HTTP. Real tools, no stubs:
//!   aegis_scope_check  {host}          -> in/out of scope
//!   aegis_oob          {action,token}  -> mint callback URL / fetch hits
//!   aegis_validate     {class,title,evidence} -> runs the deterministic validator
//!
//! Workers POST outcomes with a UUID `result_id` for retry deduplication.
//! If it is omitted, the server assigns a new UUID. Consumers GET /results,
//! process each ID idempotently, then POST /results/ack with a JSON array of IDs.
//! GET /results/list is also non-destructive. Receipts for recently acknowledged
//! IDs are kept in memory to suppress late worker retries.

use aegis_sandbox::{Allowlist, OobStore};
use aegis_validate::{Finding, FindingClass, Severity, ValidatorRegistry, Verdict};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::{timeout_at, Duration, Instant};
use tracing::info;
use uuid::Uuid;

use crate::evidence_queue::{EvidenceAccess, EvidenceQueue};

pub struct McpState {
    pub allow: Allowlist,
    pub validators: Arc<ValidatorRegistry>,
    pub oob: OobStore,
    pub oob_base: String,
    /// Distributed worker queue: jobs deque'd by `aegis worker`.
    pub jobs: Mutex<VecDeque<Value>>,
    pub results: Mutex<ResultStore>,
    /// Bearer token required on non-local binds (None = loopback only).
    pub token: Option<String>,
    /// Inclusive Unix second at the end of the authorization active at startup.
    pub authorization_ends_at: Option<u64>,
}

#[derive(Default)]
pub struct ResultStore {
    pending: Vec<(Uuid, Value)>,
    acknowledged: VecDeque<Uuid>,
}

impl ResultStore {
    fn acknowledge(&mut self, ids: &HashSet<Uuid>) -> usize {
        let before = self.pending.len();
        self.pending.retain(|(id, _)| {
            if !ids.contains(id) {
                return true;
            }
            if self.acknowledged.len() == MAX_RESULT_RECEIPTS {
                self.acknowledged.pop_front();
            }
            self.acknowledged.push_back(*id);
            false
        });
        before - self.pending.len()
    }
}

fn tool_list() -> Value {
    json!({"tools":[
        {"name":"aegis_scope_check","description":"Is a host inside the authorized engagement scope","inputSchema":{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}},
        {"name":"aegis_oob","description":"Mint OOB callback URL or list hits for a token","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":["mint","hits"]},"token":{"type":"string"}},"required":["action"]}},
        {"name":"aegis_validate","description":"Run a deterministic validator on a candidate finding","inputSchema":{"type":"object","properties":{"class":{"type":"string"},"severity":{"type":"string"},"title":{"type":"string"},"evidence":{"type":"object"}},"required":["class","title","evidence"]}}
    ]})
}

fn parse_class(s: &str) -> FindingClass {
    match s {
        "sqli" => FindingClass::Sqli,
        "xss" => FindingClass::Xss,
        "ssrf" => FindingClass::Ssrf,
        "cmd" | "cmd_injection" => FindingClass::CmdInjection,
        "ssti" => FindingClass::Ssti,
        "file_path" | "lfi" => FindingClass::FilePath,
        _ => FindingClass::Other,
    }
}

async fn call_tool(st: &McpState, name: &str, args: &Value) -> Value {
    match name {
        "aegis_scope_check" => {
            let host = args["host"].as_str().unwrap_or("");
            json!({"target": host, "in_scope": st.allow.allows(host)})
        }
        "aegis_oob" => match args["action"].as_str().unwrap_or("") {
            "mint" => {
                let t = uuid::Uuid::new_v4().simple().to_string();
                json!({"token": t, "url": format!("{}/{}/cb", st.oob_base, t)})
            }
            "hits" => json!({"hits": st.oob.hits_for(args["token"].as_str().unwrap_or(""))}),
            a => json!({"error": format!("bad action {a}")}),
        },
        "aegis_validate" => {
            let f = Finding {
                id: uuid::Uuid::new_v4(),
                class: parse_class(args["class"].as_str().unwrap_or("")),
                severity: Severity::High,
                title: args["title"].as_str().unwrap_or("").into(),
                evidence: args["evidence"].clone(),
                verified: false,
            };
            match st.validators.get(&f.class) {
                Some(v) => match v.validate(&f).await {
                    Verdict::Verified { reproduction } => {
                        json!({"verdict":"verified","reproduction":reproduction})
                    }
                    Verdict::Rejected { reason } => json!({"verdict":"rejected","reason":reason}),
                    Verdict::Preview { note } => json!({"verdict":"preview","note":note}),
                    Verdict::NeedsRetry { reason } => {
                        json!({"verdict":"needs_retry","reason":reason})
                    }
                    Verdict::Informational { note } => {
                        json!({"verdict":"informational","note":note})
                    }
                },
                None => json!({"verdict":"error","reason":"no validator for class"}),
            }
        }
        _ => json!({"error": "unknown tool"}),
    }
}

async fn handle_rpc(st: &McpState, req: &Value) -> Value {
    let method = req["method"].as_str().unwrap_or("");
    let id = req["id"].clone();
    let result = match method {
        "initialize" => json!({
            "protocolVersion":"2024-11-05",
            "capabilities":{"tools":{}},
            "serverInfo":{"name":"melissacyber","version":env!("CARGO_PKG_VERSION")}
        }),
        "tools/list" | "tools%2Flist" => tool_list(),
        "tools/call" => {
            if st.authorization_ends_at.is_some_and(|end| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(true, |now| now.as_secs() > end)
            }) {
                return json!({"jsonrpc":"2.0","id":id,"error":{
                    "code":-32000,"message":"MCP authorization window expired"
                }});
            }
            let name = req["params"]["name"].as_str().unwrap_or("");
            let args = &req["params"]["arguments"];
            json!({"content":[{"type":"text","text":call_tool(st, name, args).await.to_string()}]})
        }
        "notifications/initialized" | "ping" => json!({}),
        _ => json!({"error":{"code":-32601,"message":format!("method {method}")}}),
    };
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

/// Read one HTTP request: headers until \r\n\r\n, then body per
/// Content-Length (loop — a single 64KB read silently truncated bodies).
const MAX_HEADER_BYTES: usize = 256 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_STORED_ITEMS: usize = 128;
const MAX_RESULT_RECEIPTS: usize = 4096;
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const BAD_REQUEST: &str = "400 Bad Request";

async fn read_head<T>(
    sock: &mut BufReader<impl AsyncRead + Unpin>,
    authenticate: impl FnOnce(Option<&str>) -> Option<T>,
) -> Result<(String, usize, T), &'static str> {
    let mut limited = sock.take(MAX_HEADER_BYTES as u64 + 1);
    let mut head = Vec::new();
    loop {
        let n = limited
            .read_until(b'\n', &mut head)
            .await
            .map_err(|_| BAD_REQUEST)?;
        if head.len() > MAX_HEADER_BYTES {
            return Err("431 Request Header Fields Too Large");
        }
        if n == 0 {
            return Err(BAD_REQUEST);
        }
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head = std::str::from_utf8(&head).map_err(|_| BAD_REQUEST)?;
    let mut lines = head.lines();
    let mut parts = lines.next().ok_or(BAD_REQUEST)?.split_whitespace();
    let method = parts.next().ok_or(BAD_REQUEST)?;
    let path = parts.next().ok_or(BAD_REQUEST)?;
    if !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1")) || parts.next().is_some() {
        return Err(BAD_REQUEST);
    }
    let mut content_length = None;
    let mut authorization = None;
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or(BAD_REQUEST)?;
        if name.eq_ignore_ascii_case("content-length") {
            let value = value.trim();
            if content_length.is_some()
                || value.is_empty()
                || !value.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(BAD_REQUEST);
            }
            content_length = Some(value.parse::<usize>().unwrap_or(usize::MAX));
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(BAD_REQUEST);
        } else if name.eq_ignore_ascii_case("authorization") {
            if authorization.replace(value.trim()).is_some() {
                return Err(BAD_REQUEST);
            }
        }
    }
    let content_length = content_length.unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Err("413 Payload Too Large");
    }
    let access = authenticate(authorization.and_then(|value| value.strip_prefix("Bearer ")))
        .ok_or("401 Unauthorized")?;
    Ok((format!("{method} {path}"), content_length, access))
}

pub async fn serve(state: Arc<McpState>, bind: SocketAddr) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind).await?;
    info!(%bind, "melissacyber MCP/worker server up");
    loop {
        let (sock, _) = listener.accept().await?;
        let st = state.clone();
        tokio::spawn(async move { serve_connection(sock, &st).await });
    }
}

async fn serve_connection(sock: impl AsyncRead + AsyncWrite + Unpin, st: &McpState) {
    connection(
        sock,
        |bearer| (st.token.is_none() || st.token.as_deref() == bearer).then_some(()),
        |(), path, body| async move { dispatch(st, &path, &body).await },
    )
    .await
}

pub async fn serve_evidence(
    queue: Arc<EvidenceQueue>,
    bind: SocketAddr,
    operator_token: String,
    worker_token: String,
    worker_engagement: Uuid,
) -> anyhow::Result<()> {
    let valid_token =
        |token: &str| !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic());
    anyhow::ensure!(
        bind.ip().is_loopback()
            && valid_token(&operator_token)
            && valid_token(&worker_token)
            && operator_token != worker_token
            && !worker_engagement.is_nil(),
        "evidence controller requires loopback, distinct bearer tokens and a worker engagement"
    );
    let listener = TcpListener::bind(bind).await?;
    println!("evidence-controller {}", listener.local_addr()?);
    let tokens = Arc::new((operator_token, worker_token));
    let slots = Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        let slot = slots.clone().acquire_owned().await?;
        let (sock, _) = listener.accept().await?;
        let (q, tokens) = (queue.clone(), tokens.clone());
        tokio::spawn(async move {
            let _slot = slot;
            connection(
                sock,
                |bearer| match bearer {
                    Some(token) if token == tokens.0 => Some(EvidenceAccess::Operator),
                    Some(token) if token == tokens.1 => {
                        Some(EvidenceAccess::Worker(worker_engagement))
                    }
                    _ => None,
                },
                |access, path, body| async move {
                    let result = tokio::task::spawn_blocking(move || {
                        q.dispatch(access, &path, &body, crate::evidence_queue::now_ms)
                    })
                    .await;
                    match result {
                        Ok(Ok((status, value))) => (
                            status,
                            if value.is_null() {
                                String::new()
                            } else {
                                value.to_string()
                            },
                        ),
                        _ => ("503 Service Unavailable", String::new()),
                    }
                },
            )
            .await;
        });
    }
}

async fn connection<T, F, Fut>(
    sock: impl AsyncRead + AsyncWrite + Unpin,
    authenticate: impl FnOnce(Option<&str>) -> Option<T>,
    dispatch: F,
) where
    F: FnOnce(T, String, Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = (&'static str, String)>,
{
    let mut sock = BufReader::new(sock);
    let deadline = Instant::now() + READ_TIMEOUT;
    let request = timeout_at(deadline, async {
        let (path, len, access) = read_head(&mut sock, authenticate).await?;
        let mut body = vec![0; len];
        sock.read_exact(&mut body).await.map_err(|_| BAD_REQUEST)?;
        Ok((access, path, body))
    })
    .await;
    let (status, out) = match request {
        Ok(Ok((access, path, body))) => dispatch(access, path, body).await,
        Ok(Err(status)) => (status, String::new()),
        Err(_) => ("408 Request Timeout", String::new()),
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}",
        out.len()
    );
    let _ = timeout_at(
        Instant::now() + READ_TIMEOUT,
        sock.write_all(resp.as_bytes()),
    )
    .await;
}

async fn dispatch(st: &McpState, path: &str, body: &[u8]) -> (&'static str, String) {
    match path {
        // ---- MCP JSON-RPC ----
        p if p.ends_with("/mcp") || p == "POST /" || p == "GET /" => {
            match serde_json::from_slice::<Value>(body) {
                Ok(req) => ("200 OK", handle_rpc(st, &req).await.to_string()),
                Err(_) => (BAD_REQUEST, r#"{"error":"bad RPC json"}"#.into()),
            }
        }
        // ---- worker job queue ----
        "POST /jobs" => {
            let Ok(v) = serde_json::from_slice::<Value>(body) else {
                return (BAD_REQUEST, r#"{"error":"bad job json"}"#.into());
            };
            if !v.is_object() {
                return (BAD_REQUEST, r#"{"error":"job must be an object"}"#.into());
            }
            let mut jobs = st.jobs.lock().unwrap();
            if jobs.len() >= MAX_STORED_ITEMS {
                return (
                    "503 Service Unavailable",
                    r#"{"error":"job queue full"}"#.into(),
                );
            }
            jobs.push_back(v);
            ("200 OK", r#"{"queued":true}"#.into())
        }
        "GET /jobs" => match st.jobs.lock().unwrap().pop_front() {
            Some(j) => ("200 OK", j.to_string()),
            None => ("204 No Content", String::new()),
        },
        "POST /results" => {
            let Ok(mut result) = serde_json::from_slice::<serde_json::Map<String, Value>>(body)
            else {
                return (BAD_REQUEST, r#"{"error":"bad result json"}"#.into());
            };
            let mut results = st.results.lock().unwrap();
            let id = match result.get("result_id") {
                Some(value) => {
                    let Some(id) = value.as_str().and_then(|id| Uuid::parse_str(id).ok()) else {
                        return (
                            BAD_REQUEST,
                            r#"{"error":"result_id must be a UUID"}"#.into(),
                        );
                    };
                    if results.acknowledged.contains(&id)
                        || results.pending.iter().any(|(key, _)| *key == id)
                    {
                        return ("200 OK", r#"{"stored":true}"#.into());
                    }
                    id
                }
                None => Uuid::new_v4(),
            };
            if results.pending.len() >= MAX_STORED_ITEMS {
                return (
                    "503 Service Unavailable",
                    r#"{"error":"result store full"}"#.into(),
                );
            }
            result.insert("result_id".into(), json!(id));
            results.pending.push((id, Value::Object(result)));
            ("200 OK", r#"{"stored":true}"#.into())
        }
        "POST /results/ack" => {
            let Ok(ids) = serde_json::from_slice::<HashSet<Uuid>>(body) else {
                return (
                    BAD_REQUEST,
                    r#"{"error":"expected a JSON array of result UUIDs"}"#.into(),
                );
            };
            let acknowledged = st.results.lock().unwrap().acknowledge(&ids);
            ("200 OK", json!({"acknowledged": acknowledged}).to_string())
        }
        "GET /results" | "GET /results/list" => {
            let results = st.results.lock().unwrap();
            let batch: Vec<_> = results.pending.iter().map(|(_, result)| result).collect();
            ("200 OK", serde_json::to_string(&batch).unwrap())
        }
        _ => ("404 Not Found", r#"{"error":"not found"}"#.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result_request(path: &str, body: &Value) -> String {
        let body = body.to_string();
        format!(
            "POST {path} HTTP/1.1\r\nAuthorization: Bearer test-token\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn state() -> McpState {
        McpState {
            allow: Allowlist::new(&[]),
            validators: Arc::new(ValidatorRegistry::default()),
            oob: OobStore::default(),
            oob_base: String::new(),
            jobs: Mutex::new(VecDeque::new()),
            results: Mutex::default(),
            token: Some("test-token".into()),
            authorization_ends_at: None,
        }
    }

    async fn exchange(st: &McpState, request: &str) -> String {
        let (mut client, server) = tokio::io::duplex(1024);
        let browser = async {
            client.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            response
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(serve_connection(server, st), browser).1
        })
        .await
        .expect("server must answer without waiting for more bytes")
    }

    #[tokio::test]
    async fn expired_authorization_rejects_tool_calls() {
        let mut st = state();
        let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
            "name":"aegis_scope_check","arguments":{"host":"example.test"}
        }});
        let body = body.to_string();
        let request = format!(
            "POST /mcp HTTP/1.1\r\nAuthorization: Bearer test-token\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = exchange(&st, &request).await;
        assert!(response.contains(r#""result":{"content":"#));
        st.authorization_ends_at = Some(0);
        let response = exchange(&st, &request).await;
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        let reply: Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            reply["error"]["message"],
            "MCP authorization window expired"
        );
        assert!(reply.get("result").is_none());
    }

    #[tokio::test]
    async fn rejected_headers_do_not_wait_for_request_body() {
        let st = state();
        let oversized = format!(
            "POST /jobs HTTP/1.1\r\nAuthorization: Bearer test-token\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1,
        );
        assert!(exchange(&st, &oversized).await.starts_with("HTTP/1.1 413"));
        let unauthorized =
            "POST /jobs HTTP/1.1\r\nAuthorization: Bearer wrong\r\nContent-Length: 2\r\n\r\n";
        assert!(exchange(&st, unauthorized)
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(st.jobs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn malformed_results_are_not_stored_and_stores_are_bounded() {
        let st = state();
        let malformed = "POST /results HTTP/1.1\r\nAuthorization: Bearer test-token\r\nContent-Length: 1\r\n\r\n{";
        assert!(exchange(&st, malformed).await.starts_with("HTTP/1.1 400"));
        let invalid_id = result_request("/results", &json!({"result_id":"not-a-uuid"}));
        assert!(exchange(&st, &invalid_id).await.starts_with("HTTP/1.1 400"));
        assert!(st.results.lock().unwrap().pending.is_empty());
        fill_results(&st, MAX_STORED_ITEMS);
        st.jobs
            .lock()
            .unwrap()
            .resize(MAX_STORED_ITEMS, Value::Null);
        for path in ["/jobs", "/results"] {
            let request = result_request(path, &json!({"result_id":uuid::Uuid::new_v4()}));
            assert!(exchange(&st, &request).await.starts_with("HTTP/1.1 503"));
        }
        let legacy = result_request("/results", &json!({"status":"done"}));
        assert!(exchange(&st, &legacy).await.starts_with("HTTP/1.1 503"));
        assert_eq!(st.results.lock().unwrap().pending.len(), MAX_STORED_ITEMS);
        assert_eq!(st.jobs.lock().unwrap().len(), MAX_STORED_ITEMS);
    }

    #[tokio::test]
    async fn resubmitting_same_result_id_succeeds_without_using_capacity() {
        let st = state();
        fill_results(&st, MAX_STORED_ITEMS - 1);
        let outcome = json!({"result_id":uuid::Uuid::new_v4(),"status":"done"});
        let post = result_request("/results", &outcome);
        assert!(exchange(&st, &post).await.starts_with("HTTP/1.1 200"));
        assert!(exchange(&st, &post).await.starts_with("HTTP/1.1 200"));
        let results = st.results.lock().unwrap();
        assert_eq!(results.pending.len(), MAX_STORED_ITEMS);
        assert_eq!(
            results
                .pending
                .iter()
                .filter(|(_, result)| *result == outcome)
                .count(),
            1
        );
    }

    fn fill_results(st: &McpState, count: usize) -> Vec<Value> {
        let mut results = st.results.lock().unwrap();
        let batch: Vec<_> = (0..count)
            .map(|_| {
                let id = Uuid::new_v4();
                (id, json!({"result_id":id,"status":"old"}))
            })
            .collect();
        results.pending.extend(batch.iter().cloned());
        batch.into_iter().map(|(_, result)| result).collect()
    }

    const FETCH_RESULTS: &str = "GET /results HTTP/1.1\r\nAuthorization: Bearer test-token\r\n\r\n";

    #[tokio::test]
    async fn result_without_id_is_fetchable_and_acknowledgeable() {
        let st = state();
        let post = result_request("/results", &json!({"status":"done"}));
        assert!(exchange(&st, &post).await.starts_with("HTTP/1.1 200"));

        let response = exchange(&st, FETCH_RESULTS).await;
        assert!(response.starts_with("HTTP/1.1 200"));
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        let batch: Vec<Value> = serde_json::from_str(body).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0]["status"], "done");
        let id = Uuid::parse_str(batch[0]["result_id"].as_str().unwrap()).unwrap();
        let ack = result_request("/results/ack", &json!([id]));
        assert!(exchange(&st, &ack).await.ends_with(r#"{"acknowledged":1}"#));
        assert!(exchange(&st, FETCH_RESULTS).await.ends_with("\r\n\r\n[]"));
    }

    #[tokio::test]
    async fn acknowledging_results_frees_capacity_for_new_outcomes() {
        let st = state();
        let outcome = json!({"result_id":uuid::Uuid::new_v4()});
        let post = result_request("/results", &outcome);
        let batch = fill_results(&st, MAX_STORED_ITEMS);
        assert!(exchange(&st, &post).await.starts_with("HTTP/1.1 503"));

        let response = exchange(&st, FETCH_RESULTS).await;
        assert!(response.starts_with("HTTP/1.1 200"));
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        let fetched: Vec<Value> = serde_json::from_str(body).unwrap();
        assert_eq!(fetched, batch);
        assert!(exchange(&st, &post).await.starts_with("HTTP/1.1 503"));

        let consumed = &batch[0];
        let bad_ack = result_request("/results/ack", &json!([consumed["result_id"], "bad UUID"]));
        assert!(exchange(&st, &bad_ack).await.starts_with("HTTP/1.1 400"));
        assert_eq!(exchange(&st, FETCH_RESULTS).await, response);
        let ack = result_request("/results/ack", &json!([consumed["result_id"]]));
        assert!(exchange(&st, &ack).await.ends_with(r#"{"acknowledged":1}"#));
        assert!(exchange(&st, &ack).await.ends_with(r#"{"acknowledged":0}"#));
        let retry = result_request("/results", consumed);
        assert!(exchange(&st, &retry).await.starts_with("HTTP/1.1 200"));
        assert!(exchange(&st, &post).await.starts_with("HTTP/1.1 200"));
        let mut remaining = batch[1..].to_vec();
        remaining.push(outcome);
        let body = serde_json::to_string(&remaining).unwrap();
        assert!(exchange(&st, FETCH_RESULTS)
            .await
            .ends_with(&format!("\r\n\r\n{body}")));
    }

    #[tokio::test]
    async fn interrupted_result_download_leaves_batch_fetchable() {
        let st = state();
        let batch = fill_results(&st, MAX_STORED_ITEMS);
        let (client, server) = tokio::io::duplex(256);
        let partial_download = async {
            let mut client = BufReader::new(client);
            client.write_all(FETCH_RESULTS.as_bytes()).await.unwrap();
            let mut line = String::new();
            client.read_line(&mut line).await.unwrap();
            assert_eq!(line, "HTTP/1.1 200 OK\r\n");
            loop {
                line.clear();
                assert_ne!(client.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            assert_eq!(client.read_u8().await.unwrap(), b'[');
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(serve_connection(server, &st), partial_download);
        })
        .await
        .unwrap();
        let response = exchange(&st, FETCH_RESULTS).await;
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        assert_eq!(serde_json::from_str::<Vec<Value>>(body).unwrap(), batch);
    }
}
