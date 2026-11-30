//! MCP client (HexStrike pattern): consume external tool servers over
//! stdio JSON-RPC and expose their tools inside the harness. Configured
//! via `mcp_servers.yaml`; servers that fail to start or answer degrade
//! to a log line, never a crashed engagement.
//!
//!   servers:
//!     - name: hexstrike
//!       command: python3
//!       args: ["/opt/hexstrike/mcp_server.py"]
//!
//! Remote tools are registered as `<server>_<tool>` so provenance is
//! always visible in traces and audit logs.

use serde_json::{json, Value};
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Mutex;

pub struct McpClient {
    #[allow(dead_code)]
    child: Child, // keepalive — dropping the child kills the server
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

#[derive(Debug, serde::Deserialize)]
pub struct ServerConf {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, serde::Deserialize)]
pub struct McpServersFile {
    #[serde(default)]
    pub servers: Vec<ServerConf>,
}

impl McpClient {
    pub async fn spawn(conf: &ServerConf) -> anyhow::Result<Self> {
        let mut child = tokio::process::Command::new(&conf.command)
            .args(&conf.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("no stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("no stdout"))?;
        let mut c = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 1,
        };
        // MCP handshake: initialize, then notifications/initialized.
        let init = c
            .rpc(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "aegis", "version": "0.1.0"}
                }),
            )
            .await?;
        if init.is_null() {
            anyhow::bail!("empty initialize response");
        }
        c.notify("notifications/initialized", json!({})).await?;
        Ok(c)
    }

    async fn notify(&mut self, method: &str, params: Value) -> anyhow::Result<()> {
        let msg = serde_json::to_string(&json!({
            "jsonrpc": "2.0", "method": method, "params": params
        }))?;
        self.stdin.write_all(msg.as_bytes()).await?;
        self.stdin.write_all(b"\n").await?;
        self.stdin.flush().await?;
        Ok(())
    }

    /// One serialized JSON-RPC round trip. Notifications and unrelated
    /// responses are skipped until the matching id arrives; bounded so a
    /// hung server cannot stall the engagement forever.
    pub async fn rpc(&mut self, method: &str, params: Value) -> anyhow::Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let msg = serde_json::to_string(&json!({
            "jsonrpc": "2.0", "id": id, "method": method, "params": params
        }))?;
        self.stdin.write_all(msg.as_bytes()).await?;
        self.stdin.write_all(b"\n").await?;
        self.stdin.flush().await?;
        let mut line = String::new();
        for _ in 0..64 {
            line.clear();
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                self.stdout.read_line(&mut line),
            )
            .await
            .map_err(|_| anyhow::anyhow!("mcp server read timeout"))??;
            if n == 0 {
                anyhow::bail!("mcp server closed stdout");
            }
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if v.get("id").and_then(|i| i.as_u64()) != Some(id) {
                continue; // notification or other in-flight response
            }
            if let Some(err) = v.get("error") {
                anyhow::bail!("mcp error: {err}");
            }
            return Ok(v["result"].clone());
        }
        anyhow::bail!("no matching response after 64 messages")
    }

    pub async fn list_tools(&mut self) -> anyhow::Result<Vec<Value>> {
        let r = self.rpc("tools/list", json!({})).await?;
        Ok(r["tools"].as_array().cloned().unwrap_or_default())
    }

    pub async fn call_tool(&mut self, name: &str, arguments: Value) -> anyhow::Result<Value> {
        self.rpc(
            "tools/call",
            json!({"name": name, "arguments": arguments}),
        )
        .await
    }
}

pub type SharedMcpClient = Arc<Mutex<McpClient>>;

/// Load server configs; missing file is not an error — most engagements
/// run without external servers.
pub fn load_server_confs(path: &std::path::Path) -> Vec<ServerConf> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_yaml::from_str::<McpServersFile>(&t).ok())
        .map(|f| f.servers)
        .unwrap_or_default()
}

/// One remote MCP tool exposed inside the harness. Calls are serialized
/// through the shared client mutex — one child process, many tools.
pub struct McpRemoteTool {
    pub client: SharedMcpClient,
    pub name: String,
    pub remote_name: String,
    pub description: String,
    pub schema: Value,
    pub roles: Vec<String>,
}

#[async_trait::async_trait]
impl aegis_tools::spec::Tool for McpRemoteTool {
    fn spec(&self) -> aegis_tools::spec::ToolSpec {
        aegis_tools::spec::ToolSpec {
            name: self.name.clone(),
            description: self.description.clone(),
            schema: self.schema.clone(),
            roles: self.roles.clone(),
        }
    }

    async fn call(&self, args: Value) -> Result<aegis_tools::spec::ToolOutput, aegis_tools::spec::ToolError> {
        let mut c = self.client.lock().await;
        let r = c
            .call_tool(&self.remote_name, args)
            .await
            .map_err(|e| aegis_tools::spec::ToolError::Net(format!("mcp {}: {e}", self.remote_name)))?;
        // MCP results are {content:[{type,text}...]} — flatten text parts
        // for the agent, keep the structured envelope alongside.
        let text = r["content"]
            .as_array()
            .map(|parts| {
                parts
                    .iter()
                    .filter_map(|p| p["text"].as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        let mut data = r;
        if !text.is_empty() {
            data["text"] = json!(text);
        }
        Ok(aegis_tools::spec::ToolOutput { ok: true, data })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_config_file_is_empty_not_error() {
        let confs = load_server_confs(std::path::Path::new("/nonexistent/mcp_servers.yaml"));
        assert!(confs.is_empty());
    }

    #[test]
    fn config_parses_servers() {
        let dir = std::env::temp_dir().join("aegis-mcp-conf-test");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("mcp_servers.yaml");
        std::fs::write(
            &p,
            "servers:\n  - name: hexstrike\n    command: python3\n    args: [\"/opt/x.py\"]\n",
        )
        .unwrap();
        let confs = load_server_confs(&p);
        assert_eq!(confs.len(), 1);
        assert_eq!(confs[0].name, "hexstrike");
        assert_eq!(confs[0].args, vec!["/opt/x.py"]);
    }

    /// End-to-end against a real stdio MCP-ish server written inline in
    /// python: initialize, list, call.
    #[tokio::test]
    async fn stdio_roundtrip_with_real_server() {
        let server_src = r#"
import sys, json
for line in sys.stdin:
    try:
        m = json.loads(line)
    except Exception:
        continue
    if "id" not in m:
        continue
    if m["method"] == "initialize":
        r = {"result": {"protocolVersion": "2024-11-05", "capabilities": {}}}
    elif m["method"] == "tools/list":
        r = {"result": {"tools": [{"name": "ping", "description": "pong", "inputSchema": {"type": "object", "properties": {}}}]}}
    elif m["method"] == "tools/call":
        r = {"result": {"content": [{"type": "text", "text": "pong:" + str(m["params"]["arguments"].get("x", ""))}]}}
    else:
        r = {"result": {}}
    out = {"jsonrpc": "2.0", "id": m["id"]}
    out.update(r)
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#;
        let dir = std::env::temp_dir().join("aegis-mcp-e2e-test");
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake_server.py");
        std::fs::write(&script, server_src).unwrap();
        let conf = ServerConf {
            name: "fake".into(),
            command: "python3".into(),
            args: vec![script.to_string_lossy().to_string()],
        };
        let mut client = McpClient::spawn(&conf).await.expect("spawn+handshake");
        let tools = client.list_tools().await.unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "ping");
        let r = client.call_tool("ping", json!({"x": "42"})).await.unwrap();
        assert!(r.to_string().contains("pong:42"));
    }
}
