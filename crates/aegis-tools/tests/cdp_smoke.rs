use aegis_sandbox::egress::Allowlist;
use aegis_tools::cdp::Cdp;
use aegis_tools::{BrowserSteerTool, Tool};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn chrome() -> String {
    std::env::var("AEGIS_TEST_CHROME").unwrap_or_else(|_| "chromium".into())
}

async fn page() -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut io = BufReader::new(stream);
                let mut line = String::new();
                loop {
                    line.clear();
                    if io.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if line == "\r\n" {
                        break;
                    }
                }
                let html = "<title>Catalog fixture</title><a href='#catalog'>Catalog</a>";
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",html.len());
                let _ = io.get_mut().write_all(response.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}/"), task)
}

#[tokio::test]
async fn cdp_steering_smoke() {
    let (url, server) = page().await;
    let mut c = Cdp::launch(&chrome()).await.unwrap();
    c.navigate(&url, 3000).await.unwrap();
    let (dom, observed) = c.snapshot().await.unwrap();
    assert_eq!(observed, url);
    assert!(dom.contains("Catalog fixture"));
    assert_eq!(c.eval("document.title").await.unwrap(), "Catalog fixture");
    let png = c.screenshot().await.unwrap();
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n") && png.len() > 1000);
    c.close().await.unwrap();
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn steer_tool_steps() {
    let (url, server) = page().await;
    let dir = tempfile::tempdir().unwrap();
    let tool = BrowserSteerTool {
        allow: Allowlist::new(&["127.0.0.1".into()]),
        chrome_path: chrome(),
        shots_dir: dir.path().to_owned(),
    };
    let result=tool.call(serde_json::json!({"url":url,"steps":[{"eval":"document.title"},{"click":"a"},{"wait_ms":5},{"shot":"step1"},{"scroll":500}]})).await.unwrap().data;
    assert_eq!(result["steps"].as_array().unwrap().len(), 5);
    assert_eq!(result["steps"][3]["saved"], true);
    assert!(dir.path().join("step1.png").is_file());
    assert_eq!(result["in_scope"], true);
    dir.close().unwrap();
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}
