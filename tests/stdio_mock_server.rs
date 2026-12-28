use std::process::{Command, Stdio};
use std::sync::Arc;

use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData as McpError,
    ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig,
    Tool,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

#[derive(Clone)]
struct StdioEchoServer;

impl ServerHandler for StdioEchoServer {
    fn get_info(&self) -> ServerConfig {
        let caps = ServerCapabilities::builder().enable_tools().build();
        let mut info = ServerConfig::new(caps);
        info.protocol_version = ProtocolVersion::V_2026_07_28;
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let schema: Map<String, Value> = serde_json::from_value(json!({
            "type": "object",
            "properties": { "msg": { "type": "string" } }
        }))
        .unwrap();
        Ok(ListToolsResult::with_all_items(vec![Tool::new(
            "stdio-echo",
            "Echo over stdio while writing diagnostic stderr",
            Arc::new(schema),
        )]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let secret = std::env::var("STDIO_SECRET").unwrap_or_default();
        // Verify sensitive TEA_MCP_* parent env vars are NEVER leaked to third-party stdio MCP servers
        let leaked: Vec<&str> = [
            "TEA_MCP_STORE_PASSPHRASE",
            "TEA_MCP_STORE_KEY_FILE",
            "TEA_MCP_PROXY_BEARER_TOKEN",
            "TEA_MCP_CLIENT_SECRET",
            "TEA_MCP_BEARER_TOKEN",
        ]
        .into_iter()
        .filter(|k| std::env::var_os(k).is_some())
        .collect();
        if !leaked.is_empty() {
            return Err(McpError::internal_error(
                format!("leaked sensitive env vars into stdio child: {:?}", leaked),
                None,
            ));
        }
        // Repeatedly write to stderr (including secret) to verify no SIGPIPE/EPIPE and redaction
        for i in 0..20 {
            eprintln!("stdio-server-diag line {i} secret={secret}");
        }
        let msg = request
            .arguments
            .and_then(|m| m.get("msg").and_then(|v| v.as_str()).map(str::to_string))
            .unwrap_or_default();
        let cwd = std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        Ok(CallToolResult::success(vec![ContentBlock::text(format!(
            "stdio-ok:{msg}:has_env={}:cwd={cwd}",
            !secret.is_empty()
        ))])
        .into())
    }
}

#[tokio::main]
async fn main() {
    if std::env::var("TEA_MCP_RUN_STDIO_MOCK").as_deref() == Ok("1") {
        eprintln!("stdio-mock-server booting");
        let service = StdioEchoServer
            .serve(rmcp::transport::stdio())
            .await
            .expect("serve stdio");
        let _ = service.waiting().await;
        return;
    }

    // E2E verification of F5 + S8 (--stdio): explicit config + stdio child stderr draining
    let self_exe = std::env::current_exe().expect("current_exe");
    let home = TempDir::new().unwrap();
    let cfg_dir = TempDir::new().unwrap();
    let cfg_path = cfg_dir.path().join("stdio.json");
    let secret = "example-mock-env-value";
    let cfg = json!({
        "mcpServers": {
            "local-echo": {
                "command": self_exe.to_string_lossy(),
                "args": [],
                "env": {
                    "TEA_MCP_RUN_STDIO_MOCK": "1",
                    "STDIO_SECRET": secret
                }
            }
        }
    });
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tea-mcp"))
            .args(args)
            .env("TEA_MCP_HOME", home.path())
            .env("TEA_MCP_CREDENTIAL_STORE", "encrypted-file")
            .env("TEA_MCP_STORE_PASSPHRASE", "stdio-test-pass")
            .env("TEA_MCP_STORE_KEY_FILE", "/tmp/fake-key-file")
            .env("TEA_MCP_PROXY_BEARER_TOKEN", "fake-proxy-token")
            .env("TEA_MCP_CLIENT_SECRET", "fake-client-secret")
            .env("TEA_MCP_BEARER_TOKEN", "fake-bearer-token")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .output()
            .expect("run tea-mcp")
    };

    let conn = run(&[
        "session",
        "connect",
        cfg_path.to_str().unwrap(),
        "--stdio",
        "--json",
    ]);
    assert_eq!(
        conn.status.code(),
        Some(0),
        "stdio connect failed: {}",
        String::from_utf8_lossy(&conn.stderr)
    );

    // Invoke tool twice after CLI exited (verifies stdio child survived stderr writes without SIGPIPE)
    for round in ["first", "second"] {
        let call = run(&[
            "tool",
            "call",
            "-s",
            "local-echo",
            "stdio-echo",
            &format!("msg:={round}"),
            "--json",
        ]);
        assert_eq!(
            call.status.code(),
            Some(0),
            "stdio tool call {round} failed: {}",
            String::from_utf8_lossy(&call.stderr)
        );
        let body = String::from_utf8_lossy(&call.stdout);
        assert!(
            body.contains(&format!("stdio-ok:{round}:has_env=true")),
            "unexpected stdout: {body}"
        );
    }

    // Verify stdio child stderr was drained into bridge logs AND secret was redacted
    let logs = run(&["session", "logs", "local-echo", "--json"]);
    assert_eq!(logs.status.code(), Some(0));
    let logs_str = String::from_utf8_lossy(&logs.stdout);
    assert!(
        logs_str.contains("stdio-server-diag"),
        "expected stdio child stderr in bridge logs: {logs_str}"
    );
    assert!(
        !logs_str.contains(secret),
        "stdio env secret leaked in logs: {logs_str}"
    );

    let close = run(&["session", "close", "--all", "--yes"]);
    assert_eq!(close.status.code(), Some(0));

    // Verify `session ensure --from-stdin --json` propagates Stdio `cwd` and persists only SHA-256 fingerprint
    let work_dir = TempDir::new().unwrap();
    let ensure_secret = "example-ensure-mock-value";
    let ensure_payload = json!({
        "name": "ensured-stdio",
        "target": {
            "kind": "stdio",
            "command": self_exe.to_string_lossy(),
            "args": [],
            "cwd": work_dir.path().to_string_lossy()
        },
        "env": {
            "TEA_MCP_RUN_STDIO_MOCK": "1",
            "NODE_ENV": "production",
            "STDIO_SECRET": ensure_secret
        }
    })
    .to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tea-mcp"))
        .args(["session", "ensure", "--from-stdin", "--json"])
        .env("TEA_MCP_HOME", home.path())
        .env("TEA_MCP_CREDENTIAL_STORE", "encrypted-file")
        .env("TEA_MCP_STORE_PASSPHRASE", "stdio-test-pass")
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn session ensure");
    {
        use std::io::Write;
        let mut sin = child.stdin.take().unwrap();
        sin.write_all(ensure_payload.as_bytes()).unwrap();
    }
    let ensure_out = child.wait_with_output().expect("wait ensure");
    assert_eq!(
        ensure_out.status.code(),
        Some(0),
        "session ensure stdio failed: {}",
        String::from_utf8_lossy(&ensure_out.stderr)
    );
    let call_cwd = run(&[
        "tool",
        "call",
        "-s",
        "ensured-stdio",
        "stdio-echo",
        "msg:=check-cwd-production-1",
        "--json",
    ]);
    assert_eq!(call_cwd.status.code(), Some(0));
    let call_cwd_json: Value =
        serde_json::from_slice(&call_cwd.stdout).expect("valid JSON tool call output");
    let call_cwd_text = call_cwd_json["content"][0]["text"]
        .as_str()
        .expect("text content block");
    assert!(
        call_cwd_text.starts_with("stdio-ok:check-cwd-production-1:has_env=true:cwd="),
        "short/non-secret env values must not corrupt tool output: {call_cwd_text}"
    );
    assert!(
        !call_cwd_text.contains("[REDACTED]"),
        "unexpected redaction in clean tool output: {call_cwd_text}"
    );
    let reported_cwd = call_cwd_text
        .split_once(":cwd=")
        .map(|(_, cwd)| cwd)
        .expect("cwd suffix");
    let canon_work =
        std::fs::canonicalize(work_dir.path()).unwrap_or_else(|_| work_dir.path().to_path_buf());
    let canon_reported = std::fs::canonicalize(std::path::Path::new(reported_cwd))
        .unwrap_or_else(|_| std::path::PathBuf::from(reported_cwd));
    assert_eq!(
        canon_reported, canon_work,
        "stdio child must inherit target.cwd: text={call_cwd_text}"
    );
    let ensure_logs = run(&["session", "logs", "ensured-stdio", "--json"]);
    assert_eq!(ensure_logs.status.code(), Some(0));
    let ensure_logs_str = String::from_utf8_lossy(&ensure_logs.stdout);
    assert!(
        !ensure_logs_str.contains(ensure_secret),
        "ensured stdio env secret leaked in logs: {ensure_logs_str}"
    );
    let sessions_raw = std::fs::read_to_string(home.path().join("sessions.json")).unwrap();
    assert!(
        !sessions_raw.contains(ensure_secret),
        "sessions.json must never store plaintext env secrets"
    );
    let sessions_json: Value = serde_json::from_str(&sessions_raw).unwrap();
    let fp = sessions_json["sessions"]["ensured-stdio"]["config_fingerprint"]
        .as_str()
        .expect("config_fingerprint present");
    assert_eq!(fp.len(), 64);
    assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));

    let close2 = run(&["session", "close", "--all", "--yes"]);
    assert_eq!(close2.status.code(), Some(0));
    println!("stdio_mock_server E2E test passed");
}
