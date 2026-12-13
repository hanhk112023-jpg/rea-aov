use axum::http::StatusCode;
use rea_mcp::binary::disasm::disassemble_procedure;
use rea_mcp::binary::xrefs::find_xrefs_to;
use rea_mcp::binary::LoadedBinary;
use rea_mcp::cli::client::{extract_tool_content, McpHttpClient};
use rea_mcp::config::ServerConfig;
use rea_mcp::mcp::http::build_router;
use rea_mcp::mcp::McpServerState;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn awss3_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("bin")
        .join("AWSS3")
}

fn test_config(
    tmp: &TempDir,
    auth_token: Option<&str>,
    default_bin: Option<PathBuf>,
) -> ServerConfig {
    ServerConfig {
        allowed_root: PathBuf::from(env!("CARGO_MANIFEST_DIR")),
        cache_dir: tmp.path().join("cache"),
        default_binary: default_bin,
        auth_token: auth_token.map(ToString::to_string),
        ghidra_dir: None,
        ..Default::default()
    }
}

async fn spawn_http_server(cfg: ServerConfig) -> (String, Arc<McpServerState>) {
    let state = Arc::new(McpServerState::new(cfg).expect("McpServerState::new"));
    let router = build_router(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), state)
}

#[test]
fn test_awss3_macho_objc_disasm_xrefs() {
    let t0 = std::time::Instant::now();
    let bin = LoadedBinary::open(&awss3_path()).expect("load AWSS3");
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_secs_f64() < 10.0,
        "loading 72MB Mach-O took too long: {elapsed:?}"
    );
    assert_eq!(bin.format, "mach-o");
    assert_eq!(bin.architecture, "arm64");
    assert!(bin.segments.iter().any(|s| s.name == "__TEXT"));
    assert!(
        bin.procedures.len() > 1000,
        "expected LC_FUNCTION_STARTS procedures"
    );
    assert!(!bin.objc_classes.is_empty(), "expected Objective-C classes");
    assert!(
        bin.objc_classes.iter().any(|c| c.name == "YONG38"),
        "expected YONG38 class in AWSS3"
    );
    assert!(
        bin.strings.iter().any(|s| s.value.contains("YONG38")),
        "expected YONG38 string in AWSS3"
    );

    // Verify license-layer target addresses disassemble cleanly with annotations
    for addr_str in ["0xc304", "0xfab8", "0xf71c", "0xdc4c", "0x10ec0"] {
        let res = bin.resolve_procedure(addr_str).expect("resolve procedure");
        let dis = disassemble_procedure(&bin, &res.name, res.address, 4096, 300)
            .expect("disassemble procedure");
        assert!(dis.instruction_count > 0, "empty disasm at {addr_str}");
    }

    // Verify fast ARM64 xref scan on a known address/selref
    let target_va = bin
        .objc_selrefs_by_va
        .keys()
        .next()
        .copied()
        .unwrap_or(0xc304);
    let xrefs = find_xrefs_to(&bin, target_va, 20);
    assert!(
        !xrefs.is_empty(),
        "expected at least 1 xref to 0x{target_va:x}"
    );

    // Verify read_va
    let raw = bin.read_va(0xc304, 16).expect("read_va 0xc304");
    assert_eq!(raw.len(), 16);
}

#[tokio::test]
async fn test_http_mcp_multisession_auth_security_and_tools() {
    let tmp = TempDir::new().expect("tempdir");
    let (base, state) =
        spawn_http_server(test_config(&tmp, Some("secret-tok"), Some(awss3_path()))).await;
    let mcp_url = format!("{base}/mcp");

    let raw_http = reqwest::Client::new();

    // 1. /health and /metrics
    let h = raw_http
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("health");
    assert_eq!(h.status(), StatusCode::OK);
    let h_json: Value = h.json().await.expect("health json");
    assert_eq!(h_json["status"], "ok");

    let m = raw_http
        .get(format!("{base}/metrics"))
        .send()
        .await
        .expect("metrics");
    assert_eq!(m.status(), StatusCode::OK);

    // 2. Bearer auth check (401 without token, 200 with token)
    let unauth = raw_http
        .post(&mcp_url)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
        .send()
        .await
        .expect("unauth");
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 3. Multi-session: client A and client B do NOT evict each other
    let mut client_a =
        McpHttpClient::new(&mcp_url, Some("secret-tok".to_string()), 60).expect("client_a");
    let mut client_b =
        McpHttpClient::new(&mcp_url, Some("secret-tok".to_string()), 60).expect("client_b");
    client_a.initialize("client-a").await.expect("init a");
    client_b.initialize("client-b").await.expect("init b");
    assert_ne!(client_a.session_id(), client_b.session_id());

    // Bare GET heartbeat does not evict existing sessions
    let hb = raw_http
        .get(&mcp_url)
        .header("Authorization", "Bearer secret-tok")
        .send()
        .await
        .expect("heartbeat");
    assert_eq!(hb.status(), StatusCode::OK);
    assert!(state.sessions.len() >= 2);

    // List tools & call tools on both clients
    let tools = client_a.list_tools().await.expect("list_tools");
    let tool_arr = tools["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tool_arr.len(), 16);

    let opened = extract_tool_content(
        &client_a
            .call_tool("open_binary", json!({ "path": "bin/AWSS3" }))
            .await
            .expect("open_binary"),
    );
    assert_eq!(opened["format"], "mach-o");
    assert_eq!(opened["architecture"], "arm64");

    // Client B still works seamlessly after Client A calls
    let overview = extract_tool_content(
        &client_b
            .call_tool("binary_overview", json!({}))
            .await
            .expect("overview b"),
    );
    assert_eq!(overview["overview"]["format"], "mach-o");

    let segs = extract_tool_content(
        &client_a
            .call_tool("list_segments", json!({}))
            .await
            .expect("list_segments"),
    );
    assert!(segs["segments_count"].as_u64().unwrap_or(0) >= 3);

    let procs = extract_tool_content(
        &client_a
            .call_tool("list_procedures", json!({"limit": 10}))
            .await
            .expect("list_procedures"),
    );
    assert_eq!(procs["count"], 10);

    let objc = extract_tool_content(
        &client_a
            .call_tool("objc_classes", json!({"class_name": "YONG38"}))
            .await
            .expect("objc_classes"),
    );
    assert!(objc["count"].as_u64().unwrap_or(0) >= 2);
    let class_names: Vec<&str> = objc["classes"]
        .as_array()
        .expect("classes array")
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert!(class_names.contains(&"YONG38"));
    assert!(class_names.contains(&"YONG38Overlay"));

    let strings_res = extract_tool_content(
        &client_a
            .call_tool("search_strings", json!({"query": "YONG38"}))
            .await
            .expect("search_strings"),
    );
    assert!(strings_res["count"].as_u64().unwrap_or(0) >= 1);

    let disasm = extract_tool_content(
        &client_a
            .call_tool(
                "procedure_disassembly",
                json!({"procedure": "0xc304", "max_instructions": 40}),
            )
            .await
            .expect("disasm"),
    );
    assert!(disasm["instruction_count"].as_u64().unwrap_or(0) > 0);

    let pseudo = extract_tool_content(
        &client_a
            .call_tool(
                "procedure_pseudo_code",
                json!({"procedure": "0xc304", "detail": "complete", "provider": "native"}),
            )
            .await
            .expect("pseudo"),
    );
    assert_eq!(pseudo["backend"], "native_fallback");
    assert_eq!(pseudo["cached"], false);

    // Second call hits cache
    let pseudo_cached = extract_tool_content(
        &client_a
            .call_tool(
                "procedure_pseudo_code",
                json!({"procedure": "0xc304", "detail": "complete", "provider": "native"}),
            )
            .await
            .expect("pseudo cached"),
    );
    assert_eq!(pseudo_cached["cached"], true);

    // 4. Path traversal security check
    let trav = client_a
        .call_tool("open_binary", json!({"path": "/etc/passwd"}))
        .await
        .expect("traversal response");
    assert_eq!(trav["result"]["isError"], true);
    let trav_sc = extract_tool_content(&trav);
    assert_eq!(trav_sc["error"]["code"], "security_violation");

    // 5. Stateless recovery on stale session ID
    let stale_resp = raw_http
        .post(&mcp_url)
        .header("Authorization", "Bearer secret-tok")
        .header("Mcp-Session-Id", "stale-after-restart-123")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": { "name": "binary_session", "arguments": {} }
        }))
        .send()
        .await
        .expect("stale recovery");
    assert_eq!(stale_resp.status(), StatusCode::OK);

    // 6. DELETE /mcp closes session
    let sid_a = client_a.session_id().unwrap().to_string();
    let del = raw_http
        .delete(&mcp_url)
        .header("Authorization", "Bearer secret-tok")
        .header("Mcp-Session-Id", &sid_a)
        .send()
        .await
        .expect("delete");
    assert_eq!(del.status(), StatusCode::OK);
    assert!(!state.sessions.contains_key(&sid_a));
}

#[tokio::test]
async fn test_stdio_and_cli_drive_e2e() {
    let exe = env!("CARGO_BIN_EXE_rea-mcp");
    let tmp = TempDir::new().expect("tempdir");

    // 1. CLI doctor & inspect
    let doc_out = std::process::Command::new(exe)
        .args(["doctor", "--json"])
        .output()
        .expect("doctor");
    assert!(doc_out.status.success());
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).expect("doctor json");
    assert_eq!(doc_json["rust_static_engine"], true);

    let insp_out = std::process::Command::new(exe)
        .args(["inspect", awss3_path().to_str().unwrap(), "--json"])
        .output()
        .expect("inspect");
    assert!(insp_out.status.success());
    let insp_json: Value = serde_json::from_slice(&insp_out.stdout).expect("inspect json");
    assert_eq!(insp_json["overview"]["format"], "mach-o");

    // 2. Stdio transport e2e
    let mut child = tokio::process::Command::new(exe)
        .args([
            "serve",
            "--stdio",
            "--default-binary",
            awss3_path().to_str().unwrap(),
            "--cache-dir",
            tmp.path().join("stdio-cache").to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn stdio");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();

    stdin
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\"}}\n",
        )
        .await
        .unwrap();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"binary_overview\",\"arguments\":{}}}\n")
        .await
        .unwrap();
    drop(stdin);

    let line1 = stdout.next_line().await.unwrap().expect("init resp");
    let v1: Value = serde_json::from_str(&line1).unwrap();
    assert_eq!(v1["result"]["serverInfo"]["name"], "rea-mcp");

    let line2 = stdout.next_line().await.unwrap().expect("overview resp");
    let v2: Value = serde_json::from_str(&line2).unwrap();
    assert_eq!(
        v2["result"]["structuredContent"]["overview"]["architecture"],
        "arm64"
    );

    let _ = child.wait().await;

    // 3. CLI drive e2e against HTTP server
    let (base, _state) = spawn_http_server(test_config(&tmp, None, Some(awss3_path()))).await;
    let out_dir = tmp.path().join("drive-out");
    let targets_file = tmp.path().join("targets.json");
    std::fs::write(
        &targets_file,
        r#"{"serverUdidStatus": "0xc304", "recoverByUdid": "0xfab8"}"#,
    )
    .unwrap();

    let drive_status = tokio::process::Command::new(exe)
        .args([
            "drive",
            "--url",
            &format!("{base}/mcp"),
            "--binary",
            "bin/AWSS3",
            "--out",
            out_dir.to_str().unwrap(),
            "--provider",
            "native",
            "--targets-file",
            targets_file.to_str().unwrap(),
        ])
        .status()
        .await
        .expect("run drive");
    assert!(drive_status.success());
    assert!(out_dir.join("open_binary.json").exists());
    assert!(out_dir.join("pseudo_serverUdidStatus.json").exists());
    assert!(out_dir.join("pseudo_recoverByUdid.json").exists());
}
