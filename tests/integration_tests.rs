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
    let cache_dir = tmp.path().join("cache");
    let upload_dir = cache_dir.join("uploads");
    ServerConfig {
        allowed_root: PathBuf::from(env!("CARGO_MANIFEST_DIR")),
        cache_dir,
        upload_dir,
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
        .iter()
        .find(|(_, sel)| sel.as_str() == "_licenseContext")
        .map(|(&va, _)| va)
        .unwrap_or(0xa6e8);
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
    assert!(tool_arr.len() >= 18);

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

#[tokio::test]
async fn test_upload_and_upstream_gateway_multiplexer() {
    use axum::extract::State as AxumState;
    use axum::http::{HeaderMap, HeaderValue};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::{Json, Router};
    use base64::Engine;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockUpstream {
        active_sid: tokio::sync::Mutex<Option<String>>,
        evict_once: AtomicUsize,
    }

    async fn mock_mcp(
        AxumState(st): AxumState<Arc<MockUpstream>>,
        headers: HeaderMap,
        Json(req): Json<Value>,
    ) -> axum::response::Response {
        let method = req["method"].as_str().unwrap_or("");
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        if method == "initialize" {
            let sid = format!("up-{}", uuid::Uuid::new_v4().simple());
            *st.active_sid.lock().await = Some(sid.clone());
            let mut resp = (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": { "tools": {}, "prompts": {}, "resources": {} },
                        "serverInfo": { "name": "rea", "version": "7.1.0" }
                    }
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert("mcp-session-id", HeaderValue::from_str(&sid).unwrap());
            return resp;
        }
        if method == "notifications/initialized" {
            return StatusCode::ACCEPTED.into_response();
        }
        let req_sid = headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let cur_sid = st.active_sid.lock().await.clone();
        if req_sid != cur_sid {
            return (StatusCode::NOT_FOUND, "Session not found").into_response();
        }
        let result = match method {
            "tools/list" => json!({
                "tools": [
                    { "name": "open_binary", "description": "upstream open", "inputSchema": { "type": "object" } },
                    { "name": "inspect_android_package", "description": "upstream apk tool", "inputSchema": { "type": "object" } }
                ]
            }),
            "prompts/list" => json!({
                "prompts": [{ "name": "investigate_app", "description": "upstream prompt" }]
            }),
            "tools/call" => {
                let tname = req["params"]["name"].as_str().unwrap_or("");
                if tname == "inspect_android_package"
                    && st.evict_once.fetch_add(1, Ordering::SeqCst) == 0
                {
                    *st.active_sid.lock().await = Some("evicted".to_string());
                    return (StatusCode::NOT_FOUND, "Session not found").into_response();
                }
                json!({
                    "content": [{ "type": "text", "text": format!("upstream ok: {tname}") }],
                    "structuredContent": { "tool": tname, "from": "upstream" },
                    "isError": false
                })
            }
            _ => json!({}),
        };
        (
            StatusCode::OK,
            Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })),
        )
            .into_response()
    }

    let mock_state = Arc::new(MockUpstream {
        active_sid: tokio::sync::Mutex::new(None),
        evict_once: AtomicUsize::new(0),
    });
    let app = Router::new()
        .route("/mcp", post(mock_mcp))
        .with_state(mock_state);
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, app).await;
    });

    let tmp = TempDir::new().expect("tempdir");
    let mut cfg = test_config(&tmp, None, None);
    cfg.upstream_mcp_url = Some(format!("http://{up_addr}/mcp"));
    let (base, _gw_state) = spawn_http_server(cfg).await;
    let gw_url = format!("{base}/mcp");

    let mut client1 = McpHttpClient::new(&gw_url, None, 30).unwrap();
    let mut client2 = McpHttpClient::new(&gw_url, None, 30).unwrap();
    let init1 = client1.initialize("c1").await.unwrap();
    assert!(init1["result"]["capabilities"]["prompts"].is_object());
    client2.initialize("c2").await.unwrap();

    // Merged tools/list contains local upload_binary, update_rea, and upstream inspect_android_package
    let list = client1.list_tools().await.unwrap();
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"upload_binary"));
    assert!(names.contains(&"update_rea"));
    assert!(names.contains(&"inspect_android_package"));

    let health: Value = reqwest::Client::new()
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["upstream"]["server_name"], "rea");
    assert_eq!(health["upstream"]["server_version"], "7.1.0");
    assert_eq!(health["upstream"]["protocol_version"], "2025-11-25");

    let sess_info = extract_tool_content(
        &client1
            .call_tool("binary_session", json!({}))
            .await
            .unwrap(),
    );
    assert_eq!(sess_info["upstream"]["server_version"], "7.1.0");

    // prompts/list forwards to upstream
    let (_, prompts_res) = client1
        .rpc("prompts/list", Some(json!({})), false)
        .await
        .unwrap();
    assert_eq!(
        prompts_res["result"]["prompts"][0]["name"],
        "investigate_app"
    );

    // Upstream tool call survives simulated 404 session eviction transparently
    let up_call = extract_tool_content(
        &client1
            .call_tool("inspect_android_package", json!({ "path": "sample.apk" }))
            .await
            .unwrap(),
    );
    assert_eq!(up_call["from"], "upstream");

    // upload_binary sends non-Mach-O file and opens via upstream seamlessly
    let fake_apk = b"PK\x03\x04dummy-apk-content";
    let b64 = base64::engine::general_purpose::STANDARD.encode(fake_apk);
    let uploaded = extract_tool_content(
        &client2
            .call_tool(
                "upload_binary",
                json!({ "filename": "demo.apk", "content_base64": b64 }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(uploaded["backend"], "upstream_rea");
    assert_eq!(
        uploaded["upstream_result"]["structuredContent"]["tool"],
        "open_binary"
    );
}

#[tokio::test]
async fn test_ghidra_bridge_desync_and_cancel_safety() {
    use rea_mcp::ghidra::GhidraManager;
    use tokio::net::TcpStream;

    let bin = Arc::new(LoadedBinary::open(&awss3_path()).expect("load AWSS3"));
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp, None, Some(awss3_path()));
    let mgr = Arc::new(GhidraManager::new(cfg));

    // Mock bridge server:
    // - id=1 (0x10ec0): delays 300ms while caller drops/cancels at 50ms, then writes id=1 response
    // - id=2 (0xdc4c): returns genuine 0xdc4c response (plus tests protocol alignment!)
    // - id=3 (0xdc4c): deliberately returns mismatched entry_point 0x10ec0 -> must be rejected!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (r, mut w) = sock.into_split();
        let mut lines = BufReader::new(r).lines();

        while let Ok(Some(line)) = lines.next_line().await {
            let req: Value = serde_json::from_str(&line).unwrap();
            let id = req["id"].as_u64().unwrap();
            let cmd = req["cmd"].as_str().unwrap_or("");
            if cmd == "shutdown" {
                break;
            }
            let req_addr = req["address"].as_str().unwrap_or("0x0").to_string();
            if id == 1 {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                let resp = json!({
                    "id": 1,
                    "ok": true,
                    "requested_address": req_addr,
                    "name": "_YONG38Overlay_present_info_",
                    "entry_point": "0x10ec0",
                    "signature": "void _YONG38Overlay_present_info_(void);",
                    "size": 168,
                    "c_code": "void _YONG38Overlay_present_info_(void) {}",
                    "callees": []
                });
                w.write_all(resp.to_string().as_bytes()).await.unwrap();
                w.write_all(b"\n").await.unwrap();
                w.flush().await.unwrap();
            } else if id == 2 {
                // Verify max_size was passed from procedure_bounds
                assert!(req["max_size"].as_u64().unwrap_or(0) > 0);
                let resp = json!({
                    "id": 2,
                    "ok": true,
                    "requested_address": req_addr,
                    "name": "_YONG38_refresh_",
                    "entry_point": "0xdc4c",
                    "signature": "void _YONG38_refresh_(void);",
                    "size": 804,
                    "c_code": "void _YONG38_refresh_(void) {}",
                    "callees": []
                });
                w.write_all(resp.to_string().as_bytes()).await.unwrap();
                w.write_all(b"\n").await.unwrap();
                w.flush().await.unwrap();
            } else if id == 3 {
                // Mismatched entry_point (0x10ec0 returned for 0xdc4c)
                let resp = json!({
                    "id": 3,
                    "ok": true,
                    "requested_address": "0xdc4c",
                    "name": "_YONG38Overlay_present_info_",
                    "entry_point": "0x10ec0",
                    "signature": "void _YONG38Overlay_present_info_(void);",
                    "size": 168,
                    "c_code": "void _YONG38Overlay_present_info_(void) {}",
                    "callees": []
                });
                w.write_all(resp.to_string().as_bytes()).await.unwrap();
                w.write_all(b"\n").await.unwrap();
                w.flush().await.unwrap();
            }
        }
    });

    let client_stream = TcpStream::connect(addr).await.unwrap();
    mgr.attach_stream_for_test(&bin.sha256, client_stream).await;

    // 1. Simulate HTTP 524 drop: cancel first request after 50ms
    let mgr_c = Arc::clone(&mgr);
    let bin_c = Arc::clone(&bin);
    let cancelled = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        mgr_c.decompile_function(
            &bin_c,
            0x10ec0,
            Some("+[YONG38Overlay _present:info:]"),
            Some(15),
        ),
    )
    .await;
    assert!(cancelled.is_err(), "expected caller timeout/cancel");

    // 2. Next request (0xdc4c) MUST wait safely and return 0xdc4c (NOT 0x10ec0!)
    let out2 = mgr
        .decompile_function(&bin, 0xdc4c, Some("-[YONG38 refresh:]"), Some(15))
        .await
        .expect("0xdc4c decompile must succeed with matching entry");
    assert_eq!(out2.entry_point, "0xdc4c");
    assert_eq!(out2.name, "_YONG38_refresh_");

    // 3. Mismatched entry_point (id=3) MUST be rejected with GhidraFailed
    let err3 = mgr
        .decompile_function(&bin, 0xdc4c, Some("-[YONG38 refresh:]"), Some(15))
        .await
        .expect_err("mismatched entry_point must be rejected");
    assert!(
        err3.to_string().contains("mismatch"),
        "unexpected error: {err3}"
    );

    mgr.shutdown().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn test_cache_rejects_poisoned_entry() {
    use rea_mcp::mcp::tools::decompile_procedure_with_policy;
    use tokio::net::TcpStream;

    let tmp = TempDir::new().expect("tempdir");
    let state = Arc::new(McpServerState::new(test_config(&tmp, None, Some(awss3_path()))).unwrap());
    let bin = state.default_loaded_binary().unwrap();

    // Pre-seed a poisoned cache entry at 0xdc4c whose entry_point points to 0x10ec0
    let poisoned = json!({
        "procedure": "-[YONG38 refresh:]",
        "address": "0xdc4c",
        "backend": "ghidra_12.2",
        "detail": "complete",
        "cached": false,
        "ghidra_name": "_YONG38Overlay_present_info_",
        "entry_point": "0x10ec0",
        "size": 168,
        "pseudocode": "void _YONG38Overlay_present_info_(void) {}"
    });
    state
        .cache
        .put(&bin.sha256, "pseudo_v2", "ghidra_dc4c_complete", &poisoned);

    // Attach mock bridge returning the genuine 0xdc4c decompile
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (r, mut w) = sock.into_split();
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let req: Value = serde_json::from_str(&line).unwrap();
            if req["cmd"].as_str() == Some("shutdown") {
                break;
            }
            let id = req["id"].as_u64().unwrap();
            let resp = json!({
                "id": id,
                "ok": true,
                "requested_address": "0xdc4c",
                "name": "_YONG38_refresh_",
                "entry_point": "0xdc4c",
                "signature": "void _YONG38_refresh_(void);",
                "size": 804,
                "c_code": "void _YONG38_refresh_(void) { /* real */ }",
                "callees": []
            });
            w.write_all(resp.to_string().as_bytes()).await.unwrap();
            w.write_all(b"\n").await.unwrap();
            w.flush().await.unwrap();
        }
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    state
        .ghidra
        .attach_stream_for_test(&bin.sha256, stream)
        .await;

    let res = decompile_procedure_with_policy(
        &state,
        &bin,
        "-[YONG38 refresh:]",
        0xdc4c,
        "complete",
        "ghidra",
        Some(15),
    )
    .await
    .expect("should bypass poisoned cache and return genuine 0xdc4c");

    assert_eq!(res["entry_point"], "0xdc4c");
    assert_eq!(res["ghidra_name"], "_YONG38_refresh_");
    assert_eq!(res["cached"], false);
    state.ghidra.shutdown().await;
}

#[tokio::test]
async fn test_update_rea_check_and_validation() {
    use axum::http::{HeaderMap, HeaderValue};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use rea_mcp::cli::update::{
        check_for_rea_update, infer_prefix_from_rea_bin, validate_version_spec,
    };
    use std::path::Path;

    // 1. Validate version specifiers
    assert_eq!(validate_version_spec("").unwrap(), "latest");
    assert_eq!(validate_version_spec(" latest ").unwrap(), "latest");
    assert_eq!(validate_version_spec("7.1.0").unwrap(), "7.1.0");
    assert_eq!(validate_version_spec("7.2.0-rc.1").unwrap(), "7.2.0-rc.1");
    for bad in [
        "7.1.0;id",
        "../evil",
        "https://evil.test/pkg.tgz",
        "@scope/rea-agents",
        "7.1",
        "7.1.0 && touch /tmp/x",
    ] {
        assert!(
            validate_version_spec(bad).is_err(),
            "expected version specifier '{bad}' to be rejected"
        );
    }

    // 2. Infer prefix from node_modules/.bin/rea without resolving symlinks
    assert_eq!(
        infer_prefix_from_rea_bin(Path::new("/tmp/runner/rea-tool/node_modules/.bin/rea")),
        Some(PathBuf::from("/tmp/runner/rea-tool"))
    );
    assert_eq!(
        infer_prefix_from_rea_bin(Path::new("node_modules/.bin/rea")),
        Some(PathBuf::from("."))
    );
    assert_eq!(
        infer_prefix_from_rea_bin(Path::new("/usr/local/bin/rea")),
        None
    );

    // 3. Spin up local mock npm registry
    let npm_app = Router::new()
        .route(
            "/rea-agents/latest",
            get(|| async {
                Json(json!({
                    "name": "rea-agents",
                    "version": "7.2.0",
                    "engines": { "node": "^22.23.4 || ^24.22.1" },
                    "dist": { "tarball": "https://registry.npmjs.org/rea-agents/-/rea-agents-7.2.0.tgz" }
                }))
            }),
        )
        .route(
            "/rea-agents/7.1.0",
            get(|| async {
                Json(json!({
                    "name": "rea-agents",
                    "version": "7.1.0",
                    "engines": { "node": "^22.23.4 || ^24.22.1" }
                }))
            }),
        );
    let npm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let npm_addr = npm_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(npm_listener, npm_app).await;
    });
    let reg_url = format!("http://{npm_addr}");

    // Direct check_for_rea_update detection
    let avail = check_for_rea_update(&reg_url, "latest", Some("7.1.0".to_string()), None)
        .await
        .unwrap();
    assert!(avail.update_available);
    assert_eq!(avail.target_version, "7.2.0");
    assert_eq!(avail.previous_version.as_deref(), Some("7.1.0"));

    let same = check_for_rea_update(&reg_url, "latest", Some("7.2.0".to_string()), None)
        .await
        .unwrap();
    assert!(!same.update_available);
    assert_eq!(same.target_version, "7.2.0");

    // 4. Mock upstream MCP reporting rea v7.1.0 + rea-mcp server with mock registry
    async fn mock_up(_headers: HeaderMap, Json(req): Json<Value>) -> axum::response::Response {
        let method = req["method"].as_str().unwrap_or("");
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        match method {
            "initialize" => {
                let mut resp = (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "rea", "version": "7.1.0" }
                        }
                    })),
                )
                    .into_response();
                resp.headers_mut()
                    .insert("mcp-session-id", HeaderValue::from_static("up-sid-1"));
                resp
            }
            "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
            "tools/list" => Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": [] }
            }))
            .into_response(),
            _ => Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })).into_response(),
        }
    }

    let up_app = Router::new().route("/mcp", post(mock_up));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, up_app).await;
    });

    let tmp = TempDir::new().expect("tempdir");
    let mut cfg = test_config(&tmp, None, None);
    cfg.upstream_mcp_url = Some(format!("http://{up_addr}/mcp"));
    cfg.npm_registry_url = Some(reg_url);
    let (base, _) = spawn_http_server(cfg).await;

    let mut client = McpHttpClient::new(format!("{base}/mcp"), None, 30).unwrap();
    client.initialize("update-test").await.unwrap();
    client.list_tools().await.unwrap();

    let checked = extract_tool_content(
        &client
            .call_tool("update_rea", json!({ "check_only": true }))
            .await
            .unwrap(),
    );
    assert_eq!(checked["check_only"], true);
    assert_eq!(checked["updated"], false);
    assert_eq!(checked["update_available"], true);
    assert_eq!(checked["previous_version"], "7.1.0");
    assert_eq!(checked["target_version"], "7.2.0");

    let invalid = client
        .call_tool(
            "update_rea",
            json!({ "version": "7.1.0;id", "check_only": true }),
        )
        .await
        .unwrap();
    assert_eq!(invalid["result"]["isError"], true);
    let err_sc = extract_tool_content(&invalid);
    assert_eq!(err_sc["error"]["code"], "invalid_input");
}

#[tokio::test]
async fn test_upstream_primary_preserves_genuine_rea_tools_and_completions() {
    use axum::http::{HeaderMap, HeaderValue};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::{Json, Router};
    use base64::Engine;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Mutex;

    struct PrimaryMockState {
        calls: Mutex<Vec<String>>,
        evict_jsonrpc_once: AtomicUsize,
        opened_paths: Mutex<Vec<String>>,
    }

    async fn mock_rea(
        axum::extract::State(st): axum::extract::State<Arc<PrimaryMockState>>,
        _headers: HeaderMap,
        Json(req): Json<Value>,
    ) -> axum::response::Response {
        let method = req["method"].as_str().unwrap_or("").to_string();
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        st.calls.lock().await.push(method.clone());

        match method.as_str() {
            "initialize" => {
                let mut resp = (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {
                                "tools": {},
                                "prompts": {},
                                "resources": {},
                                "completions": {}
                            },
                            "serverInfo": { "name": "rea", "version": "7.1.0" },
                            "instructions": "Genuine REA instructions"
                        }
                    })),
                )
                    .into_response();
                resp.headers_mut()
                    .insert("mcp-session-id", HeaderValue::from_static("up-primary-1"));
                resp
            }
            "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
            "tools/list" => Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        {
                            "name": "open_binary",
                            "description": "Genuine morluto/rea open_binary",
                            "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } } }
                        },
                        {
                            "name": "binary_session",
                            "description": "Genuine morluto/rea binary_session",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "list_procedures",
                            "description": "Genuine morluto/rea list_procedures",
                            "inputSchema": { "type": "object", "properties": {} }
                        },
                        {
                            "name": "procedure_pseudo_code",
                            "description": "Genuine morluto/rea procedure_pseudo_code",
                            "inputSchema": { "type": "object", "properties": { "procedure": { "type": "string" } } }
                        }
                    ]
                }
            }))
            .into_response(),
            "completion/complete" => Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "completion": { "values": ["investigate_app"], "hasMore": false }
                }
            }))
            .into_response(),
            "tools/call" => {
                let tname = req["params"]["name"].as_str().unwrap_or("");
                let args = &req["params"]["arguments"];
                if tname == "open_binary" {
                    if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                        st.opened_paths.lock().await.push(p.to_string());
                    }
                }
                if tname == "binary_session" && st.evict_jsonrpc_once.fetch_add(1, Ordering::SeqCst) == 0 {
                    // Return JSON-RPC error payload with "Session not found" inside error.message
                    return Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": "Session not found" }
                    }))
                    .into_response();
                }
                assert!(args.get("backend").is_none(), "gateway helper 'backend' arg must be stripped");
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": format!("genuine:{tname}") }],
                        "structuredContent": { "tool": tname, "genuine": true },
                        "isError": false
                    }
                }))
                .into_response()
            }
            _ => Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })).into_response(),
        }
    }

    let mock_state = Arc::new(PrimaryMockState {
        calls: Mutex::new(Vec::new()),
        evict_jsonrpc_once: AtomicUsize::new(0),
        opened_paths: Mutex::new(Vec::new()),
    });
    let app = Router::new()
        .route("/mcp", post(mock_rea))
        .with_state(Arc::clone(&mock_state));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, app).await;
    });

    let tmp = TempDir::new().expect("tempdir");
    let mut cfg = test_config(&tmp, None, Some(awss3_path()));
    cfg.upstream_primary = true;
    cfg.upstream_mcp_url = Some(format!("http://{up_addr}/mcp"));
    let (base, gw_state) = spawn_http_server(cfg).await;

    // Preload skipped in upstream_primary mode
    assert!(gw_state.default_loaded_binary().is_none());

    let mut client = McpHttpClient::new(format!("{base}/mcp"), None, 30).unwrap();
    let init = client.initialize("primary-test").await.unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "rea");
    assert_eq!(init["result"]["serverInfo"]["version"], "7.1.0");
    assert_eq!(init["result"]["instructions"], "Genuine REA instructions");
    assert!(init["result"]["capabilities"]["completions"].is_object());

    let tools_resp = client.list_tools().await.unwrap();
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools[0]["name"], "open_binary");
    let pseudo_spec = tools
        .iter()
        .find(|t| t["name"] == "procedure_pseudo_code")
        .unwrap();
    assert_eq!(
        pseudo_spec["description"],
        "Genuine morluto/rea procedure_pseudo_code"
    );
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"upload_binary"));
    assert!(names.contains(&"open_binary_url"));
    assert!(names.contains(&"update_rea"));
    assert!(!names.contains(&"ghidra_status"));
    assert!(!names.contains(&"read_bytes"));

    let (_, comp_res) = client
        .rpc(
            "completion/complete",
            Some(json!({ "ref": { "type": "ref/prompt", "name": "investigate_app" }, "argument": { "name": "target", "value": "app" } })),
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        comp_res["result"]["completion"]["values"][0],
        "investigate_app"
    );

    // Stripped backend arg & unshadowed genuine routing
    let pseudo_res = extract_tool_content(
        &client
            .call_tool(
                "procedure_pseudo_code",
                json!({ "procedure": "main", "backend": "upstream" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(pseudo_res["genuine"], true);
    assert_eq!(pseudo_res["tool"], "procedure_pseudo_code");

    // Upload routes directly to upstream open_binary, then Session not found JSON-RPC error triggers re-init + auto reopen
    let b64 = base64::engine::general_purpose::STANDARD.encode(b"\x7fELFdummy-elf");
    let up_res = extract_tool_content(
        &client
            .call_tool(
                "upload_binary",
                json!({ "filename": "demo.so", "content_base64": b64 }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(up_res["structuredContent"]["tool"], "open_binary");
    assert_eq!(up_res["structuredContent"]["genuine"], true);

    let bs_res =
        extract_tool_content(&client.call_tool("binary_session", json!({})).await.unwrap());
    assert_eq!(bs_res["tool"], "binary_session");
    assert_eq!(bs_res["genuine"], true);
    assert!(
        mock_state.opened_paths.lock().await.len() >= 2,
        "expected initial open_binary plus auto-reopen after upstream session eviction"
    );
}

#[tokio::test]
async fn test_large_body_limit_chunked_upload_and_open_binary_url() {
    use axum::http::{HeaderMap, HeaderValue};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use base64::Engine;
    use sha2::{Digest, Sha256};
    use tokio::sync::Mutex;

    struct LargeMockState {
        opens: Mutex<Vec<Value>>,
    }

    async fn mock_rea(
        axum::extract::State(st): axum::extract::State<Arc<LargeMockState>>,
        _headers: HeaderMap,
        Json(req): Json<Value>,
    ) -> axum::response::Response {
        let method = req["method"].as_str().unwrap_or("");
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        match method {
            "initialize" => {
                let mut resp = (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "rea", "version": "7.1.0" }
                        }
                    })),
                )
                    .into_response();
                resp.headers_mut()
                    .insert("mcp-session-id", HeaderValue::from_static("up-large-1"));
                resp
            }
            "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
            "tools/list" => Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [{
                        "name": "open_binary",
                        "description": "open",
                        "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } } }
                    }]
                }
            }))
            .into_response(),
            "tools/call" => {
                let args = req["params"]["arguments"].clone();
                if req["params"]["name"].as_str() == Some("open_binary") {
                    st.opens.lock().await.push(args);
                }
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": "opened" }],
                        "structuredContent": { "opened": true },
                        "isError": false
                    }
                }))
                .into_response()
            }
            _ => Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })).into_response(),
        }
    }

    let expected_url_payload = vec![0x4au8; 3 * 1024 * 1024];
    let expected_url_sha = hex::encode(Sha256::digest(&expected_url_payload));
    let url_bytes_arc = Arc::new(expected_url_payload);

    let mock_state = Arc::new(LargeMockState {
        opens: Mutex::new(Vec::new()),
    });
    let app = Router::new()
        .route("/mcp", post(mock_rea))
        .with_state(Arc::clone(&mock_state))
        .route(
            "/artifact.bin",
            get({
                let data = Arc::clone(&url_bytes_arc);
                move |headers: HeaderMap| {
                    let data = Arc::clone(&data);
                    async move {
                        let ok = headers.get("x-auth-test").and_then(|v| v.to_str().ok())
                            == Some("secret123");
                        if !ok {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (StatusCode::OK, (*data).clone()).into_response()
                    }
                }
            }),
        );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, app).await;
    });

    let tmp = TempDir::new().expect("tempdir");
    let mut cfg = test_config(&tmp, None, None);
    cfg.upstream_primary = true;
    cfg.upstream_mcp_url = Some(format!("http://{up_addr}/mcp"));
    let (base, _gw) = spawn_http_server(cfg).await;

    let mut client = McpHttpClient::new(format!("{base}/mcp"), None, 60).unwrap();
    client.initialize("large-body-test").await.unwrap();

    // 1. Single 5 MiB binary (>6.7 MiB JSON body, well past Axum's default 2 MiB limit)
    let big5 = vec![0x5au8; 5 * 1024 * 1024];
    let big5_sha = hex::encode(Sha256::digest(&big5));
    let big5_b64 = base64::engine::general_purpose::STANDARD.encode(&big5);
    let r1 = extract_tool_content(
        &client
            .call_tool(
                "upload_binary",
                json!({ "filename": "big5.bin", "content_base64": big5_b64, "open": false }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(r1["uploaded"], true);
    assert_eq!(r1["size"], 5 * 1024 * 1024);
    assert_eq!(r1["sha256"], big5_sha);

    // 2. Chunked upload (2 MiB + 2 MiB = 4 MiB) with upload_id, append=true, and provider_id
    let c1 = vec![0x11u8; 2 * 1024 * 1024];
    let c2 = vec![0x22u8; 2 * 1024 * 1024];
    let mut combined = Vec::with_capacity(c1.len() + c2.len());
    combined.extend_from_slice(&c1);
    combined.extend_from_slice(&c2);
    let combined_sha = hex::encode(Sha256::digest(&combined));

    let u1 = extract_tool_content(
        &client
            .call_tool(
                "upload_binary",
                json!({
                    "filename": "chunked.bin",
                    "content_base64": base64::engine::general_purpose::STANDARD.encode(&c1),
                    "upload_id": "big1",
                    "append": false,
                    "open": false
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(u1["size"], 2 * 1024 * 1024);

    let u2 = extract_tool_content(
        &client
            .call_tool(
                "upload_binary",
                json!({
                    "filename": "chunked.bin",
                    "content_base64": base64::engine::general_purpose::STANDARD.encode(&c2),
                    "upload_id": "big1",
                    "append": true,
                    "open": true,
                    "provider_id": "ghidra"
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(u2["structuredContent"]["opened"], true);

    let opens = mock_state.opens.lock().await;
    assert_eq!(opens.len(), 1);
    assert_eq!(opens[0]["provider_id"], "ghidra");
    let opened_path = opens[0]["path"].as_str().unwrap();
    let on_disk = std::fs::read(opened_path).unwrap();
    assert_eq!(on_disk.len(), 4 * 1024 * 1024);
    assert_eq!(hex::encode(Sha256::digest(&on_disk)), combined_sha);

    // 3. Streaming open_binary_url with custom header (open: false)
    let dl = extract_tool_content(
        &client
            .call_tool(
                "open_binary_url",
                json!({
                    "url": format!("http://{up_addr}/artifact.bin"),
                    "headers": { "x-auth-test": "secret123" },
                    "open": false
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(dl["downloaded"], true);
    assert_eq!(dl["size"], 3 * 1024 * 1024);
    assert_eq!(dl["sha256"], expected_url_sha);
}

#[tokio::test]
async fn test_upstream_reliability_sse_progress_errors_close_and_timeout() {
    use axum::extract::State as AxumState;
    use axum::http::{header::CONTENT_TYPE, HeaderMap, HeaderValue};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::{Json, Router};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::Mutex;

    struct ReliabilityMock {
        active_sid: Mutex<Option<String>>,
        init_count: AtomicUsize,
        opens: Mutex<Vec<Value>>,
        slow_calls: AtomicUsize,
        evict_next_echo: AtomicBool,
        fail_ping: AtomicBool,
    }

    async fn mock_mcp(
        AxumState(st): AxumState<Arc<ReliabilityMock>>,
        headers: HeaderMap,
        Json(req): Json<Value>,
    ) -> axum::response::Response {
        let method = req["method"].as_str().unwrap_or("");
        let id = req.get("id").cloned().unwrap_or(Value::Null);

        if method == "initialize" {
            let n = st.init_count.fetch_add(1, Ordering::SeqCst) + 1;
            let sid = format!("rel-up-{n}");
            *st.active_sid.lock().await = Some(sid.clone());
            let mut resp = (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": { "tools": {}, "prompts": {}, "completions": {} },
                        "serverInfo": { "name": "rea", "version": "7.2.0" }
                    }
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert("mcp-session-id", HeaderValue::from_str(&sid).unwrap());
            return resp;
        }
        if method == "notifications/initialized" || method == "notifications/cancelled" {
            return StatusCode::ACCEPTED.into_response();
        }
        let req_sid = headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        if req_sid != *st.active_sid.lock().await {
            return (StatusCode::NOT_FOUND, "Session not found").into_response();
        }

        match method {
            "ping" => {
                if st.fail_ping.load(Ordering::SeqCst) {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({ "error": "upstream overloaded" })),
                    )
                        .into_response()
                } else {
                    Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })).into_response()
                }
            }
            "tools/list" => Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        { "name": "open_binary", "description": "open", "inputSchema": { "type": "object" } },
                        { "name": "close_binary", "description": "close", "inputSchema": { "type": "object" } },
                        { "name": "progress_tool", "description": "sse progress", "inputSchema": { "type": "object" } },
                        { "name": "error_tool", "description": "returns isError", "inputSchema": { "type": "object" } },
                        { "name": "slow_tool", "description": "sleeps", "inputSchema": { "type": "object" } },
                        { "name": "echo_tool", "description": "echo", "inputSchema": { "type": "object" } }
                    ]
                }
            }))
            .into_response(),
            "prompts/get" => Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32602,
                    "message": "Unknown prompt; closest tools: investigate_feature",
                    "data": { "suggestions": ["investigate_feature"] }
                }
            }))
            .into_response(),
            "tools/call" => {
                let tname = req["params"]["name"].as_str().unwrap_or("");
                let args = req["params"]["arguments"].clone();
                match tname {
                    "progress_tool" => {
                        let notif = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": { "progressToken": "t1", "progress": 1, "total": 2 }
                        });
                        let final_resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": "real result after progress" }],
                                "structuredContent": { "done": true, "phase": "final" },
                                "isError": false
                            }
                        });
                        let sse_body = format!("event: message\ndata: {notif}\n\nevent: message\ndata: {final_resp}\n\n");
                        (
                            StatusCode::OK,
                            [(CONTENT_TYPE, "text/event-stream")],
                            sse_body,
                        )
                            .into_response()
                    }
                    "error_tool" => Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": "bad input" }],
                            "structuredContent": { "error": { "code": "invalid_request" } },
                            "isError": true
                        }
                    }))
                    .into_response(),
                    "nonexistent_tool_xyz" => Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32602,
                            "message": "Tool not found; closest tools: echo_tool",
                            "data": { "suggestions": ["echo_tool"] }
                        }
                    }))
                    .into_response(),
                    "slow_tool" => {
                        st.slow_calls.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "content": [], "isError": false }
                        }))
                        .into_response()
                    }
                    "open_binary" => {
                        st.opens.lock().await.push(args.clone());
                        if args["path"]
                            .as_str()
                            .is_some_and(|p| p.ends_with("bad.bin"))
                        {
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": "missing file" }],
                                    "isError": true
                                }
                            }))
                            .into_response()
                        } else {
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": "opened" }],
                                    "structuredContent": { "opened": true, "path": args["path"] },
                                    "isError": false
                                }
                            }))
                            .into_response()
                        }
                    }
                    "close_binary" => Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": "closed" }],
                            "structuredContent": { "closed": true },
                            "isError": false
                        }
                    }))
                    .into_response(),
                    "echo_tool" => {
                        if st.evict_next_echo.swap(false, Ordering::SeqCst) {
                            *st.active_sid.lock().await = Some("evicted".to_string());
                            return (StatusCode::NOT_FOUND, "Session not found").into_response();
                        }
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": "ok" }],
                                "structuredContent": { "echo": true },
                                "isError": false
                            }
                        }))
                        .into_response()
                    }
                    _ => Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })).into_response(),
                }
            }
            _ => Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })).into_response(),
        }
    }

    let mock_state = Arc::new(ReliabilityMock {
        active_sid: Mutex::new(None),
        init_count: AtomicUsize::new(0),
        opens: Mutex::new(Vec::new()),
        slow_calls: AtomicUsize::new(0),
        evict_next_echo: AtomicBool::new(false),
        fail_ping: AtomicBool::new(false),
    });
    let app = Router::new()
        .route("/mcp", post(mock_mcp))
        .with_state(Arc::clone(&mock_state));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(up_listener, app).await;
    });

    let tmp = TempDir::new().expect("tempdir");
    let mut cfg = test_config(&tmp, None, None);
    cfg.allowed_root = tmp.path().to_path_buf();
    cfg.upstream_primary = true;
    cfg.upstream_mcp_url = Some(format!("http://{up_addr}/mcp"));
    let (base, gw_state) = spawn_http_server(cfg).await;
    let mut client = McpHttpClient::new(format!("{base}/mcp"), None, 30).unwrap();
    client.initialize("reliability-test").await.unwrap();

    // 1. Multi-event SSE response with notifications/progress before result
    let prog = extract_tool_content(&client.call_tool("progress_tool", json!({})).await.unwrap());
    assert_eq!(prog["done"], true);
    assert_eq!(prog["phase"], "final");

    // 2. Upstream JSON-RPC error preserved on prompts/get & tools/call, and metrics count isError
    let (_, prompt_err) = client
        .rpc(
            "prompts/get",
            Some(json!({ "name": "nonexistent_prompt" })),
            false,
        )
        .await
        .unwrap();
    assert_eq!(prompt_err["error"]["code"], -32602);
    assert!(prompt_err["error"]["message"]
        .as_str()
        .unwrap()
        .contains("closest tools"));
    assert_eq!(
        prompt_err["error"]["data"]["suggestions"][0],
        "investigate_feature"
    );

    let tool_rpc_err = client
        .call_tool("nonexistent_tool_xyz", json!({}))
        .await
        .unwrap();
    assert_eq!(tool_rpc_err["result"]["isError"], true);
    assert_eq!(
        tool_rpc_err["result"]["structuredContent"]["error"]["code"],
        "invalid_input"
    );
    assert_eq!(
        tool_rpc_err["result"]["structuredContent"]["error"]["rpc_code"],
        -32602
    );
    assert_eq!(
        tool_rpc_err["result"]["structuredContent"]["error"]["data"]["suggestions"][0],
        "echo_tool"
    );

    let is_err_res = client.call_tool("error_tool", json!({})).await.unwrap();
    assert_eq!(is_err_res["result"]["isError"], true);

    let metrics: Value = reqwest::Client::new()
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metrics["errors_total"], 3);
    assert_eq!(metrics["upstream_errors_total"], 3);

    // 3. Failed open_binary is NOT replayed; valid open_binary preserves provider_id; close_binary clears it
    let bad_path = tmp.path().join("bad.bin");
    let good_path = tmp.path().join("good.bin");
    std::fs::write(&bad_path, b"bad").unwrap();
    std::fs::write(&good_path, b"good").unwrap();
    let bad_canon = bad_path.canonicalize().unwrap();
    let good_canon = good_path.canonicalize().unwrap();

    let bad_open = client
        .call_tool(
            "open_binary",
            json!({ "path": bad_canon.to_string_lossy() }),
        )
        .await
        .unwrap();
    assert_eq!(bad_open["result"]["isError"], true);
    mock_state.evict_next_echo.store(true, Ordering::SeqCst);
    let _ = client.call_tool("echo_tool", json!({})).await.unwrap();
    assert_eq!(
        mock_state.opens.lock().await.len(),
        1,
        "failed open_binary must not be replayed on eviction"
    );

    let good_open = client
        .call_tool(
            "open_binary",
            json!({ "path": good_canon.to_string_lossy(), "provider_id": "ghidra" }),
        )
        .await
        .unwrap();
    assert_eq!(good_open["result"]["isError"], false);
    mock_state.evict_next_echo.store(true, Ordering::SeqCst);
    let _ = client.call_tool("echo_tool", json!({})).await.unwrap();
    {
        let opens = mock_state.opens.lock().await;
        assert_eq!(opens.len(), 3, "expected bad, good, and replayed good open");
        assert_eq!(opens[2]["path"], good_canon.to_string_lossy().as_ref());
        assert_eq!(opens[2]["provider_id"], "ghidra");
    }

    let closed = client.call_tool("close_binary", json!({})).await.unwrap();
    assert_eq!(closed["result"]["isError"], false);
    mock_state.evict_next_echo.store(true, Ordering::SeqCst);
    let _ = client.call_tool("echo_tool", json!({})).await.unwrap();
    assert_eq!(
        mock_state.opens.lock().await.len(),
        3,
        "close_binary must clear reopen target so eviction does not ghost-reopen"
    );

    // 4. GET /health?probe=1 checks live upstream ping
    let http = reqwest::Client::new();
    let h_ok = http
        .get(format!("{base}/health?probe=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(h_ok.status(), reqwest::StatusCode::OK);
    let h_ok_json: Value = h_ok.json().await.unwrap();
    assert_eq!(h_ok_json["status"], "ok");
    assert_eq!(h_ok_json["upstream"]["ping_ok"], true);

    mock_state.fail_ping.store(true, Ordering::SeqCst);
    let h_bad = http
        .get(format!("{base}/health?probe=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(h_bad.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let h_bad_json: Value = h_bad.json().await.unwrap();
    assert_eq!(h_bad_json["status"], "degraded");
    assert_eq!(h_bad_json["upstream"]["ping_ok"], false);

    // 5. Timeout does NOT evict session or replay slow upstream call
    let inits_before = mock_state.init_count.load(Ordering::SeqCst);
    let up = gw_state.upstream.as_ref().expect("upstream bridge");
    let timeout_res = up
        .forward_rpc(
            "tools/call",
            Some(json!({ "name": "slow_tool", "arguments": {} })),
            std::time::Duration::from_millis(150),
        )
        .await;
    assert!(
        matches!(timeout_res, Err(rea_mcp::error::ReaError::Timeout(_))),
        "expected Timeout error, got: {timeout_res:?}"
    );
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        mock_state.init_count.load(Ordering::SeqCst),
        inits_before,
        "timeout must not evict/re-initialize upstream session"
    );
    assert_eq!(
        mock_state.slow_calls.load(Ordering::SeqCst),
        1,
        "timeout must not replay expensive upstream tool call"
    );
}
