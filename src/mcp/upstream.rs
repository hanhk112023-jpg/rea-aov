use crate::cli::client::parse_json_or_sse;
use crate::error::ReaError;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStderr, Command};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

const MAX_STDERR_LINES: usize = 30;

#[derive(Debug, Clone)]
pub struct OpenedTarget {
    pub path: PathBuf,
    pub provider_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamStatus {
    pub configured: bool,
    pub managed_process: bool,
    pub process_running: bool,
    pub url: Option<String>,
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Value>,
    pub cached_tools_count: usize,
    pub restarts: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping_ok: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub recent_stderr: Vec<String>,
}

struct UpstreamSession {
    session_id: Option<String>,
    server_name: Option<String>,
    server_version: Option<String>,
    protocol_version: Option<String>,
    instructions: Option<String>,
    capabilities: Option<Value>,
    tools: Vec<Value>,
    last_opened_target: Option<OpenedTarget>,
}

enum RawPostError {
    Timeout(String),
    Connect(String),
    Other(String),
}

impl RawPostError {
    fn into_rea_error(self) -> ReaError {
        match self {
            Self::Timeout(msg) => ReaError::Timeout(msg),
            Self::Connect(msg) | Self::Other(msg) => ReaError::Internal(msg),
        }
    }
}

pub fn extract_rpc_response(val: Value, expected_id: Option<u64>) -> Value {
    let Some(arr) = val.as_array() else {
        return val;
    };
    if let Some(id) = expected_id {
        if let Some(found) = arr.iter().find(|item| {
            item.get("id").and_then(|v| v.as_u64()) == Some(id)
                && (item.get("result").is_some() || item.get("error").is_some())
        }) {
            return found.clone();
        }
    }
    if let Some(found) = arr
        .iter()
        .rev()
        .find(|item| item.get("result").is_some() || item.get("error").is_some())
    {
        return found.clone();
    }
    arr.last().cloned().unwrap_or(val)
}

fn spawn_stderr_drain(stderr: ChildStderr, buf: Arc<Mutex<VecDeque<String>>>) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains("ERROR")
                || trimmed.contains("Error")
                || trimmed.contains("Exception")
                || trimmed.contains("fatal")
                || trimmed.contains("FATAL")
            {
                warn!("upstream rea stderr: {trimmed}");
            } else {
                debug!("upstream rea stderr: {trimmed}");
            }
            let mut guard = buf.lock().await;
            if guard.len() >= MAX_STDERR_LINES {
                guard.pop_front();
            }
            guard.push_back(trimmed.chars().take(400).collect());
        }
    });
}

pub struct UpstreamMcpBridge {
    url: String,
    rea_bin: Option<PathBuf>,
    port: u16,
    cwd: PathBuf,
    http: reqwest::Client,
    child: Mutex<Option<Child>>,
    init_lock: Mutex<()>,
    session: Mutex<UpstreamSession>,
    last_error: Mutex<Option<String>>,
    recent_stderr: Arc<Mutex<VecDeque<String>>>,
    restarts: AtomicU64,
    seq: AtomicU64,
}

impl UpstreamMcpBridge {
    pub fn new(
        url: String,
        rea_bin: Option<PathBuf>,
        port: u16,
        cwd: PathBuf,
    ) -> Result<Self, ReaError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(600))
            .build()
            .map_err(|e| ReaError::Internal(format!("upstream reqwest init failed: {e}")))?;
        Ok(Self {
            url,
            rea_bin,
            port,
            cwd,
            http,
            child: Mutex::new(None),
            init_lock: Mutex::new(()),
            session: Mutex::new(UpstreamSession {
                session_id: None,
                server_name: None,
                server_version: None,
                protocol_version: None,
                instructions: None,
                capabilities: None,
                tools: Vec::new(),
                last_opened_target: None,
            }),
            last_error: Mutex::new(None),
            recent_stderr: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_STDERR_LINES))),
            restarts: AtomicU64::new(0),
            seq: AtomicU64::new(1),
        })
    }

    pub fn rea_bin(&self) -> Option<&Path> {
        self.rea_bin.as_deref()
    }

    pub fn restarts(&self) -> u64 {
        self.restarts.load(Ordering::Relaxed)
    }

    async fn spawn_managed_child_locked(&self, bin: &Path) -> Result<Child, ReaError> {
        let mut cmd = Command::new(bin);
        cmd.args([
            "mcp",
            "--http",
            "--host",
            "127.0.0.1",
            "--port",
            &self.port.to_string(),
            "--allowed-hosts",
            "127.0.0.1",
            "--allowed-hosts",
            "localhost",
        ])
        .current_dir(&self.cwd)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

        let mut ch = cmd
            .spawn()
            .map_err(|e| ReaError::Internal(format!("failed to spawn upstream rea mcp: {e}")))?;
        if let Some(stderr) = ch.stderr.take() {
            spawn_stderr_drain(stderr, Arc::clone(&self.recent_stderr));
        }
        Ok(ch)
    }

    pub async fn start_if_managed(&self) -> Result<(), ReaError> {
        let Some(ref bin) = self.rea_bin else {
            return Ok(());
        };
        {
            let mut guard = self.child.lock().await;
            if let Some(ch) = guard.as_mut() {
                if let Ok(None) = ch.try_wait() {
                    return Ok(());
                }
                let _ = ch.kill().await;
                let _ = ch.wait().await;
                *guard = None;
            }

            info!(
                "Starting managed upstream rea-agents HTTP server ({}) on 127.0.0.1:{}",
                bin.display(),
                self.port
            );
            let ch = self.spawn_managed_child_locked(bin).await?;
            *guard = Some(ch);
        }

        // Wait up to 30s for upstream HTTP port to accept initialize
        for _ in 0..60 {
            if self.ensure_session().await.is_ok() {
                let _ = self.refresh_tools().await;
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let stderr_tail = self.stderr_snapshot().await.join(" | ");
        let msg = if stderr_tail.is_empty() {
            "timed out waiting for managed upstream rea-agents HTTP server".to_string()
        } else {
            format!("timed out waiting for managed upstream rea-agents HTTP server ({stderr_tail})")
        };
        *self.last_error.lock().await = Some(msg.clone());
        Err(ReaError::Timeout(msg))
    }

    pub async fn shutdown(&self) {
        let mut guard = self.child.lock().await;
        if let Some(mut ch) = guard.take() {
            let _ = ch.kill().await;
            let _ = ch.wait().await;
        }
        drop(guard);
        let mut sess = self.session.lock().await;
        sess.session_id = None;
    }

    pub async fn reload_upstream(&self) -> Result<UpstreamStatus, ReaError> {
        self.shutdown().await;
        {
            let mut sess = self.session.lock().await;
            sess.session_id = None;
            sess.tools.clear();
            sess.server_name = None;
            sess.server_version = None;
            sess.protocol_version = None;
            sess.instructions = None;
            sess.capabilities = None;
        }
        self.recent_stderr.lock().await.clear();
        self.restarts.fetch_add(1, Ordering::Relaxed);
        if self.rea_bin.is_some() {
            self.start_if_managed().await?;
        } else {
            self.init_new_session(None).await?;
            let _ = self.refresh_tools().await;
        }
        Ok(self.status().await)
    }

    async fn stderr_snapshot(&self) -> Vec<String> {
        self.recent_stderr.lock().await.iter().cloned().collect()
    }

    pub async fn status(&self) -> UpstreamStatus {
        let running = {
            let mut guard = self.child.lock().await;
            guard
                .as_mut()
                .and_then(|c| c.try_wait().ok())
                .is_some_and(|w| w.is_none())
        };
        let sess = self.session.lock().await;
        let last_error = self.last_error.lock().await.clone();
        let recent_stderr = self.stderr_snapshot().await;
        UpstreamStatus {
            configured: true,
            managed_process: self.rea_bin.is_some(),
            process_running: running,
            url: Some(self.url.clone()),
            session_id: sess.session_id.clone(),
            server_name: sess.server_name.clone(),
            server_version: sess.server_version.clone(),
            protocol_version: sess.protocol_version.clone(),
            instructions: sess.instructions.clone(),
            capabilities: sess.capabilities.clone(),
            cached_tools_count: sess.tools.len(),
            restarts: self.restarts(),
            last_error,
            ping_ok: None,
            recent_stderr,
        }
    }

    pub async fn ping_upstream(&self, timeout: Duration) -> Result<(), ReaError> {
        let sid = self.ensure_session().await?;
        let (status, _, req_id, val) = self
            .raw_post(Some(&sid), "ping", None, false, timeout)
            .await
            .map_err(RawPostError::into_rea_error)?;
        if status >= 400 {
            return Err(ReaError::Internal(format!(
                "upstream ping HTTP {status}: {val}"
            )));
        }
        let rpc_obj = extract_rpc_response(val, req_id);
        if let Some(err) = rpc_obj.get("error") {
            let code = err.get("code").and_then(|v| v.as_i64()).unwrap_or(-32603);
            let message = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("upstream ping error")
                .to_string();
            return Err(ReaError::UpstreamRpc {
                code,
                message,
                data: err.get("data").cloned(),
            });
        }
        Ok(())
    }

    pub async fn notify_upstream(&self, method: &str, params: Option<Value>) {
        let sid = {
            let sess = self.session.lock().await;
            sess.session_id.clone()
        };
        if let Some(sid) = sid {
            let _ = self
                .raw_post(Some(&sid), method, params, true, Duration::from_secs(5))
                .await;
        }
    }

    async fn raw_post(
        &self,
        session_id: Option<&str>,
        method: &str,
        params: Option<Value>,
        notify: bool,
        req_timeout: Duration,
    ) -> Result<(u16, Option<String>, Option<u64>, Value), RawPostError> {
        let mut body = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Some(p) = params {
            body["params"] = p;
        }
        let req_id = if !notify {
            let id = self.seq.fetch_add(1, Ordering::Relaxed);
            body["id"] = json!(id);
            Some(id)
        } else {
            None
        };

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        if let Some(sid) = session_id {
            if let Ok(hv) = HeaderValue::from_str(sid) {
                headers.insert("mcp-session-id", hv);
            }
        }

        let resp = self
            .http
            .post(&self.url)
            .headers(headers)
            .timeout(req_timeout)
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                let msg = format!("upstream MCP request failed ({method}): {e}");
                if e.is_timeout() {
                    RawPostError::Timeout(msg)
                } else if e.is_connect() {
                    RawPostError::Connect(msg)
                } else {
                    RawPostError::Other(msg)
                }
            })?;

        let status = resp.status().as_u16();
        let new_sid = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let text = resp.text().await.map_err(|e| {
            let msg = format!("upstream MCP body failed ({method}): {e}");
            if e.is_timeout() {
                RawPostError::Timeout(msg)
            } else {
                RawPostError::Other(msg)
            }
        })?;
        let val = if text.trim().is_empty() {
            json!({})
        } else {
            parse_json_or_sse(&text)
        };
        Ok((status, new_sid, req_id, val))
    }

    async fn init_new_session(&self, failed_sid: Option<&str>) -> Result<String, ReaError> {
        let _init_guard = self.init_lock.lock().await;

        // Double-checked locking: if another concurrent request already rotated the session
        // after `failed_sid`, reuse the fresh session instead of evicting it again.
        {
            let sess = self.session.lock().await;
            if let Some(ref cur) = sess.session_id {
                if failed_sid.is_none() || failed_sid != Some(cur.as_str()) {
                    return Ok(cur.clone());
                }
            }
        }

        let mut restarted_child = false;
        if let Some(ref bin) = self.rea_bin {
            let mut guard = self.child.lock().await;
            let dead = match guard.as_mut() {
                Some(ch) => !matches!(ch.try_wait(), Ok(None)),
                None => true,
            };
            if dead {
                warn!("Managed upstream rea-agents process exited; restarting...");
                match self.spawn_managed_child_locked(bin).await {
                    Ok(ch) => {
                        *guard = Some(ch);
                        restarted_child = true;
                        self.restarts.fetch_add(1, Ordering::Relaxed);
                        drop(guard);
                        // Give newly spawned Node.js process up to 20s to listen
                        for _ in 0..40 {
                            let probe = self
                                .raw_post(
                                    None,
                                    "initialize",
                                    Some(json!({
                                        "protocolVersion": "2025-11-25",
                                        "capabilities": {},
                                        "clientInfo": { "name": "rea-mcp-gateway", "version": env!("CARGO_PKG_VERSION") }
                                    })),
                                    false,
                                    Duration::from_secs(5),
                                )
                                .await;
                            if let Ok((st, new_sid, req_id, val)) = probe {
                                if st < 400 {
                                    return self
                                        .finish_session_init(new_sid, req_id, val, true)
                                        .await;
                                }
                            }
                            tokio::time::sleep(Duration::from_millis(500)).await;
                        }
                    }
                    Err(e) => {
                        *self.last_error.lock().await = Some(e.to_string());
                        return Err(e);
                    }
                }
            }
        }

        let init_params = json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "rea-mcp-gateway", "version": env!("CARGO_PKG_VERSION") }
        });
        let (status, new_sid, req_id, val) = self
            .raw_post(
                None,
                "initialize",
                Some(init_params),
                false,
                Duration::from_secs(20),
            )
            .await
            .map_err(|e| e.into_rea_error())?;
        if status >= 400 {
            let msg = format!("upstream initialize HTTP {status}: {val}");
            *self.last_error.lock().await = Some(msg.clone());
            return Err(ReaError::Internal(msg));
        }
        self.finish_session_init(new_sid, req_id, val, restarted_child)
            .await
    }

    async fn finish_session_init(
        &self,
        new_sid: Option<String>,
        req_id: Option<u64>,
        val: Value,
        refresh_tools_after: bool,
    ) -> Result<String, ReaError> {
        let rpc_obj = extract_rpc_response(val, req_id);
        if let Some(err) = rpc_obj.get("error") {
            let code = err.get("code").and_then(|v| v.as_i64()).unwrap_or(-32603);
            let message = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("upstream initialize error")
                .to_string();
            *self.last_error.lock().await = Some(message.clone());
            return Err(ReaError::UpstreamRpc {
                code,
                message,
                data: err.get("data").cloned(),
            });
        }
        let init_result = rpc_obj.get("result").unwrap_or(&rpc_obj);
        let server_name = init_result
            .get("serverInfo")
            .and_then(|s| s.get("name"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let server_version = init_result
            .get("serverInfo")
            .and_then(|s| s.get("version"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let protocol_version = init_result
            .get("protocolVersion")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let instructions = init_result
            .get("instructions")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let capabilities = init_result.get("capabilities").cloned();

        let sid = new_sid.unwrap_or_else(|| "default".to_string());
        let _ = self
            .raw_post(
                Some(&sid),
                "notifications/initialized",
                None,
                true,
                Duration::from_secs(10),
            )
            .await;

        let reopened_target = {
            let mut sess = self.session.lock().await;
            sess.session_id = Some(sid.clone());
            if server_name.is_some() {
                sess.server_name = server_name;
            }
            if server_version.is_some() {
                sess.server_version = server_version;
            }
            if protocol_version.is_some() {
                sess.protocol_version = protocol_version;
            }
            if instructions.is_some() {
                sess.instructions = instructions;
            }
            if capabilities.is_some() {
                sess.capabilities = capabilities;
            }
            sess.last_opened_target.clone()
        };

        if refresh_tools_after {
            if let Ok((st, _, tid, tval)) = self
                .raw_post(
                    Some(&sid),
                    "tools/list",
                    Some(json!({})),
                    false,
                    Duration::from_secs(20),
                )
                .await
            {
                if st < 400 {
                    let tro = extract_rpc_response(tval, tid);
                    if let Some(tools) = tro
                        .get("result")
                        .and_then(|r| r.get("tools"))
                        .and_then(|t| t.as_array())
                        .cloned()
                    {
                        if !tools.is_empty() {
                            self.session.lock().await.tools = tools;
                        }
                    }
                }
            }
        }

        if let Some(target) = reopened_target {
            let mut open_args = json!({ "path": target.path.to_string_lossy() });
            if let Some(pid) = target
                .provider_id
                .as_deref()
                .filter(|p| !p.is_empty() && *p != "upstream")
            {
                open_args["provider_id"] = Value::String(pid.to_string());
            }
            match self
                .raw_post(
                    Some(&sid),
                    "tools/call",
                    Some(json!({"name": "open_binary", "arguments": open_args})),
                    false,
                    Duration::from_secs(300),
                )
                .await
            {
                Ok((st, _, oid, oval)) if st < 400 => {
                    let oro = extract_rpc_response(oval, oid);
                    if oro
                        .get("result")
                        .and_then(|r| r.get("isError"))
                        .and_then(|v| v.as_bool())
                        == Some(true)
                        || oro.get("error").is_some()
                    {
                        warn!(
                            "Auto-reopen of '{}' failed after reconnect; clearing stale target",
                            target.path.display()
                        );
                        self.session.lock().await.last_opened_target = None;
                    }
                }
                _ => {
                    warn!(
                        "Auto-reopen transport failed for '{}' after reconnect",
                        target.path.display()
                    );
                }
            }
        }

        *self.last_error.lock().await = None;
        Ok(sid)
    }

    pub async fn ensure_session(&self) -> Result<String, ReaError> {
        {
            let sess = self.session.lock().await;
            if let Some(ref sid) = sess.session_id {
                return Ok(sid.clone());
            }
        }
        self.init_new_session(None).await
    }

    pub async fn refresh_tools(&self) -> Result<Vec<Value>, ReaError> {
        let val = self
            .forward_rpc("tools/list", Some(json!({})), Duration::from_secs(20))
            .await?;
        let tools = val
            .get("tools")
            .and_then(|t| t.as_array())
            .cloned()
            .unwrap_or_default();
        if !tools.is_empty() {
            let mut sess = self.session.lock().await;
            sess.tools = tools.clone();
        }
        Ok(tools)
    }

    pub async fn cached_or_fetch_tools(&self) -> Vec<Value> {
        {
            let sess = self.session.lock().await;
            if !sess.tools.is_empty() {
                return sess.tools.clone();
            }
        }
        self.refresh_tools().await.unwrap_or_default()
    }

    pub async fn set_opened_target(&self, path: &Path, provider_id: Option<&str>) {
        let mut sess = self.session.lock().await;
        sess.last_opened_target = Some(OpenedTarget {
            path: path.to_path_buf(),
            provider_id: provider_id
                .map(str::trim)
                .filter(|p| !p.is_empty() && *p != "upstream")
                .map(ToString::to_string),
        });
    }

    pub async fn clear_opened_target(&self) {
        let mut sess = self.session.lock().await;
        sess.last_opened_target = None;
    }

    pub async fn set_opened_path(&self, path: &Path) {
        self.set_opened_target(path, None).await;
    }

    pub async fn sync_open_binary(&self, path: &Path) -> Option<Value> {
        match self
            .forward_rpc(
                "tools/call",
                Some(json!({
                    "name": "open_binary",
                    "arguments": { "path": path.to_string_lossy() }
                })),
                Duration::from_secs(15),
            )
            .await
        {
            Ok(v) => {
                if v.get("isError").and_then(|x| x.as_bool()) != Some(true) {
                    self.set_opened_path(path).await;
                }
                Some(v)
            }
            Err(e) => {
                warn!("Upstream open_binary sync warning (non-fatal): {e}");
                None
            }
        }
    }

    pub async fn forward_rpc(
        &self,
        method: &str,
        params: Option<Value>,
        req_timeout: Duration,
    ) -> Result<Value, ReaError> {
        let sid = self.ensure_session().await?;
        let (status, _, req_id, val) = match self
            .raw_post(Some(&sid), method, params.clone(), false, req_timeout)
            .await
        {
            Ok(res) => res,
            Err(RawPostError::Timeout(msg)) => {
                // Do NOT evict session or replay timed-out analysis calls; that destroys Evidence
                // and duplicates expensive Ghidra/JADX work.
                warn!("Upstream RPC timed out without eviction/replay: {msg}");
                *self.last_error.lock().await = Some(msg.clone());
                return Err(ReaError::Timeout(msg));
            }
            Err(RawPostError::Connect(msg)) => {
                warn!("Upstream connect error ({msg}), re-initializing session & retrying once");
                let new_sid = self.init_new_session(Some(&sid)).await?;
                self.raw_post(Some(&new_sid), method, params.clone(), false, req_timeout)
                    .await
                    .map_err(RawPostError::into_rea_error)?
            }
            Err(RawPostError::Other(msg)) => {
                // Only restart if our managed child actually died.
                let child_dead = {
                    let mut guard = self.child.lock().await;
                    guard
                        .as_mut()
                        .is_some_and(|ch| !matches!(ch.try_wait(), Ok(None)))
                };
                if child_dead {
                    warn!("Upstream child exited during RPC ({msg}); restarting & retrying once");
                    let new_sid = self.init_new_session(Some(&sid)).await?;
                    self.raw_post(Some(&new_sid), method, params.clone(), false, req_timeout)
                        .await
                        .map_err(RawPostError::into_rea_error)?
                } else {
                    *self.last_error.lock().await = Some(msg.clone());
                    return Err(ReaError::Internal(msg));
                }
            }
        };

        let rpc_obj_ref = extract_rpc_response(val.clone(), req_id);
        let rpc_err_msg = rpc_obj_ref
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("");
        let needs_reinit = status == 404
            || val
                .as_str()
                .is_some_and(|s| s.contains("Session not found"))
            || rpc_err_msg.contains("Session not found");
        let (final_status, final_req_id, final_val) = if needs_reinit {
            warn!("Upstream session evicted (HTTP {status}), re-initializing...");
            let new_sid = self.init_new_session(Some(&sid)).await?;
            let (st2, _, id2, v2) = self
                .raw_post(Some(&new_sid), method, params, false, req_timeout)
                .await
                .map_err(RawPostError::into_rea_error)?;
            (st2, id2, v2)
        } else {
            (status, req_id, val)
        };

        if final_status >= 400 {
            let msg = format!("upstream HTTP {final_status}: {final_val}");
            *self.last_error.lock().await = Some(msg.clone());
            return Err(ReaError::Internal(msg));
        }

        let rpc_obj = extract_rpc_response(final_val, final_req_id);
        if let Some(err) = rpc_obj.get("error") {
            let code = err.get("code").and_then(|v| v.as_i64()).unwrap_or(-32603);
            let message = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("upstream RPC error")
                .to_string();
            let data = err.get("data").cloned();
            return Err(ReaError::UpstreamRpc {
                code,
                message,
                data,
            });
        }

        Ok(rpc_obj.get("result").cloned().unwrap_or(rpc_obj))
    }
}
