use crate::cli::client::parse_json_or_sse;
use crate::error::ReaError;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tracing::{info, warn};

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
    pub cached_tools_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

struct UpstreamSession {
    session_id: Option<String>,
    server_name: Option<String>,
    server_version: Option<String>,
    protocol_version: Option<String>,
    instructions: Option<String>,
    tools: Vec<Value>,
    last_opened_path: Option<PathBuf>,
}

pub struct UpstreamMcpBridge {
    url: String,
    rea_bin: Option<PathBuf>,
    port: u16,
    cwd: PathBuf,
    http: reqwest::Client,
    child: Mutex<Option<Child>>,
    session: Mutex<UpstreamSession>,
    last_error: Mutex<Option<String>>,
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
            session: Mutex::new(UpstreamSession {
                session_id: None,
                server_name: None,
                server_version: None,
                protocol_version: None,
                instructions: None,
                tools: Vec::new(),
                last_opened_path: None,
            }),
            last_error: Mutex::new(None),
            seq: AtomicU64::new(1),
        })
    }

    pub fn rea_bin(&self) -> Option<&Path> {
        self.rea_bin.as_deref()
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
                *guard = None;
            }

            info!(
                "Starting managed upstream rea-agents HTTP server ({}) on 127.0.0.1:{}",
                bin.display(),
                self.port
            );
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

            let ch = cmd.spawn().map_err(|e| {
                ReaError::Internal(format!("failed to spawn upstream rea mcp: {e}"))
            })?;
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
        Err(ReaError::Timeout(
            "timed out waiting for managed upstream rea-agents HTTP server".to_string(),
        ))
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
        }
        if self.rea_bin.is_some() {
            self.start_if_managed().await?;
        } else {
            self.init_new_session().await?;
            let _ = self.refresh_tools().await;
        }
        Ok(self.status().await)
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
            cached_tools_count: sess.tools.len(),
            last_error,
        }
    }

    async fn raw_post(
        &self,
        session_id: Option<&str>,
        method: &str,
        params: Option<Value>,
        notify: bool,
        req_timeout: Duration,
    ) -> Result<(u16, Option<String>, Value), ReaError> {
        let mut body = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Some(p) = params {
            body["params"] = p;
        }
        if !notify {
            let id = self.seq.fetch_add(1, Ordering::Relaxed);
            body["id"] = json!(id);
        }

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
            .map_err(|e| ReaError::Internal(format!("upstream MCP request failed: {e}")))?;

        let status = resp.status().as_u16();
        let new_sid = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let text = resp
            .text()
            .await
            .map_err(|e| ReaError::Internal(format!("upstream MCP body failed: {e}")))?;
        let val = if text.trim().is_empty() {
            json!({})
        } else {
            parse_json_or_sse(&text)
        };
        Ok((status, new_sid, val))
    }

    async fn init_new_session(&self) -> Result<String, ReaError> {
        if self.rea_bin.is_some() {
            // Ensure managed process is alive if it crashed
            let mut guard = self.child.lock().await;
            let dead = match guard.as_mut() {
                Some(ch) => !matches!(ch.try_wait(), Ok(None)),
                None => true,
            };
            if dead {
                drop(guard);
                // Re-spawn without recursing into ensure_session
                if let Some(ref bin) = self.rea_bin {
                    let mut guard2 = self.child.lock().await;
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
                    if let Ok(ch) = cmd.spawn() {
                        *guard2 = Some(ch);
                        drop(guard2);
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            }
        }

        let init_params = json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "rea-mcp-gateway", "version": env!("CARGO_PKG_VERSION") }
        });
        let (status, new_sid, val) = self
            .raw_post(
                None,
                "initialize",
                Some(init_params),
                false,
                Duration::from_secs(20),
            )
            .await?;
        if status >= 400 {
            let msg = format!("upstream initialize HTTP {status}: {val}");
            *self.last_error.lock().await = Some(msg.clone());
            return Err(ReaError::Internal(msg));
        }
        let rpc_obj = if let Some(arr) = val.as_array() {
            arr.first().unwrap_or(&val)
        } else {
            &val
        };
        let init_result = rpc_obj.get("result").unwrap_or(rpc_obj);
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

        let reopened_path = {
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
            sess.last_opened_path.clone()
        };

        if let Some(p) = reopened_path {
            let _ = self
                .raw_post(
                    Some(&sid),
                    "tools/call",
                    Some(
                        json!({"name": "open_binary", "arguments": {"path": p.to_string_lossy()}}),
                    ),
                    false,
                    Duration::from_secs(300),
                )
                .await;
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
        self.init_new_session().await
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

    pub async fn set_opened_path(&self, path: &Path) {
        let mut sess = self.session.lock().await;
        sess.last_opened_path = Some(path.to_path_buf());
    }

    pub async fn sync_open_binary(&self, path: &Path) -> Option<Value> {
        self.set_opened_path(path).await;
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
            Ok(v) => Some(v),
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
        let (status, _, val) = match self
            .raw_post(Some(&sid), method, params.clone(), false, req_timeout)
            .await
        {
            Ok(res) => res,
            Err(e) => {
                warn!("Upstream RPC failed ({e}), resetting session & retrying once");
                let new_sid = self.init_new_session().await?;
                self.raw_post(Some(&new_sid), method, params.clone(), false, req_timeout)
                    .await?
            }
        };

        let rpc_obj_ref = val.as_array().and_then(|a| a.first()).unwrap_or(&val);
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
        let (final_status, final_val) = if needs_reinit {
            warn!("Upstream session evicted (HTTP {status}), re-initializing...");
            let new_sid = self.init_new_session().await?;
            let (st2, _, v2) = self
                .raw_post(Some(&new_sid), method, params, false, req_timeout)
                .await?;
            (st2, v2)
        } else {
            (status, val)
        };

        if final_status >= 400 {
            let msg = format!("upstream HTTP {final_status}: {final_val}");
            *self.last_error.lock().await = Some(msg.clone());
            return Err(ReaError::Internal(msg));
        }

        let rpc_obj = if let Some(arr) = final_val.as_array() {
            arr.first().cloned().unwrap_or(final_val)
        } else {
            final_val
        };

        if let Some(err) = rpc_obj.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("upstream RPC error");
            return Err(ReaError::Internal(format!("upstream error: {msg}")));
        }

        Ok(rpc_obj.get("result").cloned().unwrap_or(rpc_obj))
    }
}
