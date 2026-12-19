pub mod http;
pub mod stdio;
pub mod tools;
pub mod types;
pub mod upstream;

use crate::binary::{BinaryRegistry, LoadedBinary};
use crate::cache::AnalysisCache;
use crate::config::ServerConfig;
use crate::error::ReaError;
use crate::ghidra::GhidraManager;
use crate::mcp::types::{JsonRpcRequest, JsonRpcResponse};
use crate::mcp::upstream::UpstreamMcpBridge;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct McpSession {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: DateTime<Utc>,
    pub active_binary: Option<Arc<LoadedBinary>>,
    pub active_target_path: Option<PathBuf>,
    pub client_name: Option<String>,
}

const MAX_SESSIONS: usize = 500;
const SESSION_TTL_HOURS: i64 = 6;

#[derive(Debug)]
pub struct ServerMetrics {
    pub started_at: DateTime<Utc>,
    pub requests_total: AtomicU64,
    pub tool_calls_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub upstream_errors_total: AtomicU64,
}

impl Default for ServerMetrics {
    fn default() -> Self {
        Self {
            started_at: Utc::now(),
            requests_total: AtomicU64::new(0),
            tool_calls_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            upstream_errors_total: AtomicU64::new(0),
        }
    }
}

pub struct McpServerState {
    pub config: ServerConfig,
    pub allowed_root_canon: PathBuf,
    pub upload_dir_canon: PathBuf,
    pub default_binary_canon: Option<PathBuf>,
    pub sessions: DashMap<String, McpSession>,
    pub upload_tracks: DashMap<String, PathBuf>,
    pub binaries: BinaryRegistry,
    pub cache: Arc<AnalysisCache>,
    pub ghidra: Arc<GhidraManager>,
    pub upstream: Option<Arc<UpstreamMcpBridge>>,
    pub metrics: Arc<ServerMetrics>,
    pub update_lock: tokio::sync::Mutex<()>,
}

impl McpServerState {
    pub fn new(config: ServerConfig) -> Result<Self, ReaError> {
        let allowed_root_canon = std::fs::canonicalize(&config.allowed_root)
            .unwrap_or_else(|_| config.allowed_root.clone());
        let _ = std::fs::create_dir_all(&config.upload_dir);
        let upload_dir_canon =
            std::fs::canonicalize(&config.upload_dir).unwrap_or_else(|_| config.upload_dir.clone());
        let default_binary_canon = config
            .default_binary
            .as_ref()
            .and_then(|p| std::fs::canonicalize(p).ok().or_else(|| Some(p.clone())));

        let cache = Arc::new(AnalysisCache::new(&config.cache_dir));
        let ghidra = Arc::new(GhidraManager::new(config.clone()));
        let binaries = BinaryRegistry::new();

        if !config.upstream_primary {
            if let Some(ref bin_path) = default_binary_canon {
                if bin_path.exists() {
                    binaries.open(bin_path)?;
                }
            }
        }

        let upstream = if config.upstream_mcp_url.is_some() || config.upstream_rea_bin.is_some() {
            let url = config
                .upstream_mcp_url
                .clone()
                .unwrap_or_else(|| format!("http://127.0.0.1:{}/mcp", config.upstream_port));
            Some(Arc::new(UpstreamMcpBridge::new(
                url,
                config.upstream_rea_bin.clone(),
                config.upstream_port,
                allowed_root_canon.clone(),
            )?))
        } else {
            None
        };

        Ok(Self {
            config,
            allowed_root_canon,
            upload_dir_canon,
            default_binary_canon,
            sessions: DashMap::new(),
            upload_tracks: DashMap::new(),
            binaries,
            cache,
            ghidra,
            upstream,
            metrics: Arc::new(ServerMetrics::default()),
            update_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn default_loaded_binary(&self) -> Option<Arc<LoadedBinary>> {
        self.default_binary_canon
            .as_ref()
            .and_then(|p| self.binaries.get(p))
    }

    pub fn create_session(
        &self,
        id_override: Option<String>,
        client_name: Option<String>,
    ) -> String {
        let now = Utc::now();
        let cutoff = now - chrono::Duration::hours(SESSION_TTL_HOURS);
        self.sessions.retain(|_, s| s.last_used_at >= cutoff);
        if self.sessions.len() >= MAX_SESSIONS {
            if let Some(oldest_id) = self
                .sessions
                .iter()
                .min_by_key(|entry| entry.value().last_used_at)
                .map(|entry| entry.key().clone())
            {
                self.sessions.remove(&oldest_id);
            }
        }

        let id = id_override.unwrap_or_else(|| Uuid::new_v4().to_string());
        let active_binary = self.default_loaded_binary();
        let active_target_path = self.default_binary_canon.clone();
        self.sessions.insert(
            id.clone(),
            McpSession {
                id: id.clone(),
                created_at: now,
                last_used_at: now,
                active_binary,
                active_target_path,
                client_name,
            },
        );
        id
    }

    pub fn get_or_ensure_session(&self, session_id: Option<&str>) -> Result<String, ReaError> {
        if let Some(id) = session_id {
            if let Some(mut sess) = self.sessions.get_mut(id) {
                sess.last_used_at = Utc::now();
                return Ok(id.to_string());
            }
            if self.config.allow_stateless_fallback {
                return Ok(self.create_session(
                    Some(id.to_string()),
                    Some("stateless-recovered".to_string()),
                ));
            }
            return Err(ReaError::SessionNotFound(format!(
                "Session not found: {id}"
            )));
        }
        if self.config.allow_stateless_fallback {
            return Ok(self.create_session(None, Some("stateless".to_string())));
        }
        Err(ReaError::SessionNotFound(
            "Missing Mcp-Session-Id header".to_string(),
        ))
    }

    pub fn resolve_allowed_path(&self, raw: &str) -> Result<PathBuf, ReaError> {
        let p = Path::new(raw);
        let candidate = if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.allowed_root_canon.join(p)
        };
        let canon = std::fs::canonicalize(&candidate)
            .map_err(|e| ReaError::NotFound(format!("{}: {e}", candidate.display())))?;

        let allowed = canon.starts_with(&self.allowed_root_canon)
            || canon.starts_with(&self.upload_dir_canon)
            || self
                .default_binary_canon
                .as_ref()
                .is_some_and(|d| canon == *d);
        if !allowed {
            return Err(ReaError::SecurityViolation(format!(
                "path '{}' is outside allowed workspace root '{}'",
                canon.display(),
                self.allowed_root_canon.display()
            )));
        }
        Ok(canon)
    }

    pub fn session_binary(&self, session_id: &str) -> Result<Arc<LoadedBinary>, ReaError> {
        if let Some(sess) = self.sessions.get(session_id) {
            if let Some(ref b) = sess.active_binary {
                return Ok(Arc::clone(b));
            }
        }
        if let Some(def) = self.default_loaded_binary() {
            return Ok(def);
        }
        Err(ReaError::InvalidInput(
            "no native binary open in session; call open_binary or upload_binary first".to_string(),
        ))
    }

    pub async fn merged_tools_list(&self) -> Vec<Value> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut out: Vec<Value> = Vec::new();

        if self.config.upstream_primary {
            if let Some(ref up) = self.upstream {
                for tool in up.cached_or_fetch_tools().await {
                    let name = tool
                        .get("name")
                        .and_then(|n| n.as_str())
                        .unwrap_or("")
                        .to_string();
                    if !name.is_empty() && seen.insert(name) {
                        out.push(tool);
                    }
                }
            }
            for spec in tools::cloud_helper_catalog() {
                if seen.insert(spec.name.to_string()) {
                    if let Ok(v) = serde_json::to_value(spec) {
                        out.push(v);
                    }
                }
            }
            return out;
        }

        let local = tools::tool_catalog();
        for spec in local {
            seen.insert(spec.name.to_string());
            if let Ok(v) = serde_json::to_value(spec) {
                out.push(v);
            }
        }

        if let Some(ref up) = self.upstream {
            let upstream_tools = up.cached_or_fetch_tools().await;
            for tool in upstream_tools {
                let name = tool
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("")
                    .to_string();
                if !name.is_empty() && seen.insert(name) {
                    out.push(tool);
                }
            }
        }
        out
    }

    pub async fn handle_rpc(
        &self,
        session_id: Option<&str>,
        req: JsonRpcRequest,
    ) -> Result<(String, Option<JsonRpcResponse>), ReaError> {
        self.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
        if req.jsonrpc != "2.0" {
            return Ok((
                session_id.unwrap_or("").to_string(),
                Some(JsonRpcResponse::err(
                    req.id,
                    -32600,
                    "Invalid Request: jsonrpc must be '2.0'",
                    None,
                )),
            ));
        }

        let is_notification = req.id.is_none() || req.method.starts_with("notifications/");

        match req.method.as_str() {
            "initialize" => {
                let requested_proto = req
                    .params
                    .as_ref()
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("2025-03-26");
                let client_name = req
                    .params
                    .as_ref()
                    .and_then(|p| p.get("clientInfo"))
                    .and_then(|c| c.get("name"))
                    .and_then(|n| n.as_str())
                    .map(ToString::to_string);

                let sid = self.create_session(session_id.map(ToString::to_string), client_name);
                let proto = match requested_proto {
                    "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25" => requested_proto,
                    _ => "2025-03-26",
                };
                if let Some(ref up) = self.upstream {
                    if self.config.upstream_primary {
                        let _ = up.ensure_session().await;
                    }
                }
                let up_status = if self.config.upstream_primary {
                    match self.upstream {
                        Some(ref up) => Some(up.status().await),
                        None => None,
                    }
                } else {
                    None
                };
                let capabilities = if self.upstream.is_some() {
                    let mut caps = up_status
                        .as_ref()
                        .and_then(|st| st.capabilities.clone())
                        .and_then(|v| v.as_object().cloned())
                        .unwrap_or_default();
                    caps.entry("tools".to_string())
                        .or_insert_with(|| json!({ "listChanged": false }));
                    caps.entry("prompts".to_string())
                        .or_insert_with(|| json!({ "listChanged": false }));
                    caps.entry("resources".to_string())
                        .or_insert_with(|| json!({ "subscribe": false, "listChanged": false }));
                    caps.entry("completions".to_string())
                        .or_insert_with(|| json!({}));
                    caps.entry("logging".to_string())
                        .or_insert_with(|| json!({}));
                    Value::Object(caps)
                } else {
                    json!({
                        "tools": { "listChanged": false }
                    })
                };
                let server_info = if let Some(ref st) = up_status {
                    json!({
                        "name": st.server_name.clone().unwrap_or_else(|| "rea".to_string()),
                        "version": st.server_version.clone().unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string())
                    })
                } else {
                    json!({
                        "name": "rea-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    })
                };
                let instructions = up_status
                    .and_then(|st| st.instructions)
                    .unwrap_or_else(|| {
                        if self.config.upstream_primary {
                            "Genuine morluto/rea (rea-agents) MCP server hosted behind rea-mcp cloud gateway (plus upload_binary, open_binary_url, update_rea cloud helpers).".to_string()
                        } else {
                            "Unified REA MCP Gateway: Rust fast static engine + persistent Ghidra 12.2 bridge + remote binary upload + full upstream morluto/rea (rea-agents) toolset.".to_string()
                        }
                    });
                let result = json!({
                    "protocolVersion": proto,
                    "capabilities": capabilities,
                    "serverInfo": server_info,
                    "instructions": instructions
                });
                Ok((sid, Some(JsonRpcResponse::ok(req.id, result))))
            }
            "notifications/initialized" => {
                let sid = self.get_or_ensure_session(session_id)?;
                Ok((sid, None))
            }
            "notifications/cancelled" => {
                let sid = self.get_or_ensure_session(session_id)?;
                if let Some(ref up) = self.upstream {
                    up.notify_upstream("notifications/cancelled", req.params)
                        .await;
                }
                Ok((sid, None))
            }
            "ping" => {
                let sid = self.get_or_ensure_session(session_id)?;
                Ok((sid, Some(JsonRpcResponse::ok(req.id, json!({})))))
            }
            "tools/list" => {
                let sid = self.get_or_ensure_session(session_id)?;
                let tools = self.merged_tools_list().await;
                Ok((
                    sid,
                    Some(JsonRpcResponse::ok(req.id, json!({ "tools": tools }))),
                ))
            }
            "prompts/list"
            | "prompts/get"
            | "resources/list"
            | "resources/read"
            | "resources/templates/list"
            | "completion/complete"
            | "logging/setLevel" => {
                let sid = self.get_or_ensure_session(session_id)?;
                if let Some(ref up) = self.upstream {
                    match up
                        .forward_rpc(&req.method, req.params, Duration::from_secs(30))
                        .await
                    {
                        Ok(res) => Ok((sid, Some(JsonRpcResponse::ok(req.id, res)))),
                        Err(ReaError::UpstreamRpc {
                            code,
                            message,
                            data,
                        }) => {
                            self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                            self.metrics
                                .upstream_errors_total
                                .fetch_add(1, Ordering::Relaxed);
                            Ok((sid, Some(JsonRpcResponse::err(req.id, code, message, data))))
                        }
                        Err(e) => {
                            self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                            Ok((
                                sid,
                                Some(JsonRpcResponse::err(req.id, -32603, e.to_string(), None)),
                            ))
                        }
                    }
                } else {
                    Ok((
                        sid,
                        Some(JsonRpcResponse::err(
                            req.id,
                            -32601,
                            format!("Method not found (no upstream configured): {}", req.method),
                            None,
                        )),
                    ))
                }
            }
            "tools/call" => {
                let sid = self.get_or_ensure_session(session_id)?;
                self.metrics
                    .tool_calls_total
                    .fetch_add(1, Ordering::Relaxed);
                let params = req.params.unwrap_or_else(|| json!({}));
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                if name.is_empty() {
                    self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                    return Ok((
                        sid,
                        Some(JsonRpcResponse::err(
                            req.id,
                            -32602,
                            "Missing tool name in params.name",
                            None,
                        )),
                    ));
                }

                let mcp_payload =
                    match tools::dispatch_tool_or_upstream(self, &sid, name, arguments).await {
                        Ok(tools::ToolOutcome::LocalValue(val)) => {
                            let text = serde_json::to_string_pretty(&val)
                                .unwrap_or_else(|_| val.to_string());
                            json!({
                                "content": [{ "type": "text", "text": text }],
                                "structuredContent": val,
                                "isError": false
                            })
                        }
                        Ok(tools::ToolOutcome::RawMcpEnvelope(raw_envelope)) => {
                            if raw_envelope.get("isError").and_then(|v| v.as_bool()) == Some(true) {
                                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                                self.metrics
                                    .upstream_errors_total
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            raw_envelope
                        }
                        Err(err) => {
                            self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                            if matches!(err, ReaError::UpstreamRpc { .. }) {
                                self.metrics
                                    .upstream_errors_total
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            let err_val = err.to_mcp_error_value();
                            let text = serde_json::to_string_pretty(&err_val)
                                .unwrap_or_else(|_| err_val.to_string());
                            json!({
                                "content": [{ "type": "text", "text": text }],
                                "structuredContent": err_val,
                                "isError": true
                            })
                        }
                    };
                if is_notification {
                    Ok((sid, None))
                } else {
                    Ok((sid, Some(JsonRpcResponse::ok(req.id, mcp_payload))))
                }
            }
            other => {
                let sid = self.get_or_ensure_session(session_id).unwrap_or_default();
                if is_notification {
                    Ok((sid, None))
                } else {
                    self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                    Ok((
                        sid,
                        Some(JsonRpcResponse::err(
                            req.id,
                            -32601,
                            format!("Method not found: {other}"),
                            None,
                        )),
                    ))
                }
            }
        }
    }
}
