use crate::error::ReaError;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub struct McpHttpClient {
    base_url: String,
    http: reqwest::Client,
    auth_token: Option<String>,
    session_id: Option<String>,
    seq: AtomicU64,
}

impl McpHttpClient {
    pub fn new(
        base_url: impl Into<String>,
        auth_token: Option<String>,
        timeout_sec: u64,
    ) -> Result<Self, ReaError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_sec.max(30)))
            .build()
            .map_err(|e| ReaError::Internal(format!("reqwest client init failed: {e}")))?;
        Ok(Self {
            base_url: base_url.into(),
            http,
            auth_token,
            session_id: None,
            seq: AtomicU64::new(1),
        })
    }

    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    pub async fn health(&self) -> Result<Value, ReaError> {
        let health_url = if let Some(prefix) = self.base_url.strip_suffix("/mcp") {
            format!("{prefix}/health")
        } else {
            format!("{}/health", self.base_url.trim_end_matches('/'))
        };
        let resp = self
            .http
            .get(&health_url)
            .send()
            .await
            .map_err(|e| ReaError::Internal(format!("health request failed: {e}")))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| ReaError::Internal(format!("health body failed: {e}")))?;
        if !status.is_success() {
            return Err(ReaError::Internal(format!("HTTP {status}: {text}")));
        }
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text })))
    }

    pub async fn initialize(&mut self, client_name: &str) -> Result<Value, ReaError> {
        let params = json!({
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": client_name, "version": env!("CARGO_PKG_VERSION") }
        });
        let (_, val) = self.rpc("initialize", Some(params), false).await?;
        let _ = self.rpc("notifications/initialized", None, true).await;
        Ok(val)
    }

    pub async fn list_tools(&mut self) -> Result<Value, ReaError> {
        let (_, val) = self.rpc("tools/list", Some(json!({})), false).await?;
        Ok(val)
    }

    pub async fn call_tool(&mut self, name: &str, arguments: Value) -> Result<Value, ReaError> {
        let params = json!({ "name": name, "arguments": arguments });
        let (status, val) = self.rpc("tools/call", Some(params.clone()), false).await?;
        if status == 404 {
            self.session_id = None;
            self.initialize("rea-mcp-cli").await?;
            let (_, retry_val) = self.rpc("tools/call", Some(params), false).await?;
            return Ok(retry_val);
        }
        Ok(val)
    }

    pub async fn rpc(
        &mut self,
        method: &str,
        params: Option<Value>,
        notify: bool,
    ) -> Result<(u16, Value), ReaError> {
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
        if let Some(ref sid) = self.session_id {
            if let Ok(hv) = HeaderValue::from_str(sid) {
                headers.insert("mcp-session-id", hv);
            }
        }
        if let Some(ref tok) = self.auth_token {
            if let Ok(hv) = HeaderValue::from_str(&format!("Bearer {tok}")) {
                headers.insert(AUTHORIZATION, hv);
            }
        }

        let resp = self
            .http
            .post(&self.base_url)
            .headers(headers)
            .json(&body)
            .send()
            .await
            .map_err(|e| ReaError::Internal(format!("MCP HTTP POST failed: {e}")))?;

        let status = resp.status().as_u16();
        if let Some(sid) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
        {
            self.session_id = Some(sid.to_string());
        }

        let raw = resp
            .text()
            .await
            .map_err(|e| ReaError::Internal(format!("MCP HTTP response body failed: {e}")))?;
        if raw.trim().is_empty() {
            return Ok((status, json!({})));
        }

        let parsed = parse_json_or_sse(&raw);
        Ok((status, parsed))
    }
}

pub fn parse_json_or_sse(raw: &str) -> Value {
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        return v;
    }
    let mut events = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(data) = trimmed.strip_prefix("data:") {
            let payload = data.trim();
            if let Ok(v) = serde_json::from_str::<Value>(payload) {
                events.push(v);
            }
        }
    }
    if events.len() == 1 {
        events.into_iter().next().unwrap_or(Value::Null)
    } else if !events.is_empty() {
        Value::Array(events)
    } else {
        json!({ "raw": raw })
    }
}

pub fn extract_tool_content(rpc_val: &Value) -> Value {
    let target = if let Some(arr) = rpc_val.as_array() {
        arr.first().unwrap_or(rpc_val)
    } else {
        rpc_val
    };
    if let Some(res) = target.get("result") {
        if let Some(sc) = res.get("structuredContent") {
            return sc.clone();
        }
        if let Some(content) = res.get("content").and_then(|c| c.as_array()) {
            for item in content {
                if item.get("type").and_then(|t| t.as_str()) == Some("text") {
                    if let Some(txt) = item.get("text").and_then(|t| t.as_str()) {
                        return serde_json::from_str(txt)
                            .unwrap_or_else(|_| Value::String(txt.to_string()));
                    }
                }
            }
        }
        return res.clone();
    }
    target.clone()
}
