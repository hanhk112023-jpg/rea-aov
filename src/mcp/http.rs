use crate::error::ReaError;
use crate::mcp::types::{JsonRpcRequest, JsonRpcResponse};
use crate::mcp::McpServerState;
use async_stream::stream;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tower_http::cors::{Any, CorsLayer};

pub fn build_router(state: Arc<McpServerState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any)
        .expose_headers([HeaderName::from_static("mcp-session-id")]);
    let max_body_bytes = state.config.max_body_bytes;

    Router::new()
        .route("/mcp", post(mcp_post).get(mcp_get).delete(mcp_delete))
        .route("/health", get(health_handler))
        .route("/metrics", get(metrics_handler))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(cors)
        .with_state(state)
}

use axum::http::header::HeaderName;

fn check_auth(
    state: &McpServerState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if !state.config.allowed_hosts.is_empty() {
        let host_hdr = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let host_only = host_hdr.split(':').next().unwrap_or(host_hdr);
        let allowed = state
            .config
            .allowed_hosts
            .iter()
            .any(|h| h == host_hdr || h == host_only);
        if !allowed {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"error": "host_not_allowed", "host": host_hdr})),
            ));
        }
    }

    if let Some(ref expected) = state.config.auth_token {
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| {
                s.strip_prefix("Bearer ")
                    .or_else(|| s.strip_prefix("bearer "))
            });
        if provided != Some(expected.as_str()) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized"})),
            ));
        }
    }
    Ok(())
}

async fn mcp_post(
    State(state): State<Arc<McpServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp.into_response();
    }

    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            let err_resp = JsonRpcResponse::err(None, -32700, format!("Parse error: {e}"), None);
            return (StatusCode::BAD_REQUEST, Json(err_resp)).into_response();
        }
    };

    let req_session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json");
    let prefers_sse_only =
        accept.contains("text/event-stream") && !accept.contains("application/json");

    let req_id_fallback = req.id.clone();
    let rpc_res = if req.jsonrpc == "2.0"
        && req.method == "tools/call"
        && req.id.is_some()
        && accept.contains("text/event-stream")
    {
        let pre_sid = match state.get_or_ensure_session(req_session_id) {
            Ok(s) => s,
            Err(ReaError::SessionNotFound(msg)) => {
                return (StatusCode::NOT_FOUND, Json(json!({"error": msg}))).into_response();
            }
            Err(err) => {
                let rpc_err = JsonRpcResponse::err(
                    req.id,
                    -32603,
                    err.to_string(),
                    Some(err.to_mcp_error_value()),
                );
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(rpc_err)).into_response();
            }
        };
        let req_id_for_err = req.id.clone();
        let state_bg = Arc::clone(&state);
        let sid_bg = pre_sid.clone();
        let mut rpc_fut = Box::pin(async move { state_bg.handle_rpc(Some(&sid_bg), req).await });
        tokio::select! {
            res = &mut rpc_fut => res,
            _ = tokio::time::sleep(Duration::from_secs(20)) => {
                let s = stream! {
                    yield Ok::<Event, Infallible>(Event::default().comment("keepalive"));
                    let mut interval = tokio::time::interval(Duration::from_secs(15));
                    interval.tick().await;
                    loop {
                        tokio::select! {
                            res = &mut rpc_fut => {
                                let payload = match res {
                                    Ok((_, Some(rpc_resp))) => serde_json::to_string(&rpc_resp).unwrap_or_default(),
                                    Ok((_, None)) => String::new(),
                                    Err(err) => {
                                        let rpc_err = JsonRpcResponse::err(
                                            req_id_for_err.clone(),
                                            -32603,
                                            err.to_string(),
                                            Some(err.to_mcp_error_value()),
                                        );
                                        serde_json::to_string(&rpc_err).unwrap_or_default()
                                    }
                                };
                                if !payload.is_empty() {
                                    yield Ok::<Event, Infallible>(Event::default().event("message").data(payload));
                                }
                                break;
                            }
                            _ = interval.tick() => {
                                yield Ok::<Event, Infallible>(Event::default().comment("keepalive"));
                            }
                        }
                    }
                };
                let mut resp = Sse::new(s).into_response();
                if let Ok(hv) = HeaderValue::from_str(&pre_sid) {
                    resp.headers_mut().insert("mcp-session-id", hv);
                }
                return resp;
            }
        }
    } else {
        state.handle_rpc(req_session_id, req).await
    };

    match rpc_res {
        Ok((sid, None)) => {
            let mut resp = StatusCode::ACCEPTED.into_response();
            if let Ok(hv) = HeaderValue::from_str(&sid) {
                resp.headers_mut().insert("mcp-session-id", hv);
            }
            resp
        }
        Ok((sid, Some(rpc_resp))) => {
            if prefers_sse_only {
                let json_line = serde_json::to_string(&rpc_resp).unwrap_or_default();
                let s = stream! {
                    yield Ok::<Event, Infallible>(Event::default().event("message").data(json_line));
                };
                let mut resp = Sse::new(s).into_response();
                if let Ok(hv) = HeaderValue::from_str(&sid) {
                    resp.headers_mut().insert("mcp-session-id", hv);
                }
                resp
            } else {
                let mut resp = (StatusCode::OK, Json(rpc_resp)).into_response();
                if let Ok(hv) = HeaderValue::from_str(&sid) {
                    resp.headers_mut().insert("mcp-session-id", hv);
                }
                resp
            }
        }
        Err(ReaError::SessionNotFound(msg)) => {
            (StatusCode::NOT_FOUND, Json(json!({"error": msg}))).into_response()
        }
        Err(err) => {
            let rpc_err = JsonRpcResponse::err(
                req_id_fallback,
                -32603,
                err.to_string(),
                Some(err.to_mcp_error_value()),
            );
            (StatusCode::INTERNAL_SERVER_ERROR, Json(rpc_err)).into_response()
        }
    }
}

async fn mcp_get(State(state): State<Arc<McpServerState>>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp.into_response();
    }
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if accept.contains("text/event-stream") {
        let s = stream! {
            let mut interval = tokio::time::interval(Duration::from_secs(20));
            loop {
                interval.tick().await;
                yield Ok::<Event, Infallible>(Event::default().comment("keepalive"));
            }
        };
        return Sse::new(s)
            .keep_alive(KeepAlive::new().interval(Duration::from_secs(20)))
            .into_response();
    }

    // Bare GET probe: returns 200 OK without creating or evicting any session
    (
        StatusCode::OK,
        Json(json!({
            "service": "rea-mcp",
            "version": env!("CARGO_PKG_VERSION"),
            "transport": "streamable-http",
            "sessions": state.sessions.len(),
            "status": "ok"
        })),
    )
        .into_response()
}

async fn mcp_delete(State(state): State<Arc<McpServerState>>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp.into_response();
    }
    if let Some(sid) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
        state.sessions.remove(sid.trim());
    }
    (StatusCode::OK, Json(json!({"closed": true}))).into_response()
}

#[derive(Debug, Default, Deserialize)]
struct HealthQuery {
    #[serde(default)]
    probe: Option<String>,
}

async fn health_handler(
    State(state): State<Arc<McpServerState>>,
    Query(query): Query<HealthQuery>,
) -> Response {
    let probe_upstream = matches!(
        query.probe.as_deref(),
        Some("1") | Some("true") | Some("yes")
    );
    let ghidra = state.ghidra.status().await;
    let mut http_status = StatusCode::OK;
    let mut overall = "ok";
    let upstream = match state.upstream {
        Some(ref up) => {
            let mut st = up.status().await;
            if probe_upstream {
                match up.ping_upstream(Duration::from_secs(5)).await {
                    Ok(()) => st.ping_ok = Some(true),
                    Err(e) => {
                        st.ping_ok = Some(false);
                        st.last_error = Some(e.to_string());
                        http_status = StatusCode::SERVICE_UNAVAILABLE;
                        overall = "degraded";
                    }
                }
            }
            Some(st)
        }
        None => None,
    };
    let default_bin = state.default_loaded_binary().map(|b| {
        json!({
            "path": b.path.display().to_string(),
            "sha256": b.sha256,
            "procedures": b.procedures.len()
        })
    });
    (
        http_status,
        Json(json!({
            "status": overall,
            "service": "rea-mcp",
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_sec": chrono::Utc::now().signed_duration_since(state.metrics.started_at).num_seconds(),
            "active_sessions": state.sessions.len(),
            "default_binary": default_bin,
            "ghidra": ghidra,
            "upstream": upstream,
            "limits": {
                "max_body_bytes": state.config.max_body_bytes,
                "max_upload_bytes": state.config.max_upload_bytes
            },
            "cache": state.cache.stats()
        })),
    )
        .into_response()
}

async fn metrics_handler(State(state): State<Arc<McpServerState>>) -> Json<serde_json::Value> {
    let upstream_restarts = state.upstream.as_ref().map(|u| u.restarts()).unwrap_or(0);
    Json(json!({
        "started_at": state.metrics.started_at,
        "uptime_sec": chrono::Utc::now().signed_duration_since(state.metrics.started_at).num_seconds(),
        "requests_total": state.metrics.requests_total.load(Ordering::Relaxed),
        "tool_calls_total": state.metrics.tool_calls_total.load(Ordering::Relaxed),
        "errors_total": state.metrics.errors_total.load(Ordering::Relaxed),
        "upstream_errors_total": state.metrics.upstream_errors_total.load(Ordering::Relaxed),
        "upstream_restarts_total": upstream_restarts,
        "active_sessions": state.sessions.len(),
        "cache": state.cache.stats()
    }))
}
