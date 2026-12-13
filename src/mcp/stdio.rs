use crate::error::ReaError;
use crate::mcp::types::{JsonRpcRequest, JsonRpcResponse};
use crate::mcp::McpServerState;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub async fn run_stdio_server(state: Arc<McpServerState>) -> Result<(), ReaError> {
    let sid = state.create_session(Some("stdio".to_string()), Some("stdio-client".to_string()));
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp =
                    JsonRpcResponse::err(None, -32700, format!("Parse error: {e}"), None);
                let out = serde_json::to_string(&err_resp)?;
                stdout.write_all(out.as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
                continue;
            }
        };

        match state.handle_rpc(Some(&sid), req).await {
            Ok((_, Some(resp))) => {
                let out = serde_json::to_string(&resp)?;
                stdout.write_all(out.as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
            }
            Ok((_, None)) => {}
            Err(e) => {
                let err_resp = JsonRpcResponse::err(None, -32603, e.to_string(), None);
                let out = serde_json::to_string(&err_resp)?;
                stdout.write_all(out.as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
            }
        }
    }

    state.ghidra.shutdown().await;
    if let Some(ref up) = state.upstream {
        up.shutdown().await;
    }
    Ok(())
}
