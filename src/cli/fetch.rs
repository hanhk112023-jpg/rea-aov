use crate::error::ReaError;
use reqwest::header::{ACCEPT, AUTHORIZATION, USER_AGENT};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

pub async fn run_fetch(
    repo: &str,
    run_id: Option<u64>,
    out_dir: &Path,
    token: Option<String>,
) -> Result<(), ReaError> {
    let tok = token
        .or_else(|| std::env::var("GITHUB_TOKEN").ok())
        .or_else(|| std::env::var("GH_TOKEN").ok())
        .ok_or_else(|| {
            ReaError::InvalidInput(
                "missing GitHub token (pass --token or set GITHUB_TOKEN)".to_string(),
            )
        })?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|e| ReaError::Internal(format!("reqwest init failed: {e}")))?;

    let target_run_id = match run_id {
        Some(id) => id,
        None => {
            let runs_url = format!("https://api.github.com/repos/{repo}/actions/runs?per_page=10");
            let val: Value = client
                .get(&runs_url)
                .header(AUTHORIZATION, format!("Bearer {tok}"))
                .header(ACCEPT, "application/vnd.github+json")
                .header(USER_AGENT, "rea-mcp-fetch/0.1")
                .send()
                .await
                .map_err(|e| ReaError::Internal(e.to_string()))?
                .json()
                .await
                .map_err(|e| ReaError::Internal(e.to_string()))?;

            val.get("workflow_runs")
                .and_then(|w| w.as_array())
                .and_then(|arr| {
                    arr.iter()
                        .find(|r| r.get("conclusion").and_then(|c| c.as_str()) == Some("success"))
                })
                .and_then(|r| r.get("id").and_then(|i| i.as_u64()))
                .ok_or_else(|| {
                    ReaError::NotFound("no completed successful workflow run found".to_string())
                })?
        }
    };

    let arts_url =
        format!("https://api.github.com/repos/{repo}/actions/runs/{target_run_id}/artifacts");
    let arts_val: Value = client
        .get(&arts_url)
        .header(AUTHORIZATION, format!("Bearer {tok}"))
        .header(ACCEPT, "application/vnd.github+json")
        .header(USER_AGENT, "rea-mcp-fetch/0.1")
        .send()
        .await
        .map_err(|e| ReaError::Internal(e.to_string()))?
        .json()
        .await
        .map_err(|e| ReaError::Internal(e.to_string()))?;

    let artifact_id = arts_val
        .get("artifacts")
        .and_then(|a| a.as_array())
        .and_then(|arr| arr.first())
        .and_then(|a| a.get("id").and_then(|i| i.as_u64()))
        .ok_or_else(|| {
            ReaError::NotFound(format!(
                "no artifact found for workflow run {target_run_id}"
            ))
        })?;

    let dl_url = format!("https://api.github.com/repos/{repo}/actions/artifacts/{artifact_id}/zip");
    let bytes = client
        .get(&dl_url)
        .header(AUTHORIZATION, format!("Bearer {tok}"))
        .header(ACCEPT, "application/vnd.github+json")
        .header(USER_AGENT, "rea-mcp-fetch/0.1")
        .send()
        .await
        .map_err(|e| ReaError::Internal(e.to_string()))?
        .bytes()
        .await
        .map_err(|e| ReaError::Internal(e.to_string()))?;

    std::fs::create_dir_all(out_dir)?;
    let zip_path = out_dir.join(format!("artifact_{target_run_id}_{artifact_id}.zip"));
    std::fs::write(&zip_path, &bytes)?;
    println!(
        "Downloaded run={target_run_id} artifact={artifact_id} ({} bytes) -> {}",
        bytes.len(),
        zip_path.display()
    );
    Ok(())
}
