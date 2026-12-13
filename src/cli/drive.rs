use crate::cli::client::{extract_tool_content, McpHttpClient};
use crate::error::ReaError;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct DriveTarget {
    pub name: String,
    pub procedure: String,
}

pub fn default_awss3_targets() -> Vec<DriveTarget> {
    vec![
        ("serverUdidStatus", "0xc304"),
        ("recoverByUdid", "0xfab8"),
        ("resumeVerifyFlow", "0xf71c"),
        ("refresh", "0xdc4c"),
        ("present_info", "0x10ec0"),
        ("serverUdidStatus_completion_block", "0xf5c0"),
        ("presentLoading", "0x10b60"),
        ("relinquishToGame", "0x11580"),
        ("infoClose", "0x177d0"),
    ]
    .into_iter()
    .map(|(n, p)| DriveTarget {
        name: n.to_string(),
        procedure: p.to_string(),
    })
    .collect()
}

pub fn load_targets_file(path: &Path) -> Result<Vec<DriveTarget>, ReaError> {
    let raw = std::fs::read_to_string(path)?;
    if let Ok(val) = serde_json::from_str::<Value>(&raw) {
        let mut out = Vec::new();
        if let Some(obj) = val.as_object() {
            for (k, v) in obj {
                if let Some(p) = v.as_str() {
                    out.push(DriveTarget {
                        name: k.clone(),
                        procedure: p.to_string(),
                    });
                }
            }
            return Ok(out);
        }
        if let Some(arr) = val.as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    out.push(DriveTarget {
                        name: s.replace(':', "_"),
                        procedure: s.to_string(),
                    });
                } else if let (Some(n), Some(p)) = (
                    item.get("name").and_then(|v| v.as_str()),
                    item.get("procedure").and_then(|v| v.as_str()),
                ) {
                    out.push(DriveTarget {
                        name: n.to_string(),
                        procedure: p.to_string(),
                    });
                }
            }
            return Ok(out);
        }
    }
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((n, p)) = line.split_once(':') {
            out.push(DriveTarget {
                name: n.trim().to_string(),
                procedure: p.trim().to_string(),
            });
        } else {
            out.push(DriveTarget {
                name: line.replace("0x", "fn_"),
                procedure: line.to_string(),
            });
        }
    }
    Ok(out)
}

fn save_json(
    out_dir: &Path,
    filename: &str,
    payload: &Value,
    push_results: bool,
) -> Result<(), ReaError> {
    std::fs::create_dir_all(out_dir)?;
    let path = out_dir.join(format!("{filename}.json"));
    let data = serde_json::to_string_pretty(payload)?;
    std::fs::write(&path, data)?;

    if push_results {
        let out_str = out_dir.to_string_lossy().to_string();
        let _ = Command::new("git").args(["add", "-A", &out_str]).status();
        let _ = Command::new("git")
            .args(["commit", "-qm", &format!("mcp result: {filename}")])
            .status();
        let _ = Command::new("git")
            .args(["push", "-q", "origin", "HEAD:mcp-results"])
            .status();
    }
    Ok(())
}

pub struct DriveConfig {
    pub url: String,
    pub binary: PathBuf,
    pub out_dir: PathBuf,
    pub auth_token: Option<String>,
    pub provider: String,
    pub detail: String,
    pub targets: Vec<DriveTarget>,
    pub push_results: bool,
}

pub async fn run_drive(cfg: DriveConfig) -> Result<(), ReaError> {
    let mut client = McpHttpClient::new(&cfg.url, cfg.auth_token, 1200)?;
    client.initialize("rea-mcp-drive").await?;
    eprintln!("[drive] session={:?}", client.session_id());

    let sess = client.call_tool("binary_session", json!({})).await?;
    save_json(
        &cfg.out_dir,
        "binary_session",
        &extract_tool_content(&sess),
        false,
    )?;

    let bin_str = cfg.binary.to_string_lossy().to_string();
    let opened = client
        .call_tool("open_binary", json!({ "path": bin_str }))
        .await?;
    save_json(
        &cfg.out_dir,
        "open_binary",
        &extract_tool_content(&opened),
        cfg.push_results,
    )?;

    for probe in ["binary_overview", "list_segments", "objc_classes"] {
        let res = client.call_tool(probe, json!({})).await?;
        save_json(
            &cfg.out_dir,
            probe,
            &extract_tool_content(&res),
            cfg.push_results,
        )?;
    }

    for target in cfg.targets {
        eprintln!(
            "[drive] procedure_pseudo_code {} @ {} (provider={})",
            target.name, target.procedure, cfg.provider
        );
        let res = client
            .call_tool(
                "procedure_pseudo_code",
                json!({
                    "procedure": target.procedure,
                    "detail": cfg.detail,
                    "provider": cfg.provider
                }),
            )
            .await?;
        let payload = json!({
            "addr": target.procedure,
            "result": extract_tool_content(&res)
        });
        save_json(
            &cfg.out_dir,
            &format!("pseudo_{}", target.name),
            &payload,
            cfg.push_results,
        )?;
    }

    eprintln!("[drive] done -> {}", cfg.out_dir.display());
    Ok(())
}
