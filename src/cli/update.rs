use crate::error::ReaError;
use crate::mcp::upstream::UpstreamMcpBridge;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::process::Command;
use tracing::{info, warn};
use uuid::Uuid;

pub const DEFAULT_NPM_REGISTRY: &str = "https://registry.npmjs.org";
pub const REA_PACKAGE_NAME: &str = "rea-agents";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NpmPackageInfo {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_engine: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tarball: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReaDoctorSummary {
    pub healthy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools_observed: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct UpdateOptions {
    pub prefix: PathBuf,
    pub version: String,
    pub registry_url: Option<String>,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateReport {
    pub package: String,
    pub requested_version: String,
    pub target_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_version: Option<String>,
    pub update_available: bool,
    pub updated: bool,
    pub reloaded: bool,
    pub check_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_engine: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doctor: Option<ReaDoctorSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_tools_count: Option<usize>,
}

fn semver_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?$")
            .expect("valid semver regex")
    })
}

pub fn validate_version_spec(spec: &str) -> Result<String, ReaError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed == "latest" {
        return Ok("latest".to_string());
    }
    if trimmed.len() <= 64 && semver_regex().is_match(trimmed) {
        return Ok(trimmed.to_string());
    }
    Err(ReaError::InvalidInput(format!(
        "invalid rea-agents version specifier '{trimmed}'; expected 'latest' or semver (e.g. 7.1.0)"
    )))
}

pub fn infer_prefix_from_rea_bin(rea_bin: &Path) -> Option<PathBuf> {
    // Do NOT canonicalize `rea_bin`, because `node_modules/.bin/rea` is typically a symlink
    // pointing inside `node_modules/rea-agents/...`.
    let file_name = rea_bin.file_name()?.to_str()?;
    if !matches!(file_name, "rea" | "rea.cmd" | "rea.exe") {
        return None;
    }
    let bin_dir = rea_bin.parent()?;
    if bin_dir.file_name()?.to_str()? != ".bin" {
        return None;
    }
    let node_modules_dir = bin_dir.parent()?;
    if node_modules_dir.file_name()?.to_str()? != "node_modules" {
        return None;
    }
    let prefix = node_modules_dir.parent()?;
    if prefix.as_os_str().is_empty() {
        Some(PathBuf::from("."))
    } else {
        Some(prefix.to_path_buf())
    }
}

pub fn read_installed_version(prefix: &Path) -> Option<String> {
    let pkg_path = prefix
        .join("node_modules")
        .join(REA_PACKAGE_NAME)
        .join("package.json");
    let raw = std::fs::read_to_string(pkg_path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    val.get("version")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

pub fn resolve_registry_base(override_url: Option<&str>) -> String {
    if let Some(u) = override_url.map(str::trim).filter(|s| !s.is_empty()) {
        return u.trim_end_matches('/').to_string();
    }
    if let Ok(env_url) = std::env::var("REA_NPM_REGISTRY_URL") {
        let trimmed = env_url.trim();
        if !trimmed.is_empty() {
            return trimmed.trim_end_matches('/').to_string();
        }
    }
    DEFAULT_NPM_REGISTRY.to_string()
}

pub async fn fetch_npm_package_info(
    registry_base: &str,
    version_spec: &str,
) -> Result<NpmPackageInfo, ReaError> {
    let validated = validate_version_spec(version_spec)?;
    let base = registry_base.trim_end_matches('/');
    let url = format!("{base}/{REA_PACKAGE_NAME}/{validated}");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("rea-mcp/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| ReaError::Internal(format!("npm http client init failed: {e}")))?;

    let resp = client
        .get(&url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| ReaError::Internal(format!("npm registry query failed ({url}): {e}")))?;

    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(ReaError::NotFound(format!(
            "package '{REA_PACKAGE_NAME}@{validated}' not found in npm registry"
        )));
    }
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(ReaError::Internal(format!(
            "npm registry returned HTTP {status}: {body}"
        )));
    }

    let doc: Value = resp
        .json()
        .await
        .map_err(|e| ReaError::Internal(format!("invalid npm registry JSON: {e}")))?;

    let raw_version = doc
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ReaError::Internal("npm metadata missing 'version' field".to_string()))?;
    let exact_version = validate_version_spec(raw_version)?;
    if exact_version == "latest" {
        return Err(ReaError::Internal(
            "npm metadata returned invalid version 'latest'".to_string(),
        ));
    }

    let name = doc
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(REA_PACKAGE_NAME)
        .to_string();
    let node_engine = doc
        .get("engines")
        .and_then(|e| e.get("node"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let tarball = doc
        .get("dist")
        .and_then(|d| d.get("tarball"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);

    Ok(NpmPackageInfo {
        name,
        version: exact_version,
        node_engine,
        tarball,
    })
}

fn locate_rea_bin(prefix: &Path) -> Option<PathBuf> {
    let bin_dir = prefix.join("node_modules").join(".bin");
    for candidate in ["rea", "rea.cmd", "rea.exe"] {
        let path = bin_dir.join(candidate);
        if path.exists() {
            return Some(path);
        }
    }
    None
}

pub async fn run_rea_doctor(prefix: &Path) -> Result<ReaDoctorSummary, ReaError> {
    let rea_bin = locate_rea_bin(prefix).ok_or_else(|| {
        ReaError::NotFound(format!(
            "rea executable not found under '{}'",
            prefix.join("node_modules/.bin").display()
        ))
    })?;

    let mut cmd = Command::new(&rea_bin);
    cmd.args(["mcp", "doctor", "--json"])
        .env("NPM_CONFIG_UPDATE_NOTIFIER", "false")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = tokio::time::timeout(Duration::from_secs(30), cmd.output())
        .await
        .map_err(|_| ReaError::Timeout("timed out running 'rea mcp doctor --json'".to_string()))?
        .map_err(|e| ReaError::Internal(format!("failed to execute rea doctor: {e}")))?;

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(ReaError::Internal(format!(
            "rea mcp doctor failed ({}): {} {}",
            output.status,
            stderr_str.trim(),
            stdout_str.trim()
        )));
    }

    let doc: Value = serde_json::from_str(&stdout_str).map_err(|e| {
        ReaError::Internal(format!(
            "invalid JSON from rea mcp doctor: {e} (output: {})",
            stdout_str.trim()
        ))
    })?;

    let healthy = doc
        .get("healthy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !healthy {
        return Err(ReaError::Internal(format!(
            "rea mcp doctor reported healthy=false: {doc}"
        )));
    }

    let server_version = doc
        .get("server")
        .and_then(|s| s.get("version"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let protocol_version = doc
        .get("server")
        .and_then(|s| s.get("protocol_version"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let tools_observed = doc
        .get("inventory")
        .and_then(|i| i.get("tools"))
        .and_then(|t| t.get("observed"))
        .and_then(|v| v.as_u64());

    Ok(ReaDoctorSummary {
        healthy,
        server_version,
        protocol_version,
        tools_observed,
    })
}

pub async fn check_for_rea_update(
    registry_base: &str,
    version_spec: &str,
    installed_version: Option<String>,
    prefix: Option<&Path>,
) -> Result<UpdateReport, ReaError> {
    let requested_version = validate_version_spec(version_spec)?;
    let info = fetch_npm_package_info(registry_base, &requested_version).await?;
    let previous_version = installed_version.or_else(|| prefix.and_then(read_installed_version));
    let update_available = previous_version.as_deref() != Some(info.version.as_str());

    Ok(UpdateReport {
        package: info.name,
        requested_version,
        target_version: info.version,
        previous_version: previous_version.clone(),
        current_version: previous_version,
        update_available,
        updated: false,
        reloaded: false,
        check_only: true,
        prefix: prefix.map(|p| p.display().to_string()),
        node_engine: info.node_engine,
        doctor: None,
        upstream_tools_count: None,
    })
}

pub async fn install_and_activate_rea(
    opts: UpdateOptions,
    upstream: Option<&UpstreamMcpBridge>,
) -> Result<UpdateReport, ReaError> {
    let requested_version = validate_version_spec(&opts.version)?;
    let registry_base = resolve_registry_base(opts.registry_url.as_deref());
    let info = fetch_npm_package_info(&registry_base, &requested_version).await?;

    let live_ver = match upstream {
        Some(up) => up.status().await.server_version,
        None => None,
    };
    let previous_version = read_installed_version(&opts.prefix).or(live_ver);
    let update_available = previous_version.as_deref() != Some(info.version.as_str());

    if !opts.force && !update_available {
        let up_tools = match upstream {
            Some(up) => Some(up.status().await.cached_tools_count),
            None => None,
        };
        return Ok(UpdateReport {
            package: info.name,
            requested_version,
            target_version: info.version,
            previous_version: previous_version.clone(),
            current_version: previous_version,
            update_available: false,
            updated: false,
            reloaded: false,
            check_only: false,
            prefix: Some(opts.prefix.display().to_string()),
            node_engine: info.node_engine,
            doctor: None,
            upstream_tools_count: up_tools,
        });
    }

    let parent = opts
        .prefix
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let tx_id = Uuid::new_v4().simple().to_string();
    let staging = parent.join(format!(".rea-staging-{tx_id}"));
    let backup = parent.join(format!(".rea-backup-{tx_id}"));
    std::fs::create_dir_all(&staging)?;

    info!(
        "Staging {}@{} into '{}' via npm...",
        REA_PACKAGE_NAME,
        info.version,
        staging.display()
    );

    let pkg_spec = format!("{REA_PACKAGE_NAME}@{}", info.version);
    let mut npm_cmd = Command::new("npm");
    npm_cmd
        .args([
            "install",
            "--prefix",
            &staging.to_string_lossy(),
            "--no-audit",
            "--no-fund",
            "--ignore-scripts",
            "--save-exact",
        ])
        .arg(&pkg_spec);
    if registry_base != DEFAULT_NPM_REGISTRY {
        npm_cmd.args(["--registry", &registry_base]);
    }
    npm_cmd
        .env("NPM_CONFIG_UPDATE_NOTIFIER", "false")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let install_out = match tokio::time::timeout(Duration::from_secs(180), npm_cmd.output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(ReaError::Internal(format!(
                "failed to run npm install: {e}"
            )));
        }
        Err(_) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(ReaError::Timeout(
                "timed out running npm install for rea-agents".to_string(),
            ));
        }
    };

    if !install_out.status.success() {
        let stderr = String::from_utf8_lossy(&install_out.stderr);
        let stdout = String::from_utf8_lossy(&install_out.stdout);
        let _ = std::fs::remove_dir_all(&staging);
        return Err(ReaError::Internal(format!(
            "npm install {pkg_spec} failed ({}): {} {}",
            install_out.status,
            stderr.trim(),
            stdout.trim()
        )));
    }

    let doctor = match run_rea_doctor(&staging).await {
        Ok(d) => d,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e);
        }
    };

    if let Some(up) = upstream {
        up.shutdown().await;
    }

    let had_existing = opts.prefix.exists();
    if had_existing {
        if let Err(e) = std::fs::rename(&opts.prefix, &backup) {
            let _ = std::fs::remove_dir_all(&staging);
            if let Some(up) = upstream {
                let _ = up.reload_upstream().await;
            }
            return Err(ReaError::Internal(format!(
                "failed to back up existing rea prefix '{}': {e}",
                opts.prefix.display()
            )));
        }
    }

    if let Err(e) = std::fs::rename(&staging, &opts.prefix) {
        if had_existing {
            let _ = std::fs::rename(&backup, &opts.prefix);
        }
        let _ = std::fs::remove_dir_all(&staging);
        if let Some(up) = upstream {
            let _ = up.reload_upstream().await;
        }
        return Err(ReaError::Internal(format!(
            "failed to activate staged rea prefix '{}': {e}",
            opts.prefix.display()
        )));
    }

    if let Some(up) = upstream {
        match up.reload_upstream().await {
            Ok(up_st) => {
                if had_existing {
                    let _ = std::fs::remove_dir_all(&backup);
                }
                let current_version = up_st
                    .server_version
                    .clone()
                    .or_else(|| read_installed_version(&opts.prefix));
                info!(
                    "Activated & reloaded upstream rea-agents {:?} ({} tools)",
                    current_version, up_st.cached_tools_count
                );
                Ok(UpdateReport {
                    package: info.name,
                    requested_version,
                    target_version: info.version,
                    previous_version,
                    current_version,
                    update_available: true,
                    updated: true,
                    reloaded: true,
                    check_only: false,
                    prefix: Some(opts.prefix.display().to_string()),
                    node_engine: info.node_engine,
                    doctor: Some(doctor),
                    upstream_tools_count: Some(up_st.cached_tools_count),
                })
            }
            Err(e) => {
                warn!("Reloading new rea-agents failed ({e}); rolling back...");
                up.shutdown().await;
                let _ = std::fs::remove_dir_all(&opts.prefix);
                if had_existing {
                    let _ = std::fs::rename(&backup, &opts.prefix);
                }
                let _ = up.reload_upstream().await;
                Err(ReaError::Internal(format!(
                    "new rea-agents failed live reload and was rolled back: {e}"
                )))
            }
        }
    } else {
        if had_existing {
            let _ = std::fs::remove_dir_all(&backup);
        }
        let current_version =
            read_installed_version(&opts.prefix).or_else(|| Some(info.version.clone()));
        Ok(UpdateReport {
            package: info.name,
            requested_version,
            target_version: info.version,
            previous_version,
            current_version,
            update_available: true,
            updated: true,
            reloaded: false,
            check_only: false,
            prefix: Some(opts.prefix.display().to_string()),
            node_engine: info.node_engine,
            doctor: Some(doctor),
            upstream_tools_count: None,
        })
    }
}
