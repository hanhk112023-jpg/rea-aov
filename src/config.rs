use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    Http,
    Stdio,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub transport: TransportMode,
    pub default_binary: Option<PathBuf>,
    pub allowed_root: PathBuf,
    #[serde(skip_serializing)]
    pub auth_token: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub allow_stateless_fallback: bool,
    pub cache_dir: PathBuf,
    pub upload_dir: PathBuf,
    pub ghidra_dir: Option<PathBuf>,
    pub ghidra_maxmem: String,
    pub ghidra_script_dir: PathBuf,
    pub ghidra_timeout_sec: u64,
    pub ghidra_startup_timeout_sec: u64,
    pub preload_ghidra: bool,
    pub upstream_mcp_url: Option<String>,
    pub upstream_rea_bin: Option<PathBuf>,
    pub upstream_port: u16,
    pub upstream_primary: bool,
    pub max_body_bytes: usize,
    pub max_upload_bytes: usize,
    pub npm_registry_url: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let cache_dir = std::env::var_os("REA_CACHE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| cwd.join("rea-cache"));
        let upload_dir = std::env::var_os("REA_UPLOAD_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| cache_dir.join("uploads"));
        let ghidra_dir = std::env::var_os("GHIDRA_INSTALL_DIR").map(PathBuf::from);
        let ghidra_maxmem =
            std::env::var("GHIDRA_HEADLESS_MAXMEM").unwrap_or_else(|_| "6G".to_string());
        let ghidra_script_dir = std::env::var_os("REA_GHIDRA_SCRIPT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| cwd.join("ghidra"));
        let auth_token = std::env::var("MCP_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let upstream_mcp_url = std::env::var("UPSTREAM_MCP_URL")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let upstream_rea_bin = std::env::var_os("UPSTREAM_REA_BIN").map(PathBuf::from);
        let npm_registry_url = std::env::var("REA_NPM_REGISTRY_URL")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let max_body_mb: usize = std::env::var("REA_MAX_BODY_MB")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(1024)
            .max(4);
        let max_upload_mb: usize = std::env::var("REA_MAX_UPLOAD_MB")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(1024)
            .max(1);

        Self {
            host: "127.0.0.1".to_string(),
            port: 8765,
            transport: TransportMode::Http,
            default_binary: None,
            allowed_root: cwd,
            auth_token,
            allowed_hosts: Vec::new(),
            allow_stateless_fallback: true,
            cache_dir,
            upload_dir,
            ghidra_dir,
            ghidra_maxmem,
            ghidra_script_dir,
            ghidra_timeout_sec: 75,
            ghidra_startup_timeout_sec: 180,
            preload_ghidra: false,
            upstream_mcp_url,
            upstream_rea_bin,
            upstream_port: 8766,
            upstream_primary: std::env::var("REA_UPSTREAM_PRIMARY")
                .ok()
                .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                .unwrap_or(false),
            max_body_bytes: max_body_mb.saturating_mul(1024 * 1024),
            max_upload_bytes: max_upload_mb.saturating_mul(1024 * 1024),
            npm_registry_url,
        }
    }
}
