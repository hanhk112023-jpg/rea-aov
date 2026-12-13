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
    pub ghidra_dir: Option<PathBuf>,
    pub ghidra_maxmem: String,
    pub ghidra_script_dir: PathBuf,
    pub ghidra_timeout_sec: u64,
    pub ghidra_startup_timeout_sec: u64,
    pub preload_ghidra: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let cache_dir = std::env::var_os("REA_CACHE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| cwd.join(".rea-cache"));
        let ghidra_dir = std::env::var_os("GHIDRA_INSTALL_DIR").map(PathBuf::from);
        let ghidra_maxmem =
            std::env::var("GHIDRA_HEADLESS_MAXMEM").unwrap_or_else(|_| "6G".to_string());
        let ghidra_script_dir = std::env::var_os("REA_GHIDRA_SCRIPT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| cwd.join("ghidra"));
        let auth_token = std::env::var("MCP_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());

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
            ghidra_dir,
            ghidra_maxmem,
            ghidra_script_dir,
            ghidra_timeout_sec: 120,
            ghidra_startup_timeout_sec: 180,
            preload_ghidra: false,
        }
    }
}
