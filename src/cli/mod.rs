pub mod client;
pub mod drive;
pub mod fetch;
pub mod update;

use crate::binary::LoadedBinary;
use crate::cli::client::{extract_tool_content, McpHttpClient};
use crate::cli::drive::{default_awss3_targets, load_targets_file, run_drive, DriveConfig};
use crate::cli::fetch::run_fetch;
use crate::cli::update::{
    check_for_rea_update, infer_prefix_from_rea_bin, install_and_activate_rea,
    read_installed_version, resolve_registry_base, UpdateOptions,
};
use crate::config::{ServerConfig, TransportMode};
use crate::error::ReaError;
use crate::ghidra::GhidraManager;
use crate::mcp::http::build_router;
use crate::mcp::stdio::run_stdio_server;
use crate::mcp::tools::{binary_summary_json, decompile_procedure_with_policy};
use crate::mcp::McpServerState;
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{error, info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "rea-mcp",
    version,
    about = "Rust REA MCP Server + Static Analyzer + Persistent Ghidra 12.2 Bridge"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Start the MCP server (Streamable HTTP or --stdio)
    Serve {
        #[arg(long, default_value = "127.0.0.1", env = "MCP_HOST")]
        host: String,
        #[arg(long, default_value_t = 8765, env = "MCP_PORT")]
        port: u16,
        #[arg(long, default_value_t = false)]
        stdio: bool,
        #[arg(long, env = "DEFAULT_BINARY")]
        default_binary: Option<PathBuf>,
        #[arg(long, env = "MCP_ALLOWED_ROOT")]
        allowed_root: Option<PathBuf>,
        #[arg(long, env = "MCP_AUTH_TOKEN")]
        auth_token: Option<String>,
        #[arg(long = "allowed-hosts", value_delimiter = ',')]
        allowed_hosts: Vec<String>,
        #[arg(long, env = "REA_CACHE_DIR")]
        cache_dir: Option<PathBuf>,
        #[arg(long, env = "REA_UPLOAD_DIR")]
        upload_dir: Option<PathBuf>,
        #[arg(long, env = "GHIDRA_INSTALL_DIR")]
        ghidra_dir: Option<PathBuf>,
        #[arg(long, env = "GHIDRA_HEADLESS_MAXMEM", default_value = "6G")]
        ghidra_maxmem: String,
        #[arg(long, env = "REA_GHIDRA_SCRIPT_DIR")]
        ghidra_script_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 75)]
        ghidra_timeout_sec: u64,
        #[arg(long, default_value_t = 180)]
        ghidra_startup_timeout_sec: u64,
        #[arg(long, default_value_t = false)]
        preload_ghidra: bool,
        #[arg(long, default_value_t = false)]
        no_stateless_fallback: bool,
        #[arg(long, env = "UPSTREAM_MCP_URL")]
        upstream_mcp_url: Option<String>,
        #[arg(long, env = "UPSTREAM_REA_BIN")]
        upstream_rea_bin: Option<PathBuf>,
        #[arg(long, default_value_t = 8766, env = "UPSTREAM_PORT")]
        upstream_port: u16,
        #[arg(long, default_value_t = false, env = "REA_UPSTREAM_PRIMARY")]
        upstream_primary: bool,
        #[arg(long, default_value_t = 1024, env = "REA_MAX_BODY_MB")]
        max_body_mb: usize,
        #[arg(long, default_value_t = 1024, env = "REA_MAX_UPLOAD_MB")]
        max_upload_mb: usize,
    },

    /// Talk to a running Streamable HTTP MCP server
    Client {
        url: String,
        #[arg(long, env = "MCP_AUTH_TOKEN")]
        auth_token: Option<String>,
        #[command(subcommand)]
        action: ClientAction,
    },

    /// Drive a running MCP server through target procedures and save JSON results
    Drive {
        #[arg(long, default_value = "http://127.0.0.1:8765/mcp", env = "MCP_URL")]
        url: String,
        #[arg(long, env = "BIN_PATH")]
        binary: PathBuf,
        #[arg(long, default_value = "rea-mcp-out", env = "OUT_DIR")]
        out: PathBuf,
        #[arg(long, env = "MCP_AUTH_TOKEN")]
        auth_token: Option<String>,
        #[arg(long, default_value = "auto")]
        provider: String,
        #[arg(long, default_value = "complete")]
        detail: String,
        #[arg(long)]
        targets_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        push_results: bool,
    },

    /// Inspect a binary locally without starting a server
    Inspect {
        binary: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Decompile a single procedure locally (Ghidra 12.2 bridge or native fallback)
    Decompile {
        binary: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "auto")]
        provider: String,
        #[arg(long, default_value = "complete")]
        detail: String,
        #[arg(long, env = "REA_CACHE_DIR")]
        cache_dir: Option<PathBuf>,
        #[arg(long, env = "GHIDRA_INSTALL_DIR")]
        ghidra_dir: Option<PathBuf>,
        #[arg(long, env = "GHIDRA_HEADLESS_MAXMEM", default_value = "6G")]
        ghidra_maxmem: String,
        #[arg(long, env = "REA_GHIDRA_SCRIPT_DIR")]
        ghidra_script_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 75)]
        timeout_sec: u64,
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Check Rust engine, Capstone, Java, Ghidra 12.2, RAM and disk availability
    Doctor {
        #[arg(long, default_value_t = false)]
        json: bool,
        #[arg(long, env = "GHIDRA_INSTALL_DIR")]
        ghidra_dir: Option<PathBuf>,
        #[arg(long, env = "REA_GHIDRA_SCRIPT_DIR")]
        ghidra_script_dir: Option<PathBuf>,
    },

    /// Download workflow artifacts from GitHub Actions
    Fetch {
        #[arg(long, default_value = "hanhk112023-jpg/rea-aov")]
        repo: String,
        #[arg(long)]
        run_id: Option<u64>,
        #[arg(long, default_value = "rea-mcp-artifacts")]
        out: PathBuf,
        #[arg(long)]
        token: Option<String>,
    },

    /// Check or update upstream morluto/rea (rea-agents) safely via npm + doctor gate
    UpdateRea {
        #[arg(long, env = "REA_TOOL_PREFIX")]
        prefix: Option<PathBuf>,
        #[arg(long, default_value = "latest")]
        version: String,
        #[arg(long, default_value_t = false)]
        check_only: bool,
        #[arg(long, default_value_t = false)]
        force: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ClientAction {
    Health,
    List,
    Call {
        tool: String,
        #[arg(default_value = "{}")]
        args: String,
    },
    Raw {
        method: String,
        #[arg(default_value = "{}")]
        params: String,
    },
}

pub async fn run_cli(cli: Cli) -> Result<(), ReaError> {
    match cli.command {
        Commands::Serve {
            host,
            port,
            stdio,
            default_binary,
            allowed_root,
            auth_token,
            allowed_hosts,
            cache_dir,
            upload_dir,
            ghidra_dir,
            ghidra_maxmem,
            ghidra_script_dir,
            ghidra_timeout_sec,
            ghidra_startup_timeout_sec,
            preload_ghidra,
            no_stateless_fallback,
            upstream_mcp_url,
            upstream_rea_bin,
            upstream_port,
            upstream_primary,
            max_body_mb,
            max_upload_mb,
        } => {
            let defaults = ServerConfig::default();
            let resolved_cache_dir = cache_dir.unwrap_or(defaults.cache_dir);
            let resolved_upload_dir =
                upload_dir.unwrap_or_else(|| resolved_cache_dir.join("uploads"));
            let cfg = ServerConfig {
                host,
                port,
                transport: if stdio {
                    TransportMode::Stdio
                } else {
                    TransportMode::Http
                },
                default_binary,
                allowed_root: allowed_root.unwrap_or(defaults.allowed_root),
                auth_token: auth_token
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or(defaults.auth_token),
                allowed_hosts: allowed_hosts
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                allow_stateless_fallback: !no_stateless_fallback,
                cache_dir: resolved_cache_dir,
                upload_dir: resolved_upload_dir,
                ghidra_dir: ghidra_dir.or(defaults.ghidra_dir),
                ghidra_maxmem,
                ghidra_script_dir: ghidra_script_dir.unwrap_or(defaults.ghidra_script_dir),
                ghidra_timeout_sec,
                ghidra_startup_timeout_sec,
                preload_ghidra,
                upstream_mcp_url: upstream_mcp_url.or(defaults.upstream_mcp_url),
                upstream_rea_bin: upstream_rea_bin.or(defaults.upstream_rea_bin),
                upstream_port,
                upstream_primary: upstream_primary || defaults.upstream_primary,
                max_body_bytes: max_body_mb.max(4).saturating_mul(1024 * 1024),
                max_upload_bytes: max_upload_mb.max(1).saturating_mul(1024 * 1024),
                npm_registry_url: defaults.npm_registry_url,
            };

            let state = Arc::new(McpServerState::new(cfg.clone())?);

            if let Some(ref up) = state.upstream {
                if let Err(e) = up.start_if_managed().await {
                    warn!("Upstream morluto/rea startup warning: {e}");
                } else {
                    let count = up.cached_or_fetch_tools().await.len();
                    info!("Upstream morluto/rea bridge ready ({count} upstream tools)");
                }
            }

            if cfg.transport == TransportMode::Stdio {
                run_stdio_server(state).await?;
                return Ok(());
            }

            if cfg.preload_ghidra && state.ghidra.is_available() {
                if let Some(bin) = state.default_loaded_binary() {
                    let st_clone = Arc::clone(&state);
                    tokio::spawn(async move {
                        info!("Background Ghidra warmup starting...");
                        if let Err(e) = st_clone.ghidra.warmup(&bin).await {
                            warn!("Background Ghidra warmup failed: {e}");
                        } else {
                            info!("Background Ghidra warmup completed");
                        }
                    });
                }
            }

            let addr = format!("{}:{}", cfg.host, cfg.port);
            let listener = TcpListener::bind(&addr)
                .await
                .map_err(|e| ReaError::Internal(format!("failed to bind {addr}: {e}")))?;
            info!("REA MCP server listening on http://{}", addr);

            let router = build_router(Arc::clone(&state));
            let shutdown_state = Arc::clone(&state);
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    shutdown_signal().await;
                    info!("Shutdown signal received, stopping Ghidra & upstream bridges...");
                    shutdown_state.ghidra.shutdown().await;
                    if let Some(ref up) = shutdown_state.upstream {
                        up.shutdown().await;
                    }
                })
                .await
                .map_err(|e| ReaError::Internal(format!("HTTP server error: {e}")))?;
        }

        Commands::Client {
            url,
            auth_token,
            action,
        } => {
            let mut client = McpHttpClient::new(url, auth_token, 600)?;
            match action {
                ClientAction::Health => {
                    let h = client.health().await?;
                    println!("{}", serde_json::to_string_pretty(&h)?);
                }
                ClientAction::List => {
                    client.initialize("rea-mcp-client").await?;
                    let tools = client.list_tools().await?;
                    println!("{}", serde_json::to_string_pretty(&tools)?);
                }
                ClientAction::Call { tool, args } => {
                    client.initialize("rea-mcp-client").await?;
                    let parsed_args: Value = serde_json::from_str(&args)?;
                    let res = client.call_tool(&tool, parsed_args).await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&extract_tool_content(&res))?
                    );
                }
                ClientAction::Raw { method, params } => {
                    client.initialize("rea-mcp-client").await?;
                    let parsed_params: Value = serde_json::from_str(&params)?;
                    let (status, res) = client.rpc(&method, Some(parsed_params), false).await?;
                    println!("HTTP {status}\n{}", serde_json::to_string_pretty(&res)?);
                }
            }
        }

        Commands::Drive {
            url,
            binary,
            out,
            auth_token,
            provider,
            detail,
            targets_file,
            push_results,
        } => {
            let targets = match targets_file {
                Some(p) => load_targets_file(&p)?,
                None => default_awss3_targets(),
            };
            run_drive(DriveConfig {
                url,
                binary,
                out_dir: out,
                auth_token,
                provider,
                detail,
                targets,
                push_results,
            })
            .await?;
        }

        Commands::Inspect {
            binary,
            json: as_json,
        } => {
            let bin = LoadedBinary::open(&binary)?;
            let val = json!({
                "overview": binary_summary_json(&bin),
                "libraries": bin.libraries,
                "segments": bin.segments,
                "objc_classes_sample": bin.objc_classes.iter().take(20).map(|c| json!({
                    "name": c.name,
                    "superclass": c.superclass,
                    "instance_methods": c.instance_methods.len(),
                    "class_methods": c.class_methods.len()
                })).collect::<Vec<_>>(),
                "procedures_sample": bin.procedures.iter().take(25).collect::<Vec<_>>()
            });
            if as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!(
                    "Binary: {} ({}, {}, {}, {} bytes, sha256={})",
                    bin.path.display(),
                    bin.format,
                    bin.kind,
                    bin.architecture,
                    bin.file_size,
                    &bin.sha256[..16]
                );
                println!(
                    "Segments: {} | Sections: {} | Procedures: {} | ObjC Classes: {} | Strings: {}",
                    bin.segments.len(),
                    bin.sections.len(),
                    bin.procedures.len(),
                    bin.objc_classes.len(),
                    bin.strings.len()
                );
            }
        }

        Commands::Decompile {
            binary,
            target,
            provider,
            detail,
            cache_dir,
            ghidra_dir,
            ghidra_maxmem,
            ghidra_script_dir,
            timeout_sec,
            json: as_json,
        } => {
            let mut cfg = ServerConfig::default();
            let bin_canon = std::fs::canonicalize(&binary)
                .map_err(|e| ReaError::NotFound(format!("{}: {e}", binary.display())))?;
            cfg.default_binary = Some(bin_canon.clone());
            if let Some(parent) = bin_canon.parent() {
                cfg.allowed_root = parent.to_path_buf();
            }
            if let Some(cd) = cache_dir {
                cfg.cache_dir = cd;
            }
            if ghidra_dir.is_some() {
                cfg.ghidra_dir = ghidra_dir;
            }
            cfg.ghidra_maxmem = ghidra_maxmem;
            if let Some(sd) = ghidra_script_dir {
                cfg.ghidra_script_dir = sd;
            }
            cfg.ghidra_timeout_sec = timeout_sec;

            let state = Arc::new(McpServerState::new(cfg)?);
            let bin = state
                .default_loaded_binary()
                .ok_or_else(|| ReaError::Internal("failed to load target binary".to_string()))?;
            let res = bin.resolve_procedure(&target)?;
            let out = decompile_procedure_with_policy(
                &state,
                &bin,
                &res.name,
                res.address,
                &detail,
                &provider,
                Some(timeout_sec),
            )
            .await;

            state.ghidra.shutdown().await;
            let payload = out?;

            if as_json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                let backend = payload
                    .get("backend")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let code = payload
                    .get("pseudocode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                println!(
                    "// Procedure: {} @ 0x{:x} [backend={backend}]\n{code}",
                    res.name, res.address
                );
            }
        }

        Commands::Doctor {
            json: as_json,
            ghidra_dir,
            ghidra_script_dir,
        } => {
            let mut cfg = ServerConfig::default();
            if ghidra_dir.is_some() {
                cfg.ghidra_dir = ghidra_dir;
            }
            if let Some(sd) = ghidra_script_dir {
                cfg.ghidra_script_dir = sd;
            }
            let ghidra = GhidraManager::new(cfg.clone());
            let ghidra_st = ghidra.status().await;

            let rea_prefix = cfg
                .upstream_rea_bin
                .as_deref()
                .and_then(infer_prefix_from_rea_bin);
            let rea_agents_ver = rea_prefix.as_deref().and_then(read_installed_version);
            let mem_info = std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("MemAvailable:"))
                    .map(ToString::to_string)
            });
            let report = json!({
                "rea_mcp_version": env!("CARGO_PKG_VERSION"),
                "rust_static_engine": true,
                "capstone_enabled": true,
                "ghidra": ghidra_st,
                "mem_available": mem_info,
                "cache_dir": cfg.cache_dir.display().to_string(),
                "ghidra_script_dir": cfg.ghidra_script_dir.display().to_string(),
                "upstream_rea_bin": cfg.upstream_rea_bin.as_ref().map(|p| p.display().to_string()),
                "rea_agents_version": rea_agents_ver,
            });
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "rea-mcp {} | rust_static=true | capstone=true | java={} | ghidra={} | script={} | rea-agents={}",
                    env!("CARGO_PKG_VERSION"),
                    ghidra_st.java_available,
                    ghidra_st.available,
                    ghidra_st.script_exists,
                    rea_agents_ver.as_deref().unwrap_or("none"),
                );
                if let Some(m) = mem_info {
                    println!("{m}");
                }
            }
        }

        Commands::Fetch {
            repo,
            run_id,
            out,
            token,
        } => {
            run_fetch(&repo, run_id, &out, token).await?;
        }

        Commands::UpdateRea {
            prefix,
            version,
            check_only,
            force,
            json: as_json,
        } => {
            let defaults = ServerConfig::default();
            let resolved_prefix = prefix.or_else(|| {
                defaults
                    .upstream_rea_bin
                    .as_deref()
                    .and_then(infer_prefix_from_rea_bin)
            });
            let registry_base = resolve_registry_base(defaults.npm_registry_url.as_deref());
            let report = if check_only {
                check_for_rea_update(&registry_base, &version, None, resolved_prefix.as_deref())
                    .await?
            } else {
                let target_prefix =
                    resolved_prefix.unwrap_or_else(|| defaults.cache_dir.join("rea-tool"));
                install_and_activate_rea(
                    UpdateOptions {
                        prefix: target_prefix,
                        version,
                        registry_url: defaults.npm_registry_url,
                        force,
                    },
                    None,
                )
                .await?
            };

            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "rea-agents: current={} target={} update_available={} updated={} prefix={}",
                    report.current_version.as_deref().unwrap_or("none"),
                    report.target_version,
                    report.update_available,
                    report.updated,
                    report.prefix.as_deref().unwrap_or("unspecified"),
                );
            }
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            error!("ctrl_c handler error: {e}");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => error!("SIGTERM handler error: {e}"),
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
