pub mod protocol;

use crate::binary::disasm::disassemble_procedure;
use crate::binary::{hex_addr, parse_address, LoadedBinary};
use crate::config::ServerConfig;
use crate::error::ReaError;
use crate::ghidra::protocol::{BridgeCallee, BridgeHello, BridgeRequest, BridgeResponse};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::time::{timeout, Duration, Instant};
use tracing::{info, warn};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhidraStatus {
    pub available: bool,
    pub analyze_headless: Option<String>,
    pub script_exists: bool,
    pub bridge_running: bool,
    pub active_binary_sha256: Option<String>,
    pub project_dir: Option<String>,
    pub java_available: bool,
    pub max_mem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhidraDecompileOutput {
    pub name: String,
    pub entry_point: String,
    pub signature: String,
    pub size: u64,
    pub c_code: String,
    pub callees: Vec<BridgeCallee>,
}

pub fn validate_decompile_entry(requested_va: u64, entry_point: &str, size: u64) -> bool {
    let Ok(entry_va) = parse_address(entry_point) else {
        return false;
    };
    entry_va == requested_va
        || (entry_va <= requested_va && requested_va < entry_va.saturating_add(size.max(4)))
}

struct BridgeSession {
    sha256: String,
    project_dir: PathBuf,
    child: Option<Child>,
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
    dirty: bool,
}

impl BridgeSession {
    async fn shutdown(mut self) {
        let req = BridgeRequest {
            id: 0,
            cmd: "shutdown".to_string(),
            address: None,
            max_size: None,
            timeout_sec: None,
            name_hint: None,
            symbol_hints: Vec::new(),
        };
        if let Ok(line) = serde_json::to_string(&req) {
            let _ = timeout(Duration::from_secs(2), async {
                let _ = self.writer.write_all(line.as_bytes()).await;
                let _ = self.writer.write_all(b"\n").await;
                let _ = self.writer.flush().await;
            })
            .await;
        }
        if let Some(mut child) = self.child {
            let _ = timeout(Duration::from_secs(3), child.wait()).await;
            let _ = child.kill().await;
        }
    }
}

pub struct GhidraManager {
    config: ServerConfig,
    analyze_headless: Option<PathBuf>,
    java_available: bool,
    import_lock: Mutex<()>,
    bridge: Arc<Mutex<Option<BridgeSession>>>,
    last_error: Arc<Mutex<Option<String>>>,
    req_seq: AtomicU64,
}

impl GhidraManager {
    pub fn new(config: ServerConfig) -> Self {
        let analyze_headless = detect_analyze_headless(config.ghidra_dir.as_deref());
        let java_available = detect_java_available();
        Self {
            config,
            analyze_headless,
            java_available,
            import_lock: Mutex::new(()),
            bridge: Arc::new(Mutex::new(None)),
            last_error: Arc::new(Mutex::new(None)),
            req_seq: AtomicU64::new(1),
        }
    }

    pub fn is_available(&self) -> bool {
        self.analyze_headless.is_some() && self.java_available && self.script_path().exists()
    }

    pub async fn attach_stream_for_test(&self, sha256: &str, stream: TcpStream) {
        let _ = stream.set_nodelay(true);
        let (read_half, write_half) = stream.into_split();
        let mut guard = self.bridge.lock().await;
        *guard = Some(BridgeSession {
            sha256: sha256.to_string(),
            project_dir: PathBuf::from("/tmp/mock-ghidra"),
            child: None,
            reader: BufReader::new(read_half),
            writer: write_half,
            dirty: false,
        });
    }

    fn script_path(&self) -> PathBuf {
        self.config
            .ghidra_script_dir
            .join("ReaDecompileBridge.java")
    }

    fn project_dir_for(&self, sha256: &str) -> PathBuf {
        let prefix = &sha256[..sha256.len().min(16)];
        let candidate = self.config.cache_dir.join("ghidra").join(prefix);
        let has_dot_component = candidate.components().any(|c| {
            if let std::path::Component::Normal(os) = c {
                os.to_str().is_some_and(|s| s.starts_with('.'))
            } else {
                false
            }
        });
        if has_dot_component {
            std::env::temp_dir().join("rea-ghidra").join(prefix)
        } else {
            candidate
        }
    }

    pub async fn status(&self) -> GhidraStatus {
        let guard = self.bridge.lock().await;
        let last_err = self.last_error.lock().await.clone();
        let (running, sha, proj) = match guard.as_ref() {
            Some(s) => (
                true,
                Some(s.sha256.clone()),
                Some(s.project_dir.display().to_string()),
            ),
            None => (false, None, None),
        };
        GhidraStatus {
            available: self.is_available(),
            analyze_headless: self
                .analyze_headless
                .as_ref()
                .map(|p| p.display().to_string()),
            script_exists: self.script_path().exists(),
            bridge_running: running,
            active_binary_sha256: sha,
            project_dir: proj,
            java_available: self.java_available,
            max_mem: self.config.ghidra_maxmem.clone(),
            last_error: last_err,
        }
    }

    pub async fn warmup(&self, bin: &Arc<LoadedBinary>) -> Result<(), ReaError> {
        self.ensure_project(bin).await?;
        self.ensure_bridge_running(bin).await
    }

    pub async fn shutdown(&self) {
        let mut guard = self.bridge.lock().await;
        if let Some(session) = guard.take() {
            session.shutdown().await;
        }
    }

    async fn ensure_project(&self, bin: &LoadedBinary) -> Result<PathBuf, ReaError> {
        let headless = self.analyze_headless.as_ref().ok_or_else(|| {
            ReaError::GhidraUnavailable(
                "GHIDRA_INSTALL_DIR / analyzeHeadless not found".to_string(),
            )
        })?;
        if !self.java_available {
            return Err(ReaError::GhidraUnavailable(
                "java runtime not found in PATH or JAVA_HOME".to_string(),
            ));
        }

        let _lock = self.import_lock.lock().await;
        let proj_dir = self.project_dir_for(&bin.sha256);
        let gpr_path = proj_dir.join("rea_proj.gpr");
        let rep_path = proj_dir.join("rea_proj.rep");
        if gpr_path.exists() && rep_path.exists() {
            return Ok(proj_dir);
        }

        std::fs::create_dir_all(&proj_dir)?;
        info!(
            "Importing {} into Ghidra project {} (noanalysis)",
            bin.path.display(),
            proj_dir.display()
        );

        let mut cmd = Command::new(headless);
        cmd.arg(&proj_dir)
            .arg("rea_proj")
            .arg("-import")
            .arg(&bin.path)
            .arg("-noanalysis")
            .arg("-overwrite")
            .arg("-max-cpu")
            .arg("2")
            .env("GHIDRA_HEADLESS_MAXMEM", &self.config.ghidra_maxmem)
            .env("MAXMEM", &self.config.ghidra_maxmem)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = cmd.spawn().map_err(|e| {
            ReaError::GhidraFailed(format!("failed to spawn analyzeHeadless import: {e}"))
        })?;

        let out = timeout(
            Duration::from_secs(self.config.ghidra_startup_timeout_sec.max(120)),
            child.wait_with_output(),
        )
        .await
        .map_err(|_| ReaError::Timeout("Ghidra project import timed out".to_string()))?
        .map_err(|e| ReaError::GhidraFailed(format!("Ghidra import wait failed: {e}")))?;

        if !out.status.success() || !gpr_path.exists() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let msg = format!(
                "Ghidra import exited with {:?}: {} {}",
                out.status.code(),
                tail_str(&stdout, 600),
                tail_str(&stderr, 600)
            );
            *self.last_error.lock().await = Some(msg.clone());
            return Err(ReaError::GhidraFailed(msg));
        }

        info!("Ghidra project cached at {}", proj_dir.display());
        Ok(proj_dir)
    }

    async fn ensure_bridge_running(&self, bin: &LoadedBinary) -> Result<(), ReaError> {
        {
            let mut guard = self.bridge.lock().await;
            if let Some(existing) = guard.as_mut() {
                let alive = match existing.child.as_mut() {
                    Some(ch) => matches!(ch.try_wait(), Ok(None)),
                    None => true,
                };
                if existing.sha256 == bin.sha256 && alive && !existing.dirty {
                    return Ok(());
                }
                if let Some(old) = guard.take() {
                    old.shutdown().await;
                }
            }
        }

        let headless = self.analyze_headless.as_ref().ok_or_else(|| {
            ReaError::GhidraUnavailable(
                "GHIDRA_INSTALL_DIR / analyzeHeadless not found".to_string(),
            )
        })?;
        let script_path = self.script_path();
        if !script_path.exists() {
            return Err(ReaError::GhidraUnavailable(format!(
                "missing Ghidra bridge script at {}",
                script_path.display()
            )));
        }

        let proj_dir = self.ensure_project(bin).await?;

        let mut guard = self.bridge.lock().await;
        if let Some(existing) = guard.as_mut() {
            let alive = match existing.child.as_mut() {
                Some(ch) => matches!(ch.try_wait(), Ok(None)),
                None => true,
            };
            if existing.sha256 == bin.sha256 && alive && !existing.dirty {
                return Ok(());
            }
            if let Some(old) = guard.take() {
                old.shutdown().await;
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let token = Uuid::new_v4().simple().to_string();
        let prog_name = bin
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| ReaError::InvalidInput("invalid binary file name".to_string()))?;

        info!(
            "Starting persistent Ghidra decompile bridge for {} on loopback port {}",
            prog_name, port
        );

        let mut cmd = Command::new(headless);
        cmd.arg(&proj_dir)
            .arg("rea_proj")
            .arg("-process")
            .arg(prog_name)
            .arg("-noanalysis")
            .arg("-readOnly")
            .arg("-scriptPath")
            .arg(&self.config.ghidra_script_dir)
            .arg("-postScript")
            .arg("ReaDecompileBridge.java")
            .arg(port.to_string())
            .arg(&token)
            .env("GHIDRA_HEADLESS_MAXMEM", &self.config.ghidra_maxmem)
            .env("MAXMEM", &self.config.ghidra_maxmem)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| ReaError::GhidraFailed(format!("failed to start Ghidra bridge: {e}")))?;

        let log_buf = Arc::new(Mutex::new(String::new()));
        if let Some(stdout) = child.stdout.take() {
            let buf = Arc::clone(&log_buf);
            tokio::spawn(drain_stream_tail(stdout, "stdout", buf));
        }
        if let Some(stderr) = child.stderr.take() {
            let buf = Arc::clone(&log_buf);
            tokio::spawn(drain_stream_tail(stderr, "stderr", buf));
        }

        let startup_dur = Duration::from_secs(self.config.ghidra_startup_timeout_sec.max(30));
        let stream = match timeout(startup_dur, async {
            tokio::select! {
                res = listener.accept() => {
                    match res {
                        Ok((stream, _)) => Ok(stream),
                        Err(e) => Err(ReaError::GhidraFailed(format!("bridge accept failed: {e}"))),
                    }
                }
                exit_res = child.wait() => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let logs = log_buf.lock().await.clone();
                    let status_desc = match exit_res {
                        Ok(st) => format!("{:?}", st.code()),
                        Err(e) => format!("wait error: {e}"),
                    };
                    Err(ReaError::GhidraFailed(format!(
                        "Ghidra bridge exited early ({status_desc}): {}",
                        tail_str(&logs, 1200)
                    )))
                }
            }
        })
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                let _ = child.kill().await;
                *self.last_error.lock().await = Some(err.to_string());
                return Err(err);
            }
            Err(_) => {
                let _ = child.kill().await;
                let logs = log_buf.lock().await.clone();
                let msg = format!(
                    "timed out waiting for Ghidra bridge connection: {}",
                    tail_str(&logs, 1200)
                );
                *self.last_error.lock().await = Some(msg.clone());
                return Err(ReaError::Timeout(msg));
            }
        };

        let _ = stream.set_nodelay(true);
        let (read_half, write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut hello_line = String::new();
        timeout(Duration::from_secs(15), reader.read_line(&mut hello_line))
            .await
            .map_err(|_| {
                ReaError::Timeout("timed out reading Ghidra bridge hello".to_string())
            })??;

        let hello: BridgeHello = serde_json::from_str(hello_line.trim()).map_err(|e| {
            ReaError::GhidraFailed(format!("invalid Ghidra bridge hello '{hello_line}': {e}"))
        })?;

        if hello.msg_type != "hello" || hello.token != token {
            let _ = child.kill().await;
            return Err(ReaError::SecurityViolation(
                "Ghidra bridge hello token mismatch".to_string(),
            ));
        }

        info!(
            "Ghidra bridge ready (program={}, image_base={}, language={})",
            hello.program, hello.image_base, hello.language
        );
        *self.last_error.lock().await = None;

        *guard = Some(BridgeSession {
            sha256: bin.sha256.clone(),
            project_dir: proj_dir,
            child: Some(child),
            reader,
            writer: write_half,
            dirty: false,
        });
        Ok(())
    }

    pub async fn decompile_function(
        &self,
        bin: &LoadedBinary,
        va: u64,
        name_hint: Option<&str>,
        timeout_sec: Option<u64>,
    ) -> Result<GhidraDecompileOutput, ReaError> {
        let effective_timeout = timeout_sec
            .unwrap_or(self.config.ghidra_timeout_sec)
            .clamp(5, 900);
        let (_, bounded_sz) = bin.procedure_bounds(va, 65536);
        let max_size = Some(bounded_sz as u64);
        let symbol_hints = collect_symbol_hints(bin, va);

        self.ensure_bridge_running(bin).await?;

        let res = self
            .send_decompile(va, max_size, name_hint, effective_timeout, &symbol_hints)
            .await;

        match res {
            Ok(out) => Ok(out),
            Err(ReaError::GhidraFailed(ref msg))
                if self.is_available()
                    && !msg.contains("process: timeout")
                    && !msg.contains("mismatch") =>
            {
                warn!("Ghidra bridge error ({msg}), resetting bridge and retrying once");
                {
                    let mut guard = self.bridge.lock().await;
                    if let Some(old) = guard.take() {
                        old.shutdown().await;
                    }
                }
                self.ensure_bridge_running(bin).await?;
                self.send_decompile(va, max_size, name_hint, effective_timeout, &symbol_hints)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    async fn send_decompile(
        &self,
        va: u64,
        max_size: Option<u64>,
        name_hint: Option<&str>,
        timeout_sec: u64,
        symbol_hints: &[String],
    ) -> Result<GhidraDecompileOutput, ReaError> {
        let id = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let req = BridgeRequest {
            id,
            cmd: "decompile".to_string(),
            address: Some(hex_addr(va)),
            max_size,
            timeout_sec: Some(timeout_sec),
            name_hint: name_hint.map(ToString::to_string),
            symbol_hints: symbol_hints.to_vec(),
        };
        let payload = serde_json::to_string(&req)?;

        let bridge_arc = Arc::clone(&self.bridge);
        let last_err_arc = Arc::clone(&self.last_error);

        // Execute socket write+read inside a spawned task so HTTP caller cancellation
        // (e.g. Cloudflare 524) never abandons a half-read TCP frame or leaks stale bytes.
        let handle = tokio::spawn(async move {
            let mut guard = bridge_arc.lock().await;
            if let Some(existing) = guard.as_ref() {
                if existing.dirty {
                    if let Some(old) = guard.take() {
                        old.shutdown().await;
                    }
                    return Err(ReaError::GhidraFailed(
                        "Ghidra bridge was dirty from an interrupted request; reset required"
                            .to_string(),
                    ));
                }
            }

            let session = guard.as_mut().ok_or_else(|| {
                ReaError::GhidraFailed("Ghidra bridge session missing".to_string())
            })?;

            session.dirty = true;
            if let Err(e) = timeout(Duration::from_secs(10), async {
                session.writer.write_all(payload.as_bytes()).await?;
                session.writer.write_all(b"\n").await?;
                session.writer.flush().await
            })
            .await
            {
                if let Some(old) = guard.take() {
                    old.shutdown().await;
                }
                let msg = format!("Ghidra bridge write timed out: {e}");
                *last_err_arc.lock().await = Some(msg.clone());
                return Err(ReaError::GhidraFailed(msg));
            }

            let deadline = Instant::now() + Duration::from_secs(timeout_sec + 30);
            let matched_resp = loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    if let Some(old) = guard.take() {
                        old.shutdown().await;
                    }
                    let msg = format!("Ghidra decompile timed out after {}s", timeout_sec);
                    *last_err_arc.lock().await = Some(msg.clone());
                    return Err(ReaError::Timeout(msg));
                }

                let mut line = String::new();
                let read_res = timeout(remaining, session.reader.read_line(&mut line)).await;
                let n = match read_res {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => {
                        if let Some(old) = guard.take() {
                            old.shutdown().await;
                        }
                        let msg = format!("Ghidra bridge read failed: {e}");
                        *last_err_arc.lock().await = Some(msg.clone());
                        return Err(ReaError::GhidraFailed(msg));
                    }
                    Err(_) => {
                        if let Some(old) = guard.take() {
                            old.shutdown().await;
                        }
                        let msg = format!("Ghidra decompile timed out after {}s", timeout_sec);
                        *last_err_arc.lock().await = Some(msg.clone());
                        return Err(ReaError::Timeout(msg));
                    }
                };

                if n == 0 {
                    if let Some(old) = guard.take() {
                        old.shutdown().await;
                    }
                    let msg = "Ghidra bridge closed connection (EOF)".to_string();
                    *last_err_arc.lock().await = Some(msg.clone());
                    return Err(ReaError::GhidraFailed(msg));
                }

                let resp: BridgeResponse = match serde_json::from_str(line.trim()) {
                    Ok(r) => r,
                    Err(e) => {
                        if let Some(old) = guard.take() {
                            old.shutdown().await;
                        }
                        let msg = format!("invalid Ghidra bridge JSON response: {e}");
                        *last_err_arc.lock().await = Some(msg.clone());
                        return Err(ReaError::GhidraFailed(msg));
                    }
                };

                if resp.id < id {
                    warn!(
                        "Discarding stale Ghidra response id={} (expected {}, addr={:?})",
                        resp.id, id, resp.entry_point
                    );
                    continue;
                }
                if resp.id > id {
                    if let Some(old) = guard.take() {
                        old.shutdown().await;
                    }
                    let msg = format!("Ghidra protocol ID desync: expected {id}, got {}", resp.id);
                    *last_err_arc.lock().await = Some(msg.clone());
                    return Err(ReaError::GhidraFailed(msg));
                }

                session.dirty = false;
                break resp;
            };

            if !matched_resp.ok {
                let msg = matched_resp
                    .error
                    .unwrap_or_else(|| "unknown Ghidra decompile error".to_string());
                *last_err_arc.lock().await = Some(msg.clone());
                return Err(ReaError::GhidraFailed(msg));
            }

            if let Some(ref req_addr) = matched_resp.requested_address {
                if parse_address(req_addr).ok() != Some(va) {
                    if let Some(old) = guard.take() {
                        old.shutdown().await;
                    }
                    let msg = format!(
                        "Ghidra requested_address mismatch: expected 0x{va:x}, got {req_addr}"
                    );
                    *last_err_arc.lock().await = Some(msg.clone());
                    return Err(ReaError::GhidraFailed(msg));
                }
            }

            let entry_str = matched_resp
                .entry_point
                .clone()
                .unwrap_or_else(|| hex_addr(va));
            let body_size = matched_resp.size.unwrap_or(0);
            if !validate_decompile_entry(va, &entry_str, body_size) {
                if let Some(old) = guard.take() {
                    old.shutdown().await;
                }
                let msg = format!(
                    "Ghidra address mismatch: requested 0x{va:x}, got entry {entry_str} (size={body_size})"
                );
                *last_err_arc.lock().await = Some(msg.clone());
                return Err(ReaError::GhidraFailed(msg));
            }

            *last_err_arc.lock().await = None;
            Ok(GhidraDecompileOutput {
                name: matched_resp.name.unwrap_or_else(|| format!("sub_{va:x}")),
                entry_point: entry_str,
                signature: matched_resp.signature.unwrap_or_default(),
                size: body_size,
                c_code: matched_resp.c_code.unwrap_or_default(),
                callees: matched_resp.callees,
            })
        });

        handle
            .await
            .map_err(|e| ReaError::Internal(format!("Ghidra bridge task panicked: {e}")))?
    }
}

fn collect_symbol_hints(bin: &LoadedBinary, va: u64) -> Vec<String> {
    let mut hints = Vec::new();
    if let Ok(dis) = disassemble_procedure(bin, "target", va, 8192, 600) {
        for c in dis.callees.into_iter().take(64) {
            if !c.name.starts_with("sub_") {
                hints.push(format!("{}={}", c.address, c.name));
            }
        }
    }
    hints
}

fn detect_analyze_headless(configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = configured {
        let p = dir.join("support").join("analyzeHeadless");
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(env_dir) = std::env::var("GHIDRA_INSTALL_DIR") {
        let p = PathBuf::from(env_dir)
            .join("support")
            .join("analyzeHeadless");
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join("analyzeHeadless");
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

fn detect_java_available() -> bool {
    if let Ok(jh) = std::env::var("JAVA_HOME") {
        let java_bin = PathBuf::from(jh).join("bin").join("java");
        if java_bin.exists() {
            return true;
        }
    }
    std::process::Command::new("java")
        .arg("-version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn tail_str(s: &str, max_chars: usize) -> String {
    let total = s.chars().count();
    if total <= max_chars {
        s.to_string()
    } else {
        s.chars().skip(total - max_chars).collect()
    }
}

async fn drain_stream_tail<R: tokio::io::AsyncRead + Unpin>(
    stream: R,
    tag: &'static str,
    buf: Arc<Mutex<String>>,
) {
    let mut lines = BufReader::new(stream).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let mut guard = buf.lock().await;
        if !guard.is_empty() {
            guard.push('\n');
        }
        guard.push('[');
        guard.push_str(tag);
        guard.push_str("] ");
        guard.push_str(&line);
        if guard.len() > 8192 {
            let trimmed = tail_str(&guard, 4096);
            *guard = trimmed;
        }
    }
}
