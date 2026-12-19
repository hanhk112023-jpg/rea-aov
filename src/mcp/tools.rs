use crate::binary::disasm::{disassemble_procedure, generate_native_pseudocode};
use crate::binary::xrefs::find_xrefs_to;
use crate::binary::{hex_addr, parse_address, LoadedBinary};
use crate::cli::update::{
    check_for_rea_update, infer_prefix_from_rea_bin, install_and_activate_rea,
    read_installed_version, resolve_registry_base, validate_version_spec, UpdateOptions,
};
use crate::error::ReaError;
use crate::ghidra::validate_decompile_entry;
use crate::mcp::types::McpToolSpec;
use crate::mcp::McpServerState;
use base64::Engine;
use regex::RegexBuilder;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub enum ToolOutcome {
    LocalValue(Value),
    RawMcpEnvelope(Value),
}

pub fn tool_catalog() -> Vec<McpToolSpec> {
    vec![
        McpToolSpec {
            name: "upload_binary",
            description: "Upload a binary or target file (base64, up to 1 GiB; for files >70 MB over Cloudflare's 100 MB per-request cap, send chunks with append=true or use open_binary_url).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "filename": { "type": "string", "description": "Safe filename (e.g. app.dylib, libil2cpp.so, sample.apk)" },
                    "content_base64": { "type": "string", "description": "Base64-encoded file or chunk bytes (max 1 GiB total file size)" },
                    "open": { "type": "boolean", "default": true, "description": "Open target immediately via open_binary (set false on intermediate chunks or when staging auxiliary files like SQLite/PCAP)" },
                    "append": { "type": "boolean", "default": false, "description": "When true, appends bytes to the previous upload for the same filename/upload_id instead of overwriting" },
                    "upload_id": { "type": "string", "description": "Optional identifier grouping multi-chunk upload_binary calls" },
                    "provider_id": { "type": "string", "description": "Optional morluto/rea provider_id (e.g. 'auto', 'ghidra', 'jadx') when open=true" }
                },
                "required": ["filename", "content_base64"]
            }),
        },
        McpToolSpec {
            name: "open_binary_url",
            description: "Have the REA server download a binary or target file directly from an HTTP/HTTPS URL (up to 1 GiB, bypassing client/Cloudflare request body limits) and optionally open it.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "HTTP or HTTPS download URL" },
                    "filename": { "type": "string", "description": "Optional filename override" },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Optional HTTP request headers map (e.g. {\"Authorization\": \"Bearer ...\"})" },
                    "open": { "type": "boolean", "default": true, "description": "Open target immediately via open_binary (set false to only download and return the server path)" },
                    "provider_id": { "type": "string", "description": "Optional morluto/rea provider_id (e.g. 'auto', 'ghidra', 'jadx') when open=true" }
                },
                "required": ["url"]
            }),
        },
        McpToolSpec {
            name: "binary_session",
            description: "Inspect active MCP session state, loaded binary metadata, cache stats, Ghidra bridge, and upstream morluto/rea status.",
            input_schema: json!({
                "type": "object",
                "properties": {}
            }),
        },
        McpToolSpec {
            name: "open_binary",
            description: "Open and index a binary or app target (Mach-O/ELF/PE natively in Rust, plus sync/fallback to upstream morluto/rea for APK/JS/Electron/SQLite/etc.).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to binary or target inside workspace/uploads" },
                    "backend": { "type": "string", "enum": ["auto", "rust", "upstream"], "default": "auto" }
                },
                "required": ["path"]
            }),
        },
        McpToolSpec {
            name: "binary_overview",
            description: "Get summary counts and architecture/format overview for the active binary.",
            input_schema: json!({
                "type": "object",
                "properties": {}
            }),
        },
        McpToolSpec {
            name: "list_segments",
            description: "List all segments and sections with virtual addresses, file offsets, sizes, and permissions.",
            input_schema: json!({
                "type": "object",
                "properties": {}
            }),
        },
        McpToolSpec {
            name: "list_procedures",
            description: "List recovered procedures (from LC_FUNCTION_STARTS, symtab, exports, and Obj-C metadata) with pagination.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 }
                }
            }),
        },
        McpToolSpec {
            name: "search_procedures",
            description: "Search procedures and symbols by substring or regex.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "regex": { "type": "boolean", "default": false },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 }
                },
                "required": ["query"]
            }),
        },
        McpToolSpec {
            name: "list_imports",
            description: "List imported external symbols and linked libraries.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 200 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 }
                }
            }),
        },
        McpToolSpec {
            name: "list_exports",
            description: "List exported symbols and addresses.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 200 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 }
                }
            }),
        },
        McpToolSpec {
            name: "list_strings",
            description: "List extracted ASCII/UTF-8 strings with virtual addresses and sections.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "min_len": { "type": "integer", "minimum": 1, "default": 4 }
                }
            }),
        },
        McpToolSpec {
            name: "search_strings",
            description: "Search extracted binary strings using case-insensitive substring or regex.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "regex": { "type": "boolean", "default": false },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }
                },
                "required": ["query"]
            }),
        },
        McpToolSpec {
            name: "objc_classes",
            description: "Inspect recovered Objective-C classes, superclasses, ivars, properties, protocols, and methods.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "class_name": { "type": "string", "description": "Optional class name filter (substring)" },
                    "include_methods": { "type": "boolean", "default": true },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 }
                }
            }),
        },
        McpToolSpec {
            name: "procedure_disassembly",
            description: "Disassemble a procedure by hex address or name with ARM64 string/selector/callee annotations.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "procedure": { "type": "string", "description": "Hex address (e.g. 0xc304) or symbol/Obj-C method name" },
                    "max_instructions": { "type": "integer", "minimum": 1, "maximum": 5000, "default": 500 },
                    "max_bytes": { "type": "integer", "minimum": 16, "maximum": 65536, "default": 8192 }
                },
                "required": ["procedure"]
            }),
        },
        McpToolSpec {
            name: "procedure_pseudo_code",
            description: "Decompile a single procedure to C pseudo-code using persistent Ghidra 12.2 bridge (with result caching and native Rust fallback).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "procedure": { "type": "string", "description": "Hex address (e.g. 0xc304) or procedure name" },
                    "detail": { "type": "string", "enum": ["summary", "complete"], "default": "complete" },
                    "provider": { "type": "string", "enum": ["auto", "ghidra", "native"], "default": "auto" },
                    "timeout_sec": { "type": "integer", "minimum": 5, "maximum": 900 }
                },
                "required": ["procedure"]
            }),
        },
        McpToolSpec {
            name: "xrefs_to",
            description: "Find ARM64 code (BL/B/ADRP+ADD/LDR/ADR) and data pointer cross-references to an address, procedure, or string.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Hex VA, procedure name, or exact string/selector value" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 2000, "default": 100 }
                },
                "required": ["target"]
            }),
        },
        McpToolSpec {
            name: "read_bytes",
            description: "Read raw bytes at a virtual address as hex and ASCII preview.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "address": { "type": "string", "description": "Virtual address in hex (e.g. 0xc304)" },
                    "size": { "type": "integer", "minimum": 1, "maximum": 4096, "default": 64 }
                },
                "required": ["address"]
            }),
        },
        McpToolSpec {
            name: "ghidra_status",
            description: "Return Ghidra 12.2 headless bridge status, and optionally warm up the project/bridge for the active binary.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "warmup": { "type": "boolean", "default": false }
                }
            }),
        },
        McpToolSpec {
            name: "update_rea",
            description: "Check npm for a newer morluto/rea (rea-agents) release and optionally stage, verify via `rea mcp doctor`, activate, and hot-reload the live upstream bridge.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "version": { "type": "string", "default": "latest", "description": "Target npm dist-tag ('latest') or exact semver (e.g. '7.1.0')" },
                    "check_only": { "type": "boolean", "default": false, "description": "When true, only compares the live upstream version against npm without installing" }
                }
            }),
        },
    ]
}

pub fn cloud_helper_catalog() -> Vec<McpToolSpec> {
    vec![
        McpToolSpec {
            name: "upload_binary",
            description: "Upload a binary or target file (base64, up to 1 GiB; for files >70 MB over Cloudflare's 100 MB per-request cap, send chunks with append=true or use open_binary_url).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "filename": { "type": "string", "description": "Safe filename (e.g. app.dylib, libil2cpp.so, sample.apk)" },
                    "content_base64": { "type": "string", "description": "Base64-encoded file or chunk bytes (max 1 GiB total file size)" },
                    "open": { "type": "boolean", "default": true, "description": "Open target immediately via open_binary (set false on intermediate chunks or when staging auxiliary files like SQLite/PCAP)" },
                    "append": { "type": "boolean", "default": false, "description": "When true, appends bytes to the previous upload for the same filename/upload_id instead of overwriting" },
                    "upload_id": { "type": "string", "description": "Optional identifier grouping multi-chunk upload_binary calls" },
                    "provider_id": { "type": "string", "description": "Optional morluto/rea provider_id (e.g. 'auto', 'ghidra', 'jadx') when open=true" }
                },
                "required": ["filename", "content_base64"]
            }),
        },
        McpToolSpec {
            name: "open_binary_url",
            description: "Have the REA server download a binary or target file directly from an HTTP/HTTPS URL (up to 1 GiB, bypassing client/Cloudflare request body limits) and optionally open it.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "HTTP or HTTPS download URL" },
                    "filename": { "type": "string", "description": "Optional filename override" },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Optional HTTP request headers map (e.g. {\"Authorization\": \"Bearer ...\"})" },
                    "open": { "type": "boolean", "default": true, "description": "Open target immediately via open_binary (set false to only download and return the server path)" },
                    "provider_id": { "type": "string", "description": "Optional morluto/rea provider_id (e.g. 'auto', 'ghidra', 'jadx') when open=true" }
                },
                "required": ["url"]
            }),
        },
        McpToolSpec {
            name: "update_rea",
            description: "Check npm for a newer morluto/rea (rea-agents) release and optionally stage, verify via `rea mcp doctor`, activate, and hot-reload the live upstream bridge.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "version": { "type": "string", "default": "latest", "description": "Target npm dist-tag ('latest') or exact semver (e.g. '7.1.0')" },
                    "check_only": { "type": "boolean", "default": false, "description": "When true, only compares the live upstream version against npm without installing" }
                }
            }),
        },
    ]
}

fn get_usize(args: &Value, key: &str, default: usize, min: usize, max: usize) -> usize {
    args.get(key)
        .and_then(|v| v.as_u64())
        .map(|n| (n as usize).clamp(min, max))
        .unwrap_or(default)
}

fn get_bool(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
}

fn get_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub fn binary_summary_json(bin: &LoadedBinary) -> Value {
    json!({
        "path": bin.path.display().to_string(),
        "sha256": bin.sha256,
        "file_size": bin.file_size,
        "kind": bin.kind,
        "format": bin.format,
        "architecture": bin.architecture,
        "is_64bit": bin.is_64bit,
        "image_base": hex_addr(bin.image_base),
        "entry_point": hex_addr(bin.entry_point),
        "segments_count": bin.segments.len(),
        "sections_count": bin.sections.len(),
        "procedures_count": bin.procedures.len(),
        "symbols_count": bin.symbols.len(),
        "imports_count": bin.imports.len(),
        "exports_count": bin.exports.len(),
        "libraries_count": bin.libraries.len(),
        "strings_count": bin.strings.len(),
        "objc_classes_count": bin.objc_classes.len()
    })
}

fn sanitize_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("uploaded.bin");
    let clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "uploaded.bin".to_string()
    } else {
        clean
    }
}

fn compute_file_sha256(path: &Path) -> Result<(String, u64), ReaError> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

#[allow(clippy::too_many_arguments)]
async fn store_and_open_target(
    state: &McpServerState,
    session_id: &str,
    filename: &str,
    bytes: &[u8],
    open_now: bool,
    append: bool,
    upload_id: Option<&str>,
    provider_id: Option<&str>,
) -> Result<Value, ReaError> {
    let max_upload = state.config.max_upload_bytes;
    if bytes.is_empty() {
        return Err(ReaError::InvalidInput("uploaded file is empty".to_string()));
    }
    let upload_dir = state.upload_dir_canon.clone();
    let safe_name = sanitize_filename(filename);
    let track_key = match upload_id {
        Some(id) => format!("id:{id}:{safe_name}"),
        None => format!("sess:{session_id}:{safe_name}"),
    };
    let chunk_len = bytes.len();
    let prev_path_opt = if append {
        Some(
            state
                .upload_tracks
                .get(&track_key)
                .map(|p| p.value().clone())
                .ok_or_else(|| {
                    ReaError::InvalidInput(format!(
                        "cannot append: no active upload found for '{}' (send initial chunk with append=false first)",
                        upload_id.unwrap_or(&safe_name)
                    ))
                })?,
        )
    } else {
        None
    };

    let bytes_owned = bytes.to_vec();
    let safe_name_clone = safe_name.clone();
    let (dest, sha, total_size) =
        tokio::task::spawn_blocking(move || -> Result<(PathBuf, String, u64), ReaError> {
            std::fs::create_dir_all(&upload_dir)?;
            if let Some(prev_path) = prev_path_opt {
                let prev_len = std::fs::metadata(&prev_path)?.len() as usize;
                let combined_len = prev_len.saturating_add(bytes_owned.len());
                if combined_len > max_upload {
                    return Err(ReaError::InvalidInput(format!(
                        "total uploaded size {combined_len} exceeds limit {max_upload} bytes"
                    )));
                }
                {
                    use std::io::Write;
                    let mut file = std::fs::OpenOptions::new().append(true).open(&prev_path)?;
                    file.write_all(&bytes_owned)?;
                    file.flush()?;
                }
                let (sha, total_size) = compute_file_sha256(&prev_path)?;
                let final_dest = upload_dir.join(format!("{}_{}", &sha[..12], safe_name_clone));
                if prev_path != final_dest {
                    std::fs::rename(&prev_path, &final_dest)?;
                }
                Ok((final_dest, sha, total_size))
            } else {
                if bytes_owned.len() > max_upload {
                    return Err(ReaError::InvalidInput(format!(
                        "file size {} exceeds limit {} bytes",
                        bytes_owned.len(),
                        max_upload
                    )));
                }
                let mut hasher = Sha256::new();
                hasher.update(&bytes_owned);
                let sha = hex::encode(hasher.finalize());
                let dest = upload_dir.join(format!("{}_{}", &sha[..12], safe_name_clone));
                std::fs::write(&dest, &bytes_owned)?;
                Ok((dest, sha, bytes_owned.len() as u64))
            }
        })
        .await
        .map_err(|e| ReaError::Internal(format!("upload task join error: {e}")))??;
    state.upload_tracks.insert(track_key, dest.clone());

    if !open_now {
        return Ok(json!({
            "uploaded": true,
            "appended": append,
            "upload_id": upload_id,
            "path": dest.display().to_string(),
            "sha256": sha,
            "chunk_bytes": chunk_len,
            "size": total_size
        }));
    }

    let backend = if state.config.upstream_primary {
        "upstream"
    } else {
        "auto"
    };
    open_target_path_with_provider(state, session_id, &dest, backend, provider_id).await
}

async fn open_target_path(
    state: &McpServerState,
    session_id: &str,
    path: &Path,
    backend: &str,
) -> Result<Value, ReaError> {
    open_target_path_with_provider(state, session_id, path, backend, None).await
}

async fn open_target_path_with_provider(
    state: &McpServerState,
    session_id: &str,
    path: &Path,
    backend: &str,
    provider_id: Option<&str>,
) -> Result<Value, ReaError> {
    if backend == "upstream" {
        let up = state.upstream.as_ref().ok_or_else(|| {
            ReaError::InvalidInput("upstream morluto/rea server not configured".to_string())
        })?;
        let mut open_args = json!({ "path": path.to_string_lossy() });
        if let Some(pid) = provider_id.filter(|p| !p.is_empty() && *p != "upstream") {
            open_args["provider_id"] = Value::String(pid.to_string());
        }
        let res = up
            .forward_rpc(
                "tools/call",
                Some(json!({
                    "name": "open_binary",
                    "arguments": open_args
                })),
                Duration::from_secs(600),
            )
            .await?;
        let is_err = res.get("isError").and_then(|v| v.as_bool()) == Some(true);
        if !is_err {
            up.set_opened_target(path, provider_id).await;
            if let Some(mut sess) = state.sessions.get_mut(session_id) {
                sess.active_binary = None;
                sess.active_target_path = Some(path.to_path_buf());
            }
        }
        return Ok(res);
    }

    if path.is_dir() {
        if let Some(ref up) = state.upstream {
            let res = up
                .forward_rpc(
                    "tools/call",
                    Some(json!({
                        "name": "open_binary",
                        "arguments": { "path": path.to_string_lossy() }
                    })),
                    Duration::from_secs(60),
                )
                .await?;
            let is_err = res.get("isError").and_then(|v| v.as_bool()) == Some(true);
            if !is_err {
                up.set_opened_target(path, None).await;
                if let Some(mut sess) = state.sessions.get_mut(session_id) {
                    sess.active_binary = None;
                    sess.active_target_path = Some(path.to_path_buf());
                }
            }
            return Ok(json!({
                "path": path.display().to_string(),
                "kind": "directory_target",
                "backend": "upstream_rea",
                "upstream_result": res
            }));
        }
        return Err(ReaError::InvalidInput(format!(
            "'{}' is a directory (requires upstream morluto/rea)",
            path.display()
        )));
    }

    match state.binaries.open(path) {
        Ok(bin) => {
            if let Some(mut sess) = state.sessions.get_mut(session_id) {
                sess.active_binary = Some(Arc::clone(&bin));
                sess.active_target_path = Some(path.to_path_buf());
            }
            let upstream_synced = if let Some(ref up) = state.upstream {
                up.sync_open_binary(path).await.is_some()
            } else {
                false
            };
            let mut summary = binary_summary_json(&bin);
            if let Some(obj) = summary.as_object_mut() {
                obj.insert("upstream_synced".to_string(), Value::Bool(upstream_synced));
            }
            Ok(summary)
        }
        Err(ReaError::BinaryFormat(msg)) => {
            if let Some(ref up) = state.upstream {
                let res = up
                    .forward_rpc(
                        "tools/call",
                        Some(json!({
                            "name": "open_binary",
                            "arguments": { "path": path.to_string_lossy() }
                        })),
                        Duration::from_secs(60),
                    )
                    .await?;
                let is_err = res.get("isError").and_then(|v| v.as_bool()) == Some(true);
                if !is_err {
                    up.set_opened_target(path, None).await;
                    if let Some(mut sess) = state.sessions.get_mut(session_id) {
                        sess.active_binary = None;
                        sess.active_target_path = Some(path.to_path_buf());
                    }
                }
                Ok(json!({
                    "path": path.display().to_string(),
                    "backend": "upstream_rea",
                    "native_note": msg,
                    "upstream_result": res
                }))
            } else {
                Err(ReaError::BinaryFormat(msg))
            }
        }
        Err(e) => Err(e),
    }
}

fn normalize_upstream_args(state: &McpServerState, tool_name: &str, mut args: Value) -> Value {
    if let Some(obj) = args.as_object_mut() {
        obj.remove("backend");
        if obj.get("provider").and_then(|v| v.as_str()) == Some("upstream") {
            obj.remove("provider");
        }
        if tool_name == "open_binary" {
            if let Some(raw_path) = obj
                .get("path")
                .and_then(|v| v.as_str())
                .map(ToString::to_string)
            {
                if let Ok(resolved) = state.resolve_allowed_path(&raw_path) {
                    obj.insert(
                        "path".to_string(),
                        Value::String(resolved.display().to_string()),
                    );
                }
            }
        }
    }
    args
}

pub async fn dispatch_tool_or_upstream(
    state: &McpServerState,
    session_id: &str,
    tool_name: &str,
    args: Value,
) -> Result<ToolOutcome, ReaError> {
    if state.config.upstream_primary {
        match tool_name {
            "upload_binary" | "open_binary_url" | "update_rea" => {
                return dispatch_tool_inner(state, session_id, tool_name, args).await;
            }
            _ => {
                let up = state.upstream.as_ref().ok_or_else(|| {
                    ReaError::InvalidInput("upstream morluto/rea server not configured".to_string())
                })?;
                let mut pending_open: Option<(PathBuf, Option<String>)> = None;
                if tool_name == "open_binary" {
                    if let Some(raw_path) = args.get("path").and_then(|v| v.as_str()) {
                        match state.resolve_allowed_path(raw_path) {
                            Ok(canon) => {
                                let pid = args
                                    .get("provider_id")
                                    .and_then(|v| v.as_str())
                                    .map(ToString::to_string);
                                pending_open = Some((canon, pid));
                            }
                            Err(ReaError::SecurityViolation(msg)) => {
                                return Err(ReaError::SecurityViolation(msg));
                            }
                            Err(_) => {}
                        }
                    }
                }
                let forwarded = normalize_upstream_args(state, tool_name, args);
                let res = up
                    .forward_rpc(
                        "tools/call",
                        Some(json!({ "name": tool_name, "arguments": forwarded })),
                        Duration::from_secs(600),
                    )
                    .await?;
                let is_err = res.get("isError").and_then(|v| v.as_bool()) == Some(true);
                if !is_err {
                    if let Some((canon, pid)) = pending_open {
                        up.set_opened_target(&canon, pid.as_deref()).await;
                        if let Some(mut sess) = state.sessions.get_mut(session_id) {
                            sess.active_binary = None;
                            sess.active_target_path = Some(canon);
                        }
                    } else if tool_name == "close_binary" {
                        up.clear_opened_target().await;
                        if let Some(mut sess) = state.sessions.get_mut(session_id) {
                            sess.active_binary = None;
                            sess.active_target_path = None;
                        }
                    }
                }
                return Ok(ToolOutcome::RawMcpEnvelope(res));
            }
        }
    }

    let force_upstream = args
        .get("backend")
        .and_then(|v| v.as_str())
        .is_some_and(|b| b == "upstream")
        || args
            .get("provider")
            .and_then(|v| v.as_str())
            .is_some_and(|p| p == "upstream");

    if force_upstream && tool_name != "open_binary" {
        if let Some(ref up) = state.upstream {
            let forwarded = normalize_upstream_args(state, tool_name, args.clone());
            let res = up
                .forward_rpc(
                    "tools/call",
                    Some(json!({ "name": tool_name, "arguments": forwarded })),
                    Duration::from_secs(300),
                )
                .await?;
            return Ok(ToolOutcome::RawMcpEnvelope(res));
        }
    }

    match dispatch_tool_inner(state, session_id, tool_name, args.clone()).await {
        Ok(outcome) => Ok(outcome),
        Err(ReaError::NotFound(_)) => {
            if let Some(ref up) = state.upstream {
                let res = up
                    .forward_rpc(
                        "tools/call",
                        Some(json!({ "name": tool_name, "arguments": args })),
                        Duration::from_secs(300),
                    )
                    .await?;
                Ok(ToolOutcome::RawMcpEnvelope(res))
            } else {
                Err(ReaError::NotFound(format!("unknown tool '{tool_name}'")))
            }
        }
        Err(e) => Err(e),
    }
}

pub async fn dispatch_tool(
    state: &McpServerState,
    session_id: &str,
    tool_name: &str,
    args: Value,
) -> Result<Value, ReaError> {
    match dispatch_tool_inner(state, session_id, tool_name, args).await? {
        ToolOutcome::LocalValue(v) => Ok(v),
        ToolOutcome::RawMcpEnvelope(v) => Ok(v),
    }
}

async fn dispatch_tool_inner(
    state: &McpServerState,
    session_id: &str,
    tool_name: &str,
    args: Value,
) -> Result<ToolOutcome, ReaError> {
    match tool_name {
        "upload_binary" => {
            let filename = get_str(&args, "filename")
                .ok_or_else(|| ReaError::InvalidInput("missing 'filename' argument".to_string()))?;
            let b64 = get_str(&args, "content_base64").ok_or_else(|| {
                ReaError::InvalidInput("missing 'content_base64' argument".to_string())
            })?;
            let open_now = get_bool(&args, "open", true);
            let append = get_bool(&args, "append", false);
            let upload_id = get_str(&args, "upload_id");
            let provider_id = get_str(&args, "provider_id");
            let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(cleaned.as_bytes())
                .map_err(|e| ReaError::InvalidInput(format!("invalid base64 payload: {e}")))?;
            let val = store_and_open_target(
                state,
                session_id,
                filename,
                &bytes,
                open_now,
                append,
                upload_id,
                provider_id,
            )
            .await?;
            Ok(ToolOutcome::LocalValue(val))
        }

        "open_binary_url" => {
            let url = get_str(&args, "url")
                .ok_or_else(|| ReaError::InvalidInput("missing 'url' argument".to_string()))?;
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(ReaError::InvalidInput(
                    "url must start with http:// or https://".to_string(),
                ));
            }
            let inferred_name = url
                .split('?')
                .next()
                .and_then(|u| u.rsplit('/').next())
                .filter(|s| !s.is_empty())
                .unwrap_or("downloaded.bin");
            let filename = get_str(&args, "filename").unwrap_or(inferred_name);
            let open_now = get_bool(&args, "open", true);
            let provider_id = get_str(&args, "provider_id");

            let mut req_headers = reqwest::header::HeaderMap::new();
            if let Some(hdrs) = args.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in hdrs {
                    let v_str = v.as_str().ok_or_else(|| {
                        ReaError::InvalidInput(format!("header '{k}' value must be a string"))
                    })?;
                    let hname =
                        reqwest::header::HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                            ReaError::InvalidInput(format!("invalid header name '{k}': {e}"))
                        })?;
                    let hval = reqwest::header::HeaderValue::from_str(v_str).map_err(|e| {
                        ReaError::InvalidInput(format!("invalid header value for '{k}': {e}"))
                    })?;
                    req_headers.insert(hname, hval);
                }
            }

            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(600))
                .build()
                .map_err(|e| ReaError::Internal(format!("http client init failed: {e}")))?;
            let mut resp = client
                .get(url)
                .headers(req_headers)
                .send()
                .await
                .map_err(|e| ReaError::Internal(format!("download failed: {e}")))?;
            if !resp.status().is_success() {
                return Err(ReaError::NotFound(format!(
                    "download returned HTTP {}",
                    resp.status()
                )));
            }
            let max_upload = state.config.max_upload_bytes;
            if let Some(len) = resp.content_length() {
                if len as usize > max_upload {
                    return Err(ReaError::InvalidInput(format!(
                        "remote file size {len} exceeds max {max_upload} bytes"
                    )));
                }
            }

            tokio::fs::create_dir_all(&state.upload_dir_canon).await?;
            let safe_name = sanitize_filename(filename);
            let tmp_path: PathBuf =
                state
                    .upload_dir_canon
                    .join(format!(".dl_{}_{}", uuid::Uuid::new_v4(), safe_name));
            let mut hasher = Sha256::new();
            let mut total_size: usize = 0;
            {
                use tokio::io::AsyncWriteExt;
                let mut tmp_file = tokio::fs::File::create(&tmp_path).await?;
                while let Some(chunk) = resp.chunk().await.map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    ReaError::Internal(format!("download body failed: {e}"))
                })? {
                    total_size = total_size.saturating_add(chunk.len());
                    if total_size > max_upload {
                        drop(tmp_file);
                        let _ = tokio::fs::remove_file(&tmp_path).await;
                        return Err(ReaError::InvalidInput(format!(
                            "remote file size {total_size} exceeds max {max_upload} bytes"
                        )));
                    }
                    hasher.update(&chunk);
                    if let Err(e) = tmp_file.write_all(&chunk).await {
                        drop(tmp_file);
                        let _ = tokio::fs::remove_file(&tmp_path).await;
                        return Err(e.into());
                    }
                }
                tmp_file.flush().await?;
            }
            if total_size == 0 {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err(ReaError::InvalidInput(
                    "downloaded file is empty".to_string(),
                ));
            }
            let sha = hex::encode(hasher.finalize());
            let dest: PathBuf =
                state
                    .upload_dir_canon
                    .join(format!("{}_{}", &sha[..12], safe_name));
            tokio::fs::rename(&tmp_path, &dest).await?;
            state
                .upload_tracks
                .insert(format!("url:{session_id}:{safe_name}"), dest.clone());

            if !open_now {
                return Ok(ToolOutcome::LocalValue(json!({
                    "downloaded": true,
                    "path": dest.display().to_string(),
                    "sha256": sha,
                    "size": total_size
                })));
            }

            let backend = if state.config.upstream_primary {
                "upstream"
            } else {
                "auto"
            };
            let val =
                open_target_path_with_provider(state, session_id, &dest, backend, provider_id)
                    .await?;
            Ok(ToolOutcome::LocalValue(val))
        }

        "binary_session" => {
            let sess = state.sessions.get(session_id).map(|s| s.clone());
            let bin = sess
                .as_ref()
                .and_then(|s| s.active_binary.as_ref().map(Arc::clone))
                .or_else(|| state.default_loaded_binary());
            let ghidra = state.ghidra.status().await;
            let upstream = match state.upstream {
                Some(ref up) => Some(up.status().await),
                None => None,
            };
            Ok(ToolOutcome::LocalValue(json!({
                "session_id": session_id,
                "active_sessions": state.sessions.len(),
                "active_target_path": sess.as_ref().and_then(|s| s.active_target_path.as_ref()).map(|p| p.display().to_string()),
                "binary": bin.as_deref().map(binary_summary_json),
                "cache": state.cache.stats(),
                "ghidra": ghidra,
                "upstream": upstream
            })))
        }

        "open_binary" => {
            let raw_path = get_str(&args, "path")
                .ok_or_else(|| ReaError::InvalidInput("missing 'path' argument".to_string()))?;
            let backend = get_str(&args, "backend").unwrap_or("auto");
            let path = state.resolve_allowed_path(raw_path)?;
            let val = open_target_path(state, session_id, &path, backend).await?;
            Ok(ToolOutcome::LocalValue(val))
        }

        "binary_overview" => {
            let bin = state.session_binary(session_id)?;
            Ok(ToolOutcome::LocalValue(json!({
                "overview": binary_summary_json(&bin),
                "libraries": bin.libraries,
                "top_objc_classes": bin.objc_classes.iter().take(25).map(|c| json!({
                    "name": c.name,
                    "instance_methods": c.instance_methods.len(),
                    "class_methods": c.class_methods.len()
                })).collect::<Vec<_>>()
            })))
        }

        "list_segments" => {
            let bin = state.session_binary(session_id)?;
            let segs: Vec<Value> = bin
                .segments
                .iter()
                .map(|s| {
                    json!({
                        "name": s.name,
                        "vmaddr": hex_addr(s.vmaddr),
                        "vmsize": s.vmsize,
                        "fileoff": hex_addr(s.fileoff),
                        "filesize": s.filesize,
                        "permissions": s.permissions
                    })
                })
                .collect();
            let secs: Vec<Value> = bin
                .sections
                .iter()
                .map(|s| {
                    json!({
                        "segment": s.segment,
                        "name": s.name,
                        "addr": hex_addr(s.addr),
                        "size": s.size,
                        "offset": hex_addr(s.offset),
                        "flags": hex_addr(s.flags as u64)
                    })
                })
                .collect();
            Ok(ToolOutcome::LocalValue(json!({
                "segments_count": segs.len(),
                "sections_count": secs.len(),
                "segments": segs,
                "sections": secs
            })))
        }

        "list_procedures" => {
            let bin = state.session_binary(session_id)?;
            let limit = get_usize(&args, "limit", 100, 1, 1000);
            let offset = get_usize(&args, "offset", 0, 0, usize::MAX);
            let total = bin.procedures.len();
            let items: Vec<Value> = bin
                .procedures
                .iter()
                .skip(offset)
                .take(limit)
                .map(|p| {
                    json!({
                        "name": p.name,
                        "address": hex_addr(p.address),
                        "size": p.size,
                        "source": p.source
                    })
                })
                .collect();
            Ok(ToolOutcome::LocalValue(json!({
                "total": total,
                "offset": offset,
                "count": items.len(),
                "procedures": items
            })))
        }

        "search_procedures" => {
            let bin = state.session_binary(session_id)?;
            let query = get_str(&args, "query")
                .ok_or_else(|| ReaError::InvalidInput("missing 'query' argument".to_string()))?;
            let use_regex = get_bool(&args, "regex", false);
            let limit = get_usize(&args, "limit", 50, 1, 500);

            let mut results = Vec::new();
            if use_regex {
                let re = RegexBuilder::new(query)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| ReaError::InvalidInput(format!("invalid regex: {e}")))?;
                for p in &bin.procedures {
                    if re.is_match(&p.name) {
                        results.push(json!({
                            "name": p.name,
                            "address": hex_addr(p.address),
                            "size": p.size,
                            "source": p.source
                        }));
                        if results.len() >= limit {
                            break;
                        }
                    }
                }
            } else {
                let q = query.to_ascii_lowercase();
                for p in &bin.procedures {
                    if p.name.to_ascii_lowercase().contains(&q) {
                        results.push(json!({
                            "name": p.name,
                            "address": hex_addr(p.address),
                            "size": p.size,
                            "source": p.source
                        }));
                        if results.len() >= limit {
                            break;
                        }
                    }
                }
            }
            Ok(ToolOutcome::LocalValue(json!({
                "query": query,
                "count": results.len(),
                "matches": results
            })))
        }

        "list_imports" => {
            let bin = state.session_binary(session_id)?;
            let query = get_str(&args, "query").map(|s| s.to_ascii_lowercase());
            let limit = get_usize(&args, "limit", 200, 1, 1000);
            let offset = get_usize(&args, "offset", 0, 0, usize::MAX);
            let filtered: Vec<&crate::binary::ImportInfo> = bin
                .imports
                .iter()
                .filter(|imp| {
                    query.as_ref().is_none_or(|q| {
                        imp.name.to_ascii_lowercase().contains(q)
                            || imp
                                .library
                                .as_ref()
                                .is_some_and(|l| l.to_ascii_lowercase().contains(q))
                    })
                })
                .collect();
            let total = filtered.len();
            let items: Vec<Value> = filtered
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|i| {
                    json!({
                        "name": i.name,
                        "library": i.library,
                        "address": hex_addr(i.address),
                        "offset": hex_addr(i.offset)
                    })
                })
                .collect();
            Ok(ToolOutcome::LocalValue(json!({
                "total": total,
                "offset": offset,
                "count": items.len(),
                "libraries": bin.libraries,
                "imports": items
            })))
        }

        "list_exports" => {
            let bin = state.session_binary(session_id)?;
            let query = get_str(&args, "query").map(|s| s.to_ascii_lowercase());
            let limit = get_usize(&args, "limit", 200, 1, 1000);
            let offset = get_usize(&args, "offset", 0, 0, usize::MAX);
            let filtered: Vec<&crate::binary::ExportInfo> = bin
                .exports
                .iter()
                .filter(|e| {
                    query
                        .as_ref()
                        .is_none_or(|q| e.name.to_ascii_lowercase().contains(q))
                })
                .collect();
            let total = filtered.len();
            let items: Vec<Value> = filtered
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|e| {
                    json!({
                        "name": e.name,
                        "address": hex_addr(e.address),
                        "offset": hex_addr(e.offset)
                    })
                })
                .collect();
            Ok(ToolOutcome::LocalValue(json!({
                "total": total,
                "offset": offset,
                "count": items.len(),
                "exports": items
            })))
        }

        "list_strings" => {
            let bin = state.session_binary(session_id)?;
            let limit = get_usize(&args, "limit", 100, 1, 1000);
            let offset = get_usize(&args, "offset", 0, 0, usize::MAX);
            let min_len = get_usize(&args, "min_len", 4, 1, 256);
            let filtered: Vec<&crate::binary::StringEntry> = bin
                .strings
                .iter()
                .filter(|s| s.value.len() >= min_len)
                .collect();
            let total = filtered.len();
            let items: Vec<Value> = filtered
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|s| {
                    json!({
                        "va": hex_addr(s.va),
                        "file_offset": hex_addr(s.file_offset),
                        "section": s.section,
                        "value": s.value
                    })
                })
                .collect();
            Ok(ToolOutcome::LocalValue(json!({
                "total": total,
                "offset": offset,
                "count": items.len(),
                "strings": items
            })))
        }

        "search_strings" => {
            let bin = state.session_binary(session_id)?;
            let query = get_str(&args, "query")
                .ok_or_else(|| ReaError::InvalidInput("missing 'query' argument".to_string()))?;
            let use_regex = get_bool(&args, "regex", false);
            let limit = get_usize(&args, "limit", 100, 1, 500);

            let mut hits = Vec::new();
            if use_regex {
                let re = RegexBuilder::new(query)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| ReaError::InvalidInput(format!("invalid regex: {e}")))?;
                for s in &bin.strings {
                    if re.is_match(&s.value) {
                        hits.push(json!({
                            "va": hex_addr(s.va),
                            "file_offset": hex_addr(s.file_offset),
                            "section": s.section,
                            "value": s.value
                        }));
                        if hits.len() >= limit {
                            break;
                        }
                    }
                }
            } else {
                let q = query.to_ascii_lowercase();
                for s in &bin.strings {
                    if s.value.to_ascii_lowercase().contains(&q) {
                        hits.push(json!({
                            "va": hex_addr(s.va),
                            "file_offset": hex_addr(s.file_offset),
                            "section": s.section,
                            "value": s.value
                        }));
                        if hits.len() >= limit {
                            break;
                        }
                    }
                }
            }
            Ok(ToolOutcome::LocalValue(json!({
                "query": query,
                "count": hits.len(),
                "matches": hits
            })))
        }

        "objc_classes" => {
            let bin = state.session_binary(session_id)?;
            let filter = get_str(&args, "class_name").map(|s| s.to_ascii_lowercase());
            let include_methods = get_bool(&args, "include_methods", true);
            let limit = get_usize(&args, "limit", 50, 1, 500);

            let mut out = Vec::new();
            for c in &bin.objc_classes {
                if let Some(ref f) = filter {
                    if !c.name.to_ascii_lowercase().contains(f) {
                        continue;
                    }
                }
                let mut entry = json!({
                    "name": c.name,
                    "superclass": c.superclass,
                    "class_addr": hex_addr(c.class_addr),
                    "instance_method_count": c.instance_methods.len(),
                    "class_method_count": c.class_methods.len(),
                    "ivars": c.ivars,
                    "properties": c.properties,
                    "protocols": c.protocols,
                });
                if include_methods {
                    let im: Vec<Value> = c
                        .instance_methods
                        .iter()
                        .map(|m| {
                            json!({
                                "selector": m.selector,
                                "full_name": m.full_name,
                                "imp": hex_addr(m.imp),
                                "types": m.types
                            })
                        })
                        .collect();
                    let cm: Vec<Value> = c
                        .class_methods
                        .iter()
                        .map(|m| {
                            json!({
                                "selector": m.selector,
                                "full_name": m.full_name,
                                "imp": hex_addr(m.imp),
                                "types": m.types
                            })
                        })
                        .collect();
                    if let Some(obj) = entry.as_object_mut() {
                        obj.insert("instance_methods".to_string(), Value::Array(im));
                        obj.insert("class_methods".to_string(), Value::Array(cm));
                    }
                }
                out.push(entry);
                if out.len() >= limit {
                    break;
                }
            }

            Ok(ToolOutcome::LocalValue(json!({
                "total_classes": bin.objc_classes.len(),
                "count": out.len(),
                "classes": out
            })))
        }

        "procedure_disassembly" => {
            let bin = state.session_binary(session_id)?;
            let proc_spec = get_str(&args, "procedure").ok_or_else(|| {
                ReaError::InvalidInput("missing 'procedure' argument".to_string())
            })?;
            let max_insns = get_usize(&args, "max_instructions", 500, 1, 5000);
            let max_bytes = get_usize(&args, "max_bytes", 8192, 16, 65536);

            let res = bin.resolve_procedure(proc_spec)?;
            let dis = disassemble_procedure(&bin, &res.name, res.address, max_bytes, max_insns)?;
            Ok(ToolOutcome::LocalValue(serde_json::to_value(dis)?))
        }

        "procedure_pseudo_code" => {
            let bin = state.session_binary(session_id)?;
            let proc_spec = get_str(&args, "procedure").ok_or_else(|| {
                ReaError::InvalidInput("missing 'procedure' argument".to_string())
            })?;
            let detail = get_str(&args, "detail").unwrap_or("complete");
            let provider = get_str(&args, "provider").unwrap_or("auto");
            let timeout_sec = args.get("timeout_sec").and_then(|v| v.as_u64());

            let res = bin.resolve_procedure(proc_spec)?;
            let val = decompile_procedure_with_policy(
                state,
                &bin,
                &res.name,
                res.address,
                detail,
                provider,
                timeout_sec,
            )
            .await?;
            Ok(ToolOutcome::LocalValue(val))
        }

        "xrefs_to" => {
            let bin = state.session_binary(session_id)?;
            let target_spec = get_str(&args, "target")
                .ok_or_else(|| ReaError::InvalidInput("missing 'target' argument".to_string()))?;
            let limit = get_usize(&args, "limit", 100, 1, 2000);

            let (target_va, label) = if let Ok(va) = parse_address(target_spec) {
                let lbl = bin
                    .proc_by_addr
                    .get(&va)
                    .map(|&idx| bin.procedures[idx].name.clone())
                    .or_else(|| bin.cfstrings_by_va.get(&va).cloned())
                    .or_else(|| bin.objc_selrefs_by_va.get(&va).cloned())
                    .unwrap_or_else(|| hex_addr(va));
                (va, lbl)
            } else if let Ok(proc_res) = bin.resolve_procedure(target_spec) {
                (proc_res.address, proc_res.name)
            } else if let Some((&va, cf)) = bin
                .cfstrings_by_va
                .iter()
                .find(|(_, v)| v.eq_ignore_ascii_case(target_spec))
            {
                (va, format!("cfstring:@\"{cf}\""))
            } else if let Some((&va, sel)) = bin
                .objc_selrefs_by_va
                .iter()
                .find(|(_, v)| *v == target_spec)
            {
                (va, format!("selref:{sel}"))
            } else if let Some(str_entry) = bin
                .strings
                .iter()
                .find(|s| s.value == target_spec || s.value.contains(target_spec))
            {
                (str_entry.va, format!("string:{:?}", str_entry.value))
            } else {
                return Err(ReaError::NotFound(format!(
                    "could not resolve xref target '{target_spec}'"
                )));
            };

            let bin_clone = Arc::clone(&bin);
            let xrefs =
                tokio::task::spawn_blocking(move || find_xrefs_to(&bin_clone, target_va, limit))
                    .await
                    .map_err(|e| ReaError::Internal(format!("xref scan task panicked: {e}")))?;

            Ok(ToolOutcome::LocalValue(json!({
                "target": label,
                "target_va": hex_addr(target_va),
                "count": xrefs.len(),
                "xrefs": xrefs
            })))
        }

        "read_bytes" => {
            let bin = state.session_binary(session_id)?;
            let addr_spec = get_str(&args, "address")
                .ok_or_else(|| ReaError::InvalidInput("missing 'address' argument".to_string()))?;
            let size = get_usize(&args, "size", 64, 1, 4096);
            let va = parse_address(addr_spec)?;
            let bytes = bin
                .read_va(va, size)
                .ok_or_else(|| ReaError::NotFound(format!("address 0x{va:x} not mapped")))?;
            let ascii: String = bytes
                .iter()
                .map(|&b| {
                    if (0x20..=0x7e).contains(&b) {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            Ok(ToolOutcome::LocalValue(json!({
                "address": hex_addr(va),
                "file_offset": bin.va_to_file_offset(va).map(|o| hex_addr(o as u64)),
                "size": bytes.len(),
                "hex": hex::encode(bytes),
                "ascii": ascii
            })))
        }

        "ghidra_status" => {
            let warmup = get_bool(&args, "warmup", false);
            if warmup {
                let bin = state.session_binary(session_id)?;
                state.ghidra.warmup(&bin).await?;
            }
            let st = state.ghidra.status().await;
            Ok(ToolOutcome::LocalValue(serde_json::to_value(st)?))
        }

        "update_rea" => {
            let raw_ver = get_str(&args, "version").unwrap_or("latest");
            let version = validate_version_spec(raw_ver)?;
            let check_only = get_bool(&args, "check_only", false);
            let registry_base = resolve_registry_base(state.config.npm_registry_url.as_deref());

            let prefix = state
                .upstream
                .as_ref()
                .and_then(|u| u.rea_bin())
                .and_then(infer_prefix_from_rea_bin);
            let live_ver = match state.upstream {
                Some(ref up) => up.status().await.server_version,
                None => None,
            };
            let installed_ver =
                live_ver.or_else(|| prefix.as_deref().and_then(read_installed_version));

            if check_only {
                let report = check_for_rea_update(
                    &registry_base,
                    &version,
                    installed_ver,
                    prefix.as_deref(),
                )
                .await?;
                return Ok(ToolOutcome::LocalValue(serde_json::to_value(report)?));
            }

            let remote_allowed = std::env::var("REA_ALLOW_REMOTE_UPDATE")
                .map(|v| {
                    let trimmed = v.trim();
                    !trimmed.eq_ignore_ascii_case("false") && trimmed != "0"
                })
                .unwrap_or(true);
            if !remote_allowed {
                return Err(ReaError::SecurityViolation(
                    "remote update_rea installation is disabled by REA_ALLOW_REMOTE_UPDATE"
                        .to_string(),
                ));
            }

            let up = state.upstream.as_ref().ok_or_else(|| {
                ReaError::InvalidInput(
                    "cannot update rea-agents: upstream morluto/rea bridge is not configured"
                        .to_string(),
                )
            })?;
            let target_prefix = prefix.ok_or_else(|| {
                ReaError::InvalidInput(
                    "cannot update rea-agents live: managed upstream rea binary prefix (node_modules/.bin/rea) is not configured"
                        .to_string(),
                )
            })?;

            let _guard = state.update_lock.lock().await;
            let report = install_and_activate_rea(
                UpdateOptions {
                    prefix: target_prefix,
                    version,
                    registry_url: state.config.npm_registry_url.clone(),
                    force: false,
                },
                Some(up.as_ref()),
            )
            .await?;
            Ok(ToolOutcome::LocalValue(serde_json::to_value(report)?))
        }

        other => Err(ReaError::NotFound(format!("unknown tool '{other}'"))),
    }
}

fn is_valid_cached_pseudo(cached: &Value, expected_va: u64, require_ghidra_entry: bool) -> bool {
    let addr_ok = cached
        .get("address")
        .and_then(|v| v.as_str())
        .and_then(|s| parse_address(s).ok())
        == Some(expected_va);
    if !addr_ok {
        return false;
    }
    if require_ghidra_entry {
        let ep = match cached.get("entry_point").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return false,
        };
        let sz = cached.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
        return validate_decompile_entry(expected_va, ep, sz);
    }
    true
}

pub async fn decompile_procedure_with_policy(
    state: &McpServerState,
    bin: &Arc<LoadedBinary>,
    proc_name: &str,
    va: u64,
    detail: &str,
    provider: &str,
    timeout_sec: Option<u64>,
) -> Result<Value, ReaError> {
    let ghidra_cache_key = format!("ghidra_{va:x}_{detail}");
    let native_cache_key = format!("native_{va:x}_{detail}");

    match provider {
        "native" => {
            if let Some(cached) = state.cache.get(&bin.sha256, "pseudo_v2", &native_cache_key) {
                if is_valid_cached_pseudo(&cached, va, false) {
                    let mut v = cached;
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("cached".to_string(), Value::Bool(true));
                    }
                    return Ok(v);
                }
            }
            let dis = disassemble_procedure(bin, proc_name, va, 16384, 1500)?;
            let code = generate_native_pseudocode(&dis, detail);
            let payload = json!({
                "procedure": proc_name,
                "address": hex_addr(va),
                "backend": "native_fallback",
                "detail": detail,
                "cached": false,
                "pseudocode": code,
                "callees": dis.callees,
                "referenced_strings": dis.referenced_strings,
                "referenced_selectors": dis.referenced_selectors,
            });
            state
                .cache
                .put(&bin.sha256, "pseudo_v2", &native_cache_key, &payload);
            Ok(payload)
        }

        "ghidra" => {
            if let Some(cached) = state.cache.get(&bin.sha256, "pseudo_v2", &ghidra_cache_key) {
                if is_valid_cached_pseudo(&cached, va, true) {
                    let mut v = cached;
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("cached".to_string(), Value::Bool(true));
                    }
                    return Ok(v);
                }
            }
            let out = state
                .ghidra
                .decompile_function(bin, va, Some(proc_name), timeout_sec)
                .await?;
            if !validate_decompile_entry(va, &out.entry_point, out.size) {
                return Err(ReaError::GhidraFailed(format!(
                    "refusing mismatched Ghidra output: requested 0x{va:x}, got entry {}",
                    out.entry_point
                )));
            }
            let payload = json!({
                "procedure": proc_name,
                "address": hex_addr(va),
                "backend": "ghidra_12.2",
                "detail": detail,
                "cached": false,
                "ghidra_name": out.name,
                "entry_point": out.entry_point,
                "signature": out.signature,
                "size": out.size,
                "pseudocode": out.c_code,
                "callees": out.callees
            });
            state
                .cache
                .put(&bin.sha256, "pseudo_v2", &ghidra_cache_key, &payload);
            Ok(payload)
        }

        _ => {
            // "auto"
            if let Some(cached) = state.cache.get(&bin.sha256, "pseudo_v2", &ghidra_cache_key) {
                if is_valid_cached_pseudo(&cached, va, true) {
                    let mut v = cached;
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("cached".to_string(), Value::Bool(true));
                    }
                    return Ok(v);
                }
            }
            let mut ghidra_err: Option<String> = None;
            if state.ghidra.is_available() {
                match state
                    .ghidra
                    .decompile_function(bin, va, Some(proc_name), timeout_sec)
                    .await
                {
                    Ok(out) => {
                        if validate_decompile_entry(va, &out.entry_point, out.size) {
                            let payload = json!({
                                "procedure": proc_name,
                                "address": hex_addr(va),
                                "backend": "ghidra_12.2",
                                "detail": detail,
                                "cached": false,
                                "ghidra_name": out.name,
                                "entry_point": out.entry_point,
                                "signature": out.signature,
                                "size": out.size,
                                "pseudocode": out.c_code,
                                "callees": out.callees
                            });
                            state
                                .cache
                                .put(&bin.sha256, "pseudo_v2", &ghidra_cache_key, &payload);
                            return Ok(payload);
                        }
                        ghidra_err = Some(format!(
                            "rejected mismatched Ghidra entry {} for 0x{va:x}",
                            out.entry_point
                        ));
                    }
                    Err(e) => {
                        ghidra_err = Some(e.to_string());
                    }
                }
            }

            let dis = disassemble_procedure(bin, proc_name, va, 16384, 1500)?;
            let code = generate_native_pseudocode(&dis, detail);
            let payload = json!({
                "procedure": proc_name,
                "address": hex_addr(va),
                "backend": "native_fallback",
                "detail": detail,
                "cached": false,
                "ghidra_error": ghidra_err,
                "pseudocode": code,
                "callees": dis.callees,
                "referenced_strings": dis.referenced_strings,
                "referenced_selectors": dis.referenced_selectors,
            });
            Ok(payload)
        }
    }
}
