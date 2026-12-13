use crate::binary::disasm::{disassemble_procedure, generate_native_pseudocode};
use crate::binary::xrefs::find_xrefs_to;
use crate::binary::{hex_addr, parse_address, LoadedBinary};
use crate::error::ReaError;
use crate::mcp::types::McpToolSpec;
use crate::mcp::McpServerState;
use regex::RegexBuilder;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn tool_catalog() -> Vec<McpToolSpec> {
    vec![
        McpToolSpec {
            name: "binary_session",
            description: "Inspect active MCP session state, loaded binary metadata, cache stats, and Ghidra bridge availability.",
            input_schema: json!({
                "type": "object",
                "properties": {}
            }),
        },
        McpToolSpec {
            name: "open_binary",
            description: "Open and index a Mach-O, ELF, or PE binary in memory using native Rust parsing (no full Ghidra auto-analysis OOM).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to binary inside workspace root" }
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

pub async fn dispatch_tool(
    state: &McpServerState,
    session_id: &str,
    tool_name: &str,
    args: Value,
) -> Result<Value, ReaError> {
    match tool_name {
        "binary_session" => {
            let sess = state.sessions.get(session_id).map(|s| s.clone());
            let bin = sess
                .as_ref()
                .and_then(|s| s.active_binary.as_ref().map(Arc::clone))
                .or_else(|| state.default_loaded_binary());
            let ghidra = state.ghidra.status().await;
            Ok(json!({
                "session_id": session_id,
                "active_sessions": state.sessions.len(),
                "binary": bin.as_deref().map(binary_summary_json),
                "cache": state.cache.stats(),
                "ghidra": ghidra
            }))
        }

        "open_binary" => {
            let raw_path = get_str(&args, "path")
                .ok_or_else(|| ReaError::InvalidInput("missing 'path' argument".to_string()))?;
            let path = state.resolve_allowed_path(raw_path)?;
            let bin = state.binaries.open(&path)?;
            if let Some(mut sess) = state.sessions.get_mut(session_id) {
                sess.active_binary = Some(Arc::clone(&bin));
            }
            Ok(binary_summary_json(&bin))
        }

        "binary_overview" => {
            let bin = state.session_binary(session_id)?;
            Ok(json!({
                "overview": binary_summary_json(&bin),
                "libraries": bin.libraries,
                "top_objc_classes": bin.objc_classes.iter().take(25).map(|c| json!({
                    "name": c.name,
                    "instance_methods": c.instance_methods.len(),
                    "class_methods": c.class_methods.len()
                })).collect::<Vec<_>>()
            }))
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
            Ok(json!({
                "segments_count": segs.len(),
                "sections_count": secs.len(),
                "segments": segs,
                "sections": secs
            }))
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
            Ok(json!({
                "total": total,
                "offset": offset,
                "count": items.len(),
                "procedures": items
            }))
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
            Ok(json!({
                "query": query,
                "count": results.len(),
                "matches": results
            }))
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
            Ok(json!({
                "total": total,
                "offset": offset,
                "count": items.len(),
                "libraries": bin.libraries,
                "imports": items
            }))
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
            Ok(json!({
                "total": total,
                "offset": offset,
                "count": items.len(),
                "exports": items
            }))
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
            Ok(json!({
                "total": total,
                "offset": offset,
                "count": items.len(),
                "strings": items
            }))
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
            Ok(json!({
                "query": query,
                "count": hits.len(),
                "matches": hits
            }))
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

            Ok(json!({
                "total_classes": bin.objc_classes.len(),
                "count": out.len(),
                "classes": out
            }))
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
            Ok(serde_json::to_value(dis)?)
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
            Ok(val)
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

            Ok(json!({
                "target": label,
                "target_va": hex_addr(target_va),
                "count": xrefs.len(),
                "xrefs": xrefs
            }))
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
            Ok(json!({
                "address": hex_addr(va),
                "file_offset": bin.va_to_file_offset(va).map(|o| hex_addr(o as u64)),
                "size": bytes.len(),
                "hex": hex::encode(bytes),
                "ascii": ascii
            }))
        }

        "ghidra_status" => {
            let warmup = get_bool(&args, "warmup", false);
            if warmup {
                let bin = state.session_binary(session_id)?;
                state.ghidra.warmup(&bin).await?;
            }
            let st = state.ghidra.status().await;
            Ok(serde_json::to_value(st)?)
        }

        other => Err(ReaError::NotFound(format!("unknown tool '{other}'"))),
    }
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
            if let Some(cached) = state.cache.get(&bin.sha256, "pseudo", &native_cache_key) {
                let mut v = cached;
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("cached".to_string(), Value::Bool(true));
                }
                return Ok(v);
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
                .put(&bin.sha256, "pseudo", &native_cache_key, &payload);
            Ok(payload)
        }

        "ghidra" => {
            if let Some(cached) = state.cache.get(&bin.sha256, "pseudo", &ghidra_cache_key) {
                let mut v = cached;
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("cached".to_string(), Value::Bool(true));
                }
                return Ok(v);
            }
            let out = state
                .ghidra
                .decompile_function(bin, va, Some(proc_name), timeout_sec)
                .await?;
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
                .put(&bin.sha256, "pseudo", &ghidra_cache_key, &payload);
            Ok(payload)
        }

        _ => {
            // "auto"
            if let Some(cached) = state.cache.get(&bin.sha256, "pseudo", &ghidra_cache_key) {
                let mut v = cached;
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("cached".to_string(), Value::Bool(true));
                }
                return Ok(v);
            }
            let mut ghidra_err: Option<String> = None;
            if state.ghidra.is_available() {
                match state
                    .ghidra
                    .decompile_function(bin, va, Some(proc_name), timeout_sec)
                    .await
                {
                    Ok(out) => {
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
                            .put(&bin.sha256, "pseudo", &ghidra_cache_key, &payload);
                        return Ok(payload);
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
