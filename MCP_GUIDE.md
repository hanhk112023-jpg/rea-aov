# Hướng dẫn sử dụng MCP `1llu50ry/Decompile` (Chạy 24/7)

Server MCP trên GitHub Actions hiện chạy **duy nhất `1llu50ry/Decompile`** trong Docker container được bảo mật, tự động cập nhật theo nhánh `main` của `1llu50ry/Decompile` và nối ca 24/7 không gián đoạn.

---

## 1. Endpoints đang chạy (Streamable HTTP)

### 1.1. Lấy URL sống hiện tại

Mỗi ca chạy ghi URL mới nhất vào `mcp-live/connection.json` trên nhánh `mcp-live`:

```bash
curl -sf https://raw.githubusercontent.com/hanhk112023-jpg/rea-aov/mcp-live/mcp-live/connection.json | jq '{service, url, health_url, dashboard_url, ready, decompile_commit, expires_at}'
```
*(Nếu repo đặt Private, gọi GitHub Contents API với header PAT tới `https://api.github.com/repos/hanhk112023-jpg/rea-aov/contents/mcp-live/connection.json?ref=mcp-live` kèm `Accept: application/vnd.github.raw+json`.)*

### 1.2. Bảng HTTP Endpoints

| Method & Path | Chức năng | Ghi chú |
|---|---|---|
| `POST /mcp` | Endpoint JSON-RPC 2.0 chính của MCP | Hỗ trợ `initialize`, `notifications/initialized`, `tools/list`, `tools/call`, `prompts/list`, `prompts/get`, `resources/list`, `resources/read`. Quản lý phiên qua header `Mcp-Session-Id`. |
| `GET /healthz` | Kiểm tra trạng thái container | Luôn mở, trả về `{status: "ok", pid, uptime, version, auth}`. |
| `GET /metrics` | Prometheus metrics | Thống kê RSS, heap, số HTTP session, counter từng tool (yêu cầu Bearer token nếu bật `MCP_AUTH_TOKEN`). |
| `GET /dashboard` & `/_dashboard.json` | Bảng điều khiển observability & JSON live | Xem nhanh trạng thái request & tool metrics. |

---

## 2. Kết nối từ MCP Client hoặc `curl`

* **Claude Code CLI:**
  ```bash
  claude mcp add --transport http decompile https://YOUR_LIVE_URL/mcp
  # Nếu có bật MCP_AUTH_TOKEN: thêm --header "Authorization: Bearer YOUR_TOKEN"
  ```
* **Cursor / Windsurf / Claude Desktop / Client Streamable HTTP:**
  ```json
  {
    "mcpServers": {
      "decompile": {
        "type": "streamable-http",
        "url": "https://YOUR_LIVE_URL/mcp"
      }
    }
  }
  ```
  *(Nếu `auth_required: true`, thêm `"headers": { "Authorization": "Bearer YOUR_TOKEN" }`.)*

* **Gọi trực tiếp bằng `curl` (JSON-RPC 2.0):**
  ```bash
  MCP="https://YOUR_LIVE_URL/mcp"

  # 1. Initialize & lấy Mcp-Session-Id
  SID=$(curl -sD - -o /dev/null \
    -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}' \
    "$MCP" | grep -i '^mcp-session-id:' | awk '{print $2}' | tr -d '\r')

  # 2. Xác nhận initialized
  curl -sf -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "Mcp-Session-Id: $SID" \
    -d '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$MCP" >/dev/null

  # 3. Gọi tool (ví dụ triage /samples/AWSS3; Streamable HTTP trả về SSE `data: ...`)
  curl -sf -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "Mcp-Session-Id: $SID" \
    -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"analyze_binary","arguments":{"path":"/samples/AWSS3"}}}' \
    "$MCP" | sed -n 's/^data: //p' | jq .

  # 4. Decompile mã giả C thật bằng r2ghidra (`pdg`) trên /samples/AWSS3 tại địa chỉ 0xc304
  curl -sf -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "Mcp-Session-Id: $SID" \
    -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"r2_decompile","arguments":{"path":"/samples/AWSS3","addr":"0xc304"}}}' \
    "$MCP" | sed -n 's/^data: //p' | jq -r '.result.content[0].text'
  ```

---

## 3. Các nhóm Công cụ, Prompts & Resources chính

### 3.1. Dịch ngược & Decompile chuyên sâu (`radare2` + `r2ghidra` + `gdb` + `lldb`)
48 tool CLI hoạt động trực tiếp trong container (hỗ trợ ARM64, x86-64, Mach-O, ELF, PE):
* **`radare2` + `r2ghidra` (20 tools):** `r2_decompile` *(dùng plugin Ghidra `pdg` sinh mã giả C thật, tự fallback sang `pdc`)*, `r2_disasm`, `r2_functions`, `r2_classes`, `r2_strings`, `r2_imports`, `r2_sections`, `r2_syms`, `r2_libs`, `r2_relocs`, `r2_graph_fn`, `r2_search_pattern`, `r2_entropy_sections`, `r2_crypto_signatures`, `r2_hooks`, `r2_asm`, `r2_memdump`, `r2_info`, `r2_version`, `r2_cmd`
* **`gdb` (13 tools):** `gdb_version`, `gdb_info`, `gdb_disasm`, `gdb_session_open`, `gdb_session_cmd`, `gdb_breakpoint`, `gdb_step`, `gdb_continue`, `gdb_registers`, `gdb_memory`, `gdb_backtrace`, `gdb_session_close`, `gdb_sessions`
* **`lldb` (15 tools):** `lldb_version`, `lldb_image_list`, `lldb_symbols`, `lldb_disasm`, `lldb_run_script`, `lldb_session_open`, `lldb_session_cmd`, `lldb_breakpoint`, `lldb_step`, `lldb_continue`, `lldb_registers`, `lldb_memory`, `lldb_backtrace`, `lldb_session_close`, `lldb_sessions`

### 3.2. Phân tích nhị phân & Format tĩnh (chạy trực tiếp bằng Node/TypeScript)
* **Triage tổng hợp & So sánh:** `analyze_binary`, `file_summary`, `file_identify`, `compare_binaries`, `pe_debug_dir`, `bindiff`
* **Parser đa định dạng:** `pe_parse`, `macho_parse`, `elf_parse`, `dex_parse`, `wasm_parse`, `pyinstaller_toc`, `har_summary`, `sqlite_inspect`, `elf_notes`, `ips_parse`, `dotnet`/`il2cpp`/`asar`/`gguf`/`go`/`pdb`/`dwarf`
* **Quét chữ ký, entropy, packer, shellcode & crypto:** `aob_scan`, `signature_make`, `entropy_scan`, `string_extract`, `hash_identify`, `upx_detect`, `upx_unpack`, `shellcode_scan`, `shellcode_xor_decode`, `dllhijack_scan`

### 3.3. Kho tri thức 6.000+ Skills (SQLite FTS5)
* **Tìm kiếm tài liệu kỹ thuật chính trên server:** `db_search` *(FTS5 + BM25 trực tiếp trên `db/skills.db`)*, `db_stats`, `search_skills`, `read_skill`, `list_skills`, `skill_stats`, `search_by_engine`, `search_by_game` *(lưu ý: `bm25_search` / `grep_sources` dùng cho thư mục `skills/` thô khi chạy local)*
* **Phân tích offset & bảo mật chống phân tích:** `find_offset`, `extract_offsets`, `export_offsets`, `offset_diff`, `offset_merge`, `sig_validate_cross_build`, `ac_risk_report`, `research_technique`

### 3.4. Hub kết nối & Điều phối nhiều Agent (Agent Mesh)
* **MCP Hub:** `hub_connect` *(trên server công khai chỉ cho phép HTTP/HTTPS ngoài localhost)*, `hub_call`, `hub_consensus_call`, `hub_list`, `hub_disconnect`, `smart_decompile`
* **Agent Mesh:** `mesh_agent_register`, `mesh_send`, `mesh_read`, `mesh_task_create`, `mesh_task_update`, `mesh_task_vote`, `mesh_kb_set`, `mesh_kb_get`, `mesh_lock_acquire`

### 3.5. Prompts & Workflows mẫu
Lấy danh sách qua `prompts/list` và lấy nội dung qua `prompts/get` (hoặc chọn trực tiếp trong MCP Client): tiêu biểu `reverse-binary`, `analyze-cheat`, `find-bypass`, `compare-projects`, `write-driver`, `write-injector`, `bypass-battleye`, `bypass-eac`, `bypass-vanguard`, `spoof-hardware`, cùng resource/guidance tích hợp (`library-stats`, `get_agent_briefing`).

---

## 4. Lưu ý bảo mật, Sandbox & Multi-session trên server public 24/7

* **Hỗ trợ nhiều phiên đồng thời:** Server HTTP hỗ trợ nhiều client/session kết nối cùng lúc thông qua header `Mcp-Session-Id` (session không hợp lệ hoặc đã đóng sẽ trả HTTP `404`).
* **Giới hạn đọc file (`MCP_FS_ALLOW=/samples`):** Thư mục `bin/` của repo (gồm `/samples/AWSS3`) được gắn read-only vào `/samples` trong container; toàn bộ tool đọc file (bao gồm `file_summary`, `analyze_binary`, `pe_parse`, `offset_diff`, `r2_*`, `gdb_*`, `lldb_*`) đều bị chặn ngoài `/samples`.
* **Chế độ cứng hóa công khai (`MCP_CODE_HARNESS=0`):**
  * Tắt tool thực thi JS `run` và chặn các tool thực thi lệnh host / xuất file local / SSRF (`install_re_backend`, `launch_re_backend`, `ida_run_script`, `ghidra_run_script`, `fakepdb_run`, `re_http_call`, `memory_export`, `training_jsonl_export`, và `hub_connect` chế độ `stdio`/localhost).
  * `radare2` chạy mặc định với `cfg.sandbox=true` (`cfg.sandbox.grain=disk`), đồng thời lớp kiểm tra MCP chặn mọi shell escape (`!`, backtick, `$(...)`), lệnh ghi/chỉnh file trong `r2_cmd`, cờ `allowUnsafe: true`, `attachPid`, và lệnh nguy hiểm trong `gdb_*`/`lldb_*`.
* **Rate limit & Container không root:** Bật `MCP_RATE_LIMIT_PER_USER=1` (`30` req/giây theo token/IP), chạy container không root (`--cap-drop=ALL`, `no-new-privileges`, `pids-limit=256`, RAM giới hạn `6G`).
* **Bảo vệ `/mcp`:** Nếu đặt Secret `MCP_AUTH_TOKEN`, toàn bộ `/mcp` và `/metrics` bắt buộc phải có `Authorization: Bearer <token>`; riêng `/healthz` luôn mở.
