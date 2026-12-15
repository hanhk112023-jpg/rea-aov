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

  # 3. Gọi tool (ví dụ triage /samples/AWSS3)
  curl -sf -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "Mcp-Session-Id: $SID" \
    -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"analyze_binary","arguments":{"path":"/samples/AWSS3"}}}' \
    "$MCP" | jq .
  ```

---

## 3. Các nhóm Công cụ, Prompts & Resources chính

### 3.1. Phân tích nhị phân & Format tĩnh (chạy trực tiếp bằng Node/TypeScript)
* **Triage tổng hợp & So sánh:** `analyze_binary`, `file_summary`, `file_identify`, `compare_binaries`, `pe_debug_dir`
* **Parser đa định dạng:** `pe_parse`, `macho_parse`, `elf_parse`, `dex_parse`, `wasm_parse`, `pyinstaller_toc`, `har_summary`, `sqlite_inspect`, `elf_notes`, `ips_parse`, `dotnet`/`il2cpp`/`asar`/`gguf`/`go`/`pdb`/`dwarf`
* **Quét chữ ký, entropy, packer, shellcode & crypto:** `aob_scan`, `signature_make`, `entropy_scan`, `string_extract`, `hash_identify`, `upx_detect`, `upx_unpack`, `shellcode_scan`, `shellcode_xor_decode`, `dllhijack_scan`

### 3.2. Kho tri thức 6.000+ Skills & Source Archives (SQLite FTS5 + BM25)
* **Tìm kiếm tài liệu kỹ thuật & mã nguồn:** `bm25_search`, `search_skills`, `read_skill`, `list_skills`, `db_search`, `grep_sources`, `read_source`, `get_file_tree`, `search_by_engine`, `search_by_game`, `skill_stats`
* **Phân tích offset & bảo mật chống phân tích:** `find_offset`, `extract_offsets`, `export_offsets`, `offset_diff`, `offset_merge`, `sig_validate_cross_build`, `ac_risk_report`, `research_technique`

### 3.3. Hub kết nối & Điều phối nhiều Agent (Agent Mesh)
* **MCP Hub:** `hub_connect`, `hub_call`, `hub_consensus_call`, `hub_list`, `hub_disconnect`, `smart_decompile` *(kết nối thêm các backend MCP ngoài như IDA/Ghidra/x64dbg nếu bạn tự host)*
* **Agent Mesh:** `mesh_agent_register`, `mesh_send`, `mesh_read`, `mesh_task_create`, `mesh_task_update`, `mesh_task_vote`, `mesh_kb_set`, `mesh_kb_get`, `mesh_lock_acquire`

### 3.4. Prompts & Workflows mẫu
Lấy danh sách qua `prompts/list` và lấy nội dung qua `prompts/get` (hoặc chọn trực tiếp trong MCP Client): tiêu biểu `reverse-binary`, `analyze-cheat`, `find-bypass`, `compare-projects`, `write-driver`, `write-injector`, `bypass-battleye`, `bypass-eac`, `bypass-vanguard`, `spoof-hardware`, cùng resource/guidance tích hợp (`library-stats`, `get_agent_briefing`).

---

## 4. Lưu ý bảo mật & Sandbox trên server public 24/7

* **Giới hạn đọc file (`MCP_FS_ALLOW=/samples`):** Thư mục `bin/` của repo (gồm `/samples/AWSS3`) được gắn read-only vào `/samples` trong container; mọi tool đọc file ngoài `/samples` sẽ bị chặn bởi sandbox.
* **Tắt code-execution harness (`MCP_CODE_HARNESS=0`):** Tool thực thi JS `run` bị tắt mặc định trên endpoint công khai để tránh RCE.
* **Rate limit theo user:** Bật `MCP_RATE_LIMIT_PER_USER=1` (`30` req/giây theo token/IP) và chạy container không root (`--cap-drop=ALL`, `no-new-privileges`, `pids-limit=256`, RAM giới hạn `6G`).
* **Bảo vệ `/mcp`:** Nếu đặt Secret `MCP_AUTH_TOKEN`, toàn bộ `/mcp` và `/metrics` bắt buộc phải có `Authorization: Bearer <token>`; riêng `/healthz` luôn mở.
