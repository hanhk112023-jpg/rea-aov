# Hướng dẫn sử dụng `rea-mcp` (Endpoints, Công cụ & REA Prompts)

Server MCP hợp nhất **`rea-mcp` + `morluto/rea` (`rea-agents`) + Ghidra 12.2** đã chạy sẵn 24/7. Tài liệu này chỉ tập trung vào **endpoints, cách gọi, danh mục 294 công cụ, 6 prompts & 1 resource** để sử dụng ngay.

---

## 1. Endpoints đang chạy (Streamable HTTP)

### 1.1. Lấy URL sống hiện tại
Mỗi ca chạy ghi URL mới nhất vào file `mcp-live/connection.json` trên nhánh `mcp-live` (ví dụ ca hiện tại: `https://periods-burn-tubes-kruger.trycloudflare.com/mcp`):

```bash
curl -sf https://raw.githubusercontent.com/hanhk112023-jpg/rea-aov/mcp-live/mcp-live/connection.json | jq '{url, health_url, ready, rea_agents_version, expires_at}'
```
*(Nếu repo ở chế độ Private, đọc qua GitHub Contents API với PAT: `https://api.github.com/repos/hanhk112023-jpg/rea-aov/contents/mcp-live/connection.json?ref=mcp-live` + header `Accept: application/vnd.github.raw+json`.)*

### 1.2. Bảng HTTP Endpoints

| Method & Path | Chức năng | Ghi chú |
|---|---|---|
| `POST /mcp` | Endpoint JSON-RPC 2.0 chính của MCP | Hỗ trợ `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, `prompts/list`, `prompts/get`, `resources/list`, `resources/read`, `resources/templates/list`. Hỗ trợ header `Mcp-Session-Id` & stateless recovery. |
| `GET /mcp` | Kiểm tra nhanh hoặc mở luồng SSE | Gọi bình thường trả JSON trạng thái (không tạo/huỷ session); gửi `Accept: text/event-stream` để mở SSE keepalive. |
| `DELETE /mcp` | Đóng phiên MCP hiện tại | Truyền kèm header `Mcp-Session-Id`. |
| `GET /health` | Trạng thái server, Ghidra 12.2 & `rea-agents` | Xem `ghidra.bridge_running`, `upstream.server_version`, `upstream.cached_tools_count`, `active_sessions`, `default_binary`. |
| `GET /metrics` | Thống kê request, tool call, cache hit/miss | Trả về JSON counters. |

### 1.3. Kết nối nhanh từ MCP Client hoặc `curl`

* **Claude Code CLI:**
  ```bash
  claude mcp add --transport http rea-aov https://YOUR_LIVE_URL/mcp
  # Nếu có bật Bearer auth: thêm --header "Authorization: Bearer YOUR_TOKEN"
  ```
* **Cursor / Windsurf / Claude Desktop / Client Streamable HTTP:**
  ```json
  {
    "mcpServers": {
      "rea-aov": {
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
  curl -sf -H "Content-Type: application/json" -H "Mcp-Session-Id: $SID" \
    -d '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$MCP"

  # 3. Gọi tool / prompt / resource
  curl -sf -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "Mcp-Session-Id: $SID" \
    -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"binary_overview","arguments":{}}}' \
    "$MCP" | jq .
  ```

---

## 2. Danh mục Công cụ (294 MCP Tools)

### Nhóm 1 — Nạp file, Phiên làm việc & Cập nhật nóng

| Tool | Công dụng | Tham số chính |
|---|---|---|
| `upload_binary` | Upload file từ máy bạn lên server qua base64 (tối đa **200 MB**) | `filename`*, `content_base64`*, `open` (`true`) |
| `open_binary_url` | Tải binary/APK/archive từ link HTTP/HTTPS vào workspace và mở ngay | `url`*, `filename` |
| `open_binary` | Mở file có sẵn trên server (vd `"bin/AWSS3"`, `"rea-cache/uploads/..."`) | `path`*, `backend` (`"auto" \| "rust" \| "upstream"`) |
| `binary_session` | Xem file đang mở, cache stats, Ghidra bridge & `upstream` (`rea-agents`) | `{}` (truyền `{"backend":"upstream"}` để xem ma trận provider của `rea`) |
| `ghidra_status` | Kiểm tra hoặc làm ấm (`warmup: true`) cầu nối Ghidra 12.2 | `warmup` (`false`) |
| `update_rea` | Kiểm tra npm `rea-agents` mới hoặc nâng cấp & hot-reload trực tiếp | `version` (`"latest"`), `check_only` (`false`) |

### Nhóm 2 — Phân tích Native Mach-O / ELF / PE + Ghidra 12.2 (Tăng tốc Rust)

Mặc định mở sẵn `bin/AWSS3`. Thêm `"backend": "upstream"` vào bất kỳ tool trùng tên nào nếu muốn chuyển thẳng qua `morluto/rea` gốc:

| Tool | Công dụng | Tham số chính |
|---|---|---|
| `binary_overview` | Tổng quan kiến trúc, format, entrypoint, số hàm/chuỗi/Obj-C class | `{}` |
| `list_segments` | Liệt kê segment & section (VA, offset, size, quyền) | `{}` |
| `list_procedures` | Liệt kê các hàm đã khôi phục có phân trang | `limit` (`100`), `offset` (`0`) |
| `search_procedures` | Tìm hàm/symbol theo tên hoặc regex | `query`*, `regex` (`false`), `limit` (`50`) |
| `list_imports` / `list_exports` | Liệt kê thư viện, hàm import hoặc symbol export | `query`, `limit` (`200`), `offset` (`0`) |
| `list_strings` / `search_strings` | Liệt kê hoặc tìm chuỗi ASCII/UTF-8 kèm VA | `query`*, `regex`, `limit` |
| `objc_classes` | Liệt kê class Objective-C, superclass, ivar, property, method + địa chỉ thực | `class_name`, `include_methods` (`true`), `limit` (`50`) |
| `procedure_disassembly` | Disassembly ARM64/x86_64 kèm chú thích chuỗi, selector, hàm gọi | `procedure`* (hex VA hoặc tên), `max_instructions` (`500`), `max_bytes` (`8192`) |
| `procedure_pseudo_code` | Decompile 1 hàm ra mã giả **C** qua cầu nối Ghidra 12.2 (kèm cache & fallback Rust) | `procedure`*, `detail` (`"complete" \| "summary"`), `provider` (`"auto" \| "ghidra" \| "native"`), `timeout_sec` |
| `xrefs_to` | Tìm tham chiếu chéo ARM64 (`BL`/`B`/`ADRP+ADD`/`LDR`) & data pointer | `target`* (hex VA, tên hàm hoặc chuỗi/selector), `limit` (`100`) |
| `read_bytes` | Đọc raw bytes (hex + ASCII) tại địa chỉ ảo | `address`*, `size` (`64`, tối đa `4096`) |

### Nhóm 3 — Công cụ Native chuyên sâu của `morluto/rea` (65 tools qua Ghidra 12.2)

Tự động kích hoạt ngay sau khi mở file binary (qua `open_binary`, `upload_binary` hoặc `open_binary_url`), tiêu biểu:
* **Decompile & Chú thích:** `batch_decompile`, `analyze_function`, `annotate_native_function`, `define_native_data_types`, `inspect_native_load_image`, `inspect_native_data_type`, `inspect_native_instruction`.
* **Call Graph & Data Flow:** `resolve_native_call_targets`, `trace_native_values`, `build_call_path`, `inspect_address_context`, `get_navigation_context`, `address_name`, `address_to_file_offset`, `match_native_functions`.
* **Apple / Swift / Obj-C của REA:** `get_objc_classes`, `get_objc_protocols`, `analyze_swift_types`.

### Nhóm 4 — Công cụ Đa nền tảng sẵn có của `morluto/rea` (155 tools chạy ngay)

* **JavaScript / Web / Electron:** `analyze_javascript_application`, `analyze_web_bundle`, `inspect_electron_fuses`, `trace_javascript_semantics`, `trace_web_source_location`, `trace_web_module_imports` *(chế độ tĩnh)*, `export_web_scripts`, `compare_source_to_bundle`, `compare_javascript_export_shapes`, `observe_web_session`, `discover_webmcp_tools`, `inspect_playwright_trace`.
* **.NET & Unity IL2CPP:** `inspect_managed_artifact`, `inspect_managed_members`, `inspect_managed_native_boundaries`, `inspect_il2cpp_metadata`.
* **SQLite / EVM / YARA / APK Graph / Forensics:** `inspect_sqlite_database`, `inspect_evm_interface`, `inspect_yara_matches`, `inspect_apk_signature`, `project_android_application_graph`, `project_apple_application_graph`, `project_harmony_application_graph`, `inspect_evtx_archive`, `inspect_ntfs_journal`, `inspect_api_contract`.
* **So sánh, Bằng chứng & Quy trình chuẩn:** `compare_artifacts`, `compare_functions`, `compare_bundles`, `compare_application_versions`, `find_changed_behavior`, `verify_reconstruction`, `list_unknowns`, `record_unknown`, `update_unknown`, `get_evidence_bundle`, `export_evidence_bundle`, `inspect_analysis_view`, `guided_workflows`, `search_guidance`, `read_guidance_section`.

> **Lưu ý ngắn các nhóm tool không chạy trên runner Linux cloud:**
> * **10 tools `unsupported_host`:** các tool phụ thuộc macOS/Xcode (`inspect_macho`, `inspect_plist`, `inspect_signature`, `demangle_swift`, `list_architectures`, `observe_native_calls`, `inspect_asset_catalog`), Windows (`sample_windows_process`), hoặc Native GUI (`observe_native_ui`, `capture_native_ui_scenario`). *(Với Mach-O/iOS, dùng luôn nhóm tool Rust ở Nhóm 2 + Ghidra 12.2.)*
> * **55 tools cần CLI/thiết bị bên thứ 3 chưa cài sẵn:** `adb` (24), `frida` (9), `jadx` (6), `JEB` (4), `apktool` (2), `tshark` (2), `pwntools` (2), `sigrok-cli` (2), `binwalk` (1), `unblob` (1), `wabt` (1), `wakaru` (1) — khi gọi sẽ báo `provider_missing` / `capability_unavailable`.

---

## 3. Cách gọi & nhận 6 Prompts REA + Resource Template

### 3.1. Bảng 6 MCP Prompts chuẩn từ `morluto/rea`

*(Trong Claude Code / Claude Desktop, chọn từ danh sách MCP Prompts hoặc gõ `/mcp__rea-aov__<tên_prompt>`.)*

| Prompt | Tham số bắt buộc (`*`) & tùy chọn | Mục đích |
|---|---|---|
| `investigate_feature` | **`feature`**`*`, `target_path`, `document`, `procedure`, `provider_id` | Truy vết 1 tính năng xuyên chuỗi, symbol, hàm và Evidence có chứng cứ. |
| `compare_application_versions` | **`left_target_path`**`*`, **`right_target_path`**`*`, `left_manifest_id`, `right_manifest_id`, `focus_occurrence_id` | So sánh 2 phiên bản binary/app để tìm khác biệt hành vi. |
| `verify_reconstruction` | **`reconstruction_goal`**`*`, `comparison_evidence_id`, `provider_id` | Kiểm chứng logic tái dựng dựa trên Evidence đối chiếu. |
| `trace_crash` | **`crash_signal`**`*`, `target_path`, `document`, `procedure`, `capture_evidence_id` | Lần vết crash qua call path, reference và process capture. |
| `audit_residual_unknowns` | **`audit_scope`**`*`, `unknown_id`, `evidence_id` | Rà soát các điểm chưa chắc chắn trước khi chốt kết luận. |
| `prepare_bounded_process_capture` | **`behavior_question`**`*`, **`executable`**`*`, **`working_directory`**`*`, `prior_capture_evidence_id` | Thiết kế kịch bản capture hành vi có điều kiện dừng rõ ràng. |

### 3.2. Cách gọi qua JSON-RPC `POST /mcp`

```bash
# Liệt kê đủ 6 prompts
curl -sf -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "Mcp-Session-Id: $SID" \
  -d '{"jsonrpc":"2.0","id":10,"method":"prompts/list","params":{}}' "$MCP" | jq .

# Lấy nội dung prompt cụ thể (ví dụ investigate_feature)
curl -sf -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "Mcp-Session-Id: $SID" \
  -d '{"jsonrpc":"2.0","id":11,"method":"prompts/get","params":{"name":"investigate_feature","arguments":{"feature":"serverUdidStatus"}}}' "$MCP" | jq .
```

Ngoài giao thức `prompts/get`, bạn có thể gọi thẳng tool **`guided_workflows`** để lấy quy trình hướng dẫn theo dạng tool call:
* Liệt kê: `{"action": "list"}`
* Render hướng dẫn cụ thể: `{"action": "render", "workflow_id": "investigate_feature", "arguments": {"feature": "serverUdidStatus"}}`

### 3.3. Đọc Resource `rea://evidence/{evidence_id}`

Khi tool của `rea` trả về `evidence_id` (ví dụ `ev_abc`), đọc lại bản ghi JSON đầy đủ bằng:
* **`resources/read`** trên `POST /mcp`:
  ```json
  { "jsonrpc": "2.0", "id": 12, "method": "resources/read", "params": { "uri": "rea://evidence/ev_abc" } }
  ```
* Hoặc gọi tool `inspect_analysis_view` / `get_evidence_bundle` trực tiếp qua `tools/call`.

---

## 4. Ví dụ JSON tham số thực chiến & Xử lý lỗi nhanh

### 4.1. Mẫu JSON gọi tool hay dùng

* **Decompile C + tìm nơi gọi hàm `0xdc4c`:**
  * `procedure_pseudo_code`: `{"procedure": "0xdc4c", "detail": "complete", "provider": "auto"}`
  * `xrefs_to`: `{"target": "0xdc4c", "limit": 50}`
* **Tìm class Obj-C hoặc chuỗi trong binary:**
  * `objc_classes`: `{"class_name": "YONG38", "include_methods": true}`
  * `search_strings`: `{"query": "udid", "limit": 50}`
* **Upload file từ máy bạn để dịch ngược từ xa:**
  * `upload_binary` *(base64, tối đa 200 MB)*: `{"filename": "sample.dylib", "content_base64": "<BASE64_STRING>", "open": true}`
  * `open_binary_url` *(tải qua link HTTPS)*: `{"url": "https://example.com/libil2cpp.so", "filename": "libil2cpp.so"}`
* **Kiểm tra / nâng cấp nóng bản `morluto/rea` mới (`update_rea`):**
  * Kiểm tra: `{"check_only": true}`
  * Nâng cấp & hot-reload ngay: `{"version": "latest"}`

### 4.2. Lỗi thường gặp

| Lỗi trả về | Ý nghĩa & cách xử lý |
|---|---|
| **HTTP 524 Timeout** | Lần đầu Ghidra JVM decompile hàm quá lớn vượt timeout Cloudflare (~100s) → gọi `ghidra_status` `{"warmup": true}` trước, hoặc đặt `"timeout_sec": 60`, `"provider": "auto"`. |
| **`unsupported_host`** | Tool chỉ chạy trên macOS/Windows (vd `inspect_macho`) → dùng bộ tool Rust thay thế (`binary_overview`, `objc_classes`, `procedure_disassembly`, `procedure_pseudo_code`, `xrefs_to`). |
| **`provider_missing` / `capability_unavailable`** | Tool đòi CLI ngoài chưa cài trên runner (`jadx`, `apktool`, `adb`, `frida`, `tshark`, `binwalk`...) → dùng các tool tĩnh sẵn có hoặc upload artifact đã giải nén. |
| **`security_violation`** | Đường dẫn truyền cho `open_binary` nằm ngoài workspace → dùng đường dẫn trong repo hoặc nạp file qua `upload_binary` / `open_binary_url`. |
