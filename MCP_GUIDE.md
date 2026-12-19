# Hướng dẫn sử dụng `morluto/rea` MCP 24/7 (Endpoints, Công cụ, Providers & Prompts)

Server chạy **bản gốc [`morluto/rea`](https://github.com/morluto/rea) (`rea-agents`)** đằng sau cổng chuyển tiếp `rea-mcp` (`--upstream-primary`) kèm đầy đủ RE providers chính thức trên Ubuntu 24.04 & Node 24.x. Tài liệu này tập trung hoàn toàn vào **endpoints, cách kết nối, danh sách công cụ/providers, prompts & completions** để dùng ngay.

---

## 1. Endpoints & Kết nối Client

### 1.1. Lấy URL sống mới nhất từ `mcp-live`

```bash
curl -sf https://raw.githubusercontent.com/hanhk112023-jpg/rea-aov/mcp-live/mcp-live/connection.json \
  | jq '{service, url, health_url, ready, rea_agents_version, tools_count, expires_at}'
```

*(Nếu repo Private, đọc qua GitHub Contents API với PAT: `https://api.github.com/repos/hanhk112023-jpg/rea-aov/contents/mcp-live/connection.json?ref=mcp-live` + header `Accept: application/vnd.github.raw+json`.)*

### 1.2. Các HTTP / MCP Endpoints

| Method & Path | Chức năng | Ghi chú |
|---|---|---|
| `POST /mcp` | Endpoint JSON-RPC 2.0 Streamable HTTP chính | Proxy 1:1 tới `morluto/rea` (`serverInfo.name = "rea"`), hỗ trợ `initialize`, `tools/list`, `tools/call`, `prompts/list`, `prompts/get`, `resources/list`, `resources/read`, `resources/templates/list`, `completion/complete`, `logging/setLevel`. Tự bật **Adaptive SSE Keepalive**: lệnh nhanh `< 20s` trả JSON bình thường; lệnh nặng `> 20s` (VD Ghidra/JADX cold open) tự chuyển sang SSE phát `: keepalive` mỗi 15s nếu client gửi `Accept: ... text/event-stream` để không bao giờ bị lỗi Cloudflare 524. |
| `GET /mcp` | Probe trạng thái hoặc giữ SSE stream | Không gửi `Accept: text/event-stream` sẽ trả JSON probe; có header SSE sẽ mở luồng keepalive. |
| `DELETE /mcp` | Đóng phiên client | Truyền header `Mcp-Session-Id`. |
| `GET /health` (`?probe=1`) | Trạng thái gateway + upstream `morluto/rea` | Hiển thị `upstream.server_name`, `upstream.server_version`, `upstream.process_running`, `upstream.cached_tools_count`, `active_sessions`. Thêm `?probe=1` để gửi JSON-RPC `ping` thực tới upstream (trả HTTP `503` + `status: "degraded"` nếu `rea` bị treo). |
| `GET /metrics` | Thống kê số request / lỗi / session | Gồm `requests_total`, `tool_calls_total`, `errors_total`, `upstream_errors_total`, `upstream_restarts_total`, `active_sessions` và `cache`. |

### 1.3. Kết nối nhanh với AI Client + Skill đồng hành

* **Claude Code CLI:**
  ```bash
  claude mcp add --transport http rea https://YOUR_LIVE_URL/mcp
  # Nếu server có MCP_AUTH_TOKEN:
  # claude mcp add --transport http rea https://YOUR_LIVE_URL/mcp --header "Authorization: Bearer YOUR_TOKEN"
  ```
* **Cursor / Windsurf / Claude Desktop (`mcpServers`):**
  ```json
  {
    "mcpServers": {
      "rea": {
        "type": "streamable-http",
        "url": "https://YOUR_LIVE_URL/mcp"
      }
    }
  }
  ```
* **Cài đặt Skill chính thức của `morluto/rea` trên máy client (khuyên dùng để AI biết quy trình Evidence chuẩn):**
  ```bash
  npx skills add morluto/rea --skill reverse-engineer-anything
  ```

### 1.4. Gọi nhanh bằng `curl`

```bash
MCP="https://YOUR_LIVE_URL/mcp"

# 1. Initialize & lấy Mcp-Session-Id (cổng multiplexer hỗ trợ nhiều client cùng lúc)
SID=$(curl -sD - -o /dev/null \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}' \
  "$MCP" | grep -i '^mcp-session-id:' | awk '{print $2}' | tr -d '\r')

# 2. Xác nhận initialized
curl -sf -H "Content-Type: application/json" -H "Mcp-Session-Id: $SID" \
  -d '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$MCP"

# 3. Kiểm tra danh sách tool thực tế
curl -sf -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "Mcp-Session-Id: $SID" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' "$MCP" | jq '.result.tools | length'
```

---

## 2. Bộ Providers & Công cụ chính thức đang chạy

Không bị che (shadow) bất kỳ tool lõi nào — toàn bộ schema, mô tả, Evidence URI (`rea://evidence/{evidence_id}`) và logic phân tích đều đến trực tiếp từ **`morluto/rea` (`rea-agents@7.2.0` — 288 tool gốc + 3 cloud helper = 291 tool)**:

### 2.1. RE Providers đã cài đặt sẵn trên Ubuntu 24.04 Runner

| Nhóm mục tiêu | Tool / Provider | Ghi chú vận hành |
|---|---|---|
| **Native Deep Decompiler** | **JDK 25 + Ghidra 12.2** (`REA_GHIDRA_CHECKPOINT_DIR`) | Là decompiler mặc định duy nhất nên `provider_id: "auto"` chọn thẳng Ghidra 12.2 (không xung đột `ambiguous`), tự động lưu `.gzf` checkpoint. |
| **Native Fast / Multi-arch** | **Rizin 0.9.1**, **`binutils-multiarch` (`objdump`/`readelf`/`strings`)**, **GDB**, **YARA 4.x**, **pwntools** | Disasm, headers, symbol/string, khớp YARA signature (`rule_paths`), ELF hardening/dependencies (`pwntools`). |
| **Firmware & Archives** | **Binwalk `3.1.0`**, **Unblob `26.6.4`**, **`sasquatch`**, **`squashfs-tools`**, **`e2fsprogs`**, **`p7zip-full`**, **`unar`**, **`lz4`**, **`lzop`**, **`lziprecover`**, **`android-sdk-libsparse-utils`** | Quét chữ ký/entropy/vùng firmware (`inspect_firmware_regions`) và giải nén đệ quy an toàn vào thư mục mới (`extract_firmware`). |
| **Android / APK / DEX** | **JADX `0.8.0` headless MCP JAR**, **Apktool**, **ADB** | Decompile DEX/APK thành Java (`jadx`), giải mã manifest/resources/smali (`apktool`), dựng `project_android_application_graph`. |
| **WebAssembly** | **WABT `1.0.42`** (`wasm-validate`, `wasm-objdump`, `wasm2wat`) | Kiểm tra, bóc section và disassemble `.wasm` (`inspect_wasm_artifact`). |
| **JavaScript / Web / Electron** | **Wakaru `1.14.0`** + phân tích tĩnh AST / Electron Fuses | Debundle/decompile webpack/minified JS (`recover_javascript_sources`), `inspect_electron_fuses`, `trace_javascript_semantics`. |
| **Network, Packet & Signals** | **tshark**, **capinfos**, **mitmproxy `12.3.1` (`mitmdump`)**, **sigrok-cli** | Đọc `.pcap`/`.pcapng`, HAR 1.2, flow mitmproxy, bản ghi logic analyzer / signal (`sigrok`). |
| **SQLite / IL2CPP / EVM** | **Node `24.x` (`DatabaseSync` `limits`)**, phân tích .NET / Unity IL2CPP & EVM | `inspect_sqlite_database`, `inspect_il2cpp_metadata`, `inspect_managed_artifact`, `inspect_evm_interface`. |

> **Giới hạn OS / phần cứng (hành vi chuẩn của `morluto/rea`):**
> * Khoảng 10 tool chuyên macOS/Xcode (`inspect_macho`, `inspect_plist`, `inspect_signature`, `demangle_swift`, `list_architectures`, `inspect_asset_catalog`…) hoặc Windows-only (`sample_windows_process`) / GUI desktop trên Linux runner trả về `unsupported_host`; hãy dùng Ghidra 12.2 / Rizin / `objdump` (multiarch) thay thế khi phân tích Mach-O/iOS trên server Linux này.
> * Các tool thương mại/external (`JEB` qua `REA_JEB_MCP_URL`, `IDA`, `Hopper`, `Kuna`) không được cài sẵn trên Linux runner; `Hopper`/`Kuna` cố ý không cài chung với Ghidra để tránh xung đột `ambiguous` ở chế độ `provider_id: "auto"`.
> * Các tool dynamic cần thiết bị gắn trực tiếp (`adb`, `frida`) chỉ hoạt động khi có target/emulator tương ứng.

### 2.2. Cloud Helper Tools (chỉ 3 tool cổng từ xa)

*(Gateway Rust hỗ trợ HTTP body & file tối đa **1 GiB**; riêng qua Cloudflare Tunnel mỗi request `POST /mcp` bị Cloudflare edge giới hạn tối đa **100 MB** ~73 MB raw base64 — với file >70 MB, dùng **`open_binary_url`** để server tự tải hoặc gửi nhiều chunk bằng `upload_binary` kèm `append: true`.)*

| Tool | Tham số chính | Mục đích |
|---|---|---|
| `upload_binary` | `filename`*, `content_base64`*, `open` (`true`), `append` (`false`), `upload_id`, `provider_id` | Upload binary/APK/WASM/DB/JS/pcap tối đa **1 GiB** (`append: true` + `upload_id` để ghép nhiều chunk vượt giới hạn 100 MB của Cloudflare) rồi mở qua `open_binary` của `morluto/rea`. |
| `open_binary_url` | `url`*, `filename`, `headers`, `open` (`true`), `provider_id` | Server tự stream & tải thẳng file từ HTTP/HTTPS URL về workspace (tối đa **1 GiB**, bỏ qua hoàn toàn giới hạn body từ client/Cloudflare) rồi mở bằng `open_binary`. |
| `update_rea` | `version` (`"latest"`), `check_only` (`false`) | Kiểm tra bản `rea-agents` mới trên npm hoặc nâng cấp + `rea mcp doctor` + hot-reload tại chỗ. |

### 2.3. Các tool chủ lực của `morluto/rea` hay dùng

* **Mở & Khám phá:** `open_binary`, `close_binary`, `binary_session`, `guided_workflows`, `search_guidance`, `read_guidance_section`
* **Native & Ghidra 12.2 / Rizin:** `list_procedures`, `procedure_pseudo_code`, `procedure_disassembly`, `analyze_function`, `batch_decompile`, `annotate_native_function`, `define_native_data_types`, `xrefs_to`, `search_strings`, `resolve_native_call_targets`, `trace_native_values`, `build_call_path`, `inspect_address_context`, `get_objc_classes`, `get_objc_protocols`, `analyze_swift_types`, `execute_rizin_command`, `inspect_with_objdump` (`operation: "architectures"` / `"disassemble"` / `"symbols"`...), `read_bytes`, `inspect_yara_matches`, `inspect_binary_hardening`, `inspect_elf_dependencies`
* **Firmware / Android / JS / SQLite / WASM / Data:** `inspect_firmware_regions`, `extract_firmware`, `inspect_android_package` / JADX / Apktool tools, `project_android_application_graph`, `analyze_javascript_application`, `recover_javascript_sources`, `analyze_web_bundle`, `inspect_electron_fuses`, `inspect_wasm_artifact`, `inspect_sqlite_database`, `inspect_il2cpp_metadata`, `inspect_evm_interface`
* **So sánh & Evidence:** `compare_artifacts`, `compare_functions`, `compare_application_versions`, `verify_reconstruction`, `list_unknowns`, `record_unknown`, `update_unknown`, `get_evidence_bundle`, `export_evidence_bundle`, `inspect_analysis_view`

---

## 3. Prompts, Autocompletion (`completion/complete`) & Evidence Resources

### 3.1. 6 MCP Prompts chính thức của `morluto/rea`

*(Trong AI client hỗ trợ MCP prompts, chọn trực tiếp từ prompt menu hoặc gọi `prompts/list` / `prompts/get`.)*

| Prompt | Tham số bắt buộc (`*`) & tùy chọn | Công dụng |
|---|---|---|
| `investigate_feature` | **`feature`**`*`, `target_path`, `document`, `procedure`, `provider_id` | Điều tra toàn bộ một tính năng xuyên symbol, string, call path và Evidence. |
| `compare_application_versions` | **`left_target_path`**`*`, **`right_target_path`**`*`, `left_manifest_id`, `right_manifest_id`, `focus_occurrence_id` | Đối chiếu khác biệt hành vi giữa 2 phiên bản binary/app. |
| `verify_reconstruction` | **`reconstruction_goal`**`*`, `comparison_evidence_id`, `provider_id` | Kiểm chứng mã/mô tả tái dựng so với Evidence thực tế. |
| `trace_crash` | **`crash_signal`**`*`, `target_path`, `document`, `procedure`, `capture_evidence_id` | Truy vết nguyên nhân crash từ crash signal, call graph và capture. |
| `audit_residual_unknowns` | **`audit_scope`**`*`, `unknown_id`, `evidence_id` | Kiểm toán các điểm chưa chắc chắn trước khi chốt báo cáo. |
| `prepare_bounded_process_capture` | **`behavior_question`**`*`, **`executable`**`*`, **`working_directory`**`*`, `prior_capture_evidence_id` | Lập kế hoạch quan sát/capture tiến trình có điều kiện dừng rõ ràng. |

### 3.2. Gọi Prompt, Autocomplete & Đọc Evidence qua JSON-RPC

```bash
# 1. Lấy danh sách 6 prompts
curl -sf -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "Mcp-Session-Id: $SID" \
  -d '{"jsonrpc":"2.0","id":10,"method":"prompts/list","params":{}}' "$MCP" | jq .

# 2. Autocomplete giá trị tham số prompt (completion/complete)
curl -sf -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "Mcp-Session-Id: $SID" \
  -d '{"jsonrpc":"2.0","id":11,"method":"completion/complete","params":{"ref":{"type":"ref/prompt","name":"investigate_feature"},"argument":{"name":"provider_id","value":"g"}}}' \
  "$MCP" | jq .

# 3. Render nội dung prompt investigate_feature
curl -sf -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "Mcp-Session-Id: $SID" \
  -d '{"jsonrpc":"2.0","id":12,"method":"prompts/get","params":{"name":"investigate_feature","arguments":{"feature":"verify_secret"}}}' \
  "$MCP" | jq .

# 4. Đọc Evidence record từ resource URI rea://evidence/{evidence_id}
curl -sf -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -H "Mcp-Session-Id: $SID" \
  -d '{"jsonrpc":"2.0","id":13,"method":"resources/read","params":{"uri":"rea://evidence/ev_example"}}' "$MCP" | jq .
```

*(Hoặc gọi trực tiếp tool `guided_workflows` qua `tools/call` nếu client không hỗ trợ UI chọn MCP Prompts.)*

---

## 4. Ví dụ JSON gọi Tool thực tế

* **Để server REA tự tải file trực tiếp từ URL của bạn (`open_binary_url`, không lo giới hạn 100 MB từ Cloudflare):**
  ```json
  {
    "url": "https://your-server.example.com/app.apk",
    "filename": "app.apk",
    "headers": { "Authorization": "Bearer YOUR_DOWNLOAD_TOKEN" },
    "open": true
  }
  ```
* **Upload binary qua MCP (tối đa ~70 MB trong 1 request qua Cloudflare; file lớn hơn dùng `open_binary_url` hoặc chia chunk với `append: true`):**
  ```json
  // Chunk 1 (chưa mở ngay)
  { "filename": "big.bin", "upload_id": "job1", "content_base64": "<BASE64_PART1>", "append": false, "open": false }
  // Chunk cuối (ghép xong và mở bằng Ghidra/provider)
  { "filename": "big.bin", "upload_id": "job1", "content_base64": "<BASE64_PART2>", "append": true, "open": true, "provider_id": "auto" }
  ```
* **Mở file sẵn trong workspace bằng Ghidra 12.2 (`open_binary`):**
  ```json
  { "path": "bin/AWSS3", "provider_id": "auto" }
  ```
* **Decompile hàm ra mã giả C (`procedure_pseudo_code` / `analyze_function`):**
  ```json
  { "procedure": "0xc304", "detail": "complete" }
  ```
* **Chạy lệnh Rizin nhanh trên binary (`execute_rizin_command`):**
  ```json
  { "path": "bin/AWSS3", "command": "iI" }
  ```
* **Kiểm tra phiên bản `morluto/rea` mới trên npm (`update_rea`):**
  ```json
  { "check_only": true }
  ```
