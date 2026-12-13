# Hướng dẫn sử dụng `rea-mcp` (Unified Rust Gateway + Full `morluto/rea` + Ghidra 12.2)

Tài liệu này hướng dẫn chi tiết cách kết nối, gọi tool, gửi file từ xa, dịch ngược đa nền tảng và vận hành server MCP **`rea-mcp`** đang chạy 24/7 trên GitHub Actions.

---

## 1. Mức độ đầy đủ công cụ & kỹ thuật đảo ngược từ `morluto/rea`

`rea-mcp` đứng phía trước làm **Unified MCP Gateway** bọc trọn gói **`morluto/rea` (`rea-agents@7.1.0`, tự cập nhật)** kết hợp với **tầng phân tích tĩnh 100% Rust** và **Ghidra 12.2 Bridge** bền vững.

### 1.1. Tổng quan theo giao thức MCP

| Thành phần | Số lượng | Trạng thái | Ghi chú |
|---|---:|---|---|
| **MCP Tools** | **294** | Đầy đủ | Gồm **285/285 tools** của `morluto/rea` + **19 tools** Rust Gateway/Static/Upload/Update (10 tool trùng tên được Rust tăng tốc mặc định, có thể ép chạy bản gốc bằng `"backend": "upstream"`). |
| **MCP Prompts** | **6 / 6** | Đầy đủ | `investigate_feature`, `compare_application_versions`, `verify_reconstruction`, `trace_crash`, `audit_residual_unknowns`, `prepare_bounded_process_capture`. |
| **Resource Templates** | **1 / 1** | Đầy đủ | `rea://evidence/{evidence_id}` (Evidence JSON chi tiết giữ lại trong phiên). |
| **Multi-session & Ổn định** | Có | Bật sẵn | Rust giữ session bền vững với `rea-agents` và tự khởi tạo lại nếu bị evict — nhiều client dùng chung **không lỗi `404 Session not found`**. |

### 1.2. Thực tế kỹ thuật đảo ngược đang hoạt động trên GitHub Actions (`ubuntu-24.04` x64)

Dù **toàn bộ 294 tools đều có mặt trong danh sách MCP**, một số tool của `morluto/rea` phụ thuộc vào **phần mềm CLI bên thứ 3** hoặc **hệ điều hành macOS/Windows**. Bảng dưới đây phân tách trung thực những gì **chạy ngay lập tức** và những gì **cần cài thêm / bị giới hạn hệ điều hành**:

| Nhóm công cụ / Kỹ thuật | Số tool | Trạng thái trên runner 24/7 | Chi tiết thực tế |
|---|---:|---|---|
| **Rust Static + Upload + Update** | 19 | **Sẵn sàng ngay** | Mach-O/ELF/PE parser, `LC_FUNCTION_STARTS`, `LC_SYMTAB`, Obj-C metadata (`__objc_classlist`, `small_method_list_t`, selrefs, cfstring), Capstone ARM64/x86_64, ARM64 `xrefs_to`, upload base64/URL (`upload_binary`, `open_binary_url`), cập nhật (`update_rea`). |
| **Ghidra 12.2 Decompiler (JDK 25)** | Cầu nối + **65** tool native `rea` | **Sẵn sàng ngay** *(mở khóa khi mở binary)* | Decompile từng hàm C pseudocode (~0.3–0.5s khi warm, tối đa `6G` heap), tránh lỗi 16 GB OOM khi auto-analysis toàn file lớn; đồng thời kích hoạt các tool native của `rea` như `batch_decompile`, `analyze_function`, `annotate_native_function`, `get_objc_classes`, `analyze_swift_types`, `build_call_path`, `match_native_functions`... |
| **JS / Web / Electron / Source Recovery** | Thuộc nhóm **155** tool sẵn | **Sẵn sàng ngay** | `analyze_web_bundle`, `analyze_javascript_application`, `list_electron_targets`, `inspect_electron_fuses`, `trace_web_source_location`, `trace_web_module_imports` *(chế độ tĩnh)*, `export_web_scripts`, `inspect_playwright_trace`. *(Riêng `recover_javascript_sources` cần Wakaru CLI).* |
| **.NET / PE / CLI & Unity IL2CPP** | Thuộc nhóm **155** tool sẵn | **Sẵn sàng ngay** | `inspect_managed_artifact`, `inspect_managed_members`, `inspect_managed_native_boundaries`, `inspect_il2cpp_metadata`. |
| **Dữ liệu, Crypto/Web3, Forensics, So sánh, Evidence** | Thuộc nhóm **155** tool sẵn | **Sẵn sàng ngay** | `inspect_sqlite_database` (Node 24), `inspect_evm_interface`, `inspect_yara_matches`, `inspect_apk_signature`, `inspect_evtx_archive`, `inspect_ntfs_journal`, `inspect_api_contract`, `project_*_application_graph`, `compare_artifacts`, `compare_functions`, `compare_bundles`, `guided_workflows`, Evidence & Unknown ledger. |
| **Android APK (JADX / Apktool) & ADB** | **32** *(6 + 2 + 24)* | **Chưa cài CLI ngoài** | `jadx` (6 tools), `apktool` (2 tools) chưa cài trên runner; `adb` (24 tools) cũng chưa cài và runner cloud không có điện thoại Android thật. *(Tool `project_android_application_graph` và `inspect_apk_signature` của Rust/`rea` vẫn chạy ngay).* |
| **Dynamic Hooking (`frida`)** | **9** | **Chưa khả dụng trên runner** | Workflow cài npm với `--ignore-scripts` nên không có `frida_binding.node`, và runner GitHub Actions không có thiết bị/root runtime để attach. |
| **Công cụ chuyên ngành khác** | **14** | **Chưa cài CLI ngoài** | `JEB` thương mại (4), `tshark` PCAP (2), `pwntools` (2), `sigrok-cli` (2), `binwalk` (1), `unblob` (1), `wabt` (1 — lưu ý `compare_wasm_interfaces` vẫn chạy sẵn), `wakaru` (1). Các disassembler thương mại/phụ như **IDA**, **Hopper**, **Kuna** cần cấu hình riêng khi tự host. |
| **Tool đặc thù macOS / Windows / Native GUI** | **10** | **`unsupported_host`** | Runner là Linux x64 nên 7 tool Xcode/macOS (`inspect_macho`, `inspect_plist`, `inspect_signature`, `demangle_swift`, `list_architectures`, `observe_native_calls`, `inspect_asset_catalog`), 1 tool Windows (`sample_windows_process`) và 2 tool Native UI (`observe_native_ui`, `capture_native_ui_scenario`) không chạy được trên Linux. **Lưu ý:** phân tích Mach-O/Obj-C & decompile iOS binary vẫn hoạt động bình thường qua **tầng Rust + Ghidra 12.2**. |

> **Tóm tắt nhanh:** **100% giao thức `morluto/rea`** đã có mặt (**294 tools, 6 prompts, 1 resource template**), trong đó **~239 tools** (tầng Rust + Ghidra 12.2 + bộ tĩnh `rea`) **hoạt động ngay** cho iOS/Mach-O, ELF, PE, .NET, IL2CPP, JS/Electron, SQLite, EVM, YARA, Evidence & Diff. Nếu cần giải mã Java APK (`jadx`, `apktool`) hay PCAP/Firmware (`tshark`, `binwalk`, `wabt`, `pwntools`, `wakaru`), chỉ cần cài thêm các gói Linux đó vào workflow [`.github/workflows/rea-mcp.yml`](.github/workflows/rea-mcp.yml).

---

## 2. Lấy URL kết nối 24/7 & Kiểm tra trạng thái

### 2.1. Lấy URL sống hiện tại

Khi không gắn domain cố định (Cloudflare Named Tunnel / ngrok static domain), server dùng **Cloudflare Quick Tunnel** nên URL có thể đổi sau mỗi ca (~5 giờ 25 phút). URL mới nhất luôn được ghi tự động tại file `mcp-live/connection.json` trên nhánh **`mcp-live`**:

```bash
curl -sf https://raw.githubusercontent.com/hanhk112023-jpg/rea-aov/mcp-live/mcp-live/connection.json | jq .
```
*(Nếu repo ở chế độ Private, thêm header `-H "Authorization: Bearer <GITHUB_PAT>"` khi fetch qua GitHub Contents API `https://api.github.com/repos/hanhk112023-jpg/rea-aov/contents/mcp-live/connection.json?ref=mcp-live` với `-H "Accept: application/vnd.github.raw+json"`).*

Ví dụ nội dung `connection.json`:
```json
{
  "url": "https://periods-burn-tubes-kruger.trycloudflare.com/mcp",
  "health_url": "https://periods-burn-tubes-kruger.trycloudflare.com/health",
  "transport": "streamable-http",
  "auth_required": false,
  "tunnel_mode": "cloudflare-quick",
  "ready": true,
  "run_id": "49072651429",
  "rea_agents_version": "7.1.0",
  "rea_target_version": "7.1.0",
  "rea_update_fallback": false,
  "expires_at": "2026-12-13T11:07:41Z"
}
```

### 2.2. Kiểm tra `/health`

```bash
curl -sf https://periods-burn-tubes-kruger.trycloudflare.com/health | jq '{
  status,
  version,
  rea_version: .upstream.server_version,
  upstream_tools: .upstream.cached_tools_count,
  ghidra_ready: .ghidra.available,
  ghidra_bridge_running: .ghidra.bridge_running,
  default_binary: .default_binary.path,
  active_sessions
}'
```

---

## 3. Cách kết nối từ các MCP Client

> Thay `https://YOUR_MCP_URL/mcp` bằng giá trị `"url"` mới nhất trong `mcp-live/connection.json`. Nếu repo có đặt Secret `MCP_AUTH_TOKEN`, thêm header `Authorization: Bearer <MCP_AUTH_TOKEN>`.

### 3.1. Claude Code CLI

```bash
# Không có MCP_AUTH_TOKEN
claude mcp add --transport http rea-aov https://YOUR_MCP_URL/mcp

# Có MCP_AUTH_TOKEN
claude mcp add --transport http rea-aov https://YOUR_MCP_URL/mcp \
  --header "Authorization: Bearer YOUR_MCP_AUTH_TOKEN"
```

### 3.2. Cursor / Windsurf / Claude Desktop / Client hỗ trợ Streamable HTTP

Thêm vào file cấu hình MCP (`mcp.json` / `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "rea-aov": {
      "type": "streamable-http",
      "url": "https://YOUR_MCP_URL/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_MCP_AUTH_TOKEN"
      }
    }
  }
}
```
*(Bỏ mục `"headers"` nếu `auth_required` trong `connection.json` là `false`.)*

### 3.3. Chạy cục bộ qua `--stdio` (dành cho Claude Desktop / IDE offline)

```bash
cargo build --release
./target/release/rea-mcp serve \
  --stdio \
  --default-binary bin/AWSS3 \
  --upstream-rea-bin /path/to/rea-tool/node_modules/.bin/rea \
  --ghidra-script-dir ./ghidra
```

### 3.4. Gọi trực tiếp từ `rea-mcp client` CLI

```bash
# Kiểm tra /health
./target/release/rea-mcp client https://YOUR_MCP_URL/mcp health

# Liệt kê đủ 294 tools
./target/release/rea-mcp client https://YOUR_MCP_URL/mcp list

# Gọi bất kỳ tool nào bằng JSON arguments
./target/release/rea-mcp client https://YOUR_MCP_URL/mcp call binary_overview '{}'
./target/release/rea-mcp client https://YOUR_MCP_URL/mcp call procedure_pseudo_code '{"procedure":"0xdc4c","provider":"auto"}'

# Gọi raw JSON-RPC (prompts/list, prompts/get, resources/templates/list, ...)
./target/release/rea-mcp client https://YOUR_MCP_URL/mcp raw prompts/list '{}'
```

### 3.5. Gọi bằng `curl` thuần (Streamable HTTP)

```bash
MCP="https://YOUR_MCP_URL/mcp"

# Bước 1: initialize & lấy Mcp-Session-Id
SID=$(curl -sD - -o /dev/null \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl-client","version":"1.0"}}}' \
  "$MCP" | grep -i '^mcp-session-id:' | awk '{print $2}' | tr -d '\r')

# Bước 2: thông báo initialized
curl -sf -H "Content-Type: application/json" -H "Mcp-Session-Id: $SID" \
  -d '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$MCP"

# Bước 3: gọi tool
curl -sf \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H "Mcp-Session-Id: $SID" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"procedure_pseudo_code","arguments":{"procedure":"0xc304","provider":"auto"}}}' \
  "$MCP" | jq .
```

---

## 4. Quy trình dịch ngược thực chiến (4 kịch bản chuẩn)

### Kịch bản 1: Dịch ngược Mach-O / iOS / ELF / PE nhanh & Decompile C

Server mặc định mở sẵn `bin/AWSS3` (72.6 MB ARM64 Mach-O), hoặc bạn có thể mở file khác trong workspace:

1. **Xem trạng thái phiên & Ghidra:**
   - Tool: `binary_session` `{}`
   - Nếu `ghidra.bridge_running == false`, có thể làm ấm trước (không bắt buộc): `ghidra_status` `{"warmup": true}`.
2. **Tổng quan cấu trúc file & thư viện liên kết:**
   - `binary_overview` `{}`
   - `list_segments` `{}`
   - `list_imports` `{"query": "NSURL", "limit": 50}`
   - `list_exports` `{"limit": 100}`
3. **Tìm điểm vào (Entry / Class / String / Symbol):**
   - Liệt kê class Objective-C & toàn bộ method + địa chỉ thực:
     `objc_classes` `{"class_name": "YONG38", "include_methods": true}`
   - Tìm chuỗi liên quan:
     `search_strings` `{"query": "udid", "limit": 50}`
   - Tìm hàm theo tên hoặc regex:
     `search_procedures` `{"query": "verify|refresh", "regex": true, "limit": 50}`
4. **Xem Assembly có chú thích & Decompile ra mã giả C:**
   - Assembly ARM64 kèm chú thích chuỗi/selector/hàm gọi:
     `procedure_disassembly` `{"procedure": "0xdc4c", "max_instructions": 300}`
   - Mã giả C từ Ghidra 12.2 (lần đầu ~0.4–2s nếu bridge đang warm, các lần sau trả từ cache ngay lập tức):
     `procedure_pseudo_code` `{"procedure": "0xdc4c", "detail": "complete", "provider": "auto"}`
   - Các chế độ `provider` của `procedure_pseudo_code`:
     - `"auto"` *(khuyên dùng)*: ưu tiên Ghidra 12.2 C pseudocode, tự rơi về native Rust pseudo-C nếu Ghidra quá hạn/không khả dụng.
     - `"ghidra"`: bắt buộc Ghidra 12.2 (báo lỗi nếu quá hạn hoặc không có Ghidra).
     - `"native"`: phản hồi siêu nhanh bằng engine Rust + Capstone (~10ms).
5. **Truy vết tham chiếu chéo (`xrefs_to`) & đọc byte thô:**
   - Tìm mọi chỗ gọi hàm / trỏ tới chuỗi / selector:
     `xrefs_to` `{"target": "0xc304", "limit": 100}`
     hoặc theo tên selector/string: `xrefs_to` `{"target": "refresh:", "limit": 100}`
   - Đọc hex + ASCII tại địa chỉ ảo:
     `read_bytes` `{"address": "0xc304", "size": 64}`

> **Mẹo dùng bản gốc `morluto/rea` cho cùng tool:** với các tool trùng tên (như `binary_overview`, `list_procedures`, `procedure_pseudo_code`...), thêm `"backend": "upstream"` vào arguments để chuyển thẳng tới `rea-agents` gốc (ví dụ khi muốn dùng định dạng trả về hoặc cơ chế annotation/Evidence của `rea-agents`).

---

### Kịch bản 2: Gửi file từ máy cá nhân lên server từ xa để dịch ngược

Không cần đẩy file cần phân tích lên Git. Chọn 1 trong 2 cách:

#### Cách A — Upload trực tiếp bằng base64 (`upload_binary`, tối đa 200 MB)

Mã hóa file thành base64 trên máy bạn rồi gọi `upload_binary`:

```bash
B64=$(base64 -w0 /path/to/MyBinary.dylib)   # trên macOS: base64 -i /path/to/MyBinary.dylib | tr -d '\n'
jq -n --arg f "MyBinary.dylib" --arg b "$B64" \
  '{filename: $f, content_base64: $b, open: true}' > /tmp/upload_args.json

./target/release/rea-mcp client https://YOUR_MCP_URL/mcp call upload_binary "$(cat /tmp/upload_args.json)"
```

* File Mach-O/ELF/PE sẽ được mở tự động trong Rust static engine **và** đồng bộ sang upstream `rea-agents` (`upstream_synced: true`).
* File không phải Mach-O/ELF/PE (ví dụ `.apk`, `.wasm`, `.sqlite`, `.js`, `.zip`) sẽ được tự động chuyển thẳng cho upstream `rea-agents` mở và phân tích.

#### Cách B — Tải qua URL (`open_binary_url`, khuyên dùng cho file lớn)

Upload file lên GitHub Release nháp / S3 / presigned URL / HTTP tạm thời rồi gọi:

```json
{
  "url": "https://example.com/path/to/sample.so",
  "filename": "sample.so"
}
```

Sau khi mở thành công, tất cả các tool phân tích đều tự động áp dụng lên file mới vừa nạp trong phiên hiện tại.

---

### Kịch bản 3: Dùng các kỹ thuật đa nền tảng của `morluto/rea`

Gọi trực tiếp bất kỳ tool chuyên biệt nào từ 285 tools của `morluto/rea`:

* **Khám phá hướng dẫn quy trình dựng sẵn trong `rea`:**
  - Liệt kê workflow hướng dẫn: `guided_workflows` `{"action": "list"}`
  - Tìm tài liệu kỹ thuật tích hợp: `search_guidance` `{"query": "il2cpp"}` hoặc `{"query": "electron"}`
* **Unity IL2CPP (.so + global-metadata.dat):**
  - `inspect_il2cpp_metadata` để trích xuất class, method, field RVA từ metadata trước khi quay lại `procedure_disassembly` / `procedure_pseudo_code` trên `libil2cpp.so`.
* **.NET / Managed PE:**
  - `inspect_managed_artifact`, `inspect_managed_members`, `inspect_managed_native_boundaries`.
* **JavaScript / Web / Electron App:**
  - `analyze_javascript_application`, `analyze_web_bundle`, `inspect_electron_fuses`, `trace_web_source_location`, `export_web_scripts`.
* **Smart Contract / SQLite / YARA / Forensics:**
  - `inspect_evm_interface`, `inspect_sqlite_database`, `inspect_yara_matches`, `inspect_evtx_archive`, `inspect_ntfs_journal`.
* **So sánh 2 phiên bản binary / bundle (tìm điểm vá hoặc hành vi mới):**
  - `compare_artifacts`, `compare_functions`, `compare_bundles`, `find_changed_behavior`, `match_native_functions`.

---

### Kịch bản 4: Dùng 6 MCP Prompts chuẩn & Evidence Resource

Trong client hỗ trợ MCP Prompts (như Claude Code / Claude Desktop — thường gõ `/mcp__rea-aov__...` hoặc chọn Prompt từ menu), có sẵn 6 prompt mẫu:

| Prompt | Tham số bắt buộc | Mục đích |
|---|---|---|
| `investigate_feature` | `feature` | Truy vết một tính năng xuyên suốt chuỗi, symbol, hàm và Evidence có chứng cứ. |
| `compare_application_versions` | `left_target_path`, `right_target_path` | So sánh có hệ thống giữa bản cũ và bản mới. |
| `verify_reconstruction` | `reconstruction_goal` | Kiểm chứng giả thuyết tái dựng/logic dựa trên bằng chứng đối chiếu. |
| `trace_crash` | `crash_signal` | Truy vết nguyên nhân crash qua call path, reference và capture. |
| `audit_residual_unknowns` | `audit_scope` | Rà soát các điểm còn chưa chắc chắn trước khi kết luận. |
| `prepare_bounded_process_capture` | `behavior_question`, `executable`, `working_directory` | Thiết kế kịch bản capture hành vi có điều kiện dừng rõ ràng. |

Khi một tool của `morluto/rea` trả về ID bản ghi Evidence (ví dụ `ev_123`), có thể đọc toàn bộ JSON chi tiết bằng resource URI:
* `resources/read` với `{"uri": "rea://evidence/ev_123"}`, hoặc gọi tool `inspect_analysis_view` / `get_evidence_bundle`.

---

## 5. Cập nhật bản `morluto/rea` mới & Quản trị 24/7

### 5.1. Cập nhật nóng trực tiếp trên server đang chạy (`update_rea`)

* **Kiểm tra phiên bản npm `latest` so với bản đang chạy:**
  Tool `update_rea` với `{"check_only": true}`
* **Nâng cấp nóng không cần khởi động lại `rea-mcp`:**
  Tool `update_rea` với `{"version": "latest"}` (hoặc semver cụ thể như `"7.2.0"`).
  Server tự động cài vào thư mục staging, chạy kiểm định `rea mcp doctor --json`, thay thế và hot-reload danh sách tool mới; nếu bản mới lỗi sẽ **tự rollback** về bản cũ.
* **Trên CLI cục bộ:**
  ```bash
  ./target/release/rea-mcp update-rea --check-only --json
  ./target/release/rea-mcp update-rea --prefix /path/to/rea-tool --version latest --json
  ```

### 5.2. Điều khiển qua GitHub Actions

* **Khởi động / Dừng / Chọn phiên bản thủ công (`.github/workflows/rea-mcp.yml` → Run workflow):**
  * `action`: `start` hoặc `stop`
  * `rea_version`: `latest` hoặc semver cụ thể
  * `enable_ghidra`: `true` / `false`
  * `run_minutes`: tối đa `340` phút mỗi ca (tự nối ca nếu có Secret `GH_PAT`, hoặc cron `*/30 * * * *` tự nối ca)
* **Tự động kiểm tra bản `rea-agents` mới mỗi 6 giờ (`.github/workflows/rea-update.yml`):**
  * Tự kiểm tra npm `latest`, test `rea mcp doctor --json`, lưu cache sẵn và rollout sang ca mới (huỷ ca cũ sau khi ca mới đã sẵn sàng để không gián đoạn).
* **Repository Variables điều khiển nhanh (Repo Settings → Secrets and variables → Actions → Variables):**
  * `MCP_247_ENABLED=false`: tạm dừng cron 24/7.
  * `REA_AUTO_UPDATE=false`: khóa nguyên bản `rea-agents` hiện tại, không tự nâng cấp.
  * `REA_ALLOW_REMOTE_UPDATE=false` *(env trên server)*: chặn lời gọi `update_rea` cài đặt từ xa qua MCP (chỉ cho phép `check_only: true`).

---

## 6. Xử lý lỗi thường gặp

| Hiện tượng / Lỗi | Nguyên nhân | Cách xử lý |
|---|---|---|
| **Cloudflare HTTP 524 Timeout** | Lần đầu mở Ghidra JVM cho hàm rất lớn vượt quá ~100s timeout của Cloudflare proxy | Chạy `ghidra_status` `{"warmup": true}` trước (hoặc đợi vài giây sau khi server vừa khởi động), sau đó gọi `procedure_pseudo_code` với `"timeout_sec": 60` và `"provider": "auto"`. |
| **`capability_unavailable` / `provider_missing`** | Tool thuộc nhóm CLI bên thứ 3 chưa cài trên runner (`jadx`, `apktool`, `adb`, `frida`, `tshark`, `binwalk`, `pwntools`, `wabt`, `wakaru`, `JEB`) | Kiểm tra mục 1.2: nếu là tác vụ Android/APK tĩnh nhanh, dùng `upload_binary` + `project_android_application_graph` / `inspect_apk_signature`; hoặc thêm bước cài CLI đó vào `.github/workflows/rea-mcp.yml`. |
| **`unsupported_host`** | Tool yêu cầu phần mềm chỉ có trên macOS (`inspect_macho`, `otool`, `assetutil`) hoặc Windows | Với binary iOS/macOS Mach-O, **không dùng `inspect_macho`** mà dùng thẳng bộ tool Rust (`binary_overview`, `objc_classes`, `procedure_disassembly`, `procedure_pseudo_code`, `xrefs_to`). |
| **`security_violation` khi gọi `open_binary`** | Đường dẫn truyền vào nằm ngoài workspace gốc & thư mục upload của server | Truyền đường dẫn tương đối trong repo (vd `"bin/AWSS3"`) hoặc gửi file bằng `upload_binary` / `open_binary_url`. |
| **`401 Unauthorized`** | Server bật `MCP_AUTH_TOKEN` nhưng client thiếu header Bearer | Thêm `"Authorization": "Bearer <MCP_AUTH_TOKEN>"` trong cấu hình client. |
| **Client báo không kết nối được sau ~5.5 giờ** | Ca cũ hết hạn và Quick Tunnel tạo URL `trycloudflare.com` mới | Đọc lại `mcp-live/connection.json` để lấy URL mới, hoặc cấu hình cố định URL miễn phí bằng `CLOUDFLARED_TUNNEL_TOKEN` + `PUBLIC_MCP_URL` (hoặc `NGROK_AUTHTOKEN` + `NGROK_DOMAIN`) theo hướng dẫn trong [`README.md`](README.md). |
