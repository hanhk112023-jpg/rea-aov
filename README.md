# `rea-mcp` — Rust REA MCP Server + Persistent Ghidra 12.2 Bridge

Dự án viết lại hoàn toàn bằng **Rust** (thay thế Node.js `rea-agents` + bộ script Python/Bash cũ) để phân tích tĩnh Mach-O / ELF / PE tốc độ cao, giải quyết triệt để lỗi tràn RAM (16 GB OOM), tràn ổ đĩa runner và treo ~26 phút/hàm trên Ghidra, đồng thời hỗ trợ **chạy 24/7 trên GitHub Actions** bằng cơ chế nối ca tự động (`watchdog` + overlap handoff).

---

## Kiến trúc hệ thống

1. **Tầng phân tích tĩnh 100% Rust (`src/binary/`)**:
   - Đọc `bin/AWSS3` (72.6 MB ARM64 Mach-O) bằng `memmap2` + `goblin` trong **< 1 giây**.
   - Tự giải mã `LC_FUNCTION_STARTS`, `LC_SYMTAB`, imports/exports, `__cfstring`, `__objc_selrefs`, `__objc_classlist` / `__objc_catlist` (hỗ trợ cả `small_method_list_t` relative của Apple & PAC/chained-fixups).
   - Disassembly ARM64/x86_64 bằng `capstone` kèm chú thích thông minh `ADRP+ADD/LDR` (`@"string"`, `sel "selector"`, `got:symbol`) và quét `xrefs_to` ARM64 tốc độ cao.
2. **Cầu nối Ghidra 12.2 bền vững (`ghidra/ReaDecompileBridge.java` + `src/ghidra/`)**:
   - Chỉ gọi `analyzeHeadless ... -import -noanalysis` **1 lần duy nhất** theo SHA-256 (lưu cache `.rea-cache/ghidra/`).
   - Giữ **1 tiến trình Java bridge duy nhất** giao tiếp qua loopback TCP (`127.0.0.1`), tự động disassemble + `CreateFunctionCmd` + `DecompInterface` cho **từng hàm được yêu cầu** (~0.3s/hàm khi bridge đã warm) kèm cache JSON hai tầng (RAM + ổ đĩa).
   - Tự động fallback sang chế độ tái dựng pseudo-C bằng Rust (`native_fallback`) nếu không có Ghidra.
3. **MCP Server (`src/mcp/`) & CLI (`src/cli/`)**:
   - Chuẩn **MCP Streamable HTTP** (`POST /mcp`, `GET /mcp`, `DELETE /mcp`) + `--stdio`, hỗ trợ **nhiều session đồng thời** (`DashMap`), khôi phục session tự động sau khi đổi ca 24/7 (`stateless fallback`), kiểm tra `Authorization: Bearer` và chống path traversal.
   - Endpoint giám sát `GET /health` và `GET /metrics`.

---

## 16 MCP Tools hỗ trợ

| Tool | Chức năng |
| --- | --- |
| `binary_session` | Xem trạng thái session hiện tại, binary đang mở, thống kê cache & Ghidra |
| `open_binary` | Mở file Mach-O / ELF / PE trong workspace (`{ "path": "bin/AWSS3" }`) |
| `binary_overview` | Tổng quan định dạng, kiến trúc, thư viện liên kết, thống kê lớp Obj-C |
| `list_segments` | Liệt kê toàn bộ segments và sections (`vmaddr`, `fileoff`, `permissions`) |
| `list_procedures` | Liệt kê hàm đã khôi phục có phân trang (`limit`, `offset`) |
| `search_procedures` | Tìm hàm theo chuỗi con hoặc regex |
| `list_imports` | Liệt kê các hàm import và dylib |
| `list_exports` | Liệt kê các symbol export |
| `list_strings` | Liệt kê chuỗi ASCII/UTF-8 đã trích xuất |
| `search_strings` | Tìm chuỗi theo từ khóa hoặc regex (ví dụ `YONG38`) |
| `objc_classes` | Xem danh sách class Objective-C, superclass, ivars, properties, methods (`-`/`+`) |
| `procedure_disassembly` | Disassemble ARM64/x86_64 kèm chú thích chuỗi/selector/callee |
| `procedure_pseudo_code` | Decompile 1 hàm sang mã C (`provider`: `auto` \| `ghidra` \| `native`, có cache) |
| `xrefs_to` | Quét cross-reference (`BL`/`B`/`ADRP+ADD`/`LDR`/`ADR` + pointer bảng dữ liệu) |
| `read_bytes` | Đọc raw bytes (hex + ASCII) tại một địa chỉ ảo |
| `ghidra_status` | Kiểm tra trạng thái Ghidra bridge và làm nóng (`warmup: true`) |

---

## Sử dụng CLI cục bộ

```bash
# Build bản tối ưu
cargo build --release

# Kiểm tra môi trường (Rust engine, Capstone, Java, Ghidra 12.2)
./target/release/rea-mcp doctor --json

# Phân tích nhanh binary (không cần server)
./target/release/rea-mcp inspect bin/AWSS3

# Decompile 1 hàm cục bộ
./target/release/rea-mcp decompile bin/AWSS3 --target 0xc304 --provider auto

# Chạy MCP Server (HTTP Streamable)
./target/release/rea-mcp serve \
  --host 127.0.0.1 \
  --port 8765 \
  --default-binary bin/AWSS3 \
  --preload-ghidra

# Chạy MCP Server qua stdio (cho Claude Desktop / Cursor / IDE)
./target/release/rea-mcp serve --stdio --default-binary bin/AWSS3

# Gọi thử từ CLI client
./target/release/rea-mcp client http://127.0.0.1:8765/mcp list
./target/release/rea-mcp client http://127.0.0.1:8765/mcp call procedure_pseudo_code '{"procedure":"0xc304"}'

# Chạy batch decompile hàng loạt (thay thế mcp_drive.py / mcp_injob.py)
./target/release/rea-mcp drive --url http://127.0.0.1:8765/mcp --binary bin/AWSS3 --out rea-mcp-out
```

---

## Hướng dẫn cấu hình chạy 24/7 trên GitHub Actions

Workflow `.github/workflows/rea-mcp.yml` chạy theo cơ chế **nối ca liên tục (~5h25m/ca)** kết hợp cron `watchdog` mỗi 30 phút và tự dọn >30 GB rác trên runner + cache `rea-mcp`, JDK 25, Ghidra 12.2 và `.rea-cache`.

### 1. Bật URL cố định (khuyên dùng để không bị đổi URL khi nối ca)

Trong **GitHub Repo → Settings → Secrets and variables → Actions**, thiết lập một trong hai lựa chọn miễn phí sau:

* **Cách A — Cloudflare Named Tunnel (khuyên dùng):**
  * Secret `CLOUDFLARED_TUNNEL_TOKEN`: token của Cloudflare Tunnel (trỏ tới `http://127.0.0.1:8765`).
  * Variable (hoặc Secret) `PUBLIC_MCP_URL`: domain cố định của bạn, ví dụ `https://rea-mcp.yourdomain.com`.
* **Cách B — ngrok (có 1 static domain miễn phí):**
  * Secret `NGROK_AUTHTOKEN`: token tài khoản ngrok.
  * Variable (hoặc Secret) `NGROK_DOMAIN`: static domain miễn phí của bạn, ví dụ `your-name.ngrok-free.app`.
* **Cách C — Không cần cấu hình (Fallback):**
  * Tự động mở Cloudflare Quick Tunnel (`trycloudflare.com`, tự retry/backoff khi gặp 429) và ghi URL mới nhất vào nhánh `mcp-live` tại file `mcp-live/connection.json`.

### 2. Nối ca không gián đoạn & bảo mật

* **Secret `GH_PAT`** *(khuyên dùng)*: Personal Access Token (quyền `Actions: Read and write` + `Contents: Read and write`) để ca hiện tại tự dispatch ca kế tiếp 10 phút trước khi hết hạn (`zero-downtime overlap handoff`). Nếu không đặt, cron `watchdog` (`*/30 * * * *`) vẫn sẽ tự khởi động ca mới.
* **Secret `MCP_AUTH_TOKEN`** *(khuyên dùng khi mở public)*: Token Bearer bảo vệ `/mcp`. Endpoint `/health` vẫn mở để kiểm tra uptime.
* **Variable `MCP_247_ENABLED`**: đặt `false` bất cứ lúc nào để tạm dừng cron tự chạy (hoặc chạy `workflow_dispatch` với `action: stop`).

> **Lưu ý hạn mức GitHub Actions:** Repo **Private** trên gói GitHub Free có hạn mức **2.000 phút/tháng** (chạy 24/7 sẽ tốn ~43.200 phút/tháng). Để chạy 24/7 hoàn toàn miễn phí trên GitHub Actions, hãy dùng repo **Public** (miễn phí phút chạy cho runner chuẩn) hoặc gắn **self-hosted runner**.

---

## Cấu hình MCP Client (Claude / Cursor / HTTP Client)

Lấy URL sống hiện tại tại nhánh `mcp-live` → `mcp-live/connection.json`, sau đó kết nối:

```json
{
  "mcpServers": {
    "rea-aov": {
      "type": "streamable-http",
      "url": "https://YOUR_PUBLIC_URL/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_MCP_AUTH_TOKEN"
      }
    }
  }
}
```
