# `rea-mcp` — Unified Rust Gateway + Full `morluto/rea` (`rea-agents`) + Ghidra 12.2

Dự án kết hợp **Rust MCP Gateway (`rea-mcp`)** với **bản `morluto/rea` (`rea-agents@latest`) đầy đủ** (285/285 tools, 6 prompts) và **Ghidra 12.2 Bridge** để chạy 24/7 trên GitHub Actions, tự động cập nhật bản `rea-agents` mới & mở public:

> **Hướng dẫn sử dụng chi tiết:** xem [`MCP_GUIDE.md`](MCP_GUIDE.md) để biết bảng thống kê chi tiết công cụ chạy ngay vs cần CLI ngoài trên runner, cách kết nối Claude/Cursor/`curl`, quy trình dịch ngược thực chiến, upload file từ xa và cập nhật nóng `update_rea`.

---

## Kiến trúc hợp nhất (Unified Gateway)

1. **Full `morluto/rea` (`rea-agents`) Upstream (`--upstream-rea-bin`)**:
   - Cung cấp trọn vẹn **285 tools & 6 prompts** của `morluto/rea` (native, Android/APK, JS/Electron, .NET/IL2CPP, WASM, EVM, SQLite, Frida, YARA, v.v.).
   - `rea-mcp` đứng trước làm proxy multiplexer: giữ 1 session bền vững tới `rea-agents` và **tự động khởi tạo lại nếu bị evict**, giúp **nhiều client kết nối đồng thời không bao giờ bị lỗi `404 Session not found`**.
2. **Tầng tăng tốc phân tích tĩnh 100% Rust (`src/binary/`)**:
   - Đọc `bin/AWSS3` (72.6 MB ARM64 Mach-O) qua `memmap2` + `goblin` trong **< 1 giây** (tránh lỗi 16 GB OOM khi Ghidra auto-analysis toàn binary).
   - Tự giải mã `LC_FUNCTION_STARTS`, `LC_SYMTAB`, Objective-C (`__objc_classlist`, `small_method_list_t`, `__objc_selrefs`, `__cfstring`), Capstone disassembly có chú thích và ARM64 `xrefs_to`.
3. **Upload file từ xa qua MCP (`upload_binary` & `open_binary_url`)**:
   - Cho phép gửi trực tiếp binary/APK/JS/SQLite/WASM từ máy client lên server qua base64 hoặc URL để dịch ngược ngay mà không cần commit vào repo.
4. **Cầu nối Ghidra 12.2 bền vững (`ghidra/ReaDecompileBridge.java` + `src/ghidra/`)**:
   - Chỉ `-import -noanalysis` **1 lần duy nhất** theo SHA-256 (lưu cache `rea-cache/ghidra/`).
   - Giữ 1 JVM bridge qua loopback TCP để decompile **từng hàm** (~0.3s/hàm khi warm) kèm cache JSON hai tầng và fallback Rust nếu thiếu Ghidra.

---

## Tools hợp nhất (294 tools)

* **Tất cả 285 tools từ `morluto/rea` (`rea-agents`)** + 6 prompts + 1 resource template (`rea://evidence/{evidence_id}`).
* **Upload & Quản lý từ xa**: `upload_binary`, `open_binary_url`, `ghidra_status`, `update_rea`.
* **Phân tích tĩnh nhanh & tăng tốc Mach-O/ELF/PE**: `binary_session`, `open_binary`, `binary_overview`, `list_segments`, `list_procedures`, `search_procedures`, `list_imports`, `list_exports`, `list_strings`, `search_strings`, `objc_classes`, `procedure_disassembly`, `procedure_pseudo_code`, `xrefs_to`, `read_bytes` (có thể truyền `"backend": "upstream"` để ép đi thẳng qua `rea-agents`).

---

## Sử dụng CLI cục bộ

```bash
# Build bản tối ưu
cargo build --release

# Kiểm tra môi trường (Rust engine, Capstone, Java, Ghidra 12.2, rea-agents)
./target/release/rea-mcp doctor --json

# Kiểm tra / cập nhật bản morluto/rea (rea-agents) mới nhất kèm kiểm định doctor
./target/release/rea-mcp update-rea --check-only --json
./target/release/rea-mcp update-rea --prefix /path/to/rea-tool --version latest --json

# Phân tích nhanh binary (không cần server)
./target/release/rea-mcp inspect bin/AWSS3

# Decompile 1 hàm cục bộ
./target/release/rea-mcp decompile bin/AWSS3 --target 0xc304 --provider auto

# Chạy MCP Gateway hợp nhất (kèm full rea-agents + Ghidra bridge)
./target/release/rea-mcp serve \
  --host 127.0.0.1 \
  --port 8765 \
  --default-binary bin/AWSS3 \
  --upstream-rea-bin /path/to/node_modules/.bin/rea \
  --preload-ghidra

# Chạy MCP Server qua stdio (cho Claude Desktop / Cursor / IDE)
./target/release/rea-mcp serve --stdio --default-binary bin/AWSS3 --upstream-rea-bin /path/to/node_modules/.bin/rea

# Gọi thử từ CLI client
./target/release/rea-mcp client http://127.0.0.1:8765/mcp list
./target/release/rea-mcp client http://127.0.0.1:8765/mcp call procedure_pseudo_code '{"procedure":"0xc304"}'

# Chạy batch decompile hàng loạt
./target/release/rea-mcp drive --url http://127.0.0.1:8765/mcp --binary bin/AWSS3 --out rea-mcp-out
```

---

## Tự động cập nhật bản `morluto/rea` (`rea-agents`) mới

Hệ thống hỗ trợ tự động cập nhật an toàn (staging + kiểm định `rea mcp doctor --json` + rollback tự động nếu lỗi) ở cả GitHub Actions lẫn server MCP đang chạy:

* **Tự động trên GitHub Actions**:
  * Workflow `.github/workflows/rea-update.yml` chạy mỗi 6 giờ (hoặc bấm tay `workflow_dispatch`) để kiểm tra npm `rea-agents@latest`, cài thử + chạy `rea mcp doctor --json`, lưu cache sẵn và trigger rollout nếu có bản mới.
  * `watchdog` trong `.github/workflows/rea-mcp.yml` (mỗi 30 phút) so sánh `rea_target_version` trên nhánh `mcp-live` với npm `latest`; khi có bản mới, tự động khởi động ca mới kiểm định xong rồi mới huỷ ca cũ (**zero-downtime rollout**).
  * Phiên bản đang chạy được công bố tại `/health` (`.upstream.server_version`) và nhánh `mcp-live/connection.json` (`rea_agents_version`).
  * Có thể chọn thủ công input `rea_version` khi chạy `workflow_dispatch`, hoặc đặt Repository Variable `REA_AUTO_UPDATE=false` để tạm tắt tự nâng cấp.
* **Cập nhật trực tiếp qua MCP tool `update_rea`**:
  * Kiểm tra bản mới: gọi `update_rea` với `{"check_only": true}`.
  * Nâng cấp & hot-reload ngay không cần tắt `rea-mcp`: gọi `update_rea` với `{"version": "latest"}` (tạo thư mục staging, kiểm định `rea mcp doctor --json`, swap và hot-reload upstream; nếu đặt `REA_ALLOW_REMOTE_UPDATE=false` sẽ chặn cài đặt từ xa).

---

## Hướng dẫn cấu hình chạy 24/7 trên GitHub Actions

Workflow `.github/workflows/rea-mcp.yml` chạy theo cơ chế **nối ca liên tục (~5h25m/ca)** kết hợp cron `watchdog` mỗi 30 phút và tự dọn >30 GB rác trên runner + cache `rea-mcp`, `rea-agents`, JDK 25, Ghidra 12.2 và `rea-cache`.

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

* **Secret `GH_PAT`** *(khuyên dùng)*: Personal Access Token (quyền `Actions: Read and write` + `Contents: Read and write`) để ca hiện tại tự dispatch ca kế tiếp 10 phút trước khi hết hạn (`zero-downtime overlap handoff`) và workflow `rea-update.yml` có thể kích hoạt rollout bản mới ngay lập tức. Nếu không đặt, cron `watchdog` (`*/30 * * * *`) vẫn sẽ tự khởi động ca mới.
* **Secret `MCP_AUTH_TOKEN`** *(khuyên dùng khi mở public)*: Token Bearer bảo vệ `/mcp`. Endpoint `/health` vẫn mở để kiểm tra uptime.
* **Variable `MCP_247_ENABLED`**: đặt `false` bất cứ lúc nào để tạm dừng cron tự chạy (hoặc chạy `workflow_dispatch` với `action: stop`).
* **Variable `REA_AUTO_UPDATE`**: đặt `false` nếu muốn giữ nguyên phiên bản `rea-agents` hiện tại và không tự rollout bản npm mới.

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
