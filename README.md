# `rea-mcp` — Genuine `morluto/rea` (`rea-agents`) 24/7 Cloud Gateway

Dự án chạy **bản gốc [`morluto/rea`](https://github.com/morluto/rea) (`rea-agents`)** 24/7 trên GitHub Actions với đầy đủ hệ sinh thái Reverse Engineering trên Linux (Ubuntu 24.04 + Node 24.x), đứng sau cổng chuyển tiếp mỏng bằng Rust (`rea-mcp serve --upstream-primary`).

> **Tài liệu sử dụng (Endpoints, Providers, Prompts, Tool JSON):** xem [`MCP_GUIDE.md`](MCP_GUIDE.md).

---

## Kiến trúc & Điểm nổi bật

1. **Upstream-Primary (`morluto/rea` chuẩn, không che tool lõi)**:
   - Chạy `rea mcp --http` (một phiên duy nhất từ `morluto/rea`) đằng sau gateway Rust `rea-mcp serve --upstream-primary`.
   - Giữ nguyên toàn bộ **tool schemas, `serverInfo`, `instructions`, 6 MCP Prompts, `completion/complete`, resource `rea://evidence/{evidence_id}` và Evidence records** của `morluto/rea`.
    - Bổ sung 3 cloud helper cho môi trường GitHub Actions từ xa: `upload_binary` (hỗ trợ ghép chunk `append: true` tới **1 GiB**), `open_binary_url` (stream tải trực tiếp từ URL tới **1 GiB** kèm `headers`), `update_rea`.
2. **Đa phiên ổn định, 1 GiB Body Limit, Chẩn đoán thật & Không timeout Cloudflare 524**:
   - Gateway giữ phiên bền vững với upstream `rea` (dùng mutex chống reconnect race, drain `stderr` liên tục chống deadlock pipe 64 KiB, bắt đúng JSON-RPC `id` khi SSE phát `notifications/progress`, giữ nguyên `code`/`message`/`data` lỗi từ `rea`, forward `notifications/cancelled`, TTL/cap 500 session).
   - Chỉ tự động khôi phục & mở lại file (kèm `provider_id`) khi gặp `404` / `"Session not found"` / lỗi kết nối / process chết; **không** tự ý evict hay replay các lệnh timeout tốn thời gian (Ghidra/JADX) và tự xóa target sau `close_binary`.
   - `GET /health?probe=1` gửi JSON-RPC `ping` thực tới `morluto/rea` để watchdog tự restart nếu upstream bị treo; `/metrics` theo dõi riêng `upstream_errors_total` và `upstream_restarts_total`.
   - Mở rộng `DefaultBodyLimit` trên `/mcp` và giới hạn upload từ 2 MiB mặc định của Axum lên **1 GiB** (`1024 MiB`, cấu hình qua `--max-body-mb` / `REA_MAX_BODY_MB` và `--max-upload-mb` / `REA_MAX_UPLOAD_MB`). Với file >70 MB đi qua Cloudflare Tunnel (giới hạn 100 MB/request), dùng `open_binary_url` hoặc gửi nhiều chunk `upload_binary` với `append: true`.
   - Hỗ trợ **Adaptive SSE Keepalive**: mọi `tools/call` nhanh `< 20s` trả JSON gọn nhẹ; tác vụ nặng `> 20s` (VD: phân tích Ghidra 12.2 / JADX / Apktool) tự nâng cấp sang SSE phát `: keepalive` mỗi 15s khi client chấp nhận `text/event-stream`.
3. **Đầy đủ bộ công cụ & Providers chính thức theo `morluto/rea` README (`rea-agents@7.2.0` — 288 tool gốc + 3 cloud helper)**:
   - **Native & Decompilation:** JDK 25 + Ghidra 12.2 (lưu `.gzf` checkpoints qua `REA_GHIDRA_CHECKPOINT_DIR`, không cài Kuna/Hopper nên `auto` không bị `ambiguous`), Rizin `0.9.1`, `binutils-multiarch` (`objdump`/`readelf`/`strings`), `gdb`, `yara`, `pwntools`.
   - **Firmware & Archives:** Binwalk `3.1.0` (`inspect_firmware_regions`), Unblob `26.6.4` (`extract_firmware`), `sasquatch`, `squashfs-tools`, `e2fsprogs`, `p7zip-full`, `unar`, `lz4`, `lzop`, `lziprecover`, `android-sdk-libsparse-utils`.
   - **Android & DEX:** `jadx-headless-mcp` `0.8.0` (đã xác minh SHA-256), `apktool`, `adb`.
   - **WASM / JS / Network / Signals / SQLite:** WABT `1.0.42`, Wakaru `1.14.0`, `tshark` + `capinfos`, `sigrok-cli`, `mitmproxy` `12.3.1`, Node `24.x` (`DatabaseSync` `limits`), plus skill `reverse-engineer-anything`.

---

## Chạy cục bộ & Kiểm thử Rust Gateway

```bash
# Build bản release của gateway/CLI Rust
cargo build --release

# Kiểm tra định dạng, Clippy & toàn bộ test suite
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# Chạy gateway Rust nối vào `morluto/rea` đang cài cục bộ (body/upload mặc định 1024 MiB = 1 GiB)
./target/release/rea-mcp serve \
  --host 127.0.0.1 \
  --port 8787 \
  --max-body-mb 1024 \
  --max-upload-mb 1024 \
  --upstream-primary \
  --upstream-rea-bin "$(command -v rea)" \
  --upstream-port 8766
```

---

## Workflows GitHub Actions

* [`.github/workflows/rea-mcp.yml`](.github/workflows/rea-mcp.yml): Cài đủ RE providers trên `ubuntu-24.04`, chạy `rea doctor`, khởi động `rea-mcp --upstream-primary` + `morluto/rea`, xuất URL qua tunnel vào nhánh `mcp-live` (`mcp-live/connection.json`, `service: "morluto/rea"`) và bàn giao ca zero-downtime.
* [`.github/workflows/rea-update.yml`](.github/workflows/rea-update.yml): Tự động kiểm tra bản `rea-agents` mới trên npm mỗi 6 giờ, kiểm định qua `rea mcp doctor --json` trên Node 24.x và kích hoạt rollout sang `rea-mcp.yml`.
* [`.github/workflows/rea-ci.yml`](.github/workflows/rea-ci.yml): Chạy `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` và `cargo test`.
