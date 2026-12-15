# `rea-aov` — 24/7 `1llu50ry/Decompile` MCP Server on GitHub Actions

Server MCP công khai 24/7 trên GitHub Actions hiện chạy **duy nhất [`1llu50ry/Decompile`](https://github.com/1llu50ry/Decompile)** bên trong Docker container được cô lập bảo mật, tự động cập nhật theo commit `main` mới nhất của `1llu50ry/Decompile` và nối ca liên tục 0 giây gián đoạn.

> **Hướng dẫn sử dụng & tra cứu endpoints / tools / prompts:** xem [`MCP_GUIDE.md`](MCP_GUIDE.md).

---

## Kiến trúc 24/7 trên GitHub Actions

1. **Docker image build trực tiếp từ `1llu50ry/Decompile` (`.github/workflows/rea-mcp.yml`)**:
   - Sparse-checkout đúng mã nguồn + `db/skills.db` (~88 MB SQLite FTS5) + `signatures/`, build image + smoke-test `/healthz` & `POST /mcp` (`initialize`), cache thành `.tar.zst`, tự fallback sang `ghcr.io/1llu50ry/decompile:latest` nếu build upstream gặp sự cố.
   - Chạy container đã siết bảo mật: `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--pids-limit=256`, `--memory=6g`, `MCP_CODE_HARNESS=0`, `MCP_FS_ALLOW=/samples` (gắn `bin/` read-only ở `/samples`), rate-limit `30` req/s.
2. **Nối ca 24/7 không gián đoạn & Tunnel**:
   - Ca dài tối đa ~5h25m (`run_minutes: 325`), tự động dispatch ca gối đầu trước 10 phút qua `secrets.GH_PAT` (retry xác nhận tối đa 5 lần) + cron `watchdog` lệch giờ cao điểm (`7,22,37,52 * * * *`) làm dự phòng.
   - Hỗ trợ 3 tầng tunnel (`CLOUDFLARED_TUNNEL_TOKEN`, `NGROK_AUTHTOKEN`/`NGROK_DOMAIN`, fallback `trycloudflare.com` với probe DNS sẵn sàng và cơ chế chịu lỗi 2 vòng trước khi đổi URL), cập nhật liên tục lên nhánh `mcp-live` → `mcp-live/connection.json`.
3. **Tự động cập nhật (`1llu50ry/Decompile` → roll out zero-downtime)**:
   - Workflow `.github/workflows/rea-update.yml` chạy mỗi 6 giờ (hoặc `workflow_dispatch`) kiểm tra commit mới trên `1llu50ry/Decompile@main`; khi có commit mới, ca mới được build + smoke-test + mở tunnel xong rồi mới huỷ ca cũ (**0 giây downtime**).
   - Đặt Variable `MCP_247_ENABLED=false` để tạm dừng cron, hoặc `DECOMPILE_AUTO_UPDATE=false` để khóa ở commit hiện tại.

---

## Thành phần Rust cục bộ (`src/`)

Mã nguồn Rust `rea-mcp` trong repo vẫn được giữ lại làm công cụ CLI/phân tích cục bộ (kiểm tra tự động qua `.github/workflows/rea-ci.yml`):

```bash
cargo build --release
./target/release/rea-mcp doctor --json
./target/release/rea-mcp inspect bin/AWSS3
./target/release/rea-mcp decompile bin/AWSS3 --target 0xc304 --provider auto
```

---

## Cấu hình Secrets & Variables trên GitHub Repo

Vào **GitHub Repo → Settings → Secrets and variables → Actions**:
* **Secret `GH_PAT`** *(đã bật)*: để nối ca gối đầu 0s gap và trigger rollout tự động khi có commit mới từ `1llu50ry/Decompile`.
* **Secret `MCP_AUTH_TOKEN`** *(khuyên dùng nếu mở public riêng tư)*: Bearer token bảo vệ `/mcp` và `/metrics`.
* **URL cố định miễn phí** *(tùy chọn)*: đặt `NGROK_AUTHTOKEN` + `NGROK_DOMAIN` (hoặc `CLOUDFLARED_TUNNEL_TOKEN` + `PUBLIC_MCP_URL`) để URL không đổi giữa các ca.
* **Variables điều khiển**: `MCP_247_ENABLED` (`true`/`false`), `DECOMPILE_AUTO_UPDATE` (`true`/`false`).
