# AGENTS.md — PufferFish JarGuard

## Tổng quan kiến trúc

PufferFish JarGuard là một Cargo Workspace + Tauri v2 Desktop App 100% offline:
- `crates/jarguard-core`: Thư viện lõi thuần Rust (`zip`, `cafebabe`, `rayon`, `sha2`, `serde`, `regex`, `base64`, `hex`). Tuyệt đối **không** khởi chạy JVM hoặc thực thi bất kỳ mã nào từ `.jar`.
- `crates/jarguard-cli`: Binary `jarguard` (`scan`, `diff`, `inspect`).
- `crates/jarguard-mcp`: Binary `jarguard-mcp` chạy JSON-RPC 2.0 trên stdio (`scan_jar`, `scan_directory`, `diff_jars`, `inspect_class`).
- `src-tauri`: Backend Tauri v2 (`com.pufferfish.jarguard`), cấu hình đóng gói Windows NSIS, lưu `allowlist.json` và `history.json` tại `%APPDATA%\PufferFish-JarGuard`.
- `src/`: Frontend React 19 + TypeScript + Vite + Tailwind CSS v4 + `lucide-react`.

## Nguyên tắc bắt buộc

1. **100% Offline & Sạch sẽ:** Không thêm gọi mạng (telemetry, auto-updater, remote fonts/CDN).
2. **Không dùng Emoji:** Tuyệt đối không dùng emoji trong UI, code, log hay báo cáo. Log Rust dùng tiền tố `[app]`, `[scanner]`, `[mcp]`.
3. **Biểu tượng UI:** Dùng `lucide-react`, không viết thẻ `<svg>` thủ công rải rác. Branding icon nằm ở `src-tauri/icons/` và `public/logo.png`.
4. **Ngôn ngữ & Giao diện:** Studio Slate Dark (`#0B0F17`, `#111827`, `#151C2C`, `#1E293B`) + Emerald (`#10B981`), mặc định Tiếng Việt (`vi`), hỗ trợ chuyển nhanh `VI / EN` tại `src/i18n/translations.ts`.
5. **Chống False Positive:** Mọi rule mới trong `crates/jarguard-core/src/rules.rs` cần tôn trọng cờ `is_shaded` và chấm điểm theo ngữ cảnh; thêm unit test kèm JVM `.class` mẫu trong `crates/jarguard-core/src/tests.rs`.

## Lệnh kiểm tra trước khi hoàn tất thay đổi

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
npx tsc --noEmit
npm run build
```
