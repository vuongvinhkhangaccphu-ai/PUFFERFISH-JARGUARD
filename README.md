# PufferFish JarGuard

Ứng dụng Desktop Windows **100% offline** thuộc hệ sinh thái **PufferFish Tools**, chuyên phân tích tĩnh JVM Bytecode (`.class` trong `.jar`), phát hiện backdoor/malware Minecraft và so sánh Bytecode Diff giữa 2 phiên bản plugin/mod.

- **An toàn tuyệt đối:** Chỉ phân tích tĩnh bằng Rust (`zip` + `cafebabe` + `rayon`), **không chạy Java** và **không thực thi mã** bên trong `.jar`.
- **100% Offline:** Không đăng nhập, không telemetry, không gọi mạng kiểm tra cập nhật.
- **Đa giao diện dùng chung 1 lõi (`jarguard-core`):**
  1. **Desktop App (`src-tauri`):** Giao diện Studio Slate Dark + Emerald (`#10B981`), mặc định Tiếng Việt (`VI / EN`), đóng gói NSIS `.exe`.
  2. **CLI (`jarguard`):** Quét nhanh 1 file `.jar`, cả thư mục `plugins/` hoặc so sánh 2 file `.jar`.
  3. **MCP Server (`jarguard-mcp`):** Giao thức stdio cung cấp 4 tool (`scan_jar`, `scan_directory`, `diff_jars`, `inspect_class`) cho AI Agent.

## Kiến trúc Workspace

```text
.
├── crates/
│   ├── jarguard-core/   # Lõi phân tích tĩnh JVM Bytecode, Rule Engine, De-obfuscator, Diff Engine
│   ├── jarguard-cli/    # CLI nhị phân `jarguard` (scan, diff, inspect)
│   └── jarguard-mcp/    # MCP Server stdio `jarguard-mcp`
├── src-tauri/           # Ứng dụng Desktop Tauri v2 (com.pufferfish.jarguard)
└── src/                 # Frontend React + TypeScript + Vite + Tailwind CSS
```

## Yêu cầu môi trường build trên Windows

1. **Rust toolchain** (MSVC): `rustup` + Visual Studio Build Tools (C++ workload).
2. **Node.js 20+** và `npm`.
3. **WebView2 Runtime** (có sẵn trên Windows 10/11).

## Hướng dẫn chạy & Build `.exe` (NSIS) trên Windows

Mở PowerShell hoặc Terminal tại thư mục dự án:

```powershell
# 1. Cài đặt gói frontend
npm install

# 2. Chạy chế độ phát triển (Dev)
npm run tauri dev

# 3. Build bộ cài Windows NSIS (.exe)
npm run tauri build
```

File cài đặt `.exe` sau khi build sẽ nằm tại:
`target\release\bundle\nsis\PufferFish JarGuard_1.0.0_x64-setup.exe`

## Sử dụng CLI (`jarguard`)

```powershell
# Build bản release cho CLI và MCP server
cargo build --release -p jarguard-cli -p jarguard-mcp

# Quét 1 file plugin .jar
.\target\release\jarguard.exe scan .\MyPlugin.jar

# Quét toàn bộ thư mục plugins/ và xuất JSON
.\target\release\jarguard.exe scan .\server\plugins --format json --out report.json

# So sánh Bytecode Diff giữa bản gốc tin cậy và bản mới
.\target\release\jarguard.exe diff .\Plugin-v1.jar .\Plugin-v2.jar --format markdown
```

## Cấu hình MCP Server (`jarguard-mcp`)

Thêm vào cấu hình MCP client (Claude Desktop, Cursor, Antigravity...):

```json
{
  "mcpServers": {
    "pufferfish-jarguard": {
      "command": "D:\\PUFFERFISH JARGUARD\\target\\release\\jarguard-mcp.exe",
      "args": []
    }
  }
}
```

## Dữ liệu cục bộ

Allowlist và lịch sử quét được lưu 100% cục bộ tại `%APPDATA%\PufferFish-JarGuard\` (`allowlist.json`, `history.json`).

## Kiểm thử

```bash
cargo test --workspace
cargo clippy --workspace --all-targets
npx tsc --noEmit
npm run build
```
