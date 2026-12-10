<div align="center">
  <img src="public/logo.png" width="112" alt="PufferFish JarGuard" />
  <h1>PufferFish JarGuard by khang0811</h1>
  <p>
    Ứng dụng desktop phân tích tĩnh JVM bytecode (<code>.class</code> trong <code>.jar</code>) cho plugin &amp; mod Minecraft — chuyên rà backdoor, mã độc, hàng leak bị chèn code và so sánh Bytecode Diff 2 phiên bản. Chạy 100% offline trên Windows, không chạy Java.
  </p>
  <p>
    <a href="https://github.com/vuongvinhkhangaccphu-ai/PufferFish-SkillSim-3D/releases/latest/download/PufferFish JarGuard_1.0.0_x64-setup.exe">
      <img src="https://img.shields.io/badge/T%E1%BA%A2I%20V%E1%BB%80%20CHO%20WINDOWS%20(.EXE)-10B981?style=for-the-badge" alt="Tải về cho Windows (.exe)" />
    </a>
  </p>
  <p>
    <sub>
      Phiên bản mới nhất · Windows 10/11 (64-bit) · 100% Offline · Không cần cài Java ·
      <a href="https://github.com/vuongvinhkhangaccphu-ai/PUFFERFISH-JARGUARD/releases">Xem tất cả bản phát hành</a>
    </sub>
  </p>
</div>

## Đang làm được gì

- **Quét tĩnh không chạy Java:** Kéo thả trực tiếp 1 file `.jar`, nhiều file hoặc cả thư mục `plugins/` / `mods/` vào cửa sổ app. Toàn bộ quá trình giải nén và đọc bytecode chạy bằng Rust (`zip` + `cafebabe` + `rayon`), có thanh tiến độ `%` và dự kiến thời gian còn lại theo dung lượng file.
- **Tự nhận diện nền tảng & tách thư viện shaded:** Đọc `plugin.yml`, `paper-plugin.yml`, `bungee.yml`, `velocity-plugin.json`, `fabric.mod.json`, `mods.toml`, `MANIFEST.MF`. Tự tách các thư viện shaded phổ biến (`bStats`, `HikariCP`, `Netty`, `Gson`, `Kotlin`, `Kyori Adventure`, `OkHttp3`, `ByteBuddy`, `JDA`...) để hạn chế báo động giả, nhưng vẫn bắt nếu có kẻ giả mạo hoặc tiêm mã độc vào bên trong namespace shaded.
- **Rà sâu các mẫu backdoor & mã độc Minecraft:**
  - Force-OP (`setOp`), backdoor ẩn lệnh chat (`AsyncPlayerChatEvent` + `setCancelled` + `getConsoleSender`/`dispatchCommand`), leo thang quyền LuckPerms/Vault/`PermissionAttachment`.
  - Thực thi lệnh hệ điều hành (`Runtime.exec`, `ProcessBuilder`, `ScriptEngine`, `JShell`, Reverse Shell qua `Socket`).
  - Dropper nạp mã động (`URLClassLoader`, `defineClass`, `defineHiddenClass`, `Unsafe`, `Instrumentation`, JVM Agent `Premain-Class`), lây nhiễm JAR khác (`JarOutputStream` + `.class`/`plugin.yml`), IOC Fractureiser / Hostflow / Skyrage.
  - Đánh cắp dữ liệu & C2 (Discord Webhook thật, Telegram Bot API, Pastebin raw, IP công khai, `launcher_accounts.json`, Discord Local Storage).
  - Bắt kỹ thuật né quét: Multi-Release JAR (`META-INF/versions/`), giải nén đệ quy Jar-in-Jar, file `.class`/`.jar` đổi đuôi ẩn trong `.png`/`.dat` (kể cả polyglot PNG+ZIP), lệch header ZIP, attribute `.class` cố tình làm hỏng (có fallback parser), `CONSTANT_Dynamic` (tag 17), `invokedynamic` bootstrap tùy biến và hẹn giờ Time-Bomb.
- **Tự giải mã chuỗi ẩn & Call Path Trace:** Giải mã Base64, Hex, Unicode escape (`\uXXXX`), chuỗi đảo ngược, mảng `byte[]`/`char[]`/`int[]`, `StringConcatFactory` và brute-force XOR 1 byte. Dựng Call Graph tối đa 3 bước từ sự kiện chat/packet tới hàm đặc quyền, báo rõ nếu thiếu `hasPermission` và cho bấm thẳng vào từng nút để mở trong **Class Inspector**.
- **So sánh Bytecode Diff 2 phiên bản JAR:** Kéo bản gốc tin cậy và bản mới cần kiểm tra để liệt kê class thêm/sửa/xóa, hàm bị chỉnh sửa, lời gọi API mới và làm nổi bật các phát hiện mới xuất hiện.
- **Allowlist, Rule DSL & CSDL chữ ký cục bộ (`.jgdb`):** Hỗ trợ bỏ qua cảnh báo đã xác minh, tự viết hoặc bấm tạo nhanh luật `.toml` từ bất kỳ phát hiện nào, và lưu dấu vân tay opcode bản gốc tin cậy (`.jgdb.json`) để phát hiện bản leak bị chỉnh sửa. Xuất báo cáo offline ra HTML, Markdown hoặc JSON. Giao diện hỗ trợ chuyển nhanh `VI / EN`.

## Dùng qua CLI hoặc MCP Server

Ngoài bản desktop, workspace còn có 2 bản dòng lệnh dùng chung lõi `jarguard-core`:

```powershell
# Build CLI và MCP server
cargo build --release -p jarguard-cli -p jarguard-mcp

# Quét 1 plugin hoặc cả thư mục plugins/
.\target\release\jarguard.exe scan .\plugins --format json --out report.json

# So sánh 2 bản JAR
.\target\release\jarguard.exe diff .\Plugin-v1.jar .\Plugin-v2.jar --format markdown

# Lưu chữ ký bản gốc & kiểm tra bản nghi vấn
.\target\release\jarguard.exe index-db .\trusted-plugins --db trusted.jgdb.json
.\target\release\jarguard.exe verify-db .\SuspectPlugin.jar --db trusted.jgdb.json
```

Cấu hình `jarguard-mcp.exe` (stdio, cung cấp 6 tool: `scan_jar`, `scan_directory`, `diff_jars`, `inspect_class`, `verify_against_db`, `generate_custom_rule`):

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

## Tự build từ mã nguồn (Windows)

Cần Rust (MSVC), Visual Studio Build Tools (C++) và Node.js 20+:

```powershell
npm install
npm run tauri dev     # Chạy thử chế độ dev
npm run tauri build   # Đóng gói NSIS .exe tại target\release\bundle\nsis\
```

## Dữ liệu cục bộ

Allowlist, lịch sử quét, Custom Rules và CSDL chữ ký `.jgdb.json` được lưu hoàn toàn trên máy tại `%APPDATA%\PufferFish-JarGuard\`.
