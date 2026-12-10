import type { CapabilityGroup, Lang, RiskLevel } from "../types/jarguard";

export interface Dictionary {
  appSubtitle: string;
  offlineBadge: string;
  scanJar: string;
  scanFolder: string;
  diffMode: string;
  exportReport: string;
  allowlist: string;
  searchPlaceholder: string;
  filterAll: string;
  scannedJars: string;
  emptySidebar: string;
  dropHintTitle: string;
  dropHintSub: string;
  dropOverlayTitle: string;
  dropOverlaySub: string;
  recentHistory: string;
  clearHistory: string;
  tabOverview: string;
  tabFindings: string;
  tabInspector: string;
  tabDiff: string;
  riskScore: string;
  metadataTitle: string;
  platform: string;
  version: string;
  authors: string;
  entrypoint: string;
  fileSize: string;
  classes: string;
  primaryClasses: string;
  shadedClasses: string;
  dependencies: string;
  sha256: string;
  copied: string;
  trustThisJar: string;
  trustedJar: string;
  capabilitiesTitle: string;
  primaryHits: string;
  shadedHits: string;
  noSignals: string;
  shadedLibrariesTitle: string;
  noShadedLibraries: string;
  warningsTitle: string;
  findingsEmpty: string;
  showSuppressed: string;
  showShadedFindings: string;
  inspectClassBtn: string;
  ignoreFindingBtn: string;
  suppressedBadge: string;
  shadedBadge: string;
  hideShadedClasses: string;
  searchClassPlaceholder: string;
  selectClassPrompt: string;
  subTabMethods: string;
  subTabFields: string;
  subTabStrings: string;
  subTabDecoded: string;
  noDecodedStrings: string;
  notableCalls: string;
  disassembly: string;
  suspiciousTag: string;
  diffOldTitle: string;
  diffNewTitle: string;
  diffPickFile: string;
  diffRunBtn: string;
  diffRunning: string;
  diffOrPickScanned: string;
  diffAdded: string;
  diffModified: string;
  diffRemoved: string;
  diffUnchanged: string;
  diffNewFindingsTitle: string;
  diffNoNewFindings: string;
  diffClassTableTitle: string;
  diffNoChanges: string;
  allowlistTitle: string;
  allowlistDesc: string;
  trustedHashes: string;
  ignoredRules: string;
  ignoredFindings: string;
  emptyList: string;
  close: string;
  scanningStatus: string;
  scanDuration: string;
  noSelectionTitle: string;
  noSelectionDesc: string;
  exportSuccess: string;
  rescanBtn: string;
  noPermissionGuard: string;
  callPathLabel: string;
  uncheckedEntryToSink: string;
  createRuleBtn: string;
  policyBtn: string;
  policyTitle: string;
  tabAllowlist: string;
  tabCustomRules: string;
  tabTrustedDb: string;
  customRulesDesc: string;
  ruleFileName: string;
  ruleTomlLabel: string;
  saveAndRescan: string;
  noCustomRules: string;
  ruleSavedMsg: string;
  trustedDbDesc: string;
  indexToDb: string;
  indexedInDb: string;
  dbMatchPerfect: string;
  dbMatchTamper: string;
  importDb: string;
  exportDb: string;
  noIndexedPlugins: string;
  methodsLabel: string;
  unexpectedClassesLabel: string;
  tamperedMethodsLabel: string;
  scanElapsed: string;
  scanEta: string;
  scanCalculatingEta: string;
  scanStageDiscovering: string;
  scanStageParsing: string;
  scanStageAnalyzing: string;
  scanStageDone: string;
}

const VI: Dictionary = {
  appSubtitle: "Phân tích tĩnh JVM Bytecode",
  offlineBadge: "100% OFFLINE",
  scanJar: "Quét file .jar",
  scanFolder: "Quét thư mục plugins/",
  diffMode: "So sánh 2 JAR (Diff)",
  exportReport: "Xuất báo cáo",
  allowlist: "Allowlist",
  searchPlaceholder: "Tìm tên plugin, file...",
  filterAll: "Tất cả",
  scannedJars: "Danh sách JAR đã quét",
  emptySidebar: "Chưa có tệp .jar nào. Kéo thả file .jar hoặc thư mục plugins/ vào đây.",
  dropHintTitle: "Kéo thả .jar hoặc thư mục plugins/",
  dropHintSub: "Phân tích tĩnh hoàn toàn bằng Rust — không chạy Java",
  dropOverlayTitle: "Thả tệp .jar hoặc thư mục để quét ngay",
  dropOverlaySub: "Hỗ trợ kéo nhiều tệp .jar hoặc cả thư mục plugins/ / mods/",
  recentHistory: "Lịch sử gần đây",
  clearHistory: "Xóa",
  tabOverview: "Tổng quan & Quyền",
  tabFindings: "Phát hiện",
  tabInspector: "Class Inspector",
  tabDiff: "So sánh 2 JAR (Diff)",
  riskScore: "Điểm rủi ro",
  metadataTitle: "Thông tin định danh & Metadata",
  platform: "Nền tảng",
  version: "Phiên bản",
  authors: "Tác giả",
  entrypoint: "Class Main / Entrypoint",
  fileSize: "Kích thước",
  classes: "Tổng số Class",
  primaryClasses: "Mã chính",
  shadedClasses: "Thư viện Shaded",
  dependencies: "Phụ thuộc (Dependencies)",
  sha256: "Mã băm SHA-256",
  copied: "Đã sao chép",
  trustThisJar: "Đánh dấu JAR tin cậy",
  trustedJar: "Đã tin cậy (Allowlist)",
  capabilitiesTitle: "Ma trận Quyền (Capabilities Matrix)",
  primaryHits: "mã chính",
  shadedHits: "shaded",
  noSignals: "Không phát hiện",
  shadedLibrariesTitle: "Thư viện Shaded tách riêng",
  noShadedLibraries: "Không phát hiện thư viện shaded phổ biến.",
  warningsTitle: "Cảnh báo bộ phân tích",
  findingsEmpty: "Không có phát hiện bảo mật nào khớp bộ lọc hiện tại.",
  showSuppressed: "Hiện mục đã bỏ qua",
  showShadedFindings: "Hiện phát hiện trong Shaded",
  inspectClassBtn: "Xem trong Class Inspector",
  ignoreFindingBtn: "Bỏ qua (Allowlist cục bộ)",
  suppressedBadge: "Đã bỏ qua",
  shadedBadge: "Shaded",
  hideShadedClasses: "Ẩn thư viện shaded",
  searchClassPlaceholder: "Lọc package hoặc tên class...",
  selectClassPrompt: "Chọn một class ở cột bên trái để xem chi tiết bytecode.",
  subTabMethods: "Methods & Disassembly",
  subTabFields: "Fields",
  subTabStrings: "Constant Pool Strings",
  subTabDecoded: "Chuỗi tự giải mã (Base64/Hex)",
  noDecodedStrings: "Không có chuỗi mã hóa nào được giải mã trong class này.",
  notableCalls: "Lời gọi hàm (Invoke Calls)",
  disassembly: "Pseudo-Disassembly",
  suspiciousTag: "Đáng ngờ",
  diffOldTitle: "Bản gốc tin cậy (Baseline JAR)",
  diffNewTitle: "Bản mới cần kiểm tra (Target JAR)",
  diffPickFile: "Chọn file .jar",
  diffRunBtn: "Chạy so sánh Bytecode Diff",
  diffRunning: "Đang so sánh bytecode...",
  diffOrPickScanned: "Hoặc chọn từ danh sách đã quét",
  diffAdded: "Thêm mới",
  diffModified: "Chỉnh sửa",
  diffRemoved: "Đã xóa",
  diffUnchanged: "Không đổi",
  diffNewFindingsTitle: "Phát hiện mới xuất hiện ở bản mới",
  diffNoNewFindings: "Không có phát hiện bảo mật mới nào phát sinh so với bản gốc.",
  diffClassTableTitle: "Chi tiết thay đổi cấp độ Class",
  diffNoChanges: "Hai tệp JAR có cấu trúc bytecode giống hệt nhau.",
  allowlistTitle: "Allowlist cục bộ",
  allowlistDesc: "Các mã băm, rule hoặc phát hiện đã đánh dấu tin cậy sẽ được lưu cục bộ trên máy.",
  trustedHashes: "SHA-256 JAR tin cậy",
  ignoredRules: "Rule đã bỏ qua",
  ignoredFindings: "Phát hiện cụ thể đã bỏ qua",
  emptyList: "Danh sách trống",
  close: "Đóng",
  scanningStatus: "Đang phân tích tĩnh bytecode...",
  scanDuration: "Thời gian quét",
  noSelectionTitle: "Sẵn sàng kiểm tra bảo mật Plugin & Mod Minecraft",
  noSelectionDesc:
    "Kéo thả một hoặc nhiều tệp .jar (hoặc cả thư mục plugins/ / mods/) vào cửa sổ này, hoặc chọn nút Quét ở thanh công cụ phía trên. PufferFish JarGuard phân tích tĩnh 100% offline bằng Rust và tuyệt đối không chạy Java.",
  exportSuccess: "Đã xuất báo cáo thành công tới:",
  rescanBtn: "Quét lại",
  noPermissionGuard: "Thiếu kiểm tra quyền",
  callPathLabel: "Chuỗi lời gọi (Call Path Trace)",
  uncheckedEntryToSink: "Điểm vào không kiểm tra quyền tới sink nhạy cảm",
  createRuleBtn: "Tạo rule",
  policyBtn: "Chính sách",
  policyTitle: "Chính sách, Rule DSL & CSDL Chữ ký (.jgdb)",
  tabAllowlist: "Allowlist",
  tabCustomRules: "Rule DSL tùy chỉnh",
  tabTrustedDb: "CSDL Chữ ký (.jgdb)",
  customRulesDesc:
    "Quản lý các luật phân tích tĩnh định dạng TOML (lưu cục bộ tại thư mục cấu hình). Lưu hoặc xóa sẽ tự động quét lại JAR đang mở.",
  ruleFileName: "Tên tệp .toml",
  ruleTomlLabel: "Nội dung Rule TOML",
  saveAndRescan: "Lưu & Quét lại",
  noCustomRules: "Chưa có Custom Rule DSL nào được nạp.",
  ruleSavedMsg: "Đã lưu Custom Rule và cập nhật phân tích.",
  trustedDbDesc:
    "Cơ sở dữ liệu băm bytecode cấp độ hàm (.jgdb) dùng để phát hiện plugin bị chèn mã độc hoặc chỉnh sửa so với bản gốc tin cậy.",
  indexToDb: "Lưu vào CSDL Tin cậy",
  indexedInDb: "Đã có trong CSDL (.jgdb)",
  dbMatchPerfect: "Khớp 100% chữ ký bytecode với bản gốc tin cậy",
  dbMatchTamper: "Cảnh báo sai lệch bytecode so với bản gốc tin cậy",
  importDb: "Nhập .jgdb.json",
  exportDb: "Xuất .jgdb.json",
  noIndexedPlugins: "Chưa có plugin nào được lập chỉ mục trong CSDL chữ ký.",
  methodsLabel: "hàm",
  unexpectedClassesLabel: "Class lạ không có trong bản gốc",
  tamperedMethodsLabel: "Hàm bị sửa hoặc thêm mới",
  scanElapsed: "Đã chạy",
  scanEta: "Dự kiến còn",
  scanCalculatingEta: "Đang ước tính...",
  scanStageDiscovering: "Đang liệt kê tệp .jar...",
  scanStageParsing: "Đang đọc bytecode",
  scanStageAnalyzing: "Đang chạy rule & call graph",
  scanStageDone: "Hoàn tất",
};

const EN: Dictionary = {
  appSubtitle: "Static JVM Bytecode Analyzer",
  offlineBadge: "100% OFFLINE",
  scanJar: "Scan .jar",
  scanFolder: "Scan plugins/",
  diffMode: "Compare 2 JARs (Diff)",
  exportReport: "Export Report",
  allowlist: "Allowlist",
  searchPlaceholder: "Search plugin or file...",
  filterAll: "All",
  scannedJars: "Scanned JARs",
  emptySidebar: "No .jar scanned yet. Drag & drop .jar files or a plugins/ folder anywhere.",
  dropHintTitle: "Drop .jar files or plugins/ folder",
  dropHintSub: "Pure-Rust static bytecode analysis — never executes Java",
  dropOverlayTitle: "Drop .jar files or folder to scan",
  dropOverlaySub: "Supports multiple .jar files or entire plugins/ / mods/ directories",
  recentHistory: "Recent History",
  clearHistory: "Clear",
  tabOverview: "Overview & Permissions",
  tabFindings: "Findings",
  tabInspector: "Class Inspector",
  tabDiff: "JAR Diff",
  riskScore: "Risk Score",
  metadataTitle: "Identity & Metadata",
  platform: "Platform",
  version: "Version",
  authors: "Authors",
  entrypoint: "Main Class / Entrypoint",
  fileSize: "File Size",
  classes: "Total Classes",
  primaryClasses: "Primary",
  shadedClasses: "Shaded",
  dependencies: "Dependencies",
  sha256: "SHA-256 Hash",
  copied: "Copied",
  trustThisJar: "Trust this JAR",
  trustedJar: "Trusted (Allowlist)",
  capabilitiesTitle: "Capabilities Matrix",
  primaryHits: "primary",
  shadedHits: "shaded",
  noSignals: "Not detected",
  shadedLibrariesTitle: "Detected Shaded Libraries",
  noShadedLibraries: "No common shaded libraries detected.",
  warningsTitle: "Parser Warnings",
  findingsEmpty: "No security findings match the current filters.",
  showSuppressed: "Show suppressed",
  showShadedFindings: "Show shaded findings",
  inspectClassBtn: "Open in Class Inspector",
  ignoreFindingBtn: "Ignore (Local Allowlist)",
  suppressedBadge: "Suppressed",
  shadedBadge: "Shaded",
  hideShadedClasses: "Hide shaded libraries",
  searchClassPlaceholder: "Filter package or class name...",
  selectClassPrompt: "Select a class from the tree on the left to inspect its bytecode.",
  subTabMethods: "Methods & Disassembly",
  subTabFields: "Fields",
  subTabStrings: "Constant Pool Strings",
  subTabDecoded: "Decoded Strings (Base64/Hex)",
  noDecodedStrings: "No encoded strings were decoded in this class.",
  notableCalls: "Method Invocations",
  disassembly: "Pseudo-Disassembly",
  suspiciousTag: "Suspicious",
  diffOldTitle: "Trusted Baseline JAR",
  diffNewTitle: "New / Target JAR to Audit",
  diffPickFile: "Select .jar",
  diffRunBtn: "Run Bytecode Diff",
  diffRunning: "Comparing bytecode...",
  diffOrPickScanned: "Or pick from scanned JARs",
  diffAdded: "Added",
  diffModified: "Modified",
  diffRemoved: "Removed",
  diffUnchanged: "Unchanged",
  diffNewFindingsTitle: "Newly Introduced Findings in Target JAR",
  diffNoNewFindings: "No new security findings were introduced compared to baseline.",
  diffClassTableTitle: "Class-Level Bytecode Diff",
  diffNoChanges: "Both JAR files have identical bytecode structure.",
  allowlistTitle: "Local Allowlist",
  allowlistDesc: "Trusted JAR hashes, ignored rules, and suppressed findings are persisted locally.",
  trustedHashes: "Trusted JAR SHA-256 Hashes",
  ignoredRules: "Ignored Rule IDs",
  ignoredFindings: "Ignored Specific Findings",
  emptyList: "Empty",
  close: "Close",
  scanningStatus: "Running static bytecode analysis...",
  scanDuration: "Scan time",
  noSelectionTitle: "Ready to Audit Minecraft Plugins & Mods",
  noSelectionDesc:
    "Drag and drop one or more .jar files (or an entire plugins/ / mods/ directory) anywhere into this window, or use the Scan buttons in the top bar. PufferFish JarGuard runs 100% offline in pure Rust and never executes Java.",
  exportSuccess: "Report exported successfully to:",
  rescanBtn: "Rescan",
  noPermissionGuard: "No Permission Guard",
  callPathLabel: "Call Path Trace",
  uncheckedEntryToSink: "Unchecked entry reaches privileged sink",
  createRuleBtn: "Create Rule",
  policyBtn: "Policy",
  policyTitle: "Policy, Custom Rules (DSL) & Signature DB (.jgdb)",
  tabAllowlist: "Allowlist",
  tabCustomRules: "Custom Rules (DSL)",
  tabTrustedDb: "Trusted DB (.jgdb)",
  customRulesDesc:
    "Manage local TOML static analysis rules stored in the config directory. Saving or deleting automatically rescans the active JAR.",
  ruleFileName: "Rule .toml File Name",
  ruleTomlLabel: "Rule TOML Definition",
  saveAndRescan: "Save & Rescan",
  noCustomRules: "No custom DSL rules loaded yet.",
  ruleSavedMsg: "Custom rule saved and analysis updated.",
  trustedDbDesc:
    "Offline normalized method-level bytecode hash database (.jgdb) used to detect tampered or trojanized plugin builds.",
  indexToDb: "Index to Trusted DB",
  indexedInDb: "Indexed in DB (.jgdb)",
  dbMatchPerfect: "100% Verified against Trusted Signature DB",
  dbMatchTamper: "Tampered / Divergent from Trusted Signature DB",
  importDb: "Import .jgdb.json",
  exportDb: "Export .jgdb.json",
  noIndexedPlugins: "No plugins indexed in the Trusted Signature DB yet.",
  methodsLabel: "methods",
  unexpectedClassesLabel: "Unexpected classes",
  tamperedMethodsLabel: "Added or tampered methods",
  scanElapsed: "Elapsed",
  scanEta: "Est. remaining",
  scanCalculatingEta: "Estimating...",
  scanStageDiscovering: "Discovering .jar files...",
  scanStageParsing: "Parsing bytecode",
  scanStageAnalyzing: "Running rules & call graph",
  scanStageDone: "Completed",
};

export function getDict(lang: Lang): Dictionary {
  return lang === "vi" ? VI : EN;
}

export function riskLabel(level: RiskLevel, lang: Lang): string {
  if (lang === "vi") {
    switch (level) {
      case "Safe":
        return "An toàn";
      case "Warning":
        return "Cảnh báo";
      case "Danger":
        return "Nguy hiểm";
      case "Malicious":
        return "Độc hại";
    }
  }
  return level;
}

export function capabilityLabel(group: CapabilityGroup, lang: Lang): string {
  if (lang === "vi") {
    switch (group) {
      case "Network":
        return "Mạng (HTTP / Socket)";
      case "FileSystem":
        return "Hệ thống tệp";
      case "ProcessExec":
        return "Lệnh hệ điều hành";
      case "ReflectionDynamic":
        return "Reflection / Nạp động";
      case "MinecraftAdmin":
        return "Quyền quản trị MC";
      case "NativeJni":
        return "Native JNI";
      case "Obfuscation":
        return "Làm rối mã";
    }
  }
  switch (group) {
    case "Network":
      return "Network (HTTP / Socket)";
    case "FileSystem":
      return "File System";
    case "ProcessExec":
      return "OS Process Exec";
    case "ReflectionDynamic":
      return "Reflection / Dynamic Load";
    case "MinecraftAdmin":
      return "Minecraft Admin";
    case "NativeJni":
      return "Native JNI";
    case "Obfuscation":
      return "Obfuscation";
  }
}
