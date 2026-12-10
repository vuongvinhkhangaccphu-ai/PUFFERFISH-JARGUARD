use std::collections::{HashMap, HashSet};

use regex::Regex;

use crate::callgraph::analyze_callgraph;
use crate::dsl::{evaluate_custom_rules, CustomRule};
use crate::fingerprint::SignatureMatchReport;
use crate::models::{
    AllowlistConfig, ArchiveArtifact, CapabilityGroup, CapabilitySummary, ClassDetail, Finding,
    RiskLevel, Severity,
};

struct CapabilityAcc {
    primary_hits: usize,
    shaded_hits: usize,
    examples: Vec<String>,
    seen_examples: HashSet<String>,
}

impl CapabilityAcc {
    fn new() -> Self {
        Self {
            primary_hits: 0,
            shaded_hits: 0,
            examples: Vec::new(),
            seen_examples: HashSet::new(),
        }
    }

    fn record(&mut self, in_shaded: bool, example: String) {
        if in_shaded {
            self.shaded_hits += 1;
        } else {
            self.primary_hits += 1;
        }
        if self.examples.len() < 12 && self.seen_examples.insert(example.clone()) {
            self.examples.push(example);
        }
    }
}

pub struct RuleEvaluation {
    pub findings: Vec<Finding>,
    pub capabilities: Vec<CapabilitySummary>,
    pub risk_score: u32,
    pub risk_level: RiskLevel,
}

const CHAT_OR_PACKET_EVENTS: &[&str] = &[
    "AsyncPlayerChatEvent",
    "PlayerChatEvent",
    "AsyncChatEvent",
    "PluginMessageListener",
    "onPluginMessageReceived",
    "PacketAdapter",
    "PacketListener",
    "onPacketReceiving",
    "ServerPlayNetworking",
    "PlayerCommandSendEvent",
];

const BENIGN_UPDATE_HOSTS: &[&str] = &[
    "api.modrinth.com",
    "api.spigotmc.org",
    "hangar.papermc.io",
    "bstats.org",
    "api.github.com/repos",
    "polymart.org",
    "api.curseforge.com",
    "papermc.io/api",
];

const MAVEN_TRUSTED_REPOS: &[&str] = &[
    "repo1.maven.org",
    "repo.maven.apache.org",
    "libraries.minecraft.net",
];

const MALWARE_IOC_DOMAINS: &[(&str, &str)] = &[
    ("skyrage.de", "Fractureiser / Skyrage C2"),
    ("files.skyrage.de", "Fractureiser Stage-2 Dropper"),
    ("85.217.144.130", "Fractureiser C2 IP"),
    ("107.189.3.101", "Fractureiser C2 IP"),
    ("dl.mcas.gg", "Minecraft Malware Dropper"),
    ("mcas.gg", "Minecraft Malware Dropper"),
    ("hostflow", "Hostflow Malware Signature"),
    ("fractureiser", "Fractureiser Malware Signature"),
    ("dev.neko", "Fractureiser Persistence Marker"),
    ("l/m/x", "l/M/x Minecraft JAR Worm"),
    ("__v3_", "Minecraft JAR Worm __v3_ Marker"),
    ("black-minecraft.com", "Known Leaked Plugin Malware Source"),
    ("directleaks", "Known Leaked Plugin Source"),
];

const PERSISTENCE_OR_SHELL_PATTERNS: &[(&str, &str)] = &[
    (
        "start menu\\programs\\startup",
        "Windows Startup folder persistence",
    ),
    ("currentversion\\run", "Windows Registry Run persistence"),
    ("schtasks /create", "Windows Scheduled Task persistence"),
    ("/etc/systemd/system", "Linux systemd persistence"),
    ("powershell -enc", "Encoded PowerShell command"),
    (
        "powershell -encodedcommand",
        "Encoded PowerShell command",
    ),
    (
        "powershell.exe -w hidden",
        "Hidden PowerShell execution",
    ),
    ("invoke-webrequest", "PowerShell remote download"),
    (
        "certutil -urlcache",
        "Certutil living-off-the-land download",
    ),
    ("vssadmin delete shadows", "Shadow copy destruction"),
];

const PURE_JAVA_SHADED_KEYWORDS: &[&str] = &[
    "gson",
    "jackson",
    "okhttp",
    "okio",
    "netty",
    "hikari",
    "guava",
    "commons",
    "snakeyaml",
    "slf4j",
    "caffeine",
    "jedis",
    "mariadb",
    "mysql",
    "sqlite",
    "mongodb",
    "kotlin",
    "kotlinx",
    "bstats",
];

const MC_PLATFORM_PREFIXES: &[&str] = &[
    "org/bukkit/",
    "io/papermc/",
    "net/md_5/bungee/",
    "com/velocitypowered/",
    "net/minecraft/",
    "net/fabricmc/",
];

const DANGEROUS_SINK_OWNERS_OR_NAMES: &[&str] = &[
    "java/lang/Runtime.exec",
    "java/lang/ProcessBuilder",
    "java/net/URLClassLoader",
    "defineClass",
    "defineHiddenClass",
    "setOp",
    "dispatchCommand",
    "performCommand",
    "addAttachment",
];

#[allow(clippy::too_many_arguments)]
fn make_finding(
    rule_id: &str,
    category: &str,
    severity: Severity,
    score_impact: u32,
    title_vi: impl Into<String>,
    title_en: impl Into<String>,
    description_vi: impl Into<String>,
    description_en: impl Into<String>,
    class_name: impl Into<String>,
    method_name: Option<String>,
    evidence: impl Into<String>,
    in_shaded: bool,
    shaded_library: Option<String>,
) -> Finding {
    Finding {
        id: String::new(),
        rule_id: rule_id.to_string(),
        category: category.to_string(),
        severity,
        score_impact,
        title_vi: title_vi.into(),
        title_en: title_en.into(),
        description_vi: description_vi.into(),
        description_en: description_en.into(),
        class_name: class_name.into(),
        method_name,
        evidence: evidence.into(),
        in_shaded,
        shaded_library,
        suppressed: false,
        call_path: Vec::new(),
        missing_permission_guard: false,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_classes(
    classes: &[ClassDetail],
    artifacts: &[ArchiveArtifact],
    plugin_name: &str,
    entrypoint_internal: Option<&str>,
    file_sha256: &str,
    allowlist: &AllowlistConfig,
    custom_rules: &[CustomRule],
    sig_match: Option<&SignatureMatchReport>,
) -> RuleEvaluation {
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen_dedup: HashSet<String> = HashSet::new();

    let mut caps: HashMap<CapabilityGroup, CapabilityAcc> = HashMap::new();
    for g in [
        CapabilityGroup::Network,
        CapabilityGroup::FileSystem,
        CapabilityGroup::ProcessExec,
        CapabilityGroup::ReflectionDynamic,
        CapabilityGroup::MinecraftAdmin,
        CapabilityGroup::NativeJni,
        CapabilityGroup::Obfuscation,
    ] {
        caps.insert(g, CapabilityAcc::new());
    }

    let url_regex = Regex::new(r"(?i)https?://[^\s\x22\x27<>\\]{4,240}").expect("valid regex");
    let raw_ip_url_regex =
        Regex::new(r"(?i)^https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?(?:/|$)")
            .expect("valid regex");
    let concrete_webhook_regex = Regex::new(
        r"(?i)https?://discord(?:app)?\.com/api(?:/v\d+)?/webhooks/(\d{17,20})/([A-Za-z0-9_-]{30,})",
    )
    .expect("valid regex");
    let priv_cmd_regex = Regex::new(
        r"(?i)(?:^|[\s/])(?:minecraft:)?(?:op|deop)\s+|lp\s+user|luckperms\s+user|permission\s+set\s+\*|pex\s+user",
    )
    .expect("valid regex");

    // Precompute JAR-wide signals (NMS bridge, SHA-256 verification, fan-in, shaded cluster stats)
    let jar_has_nms_bridge = classes.iter().any(|c| {
        !c.is_shaded
            && c.constant_strings.iter().any(|s| {
                s.contains("org.bukkit.craftbukkit") || s.contains("net.minecraft.server")
            })
    });
    let jar_has_obf_or_c2 = classes.iter().any(|c| {
        !c.is_shaded
            && (!c.obfuscation_signals.is_empty()
                || !c.custom_indy_bootstraps.is_empty()
                || c.decoded_strings.iter().any(|d| d.suspicious))
    });
    let jar_has_sha256_verify = classes.iter().any(|c| {
        c.methods
            .iter()
            .any(|m| m.calls.iter().any(|call| call.owner == "java/security/MessageDigest"))
            && c.constant_strings
                .iter()
                .any(|s| s.eq_ignore_ascii_case("SHA-256") || s.eq_ignore_ascii_case("SHA256"))
    });
    // Precompute whether ANY primary class has non-network sensitive capabilities
    // so alphabetical class ordering (e.g. a/Decryptor before z/Loader) never skews severity.
    let precomputed_non_network_cap = classes.iter().filter(|c| !c.is_shaded).any(|c| {
        c.methods.iter().any(|m| {
            m.is_native
                || m.calls.iter().any(|call| {
                    let owner = call.owner.as_str();
                    let name = call.name.as_str();
                    (owner == "java/lang/Runtime" && name == "exec")
                        || owner == "java/lang/ProcessBuilder"
                        || owner == "javax/script/ScriptEngineManager"
                        || owner == "java/awt/Desktop"
                        || owner == "java/net/URLClassLoader"
                        || name == "defineClass"
                        || name == "defineHiddenClass"
                        || name == "defineAnonymousClass"
                        || owner == "sun/misc/Unsafe"
                        || owner == "java/lang/instrument/Instrumentation"
                        || name == "setOp"
                        || name == "dispatchCommand"
                        || owner == "java/util/jar/JarOutputStream"
                        || owner == "java/util/zip/ZipOutputStream"
                        || (owner == "java/lang/System"
                            && (name == "load" || name == "loadLibrary"))
                })
        })
    });

    // Count primary call fan-in for string decryptor detection
    let mut call_fan_in: HashMap<(String, String, String), usize> = HashMap::new();
    for cls in classes.iter().filter(|c| !c.is_shaded) {
        for m in &cls.methods {
            for c in &m.calls {
                *call_fan_in
                    .entry((c.owner.clone(), c.name.clone(), c.descriptor.clone()))
                    .or_insert(0) += 1;
            }
        }
    }

    // Shaded library cluster baseline (modal major_version + unobfuscated ratio)
    let mut shaded_versions: HashMap<String, HashMap<u16, usize>> = HashMap::new();
    let mut shaded_counts: HashMap<String, (usize, usize)> = HashMap::new();
    for cls in classes.iter().filter(|c| c.is_shaded) {
        if let Some(ref lib) = cls.shaded_library {
            *shaded_versions
                .entry(lib.clone())
                .or_default()
                .entry(cls.major_version)
                .or_insert(0) += 1;
            let entry = shaded_counts.entry(lib.clone()).or_insert((0, 0));
            entry.0 += 1;
            if cls.simple_name.len() >= 4 && cls.obfuscation_signals.is_empty() {
                entry.1 += 1;
            }
        }
    }
    let mut shaded_modal_version: HashMap<String, (usize, u16, f64)> = HashMap::new();
    for (lib, vers) in shaded_versions {
        let modal = vers
            .into_iter()
            .max_by_key(|(_, count)| *count)
            .map(|(v, _)| v)
            .unwrap_or(52);
        let (total, unobf) = shaded_counts.get(&lib).copied().unwrap_or((0, 0));
        let ratio = if total > 0 {
            unobf as f64 / total as f64
        } else {
            0.0
        };
        shaded_modal_version.insert(lib, (total, modal, ratio));
    }

    // Track JAR-wide context signals
    let mut jar_has_primary_url = false;
    let mut jar_has_primary_classloader = false;
    let mut jar_has_jar_writer = false;
    let mut jar_touches_jar_targets = false;
    let mut jar_primary_obfuscated_classes = 0usize;
    let mut jar_has_raw_socket = false;
    let mut jar_has_os_exec = false;
    let mut jar_has_non_network_cap = precomputed_non_network_cap;

    let mut push_finding = |findings: &mut Vec<Finding>, mut f: Finding| {
        let key = f.dedup_key();
        if !seen_dedup.insert(key.clone()) {
            return;
        }
        let is_suppressed = allowlist
            .trusted_hashes
            .iter()
            .any(|h| h.eq_ignore_ascii_case(file_sha256))
            || allowlist.ignored_rule_ids.iter().any(|r| r == &f.rule_id)
            || allowlist.ignored_finding_keys.iter().any(|k| k == &key);
        f.suppressed = is_suppressed;
        findings.push(f);
    };

    // 0. Evaluate ZIP differential, steganography, resource integrity & fallback parse artifacts
    for art in artifacts {
        if let Some(zkind) = art.kind.strip_prefix("zip_anomaly:") {
            if zkind == "zip_timestamp_skew" {
                let is_crit = art.detail.contains("[entrypoint=true,")
                    && !art.detail.contains("short_obf=0]");
                let sev = if is_crit {
                    Severity::Critical
                } else {
                    Severity::High
                };
                push_finding(
                    &mut findings,
                    make_finding(
                        "ZIP_TIMESTAMP_SKEW",
                        "Archive Evasion",
                        sev,
                        if is_crit { 48 } else { 32 },
                        "Phát hiện lệch thời gian sửa đổi (Timestamp Skew) trong ZIP Central Directory",
                        "ZIP Central Directory timestamp skew indicates post-build class injection",
                        "Một nhóm nhỏ class (gồm entrypoint hoặc package tên ngắn bị làm rối) có ngày sửa mới hơn hẳn ngày build gốc của toàn bộ JAR — dấu hiệu tiêm worm hoặc bản leak bị chèn mã độc.",
                        "A small subset of classes (including entrypoint or short obfuscated package) has a modification date significantly newer than the JAR build baseline — strong indicator of post-build worm injection or trojanized leak.",
                        art.entry_name.clone(),
                        None,
                        art.detail.clone(),
                        false,
                        None,
                    ),
                );
                continue;
            }
            if zkind == "homoglyph_class_entry" {
                push_finding(
                    &mut findings,
                    make_finding(
                        "ZIP_HOMOGLYPH_CLASS",
                        "Archive Evasion",
                        Severity::High,
                        35,
                        "Tên tệp .class giả mạo bằng ký tự Unicode/Cyrillic (Homoglyph)",
                        "Spoofed .class entry using non-ASCII Cyrillic/Unicode homoglyphs",
                        "Tệp trong JAR dùng ký tự giống chữ Latin (như chữ 'а' tiếng Nga U+0430 trong module-info.clаss) để qua mặt bộ lọc đuôi .class thông thường.",
                        "Archive entry uses Unicode/Cyrillic lookalike characters (e.g. Cyrillic 'а' U+0430 in module-info.clаss) to evade ASCII .class extension filters.",
                        art.entry_name.clone(),
                        None,
                        art.detail.clone(),
                        false,
                        None,
                    ),
                );
                continue;
            }
            if zkind == "invalid_mrjar_version" {
                push_finding(
                    &mut findings,
                    make_finding(
                        "ZIP_INVALID_MRJAR_VERSION",
                        "Archive Evasion",
                        Severity::High,
                        32,
                        "Khai báo phiên bản Java ảo trong META-INF/versions/",
                        "Impossible Java version declared in META-INF/versions/ (MRJAR evasion)",
                        "JAR chứa thư mục META-INF/versions/<N> với phiên bản Java không tồn tại (ví dụ 38) — kỹ thuật giấu payload thường gặp trong plugin leak bị cài mã độc.",
                        "Archive declares a nonexistent Java version under META-INF/versions/<N> (e.g. 38) — a common payload-hiding trick in trojanized leaked plugins.",
                        art.entry_name.clone(),
                        None,
                        art.detail.clone(),
                        false,
                        None,
                    ),
                );
                continue;
            }
            let sev = match zkind {
                "trailing_slash_class"
                | "lfh_cdh_name_mismatch"
                | "lfh_cdh_crc_mismatch"
                | "lfh_cdh_size_mismatch"
                | "fake_encryption_flag" => Severity::High,
                _ => Severity::Medium,
            };
            let impact = if sev == Severity::High { 30 } else { 15 };
            push_finding(
                &mut findings,
                make_finding(
                    "ZIP_PARSER_DIFFERENTIAL",
                    "Archive Evasion",
                    sev,
                    impact,
                    format!("Bất thường cấu trúc ZIP/JAR ({})", zkind),
                    format!("ZIP/JAR structural parser differential ({})", zkind),
                    "Tệp nén có dấu hiệu lệch header, trùng lặp entry, polyglot hoặc cờ giả nhằm đánh lừa bộ phân tích tĩnh.",
                    "Archive exhibits header mismatch, duplicate entries, polyglot prefix, or deceptive flags used to evade static scanners.",
                    art.entry_name.clone(),
                    None,
                    art.detail.clone(),
                    false,
                    None,
                ),
            );
            continue;
        }

        if let Some(rkind) = art.kind.strip_prefix("resource_anomaly:") {
            if rkind == "high_entropy_resource" {
                if let Some(acc) = caps.get_mut(&CapabilityGroup::Obfuscation) {
                    acc.record(false, format!("High entropy: {}", art.entry_name));
                }
                push_finding(
                    &mut findings,
                    make_finding(
                        "RESOURCE_HIGH_ENTROPY",
                        "Steganography / Evasion",
                        Severity::Medium,
                        18,
                        "Tài nguyên có entropy cao bất thường (nghi vấn payload mã hóa)",
                        "High-entropy data resource (possible encrypted stage-2 payload)",
                        "Tệp tài nguyên không phải định dạng nén chuẩn nhưng có mật độ ngẫu nhiên rất cao (> 7.65 bit/byte).",
                        "Non-compressed resource exhibits near-random Shannon entropy (> 7.65 bits/byte), typical of encrypted payloads.",
                        art.entry_name.clone(),
                        None,
                        art.detail.clone(),
                        false,
                        None,
                    ),
                );
            } else {
                if let Some(acc) = caps.get_mut(&CapabilityGroup::Obfuscation) {
                    acc.record(false, format!("Tampered media: {}", art.entry_name));
                }
                push_finding(
                    &mut findings,
                    make_finding(
                        "RESOURCE_PNG_OGG_TAMPER",
                        "Steganography / Evasion",
                        Severity::High,
                        35,
                        "Tệp PNG/OGG giả mạo cấu trúc hoặc giấu dữ liệu sau IEND",
                        "Spoofed PNG/OGG structure or trailing steganography data",
                        "Tệp ảnh/âm thanh sai chữ ký header, hỏng CRC chunk PNG hoặc chứa dữ liệu ẩn nối thêm sau chunk IEND.",
                        "Media file has invalid header, corrupted PNG chunk CRC, or trailing data appended after IEND.",
                        art.entry_name.clone(),
                        None,
                        art.detail.clone(),
                        false,
                        None,
                    ),
                );
            }
            continue;
        }

        match art.kind.as_str() {
            "worm_zero_byte_marker" => {
                push_finding(
                    &mut findings,
                    make_finding(
                        "WORM_ZERO_BYTE_MARKER",
                        "Malware Family",
                        Severity::Critical,
                        55,
                        "Phát hiện tệp đánh dấu lây nhiễm 0 byte của worm JAR",
                        "Zero-byte JAR worm infection marker detected",
                        "Tệp rỗng (0 byte) như .gitkeep_ hoặc .__v3_ được các dòng worm Minecraft (l/M/x, Hostflow) tạo ra để đánh dấu JAR đã bị nhiễm.",
                        "Zero-byte marker file (e.g. .gitkeep_ or .__v3_) dropped by Minecraft JAR worms (l/M/x, Hostflow) to mark already-infected archives.",
                        art.entry_name.clone(),
                        None,
                        art.detail.clone(),
                        false,
                        None,
                    ),
                );
            }
            "class_parse_error_fallback" => {
                push_finding(
                    &mut findings,
                    make_finding(
                        "CLASS_PARSE_ERROR_FALLBACK",
                        "Archive Evasion",
                        Severity::High,
                        28,
                        "Class có attribute hỏng (đã khôi phục qua Fallback Parser)",
                        "Malformed .class attributes recovered via fallback parser",
                        "Tệp .class cố tình làm hỏng cấu trúc attribute khiến parser chuẩn báo lỗi nhưng JVM vẫn chạy được; JarGuard đã trích xuất bytecode thô để kiểm tra.",
                        "Class file has corrupted attributes causing standard parser failure while remaining JVM-loadable; raw bytecode was recovered.",
                        art.entry_name.clone(),
                        None,
                        art.detail.clone(),
                        false,
                        None,
                    ),
                );
            }
            "disguised_class" => {
                if let Some(acc) = caps.get_mut(&CapabilityGroup::Obfuscation) {
                    acc.record(false, format!("Disguised .class: {}", art.entry_name));
                }
                push_finding(
                    &mut findings,
                    make_finding(
                        "EMBEDDED_DISGUISED_CLASS",
                        "Steganography / Evasion",
                        Severity::Critical,
                        60,
                        "Phát hiện file JVM .class giả dạng tài nguyên khác",
                        "Disguised JVM .class file hidden as non-class resource",
                        "Một tệp tài nguyên (ví dụ .png, .dat, .bin) thực chất chứa mã bytecode JVM (0xCAFEBABE) — kỹ thuật giấu payload để qua mặt bộ quét cơ bản.",
                        "A non-class resource file actually contains valid JVM bytecode (0xCAFEBABE) — classic steganography/evasion payload hiding.",
                        art.entry_name.clone(),
                        None,
                        art.detail.clone(),
                        false,
                        None,
                    ),
                );
            }
            "disguised_jar" => {
                if let Some(acc) = caps.get_mut(&CapabilityGroup::Obfuscation) {
                    acc.record(false, format!("Disguised JAR: {}", art.entry_name));
                }
                push_finding(
                    &mut findings,
                    make_finding(
                        "EMBEDDED_DISGUISED_JAR",
                        "Steganography / Evasion",
                        Severity::Critical,
                        60,
                        "Phát hiện tệp JAR/ZIP chứa bytecode giấu dưới đuôi file lạ",
                        "Disguised nested JAR/ZIP archive containing .class bytecode",
                        "Tài nguyên không mang đuôi .jar/.zip nhưng lại là tệp nén ZIP (hoặc polyglot PNG+ZIP) chứa các class JVM bên trong.",
                        "Non-archive resource embeds a ZIP/JAR (or PNG+ZIP polyglot) containing JVM classes — strong hidden loader indicator.",
                        art.entry_name.clone(),
                        None,
                        art.detail.clone(),
                        false,
                        None,
                    ),
                );
            }
            "jvm_agent_manifest" => {
                if let Some(acc) = caps.get_mut(&CapabilityGroup::ReflectionDynamic) {
                    acc.record(false, art.detail.clone());
                }
                push_finding(
                    &mut findings,
                    make_finding(
                        "MALWARE_JVM_AGENT_MANIFEST",
                        "Dynamic Loading / Dropper",
                        Severity::Critical,
                        55,
                        "MANIFEST.MF khai báo JVM Agent (Premain-Class / Agent-Class)",
                        "MANIFEST.MF declares JVM Instrumentation Agent",
                        "Khai báo Premain-Class hoặc Agent-Class cho phép tiêm bytecode vào bất kỳ class nào đang chạy trên JVM (kể cả lõi server Minecraft).",
                        "Premain-Class or Agent-Class enables arbitrary JVM bytecode instrumentation/injection across the server.",
                        art.entry_name.clone(),
                        None,
                        art.detail.clone(),
                        false,
                        None,
                    ),
                );
            }
            "embedded_native_binary" => {
                if let Some(acc) = caps.get_mut(&CapabilityGroup::NativeJni) {
                    acc.record(art.in_shaded, format!("{}: {}", art.entry_name, art.detail));
                }
                if !art.in_shaded {
                    push_finding(
                        &mut findings,
                        make_finding(
                            "EMBEDDED_NATIVE_BINARY",
                            "Native JNI",
                            Severity::High,
                            35,
                            "Chứa tệp nhị phân hệ điều hành (.exe / .dll / .so / Mach-O)",
                            "Embedded native OS binary (.exe / .dll / .so / Mach-O)",
                            "Plugin đóng gói trực tiếp tệp thực thi hoặc thư viện mã máy ngoài các thư viện phổ biến (SQLite/Netty/JNA).",
                            "Archive embeds a native OS binary outside standard shaded libraries (SQLite/Netty/JNA).",
                            art.entry_name.clone(),
                            None,
                            art.detail.clone(),
                            false,
                            None,
                        ),
                    );
                }
            }
            "embedded_script" => {
                if let Some(acc) = caps.get_mut(&CapabilityGroup::ProcessExec) {
                    acc.record(false, format!("Script: {}", art.entry_name));
                }
                push_finding(
                    &mut findings,
                    make_finding(
                        "EMBEDDED_SCRIPT",
                        "RCE / OS Execution",
                        Severity::High,
                        35,
                        "Chứa tệp kịch bản hệ thống (.ps1 / .bat / .sh / .vbs)",
                        "Embedded OS shell/script file inside JAR",
                        "Plugin Minecraft không cần nhúng kịch bản PowerShell, Batch, VBScript hay Shell script bên trong file JAR.",
                        "Minecraft plugins do not normally embed PowerShell, Batch, VBScript, or Shell scripts inside the JAR.",
                        art.entry_name.clone(),
                        None,
                        truncate_evidence(&art.detail, 160),
                        false,
                        None,
                    ),
                );
            }
            "suspicious_service_loader" => {
                if !art.in_shaded {
                    push_finding(
                        &mut findings,
                        make_finding(
                            "SUSPICIOUS_SERVICE_LOADER",
                            "Dynamic Loading / Dropper",
                            Severity::High,
                            30,
                            "Đăng ký ScriptEngineFactory tùy biến qua META-INF/services",
                            "Registers custom ScriptEngineFactory via META-INF/services",
                            "Khai báo SPI ScriptEngineFactory có thể bị lợi dụng để tự động thực thi mã khi JVM khởi tạo ScriptEngineManager.",
                            "Custom ScriptEngineFactory SPI can execute code automatically when ScriptEngineManager initializes.",
                            art.entry_name.clone(),
                            None,
                            art.detail.clone(),
                            false,
                            None,
                        ),
                    );
                }
            }
            "suspicious_resource_ioc" => {
                push_finding(
                    &mut findings,
                    make_finding(
                        "RESOURCE_MALWARE_IOC",
                        "Exfiltration / Stealer",
                        Severity::Critical,
                        55,
                        "Phát hiện Webhook / C2 / lệnh độc hại trong tệp tài nguyên",
                        "Webhook, C2 IOC, or malicious payload inside resource file",
                        "Tệp cấu hình hoặc tài nguyên text trong JAR chứa URL Discord Webhook thật, Telegram Bot, C2 đã biết hoặc lệnh PowerShell độc hại.",
                        "A text/config resource inside the JAR contains a concrete Webhook, known C2 IOC, or encoded PowerShell payload.",
                        art.entry_name.clone(),
                        None,
                        art.detail.clone(),
                        false,
                        None,
                    ),
                );
            }
            _ => {}
        }
    }

    // 1. Evaluate every parsed .class file
    for cls in classes {
        let in_shaded = cls.is_shaded;
        let shaded_lib = cls.shaded_library.clone();
        let is_multi_release = cls.source_entry.starts_with("META-INF/versions/");
        let is_nested_jar_class = cls.source_entry.contains('!');
        let is_permissible_subclass = cls
            .super_name
            .as_deref()
            .is_some_and(|s| s.ends_with("PermissibleBase"));
        let is_classloader_subclass = cls
            .super_name
            .as_deref()
            .is_some_and(|s| s.ends_with("ClassLoader"));

        let class_is_packet_listener = cls.interfaces.iter().any(|i| {
            i.contains("PluginMessageListener")
                || i.contains("PacketListener")
                || i.contains("ChannelInboundHandler")
        });
        let class_has_xor = cls.methods.iter().any(|m| m.has_xor_ops);
        let class_has_suspicious_decoded = cls.decoded_strings.iter().any(|d| d.suspicious);
        let class_references_nms = cls.constant_strings.iter().any(|s| {
            s.contains("org.bukkit.craftbukkit")
                || s.contains("net.minecraft.server")
                || s.contains("net.minecraft.network")
                || s.contains("net.minecraft.world")
        });
        let class_has_fs_write = cls.methods.iter().any(|m| {
            m.calls.iter().any(|c| {
                c.owner == "java/io/FileOutputStream"
                    || c.owner == "java/io/FileWriter"
                    || (c.owner == "java/nio/file/Files"
                        && matches!(
                            c.name.as_str(),
                            "write" | "writeString" | "writeBytes" | "copy" | "newOutputStream"
                        ))
            })
        });
        let class_has_fs_io = class_has_fs_write
            || cls.methods.iter().any(|m| {
                m.calls.iter().any(|c| {
                    c.owner == "java/io/File"
                        || c.owner == "java/io/FileInputStream"
                        || c.owner == "java/io/FileReader"
                        || c.owner == "java/nio/file/Files"
                        || c.owner == "java/nio/file/Paths"
                        || c.owner == "java/nio/file/Path"
                })
            });
        let class_has_sha256 = jar_has_sha256_verify
            && cls
                .methods
                .iter()
                .any(|m| m.calls.iter().any(|c| c.owner == "java/security/MessageDigest"));

        let mut class_has_forname = false;
        let mut class_has_getmethod = false;
        let mut class_has_reflect_invoke = false;
        let mut class_has_mh_lookup = false;
        let mut class_has_mh_find = false;
        let mut class_has_mh_invoke = false;
        let mut class_has_network = false;
        let mut class_has_base64 = false;
        let mut class_has_socket = false;
        let mut class_has_os_exec = false;
        let mut class_has_dangerous_sink = false;

        // Pre-scan class methods for dangerous sink flag (used by Time-Bomb & Shaded Tamper)
        for m in &cls.methods {
            for c in &m.calls {
                let sig = format!("{}.{}", c.owner, c.name);
                if DANGEROUS_SINK_OWNERS_OR_NAMES
                    .iter()
                    .any(|s| sig.contains(s) || c.name == *s)
                {
                    class_has_dangerous_sink = true;
                }
            }
        }

        // Shaded Namespace Tamper Check (Red Team #1)
        if in_shaded {
            if let Some(ref lib) = shaded_lib {
                let lib_lower = lib.to_ascii_lowercase();
                let is_pure_java = PURE_JAVA_SHADED_KEYWORDS
                    .iter()
                    .any(|kw| lib_lower.contains(kw));
                let calls_mc_api = cls.methods.iter().any(|m| {
                    m.calls.iter().any(|c| {
                        MC_PLATFORM_PREFIXES
                            .iter()
                            .any(|p| c.owner.starts_with(p))
                    })
                });
                let calls_critical_sink = cls.methods.iter().any(|m| {
                    m.calls.iter().any(|c| {
                        (c.owner == "java/lang/Runtime" && c.name == "exec")
                            || c.owner == "java/lang/ProcessBuilder"
                            || c.owner == "java/net/URLClassLoader"
                            || c.name == "defineClass"
                            || c.name == "defineHiddenClass"
                            || (c.name == "setOp" && c.descriptor.starts_with("(Z)"))
                            || c.name == "dispatchCommand"
                    })
                });
                let has_webhook = cls
                    .constant_strings
                    .iter()
                    .chain(cls.decoded_strings.iter().map(|d| &d.decoded))
                    .any(|s| concrete_webhook_regex.is_match(s));

                let mut tamper_reasons = Vec::new();
                let mut tamper_score = 0u32;

                if is_pure_java && calls_mc_api && !lib_lower.contains("bstats") {
                    tamper_score += 3;
                    tamper_reasons.push(format!(
                        "Pure-Java shaded lib '{}' calls Minecraft APIs",
                        lib
                    ));
                }
                if is_pure_java
                    && (calls_critical_sink || has_webhook)
                    && !lib_lower.contains("netty")
                {
                    tamper_score += 3;
                    tamper_reasons.push(format!(
                        "Pure-Java shaded lib '{}' invokes privileged/RCE/dropper API or webhook",
                        lib
                    ));
                }
                if let Some((count, modal_ver, unobf_ratio)) = shaded_modal_version.get(lib) {
                    if *count >= 5
                        && cls.major_version != *modal_ver
                        && cls.major_version >= 52
                    {
                        tamper_score += 2;
                        tamper_reasons.push(format!(
                            "major_version {} differs from cluster mode {}",
                            cls.major_version, modal_ver
                        ));
                    }
                    if *unobf_ratio >= 0.85
                        && (!cls.obfuscation_signals.is_empty()
                            || !cls.custom_indy_bootstraps.is_empty())
                    {
                        tamper_score += 1;
                        tamper_reasons.push("obfuscated outlier inside clean shaded cluster".to_string());
                    }
                }

                if tamper_score >= 3 {
                    push_finding(
                        &mut findings,
                        make_finding(
                            "SHADED_NAMESPACE_TAMPER",
                            "Namespace Spoofing",
                            Severity::Critical,
                            55,
                            format!("Lạm dụng namespace thư viện shaded ({})", lib),
                            format!("Shaded namespace tampering ({})", lib),
                            "Phát hiện class giả mạo hoặc bị tiêm mã độc vào bên trong gói thư viện shaded (ví dụ bStats/Gson/Hikari/libs) để qua mặt bộ lọc.",
                            "Class inside shaded library namespace exhibits anomalous Minecraft/RCE/dropper calls or bytecode version mismatch.",
                            cls.name.clone(),
                            None,
                            tamper_reasons.join("; "),
                            false, // Force visible even when shaded findings are hidden!
                            shaded_lib.clone(),
                        ),
                    );
                }
            }
        }

        // CONSTANT_Dynamic (Java 11+ tag 17) & this_class mismatch checks
        if !in_shaded && cls.has_condy {
            if let Some(acc) = caps.get_mut(&CapabilityGroup::Obfuscation) {
                acc.record(false, format!("CONSTANT_Dynamic in {}", cls.name));
            }
            let high_risk = !cls.condy_bootstraps.is_empty()
                || !cls.obfuscation_signals.is_empty()
                || class_has_xor;
            push_finding(
                &mut findings,
                make_finding(
                    "EVASION_CONSTANT_DYNAMIC",
                    "Obfuscation / Evasion",
                    if high_risk { Severity::Critical } else { Severity::High },
                    if high_risk { 45 } else { 28 },
                    "Sử dụng CONSTANT_Dynamic (tag 17) giấu hằng số/chuỗi",
                    "Uses CONSTANT_Dynamic (tag 17) to resolve constants dynamically",
                    "Bytecode dùng CONSTANT_Dynamic nạp giá trị qua bootstrap lúc chạy để che giấu URL/chuỗi lệnh khỏi constant pool.",
                    "Uses JVM CONSTANT_Dynamic entries to resolve constants dynamically via bootstrap methods, hiding strings from static pool inspection.",
                    cls.name.clone(),
                    None,
                    if cls.condy_bootstraps.is_empty() {
                        "CONSTANT_Dynamic (tag 17)".to_string()
                    } else {
                        cls.condy_bootstraps.join(", ")
                    },
                    false,
                    shaded_lib.clone(),
                ),
            );
        }

        if !in_shaded {
            if let Some(ref mismatch) = cls.this_class_mismatch {
                push_finding(
                    &mut findings,
                    make_finding(
                        "CLASS_NAME_PATH_MISMATCH",
                        "Archive Evasion",
                        Severity::High,
                        28,
                        "Tên class bytecode không khớp với đường dẫn file trong JAR",
                        "Bytecode this_class name mismatches ZIP entry path",
                        "Tên class nội bộ khác với đường dẫn tệp trong JAR — thường gặp ở loader tự nạp bytecode theo tầng.",
                        "Internal JVM this_class does not match archive entry path — indicative of custom staged classloading.",
                        cls.name.clone(),
                        None,
                        mismatch.clone(),
                        false,
                        shaded_lib.clone(),
                    ),
                );
            }
        }

        // Obfuscation signals
        if !cls.obfuscation_signals.is_empty() {
            if !in_shaded {
                jar_primary_obfuscated_classes += 1;
            }
            if let Some(acc) = caps.get_mut(&CapabilityGroup::Obfuscation) {
                acc.record(
                    in_shaded,
                    format!("{}: {}", cls.name, cls.obfuscation_signals[0]),
                );
            }
            if !in_shaded && jar_primary_obfuscated_classes <= 15 {
                push_finding(
                    &mut findings,
                    make_finding(
                        "OBF_CLASS_SIGNAL",
                        "Obfuscation",
                        Severity::Medium,
                        8,
                        "Phát hiện dấu hiệu làm rối mã (Obfuscation)",
                        "Code obfuscation signal detected",
                        format!(
                            "Class chính chứa dấu hiệu làm rối tên hoặc chuỗi entropy cao: {}",
                            cls.obfuscation_signals.join("; ")
                        ),
                        format!(
                            "Primary class exhibits obfuscation indicators: {}",
                            cls.obfuscation_signals.join("; ")
                        ),
                        cls.name.clone(),
                        None,
                        cls.obfuscation_signals.join(" | "),
                        in_shaded,
                        shaded_lib.clone(),
                    ),
                );
            }
        }

        // Custom non-JDK invokedynamic bootstrap decryptors
        if !cls.custom_indy_bootstraps.is_empty() && !in_shaded {
            if let Some(acc) = caps.get_mut(&CapabilityGroup::Obfuscation) {
                acc.record(
                    false,
                    format!("Custom indy: {}", cls.custom_indy_bootstraps[0]),
                );
            }
            let boosted = class_has_xor || class_has_suspicious_decoded || cls.entropy >= 5.2;
            let bsm_evidence = if cls.custom_indy_bootstraps.len() > 5 {
                format!(
                    "{} (+{} more)",
                    cls.custom_indy_bootstraps[..5].join(", "),
                    cls.custom_indy_bootstraps.len() - 5
                )
            } else {
                cls.custom_indy_bootstraps.join(", ")
            };
            push_finding(
                &mut findings,
                make_finding(
                    "EVASION_CUSTOM_INDY_BSM",
                    "Obfuscation / Evasion",
                    if boosted {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    if boosted { 40 } else { 25 },
                    "Sử dụng invokedynamic bootstrap tùy biến (Che giấu lời gọi API)",
                    "Custom invokedynamic bootstrap method (API call hiding)",
                    "Class gọi lệnh thông qua bootstrap invokedynamic không thuộc JDK chuẩn — kỹ thuật phổ biến của các trình mã hóa mạnh (ZKM, Stringer, Paramorphism).",
                    "Uses non-JDK invokedynamic bootstrap methods — commonly employed by heavy obfuscators (ZKM, Stringer, Paramorphism) to hide API calls.",
                    cls.name.clone(),
                    None,
                    bsm_evidence,
                    in_shaded,
                    shaded_lib.clone(),
                ),
            );
        }

        // Known Fractureiser/Hostflow/Skyrage/l/M/x class name patterns
        let cls_lower = cls.name.to_ascii_lowercase();
        if cls.name == "b1"
            || cls.name.ends_with("/b1")
            || cls_lower == "l/m/x"
            || cls_lower.starts_with("l/m/")
            || cls_lower.contains("__v3_")
            || cls_lower.contains("skyrage")
            || cls_lower.contains("hostflow")
        {
            push_finding(
                &mut findings,
                make_finding(
                    "MALWARE_KNOWN_CLASS",
                    "Malware Family",
                    Severity::Critical,
                    60,
                    "Trùng khớp tên class của dòng mã độc Minecraft đã biết",
                    "Matches known Minecraft malware class signature",
                    "Tên class trùng với mẫu lây nhiễm đã được ghi nhận trong các chiến dịch mã độc Minecraft (Hostflow / Skyrage / Fractureiser).",
                    "Class name matches known Minecraft malware families (Hostflow / Skyrage / Fractureiser).",
                    cls.name.clone(),
                    None,
                    cls.name.clone(),
                    in_shaded,
                    shaded_lib.clone(),
                ),
            );
        }

        // Inspect all methods in this class
        let is_entrypoint_class = entrypoint_internal
            .map(|ep| ep == cls.name)
            .unwrap_or(false);

        for method in &cls.methods {
            let mname = method.name.clone();

            // ENTRYPOINT_PRE_SUPER_INIT_HOOK:
            // Universal bytecode-worm detector: if the plugin entrypoint's <init> calls
            // an invokestatic in a foreign package BEFORE invokespecial super.<init>(),
            // that is the exact signature of Hostflow / l/M/x / JAR-infector bytecode injection.
            if is_entrypoint_class
                && mname == "<init>"
                && !method.pre_super_invokestatic.is_empty()
            {
                for target_sig in &method.pre_super_invokestatic {
                    let target_owner = target_sig.split('.').next().unwrap_or("");
                    if is_foreign_pre_super_hook(&cls.name, target_owner) {
                        push_finding(
                            &mut findings,
                            make_finding(
                                "ENTRYPOINT_PRE_SUPER_INIT_HOOK",
                                "Malware Family",
                                Severity::Critical,
                                55,
                                "Phát hiện móc tiêm mã độc trước super.<init>() tại class Entrypoint",
                                "Pre-super.<init>() static hook injected into plugin entrypoint",
                                "Hàm khởi tạo <init> của class chính (entrypoint) gọi invokestatic sang một package lạ ngay trước invokespecial super.<init>() — dấu hiệu đặc trưng của worm tiêm bytecode vào JAR (Hostflow / l/M/x / biến thể mới).",
                                "Plugin entrypoint constructor <init> invokes a static method in a foreign package before calling super.<init>() — the hallmark bytecode-injection pattern of Minecraft JAR worms (Hostflow / l/M/x / variants).",
                                cls.name.clone(),
                                Some(mname.clone()),
                                format!("pre-super invokestatic -> {}", target_sig),
                                false,
                                None,
                            ),
                        );
                    }
                }
            }
            let method_sig_context = format!(
                "{} {} {}",
                method.name,
                method.descriptor,
                method.annotations.join(" ")
            );
            let is_chat_or_packet_handler = class_is_packet_listener
                || CHAT_OR_PACKET_EVENTS
                    .iter()
                    .any(|ev| method_sig_context.contains(ev));
            let is_command_preprocess = method_sig_context.contains("PlayerCommandPreprocessEvent");

            // Time-Bomb Trigger heuristic
            if !in_shaded && class_has_dangerous_sink && !method.epoch_literals.is_empty() {
                let has_time_source = method.calls.iter().any(|c| {
                    (c.owner == "java/lang/System" && c.name == "currentTimeMillis")
                        || (c.owner == "java/time/Instant" && c.name == "now")
                        || (c.owner == "java/time/LocalDate" && c.name == "now")
                        || (c.owner == "java/util/Date" && c.name == "<init>")
                });
                let has_time_compare = method.has_lcmp
                    || method.calls.iter().any(|c| {
                        c.name.starts_with("ofEpoch")
                            || c.name == "isAfter"
                            || c.name == "after"
                    });
                if has_time_source && has_time_compare {
                    push_finding(
                        &mut findings,
                        make_finding(
                            "LOGIC_TIME_BOMB_TRIGGER",
                            "Time-Bomb / Delayed Trigger",
                            Severity::High,
                            35,
                            "Phát hiện điều kiện hẹn giờ kích hoạt (Time-Bomb)",
                            "Hardcoded epoch timestamp trigger paired with sensitive sink (Time-Bomb)",
                            "Phương thức so sánh thời gian hệ thống với mốc thời gian Unix cố định kết hợp với hành vi nhạy cảm — kỹ thuật ngủ đông qua mặt kiểm tra ban đầu.",
                            "Method compares current system time against a hardcoded epoch timestamp in a class with privileged/RCE sinks.",
                            cls.name.clone(),
                            Some(mname.clone()),
                            format!("epoch={:?} lcmp={}", method.epoch_literals, method.has_lcmp),
                            false,
                            shaded_lib.clone(),
                        ),
                    );
                }
            }

            // String Decryptor Method Ratio & Fan-In Heuristic
            if !in_shaded && method.access_flags.iter().any(|f| f == "static") {
                let returns_str_or_buf = method.descriptor.ends_with("Ljava/lang/String;")
                    || method.descriptor.ends_with("[B")
                    || method.descriptor.ends_with("[C");
                let density = if method.instruction_count > 0 {
                    (method.bitwise_ops + method.array_ops) as f64
                        / method.instruction_count as f64
                } else {
                    0.0
                };
                let calls_str_ctor_or_crypto = method.calls.iter().any(|c| {
                    (c.owner == "java/lang/String"
                        && matches!(c.name.as_str(), "<init>" | "toCharArray" | "charAt"))
                        || c.owner.contains("Base64")
                        || c.owner == "javax/crypto/Cipher"
                });
                let mname_lower = mname.to_ascii_lowercase();
                let is_benign_helper_name = cls.obfuscation_signals.is_empty()
                    && mname.len() > 3
                    && ["md5", "sha", "hmac", "crc", "uuid", "tohex", "fromhex", "escape", "format"]
                        .iter()
                        .any(|kw| mname_lower.contains(kw));
                let fan_in = call_fan_in
                    .get(&(cls.name.clone(), mname.clone(), method.descriptor.clone()))
                    .copied()
                    .unwrap_or(0);

                if returns_str_or_buf
                    && !is_benign_helper_name
                    && method.instruction_count >= 18
                    && method.has_backward_branch
                    && method.bitwise_ops >= 2
                    && density >= 0.22
                    && calls_str_ctor_or_crypto
                    && (fan_in >= 8 || (fan_in >= 3 && mname.len() <= 2))
                {
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::Obfuscation) {
                        acc.record(false, format!("Decryptor: {}::{}", cls.name, mname));
                    }
                    let sev = if jar_has_non_network_cap {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    push_finding(
                        &mut findings,
                        make_finding(
                            "OBF_STRING_DECRYPTOR_METHOD",
                            "Obfuscation",
                            sev,
                            if sev == Severity::High { 30 } else { 18 },
                            "Phát hiện hàm giải mã chuỗi tùy biến (String Decryptor)",
                            "Custom string decryptor stub detected by opcode density and fan-in",
                            "Hàm static có vòng lặp giải mã bitwise/mảng ký tự mật độ cao và được gọi tại nhiều vị trí trong JAR — đặc trưng của trình mã hóa chuỗi.",
                            "Static method exhibits high bitwise/array loop density and high fan-in across primary classes, characteristic of string decryptors.",
                            cls.name.clone(),
                            Some(mname.clone()),
                            format!(
                                "density={:.2}, bitwise={}, array={}, fan_in={}",
                                density, method.bitwise_ops, method.array_ops, fan_in
                            ),
                            false,
                            shaded_lib.clone(),
                        ),
                    );
                }
            }

            // Native JNI method
            if method.is_native {
                if let Some(acc) = caps.get_mut(&CapabilityGroup::NativeJni) {
                    acc.record(in_shaded, format!("{}::{} (native)", cls.name, mname));
                }
                if !in_shaded {
                    push_finding(
                        &mut findings,
                        make_finding(
                            "JNI_NATIVE_METHOD",
                            "Native JNI",
                            Severity::Medium,
                            10,
                            "Khai báo hàm Native JNI",
                            "Native JNI method declared",
                            "Plugin khai báo phương thức native chạy mã máy ngoài JVM, có thể qua mặt phân tích bytecode thuần.",
                            "Class declares a native JNI method executing outside the JVM sandbox.",
                            cls.name.clone(),
                            Some(mname.clone()),
                            format!("native {}{}", mname, method.descriptor),
                            in_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                }
            }

            let mut method_has_zip_out = false;
            let mut method_has_jar_out = false;
            let mut method_has_file_out = false;
            let mut method_has_url_call = false;
            let mut method_has_classloader = false;
            let mut method_has_set_cancelled = false;
            let mut method_has_console_sender = false;
            let mut method_has_dispatch_cmd = false;
            let mut method_has_perform_cmd = false;
            let mut method_has_set_op = false;
            let mut method_has_perm_attach = false;

            for call in &method.calls {
                let owner = call.owner.as_str();
                let name = call.name.as_str();
                let desc = call.descriptor.as_str();
                let call_sig = call.signature();

                if name == "setCancelled" && desc == "(Z)V" {
                    method_has_set_cancelled = true;
                }
                if name == "getConsoleSender" {
                    method_has_console_sender = true;
                }
                if name == "addAttachment" || name == "setPermission" {
                    method_has_perm_attach = true;
                }
                if owner.contains("Base64") && name == "decode" {
                    class_has_base64 = true;
                }

                // 1. Force-OP & Minecraft Admin APIs
                if name == "setOp" && desc.starts_with("(Z)") {
                    method_has_set_op = true;
                    jar_has_non_network_cap = true;
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::MinecraftAdmin) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                    let force_visible = !in_shaded || !shaded_lib.as_deref().unwrap_or("").contains("Command");
                    let effective_shaded = in_shaded && !force_visible;
                    let (sev, impact, title_vi, title_en, desc_vi, desc_en) =
                        if is_chat_or_packet_handler || is_command_preprocess {
                            (
                                Severity::Critical,
                                55,
                                "Backdoor Force-OP trong sự kiện Chat/Packet",
                                "Force-OP backdoor inside Chat/Packet listener",
                                "Phát hiện lời gọi setOp() bên trong listener lắng nghe tin nhắn chat hoặc gói tin. Đây là mẫu backdoor chiếm quyền quản trị kinh điển.",
                                "setOp() invoked inside a chat or packet event listener — classic Minecraft Force-OP backdoor pattern.",
                            )
                        } else {
                            (
                                Severity::Critical,
                                45,
                                "Gọi trực tiếp quyền cấp OP (setOp)",
                                "Direct operator privilege grant (setOp)",
                                "Plugin gọi trực tiếp phương thức setOp(boolean). Rất ít plugin hợp pháp cần cấp quyền OP tự động bằng code.",
                                "Code directly invokes setOp(boolean), which grants full server operator privileges.",
                            )
                        };
                    push_finding(
                        &mut findings,
                        make_finding(
                            if is_chat_or_packet_handler || is_command_preprocess {
                                "MC_FORCE_OP_CHAT"
                            } else {
                                "MC_FORCE_OP"
                            },
                            "Force-OP & Backdoor",
                            sev,
                            impact,
                            title_vi,
                            title_en,
                            desc_vi,
                            desc_en,
                            cls.name.clone(),
                            Some(mname.clone()),
                            tag_source_evidence(
                                &call_sig,
                                &cls.source_entry,
                                is_multi_release,
                                is_nested_jar_class,
                            ),
                            effective_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                }

                if name == "dispatchCommand" || name == "performCommand" {
                    if name == "dispatchCommand" {
                        method_has_dispatch_cmd = true;
                    } else {
                        method_has_perform_cmd = true;
                    }
                    jar_has_non_network_cap = true;
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::MinecraftAdmin) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                    // EssentialsX anti-FP: only fire on PlayerCommandPreprocessEvent if getConsoleSender is also used
                    let trigger_preprocess = is_command_preprocess && method_has_console_sender;
                    if is_chat_or_packet_handler || trigger_preprocess {
                        push_finding(
                            &mut findings,
                            make_finding(
                                "MC_CHAT_DISPATCH_CMD",
                                "Force-OP & Backdoor",
                                Severity::Critical,
                                45,
                                "Thực thi lệnh máy chủ từ sự kiện Chat/Packet",
                                "Server command dispatch from Chat/Packet event",
                                "Gọi dispatchCommand/performCommand ngay trong listener chat hoặc packet — dấu hiệu thường gặp của backdoor ẩn lệnh.",
                                "Calls dispatchCommand/performCommand directly inside a chat or packet listener — common hidden command backdoor.",
                                cls.name.clone(),
                                Some(mname.clone()),
                                format!("{} in {}", call_sig, method_sig_context.trim()),
                                false,
                                shaded_lib.clone(),
                            ),
                        );
                    }
                }

                // 2. OS Command Execution / RCE (including jdk/jshell/JShell)
                let is_runtime_exec = owner == "java/lang/Runtime" && name == "exec";
                let is_process_builder =
                    owner == "java/lang/ProcessBuilder" && (name == "start" || name == "<init>");
                let is_script_engine = owner == "javax/script/ScriptEngineManager"
                    || (owner == "javax/script/ScriptEngine" && name == "eval")
                    || (owner == "jdk/jshell/JShell" && name == "eval");
                let is_desktop_open =
                    owner == "java/awt/Desktop" && (name == "open" || name == "browse");

                if is_runtime_exec || is_process_builder || is_script_engine || is_desktop_open {
                    jar_has_non_network_cap = true;
                    if is_runtime_exec || is_process_builder {
                        class_has_os_exec = true;
                        if !in_shaded {
                            jar_has_os_exec = true;
                        }
                    }
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::ProcessExec) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                    let (rule_id, impact, title_vi, title_en) = if is_runtime_exec {
                        (
                            "RCE_RUNTIME_EXEC",
                            55,
                            "Thực thi lệnh hệ điều hành qua Runtime.exec()",
                            "OS command execution via Runtime.exec()",
                        )
                    } else if is_process_builder {
                        (
                            "RCE_PROCESS_BUILDER",
                            50,
                            "Khởi chạy tiến trình hệ thống qua ProcessBuilder",
                            "System process launch via ProcessBuilder",
                        )
                    } else if is_script_engine {
                        (
                            "RCE_SCRIPT_ENGINE",
                            40,
                            "Đánh giá mã động qua ScriptEngineManager / JShell",
                            "Dynamic script/JShell evaluation",
                        )
                    } else {
                        (
                            "RCE_DESKTOP_OPEN",
                            35,
                            "Mở tệp/URL hệ thống qua java.awt.Desktop",
                            "System open/browse via java.awt.Desktop",
                        )
                    };

                    // Never allow Runtime.exec / ProcessBuilder inside shaded bStats/Gson/etc. to become Safe!
                    let is_legit_agent_builder =
                        is_process_builder && shaded_lib.as_deref() == Some("ByteBuddy");
                    if !in_shaded || ((is_runtime_exec || is_process_builder) && !is_legit_agent_builder)
                    {
                        push_finding(
                            &mut findings,
                            make_finding(
                                rule_id,
                                "RCE / OS Execution",
                                if is_runtime_exec || is_process_builder || !in_shaded {
                                    Severity::Critical
                                } else {
                                    Severity::Medium
                                },
                                if is_runtime_exec || is_process_builder || !in_shaded {
                                    impact
                                } else {
                                    8
                                },
                                title_vi,
                                title_en,
                                "Plugin Minecraft thông thường không cần chạy lệnh shell/tiến trình ngoài hệ điều hành. Nguy cơ RCE hoặc cài mã độc rất cao.",
                                "Legitimate Minecraft plugins rarely need to spawn OS processes or evaluate arbitrary scripts; high RCE/dropper risk.",
                                cls.name.clone(),
                                Some(mname.clone()),
                                tag_source_evidence(
                                    &call_sig,
                                    &cls.source_entry,
                                    is_multi_release,
                                    is_nested_jar_class,
                                ),
                                false,
                                shaded_lib.clone(),
                            ),
                        );
                    }
                }

                // 3. Runtime Java Compiler
                if owner == "javax/tools/ToolProvider" && name == "getSystemJavaCompiler" {
                    jar_has_non_network_cap = true;
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::ReflectionDynamic) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                    if !in_shaded {
                        push_finding(
                            &mut findings,
                            make_finding(
                                "DROPPER_RUNTIME_COMPILER",
                                "Dynamic Loading / Dropper",
                                Severity::Critical,
                                50,
                                "Biên dịch mã Java động lúc chạy (ToolProvider.getSystemJavaCompiler)",
                                "Runtime Java source compilation (ToolProvider.getSystemJavaCompiler)",
                                "Biên dịch mã nguồn Java tại runtime để né tránh bộ phân tích bytecode tĩnh.",
                                "Compiles Java source dynamically at runtime — often used to evade static bytecode inspection.",
                                cls.name.clone(),
                                Some(mname.clone()),
                                call_sig.clone(),
                                in_shaded,
                                shaded_lib.clone(),
                            ),
                        );
                    }
                }

                // 4. Dynamic Code Loading / Stage-2 Dropper (Red Team 1.2: subclass ClassLoader, defineHiddenClass, jdk.internal.misc.Unsafe)
                let is_url_classloader = owner == "java/net/URLClassLoader";
                let is_define_class = matches!(
                    name,
                    "defineClass" | "defineHiddenClass" | "defineHiddenClassWithClassData"
                ) && (owner == "java/lang/ClassLoader"
                    || owner.ends_with("ClassLoader")
                    || owner == "java/lang/invoke/MethodHandles$Lookup"
                    || is_classloader_subclass);
                let is_unsafe_define = (owner == "sun/misc/Unsafe"
                    || owner == "jdk/internal/misc/Unsafe")
                    && (name == "defineClass" || name == "defineAnonymousClass");
                let is_instrumentation = owner == "java/lang/instrument/Instrumentation";

                if is_url_classloader || is_define_class || is_unsafe_define || is_instrumentation
                {
                    jar_has_non_network_cap = true;
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::ReflectionDynamic) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                    if !in_shaded {
                        jar_has_primary_classloader = true;
                        method_has_classloader = true;
                        let is_maven_verified_loader =
                            is_url_classloader && !is_define_class && class_has_sha256;
                        if !is_maven_verified_loader {
                            push_finding(
                                &mut findings,
                                make_finding(
                                    "DROPPER_DYNAMIC_CLASSLOAD",
                                    "Dynamic Loading / Dropper",
                                    if is_define_class || is_unsafe_define || is_instrumentation {
                                        Severity::Critical
                                    } else {
                                        Severity::High
                                    },
                                    if is_define_class || is_unsafe_define || is_instrumentation {
                                        40
                                    } else {
                                        28
                                    },
                                    "Nạp mã bytecode/JAR động lúc chạy (Dynamic ClassLoader)",
                                    "Runtime dynamic class/JAR loading",
                                    "Sử dụng URLClassLoader, ClassLoader.defineClass, defineHiddenClass, Unsafe hoặc Instrumentation để nạp mã chưa có trong file JAR ban đầu.",
                                    "Uses URLClassLoader, ClassLoader.defineClass, defineHiddenClass, Unsafe, or Instrumentation to load bytecode dynamically at runtime.",
                                    cls.name.clone(),
                                    Some(mname.clone()),
                                    tag_source_evidence(
                                        &call_sig,
                                        &cls.source_entry,
                                        is_multi_release,
                                        is_nested_jar_class,
                                    ),
                                    in_shaded,
                                    shaded_lib.clone(),
                                ),
                            );
                        }
                    }
                }

                // Track full reflection chain, java.beans.Expression/Statement & MethodHandles
                if (owner == "java/lang/Class" && name == "forName")
                    || (owner == "java/lang/ClassLoader" && name == "loadClass")
                {
                    class_has_forname = true;
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::ReflectionDynamic) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                } else if owner == "java/lang/Class"
                    && matches!(
                        name,
                        "getDeclaredMethod"
                            | "getMethod"
                            | "getDeclaredField"
                            | "getDeclaredConstructor"
                    )
                {
                    class_has_getmethod = true;
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::ReflectionDynamic) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                } else if owner.starts_with("java/lang/reflect/") {
                    if name == "invoke" || name == "newInstance" {
                        class_has_reflect_invoke = true;
                    }
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::ReflectionDynamic) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                } else if (owner == "java/beans/Expression" || owner == "java/beans/Statement")
                    && (name == "<init>" || name == "execute" || name == "getValue")
                {
                    class_has_reflect_invoke = true;
                    class_has_forname = true;
                    class_has_getmethod = true;
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::ReflectionDynamic) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                } else if owner == "java/lang/invoke/MethodHandles"
                    && matches!(name, "lookup" | "publicLookup" | "privateLookupIn")
                {
                    class_has_mh_lookup = true;
                } else if owner == "java/lang/invoke/MethodHandles$Lookup"
                    && matches!(
                        name,
                        "findVirtual"
                            | "findStatic"
                            | "findSpecial"
                            | "findConstructor"
                            | "unreflect"
                    )
                {
                    class_has_mh_find = true;
                } else if owner == "java/lang/invoke/MethodHandle"
                    && matches!(name, "invoke" | "invokeExact" | "invokeWithArguments")
                {
                    class_has_mh_invoke = true;
                }

                // Native library loading (System.load + Runtime.load)
                if (owner == "java/lang/System" || owner == "java/lang/Runtime")
                    && (name == "load" || name == "loadLibrary")
                {
                    jar_has_non_network_cap = true;
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::NativeJni) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                    if !in_shaded {
                        push_finding(
                            &mut findings,
                            make_finding(
                                "JNI_SYSTEM_LOAD",
                                "Native JNI",
                                Severity::High,
                                25,
                                "Nạp thư viện nhị phân ngoài (.dll/.so) qua System/Runtime.load",
                                "Loads external native binary via System/Runtime.load",
                                "Tải trực tiếp thư viện nhị phân hệ điều hành (.dll / .so) vào tiến trình server Minecraft.",
                                "Loads native OS libraries (.dll / .so) directly into the Minecraft server JVM.",
                                cls.name.clone(),
                                Some(mname.clone()),
                                call_sig.clone(),
                                in_shaded,
                                shaded_lib.clone(),
                            ),
                        );
                    }
                }

                // Network APIs (including SSLSocket & SocketChannel)
                if owner == "java/net/Socket"
                    || owner == "java/net/ServerSocket"
                    || owner == "javax/net/ssl/SSLSocket"
                    || owner == "java/nio/channels/SocketChannel"
                {
                    class_has_socket = true;
                    if !in_shaded {
                        jar_has_raw_socket = true;
                    }
                }
                if owner == "java/net/URL"
                    || owner == "java/net/HttpURLConnection"
                    || owner == "javax/net/ssl/HttpsURLConnection"
                    || owner == "java/net/Socket"
                    || owner == "java/net/ServerSocket"
                    || owner == "javax/net/ssl/SSLSocket"
                    || owner == "java/nio/channels/SocketChannel"
                    || owner.starts_with("java/net/http/HttpClient")
                    || owner.starts_with("okhttp3/")
                {
                    class_has_network = true;
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::Network) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                    if !in_shaded {
                        method_has_url_call = true;
                    }
                }

                // FileSystem & JAR writer APIs
                if owner == "java/util/jar/JarOutputStream" {
                    method_has_jar_out = true;
                    if !in_shaded {
                        jar_has_jar_writer = true;
                    }
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::FileSystem) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                } else if owner == "java/util/zip/ZipOutputStream" {
                    method_has_zip_out = true;
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::FileSystem) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                } else if owner == "java/io/FileOutputStream"
                    || owner == "java/nio/file/Files"
                    || owner == "java/io/FileWriter"
                    || owner == "java/io/RandomAccessFile"
                {
                    if owner == "java/io/FileOutputStream"
                        || owner == "java/io/FileWriter"
                        || matches!(
                            name,
                            "write" | "writeString" | "writeBytes" | "copy" | "newOutputStream"
                        )
                    {
                        method_has_file_out = true;
                    }
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::FileSystem) {
                        acc.record(in_shaded, format!("{}::{} -> {}", cls.name, mname, call_sig));
                    }
                }
            }

            let method_strings_joined = method.strings_referenced.join(" ").to_ascii_lowercase();

            // Stealth Chat Backdoor (EssentialsX anti-FP: PlayerCommandPreprocessEvent requires privileged sink, not plain performCommand)
            let is_stealth_trigger = (is_chat_or_packet_handler
                && (method_has_dispatch_cmd
                    || method_has_perform_cmd
                    || method_has_console_sender
                    || method_has_set_op
                    || method_has_perm_attach))
                || (is_command_preprocess
                    && (method_has_console_sender || method_has_set_op || method_has_perm_attach));

            if method_has_set_cancelled && is_stealth_trigger {
                if let Some(acc) = caps.get_mut(&CapabilityGroup::MinecraftAdmin) {
                    acc.record(
                        in_shaded,
                        format!("{}::{} (stealth chat backdoor)", cls.name, mname),
                    );
                }
                push_finding(
                    &mut findings,
                    make_finding(
                        "MC_STEALTH_CHAT_BACKDOOR",
                        "Force-OP & Backdoor",
                        Severity::Critical,
                        60,
                        "Backdoor ẩn lệnh Chat (Hủy tin nhắn + Thực thi lệnh/quyền ngầm)",
                        "Stealth Chat Backdoor (Cancels message + executes privileged action)",
                        "Listener chat vừa hủy hiển thị tin nhắn (setCancelled) để che mắt admin, vừa chạy lệnh console/cấp quyền ngầm.",
                        "Chat listener suppresses the chat message via setCancelled() while invoking console commands or granting privileges.",
                        cls.name.clone(),
                        Some(mname.clone()),
                        format!("setCancelled + privileged API in {}::{}", cls.name, mname),
                        false,
                        shaded_lib.clone(),
                    ),
                );
            }

            // Permission Escalation via PermissionAttachment ("*" or inside chat listener; excludes PermissibleBase)
            if method_has_perm_attach
                && !is_permissible_subclass
                && (is_chat_or_packet_handler
                    || method.strings_referenced.iter().any(|s| s.trim() == "*"))
                && !in_shaded
            {
                if let Some(acc) = caps.get_mut(&CapabilityGroup::MinecraftAdmin) {
                    acc.record(
                        false,
                        format!("{}::{} (wildcard/chat permission)", cls.name, mname),
                    );
                }
                push_finding(
                    &mut findings,
                    make_finding(
                        "MC_PERM_ESCALATION",
                        "Force-OP & Backdoor",
                        Severity::Critical,
                        55,
                        "Leo thang toàn quyền (*) qua PermissionAttachment",
                        "Wildcard (*) or chat-triggered PermissionAttachment escalation",
                        "Cấp quyền wildcard '*' hoặc gắn PermissionAttachment ngay trong sự kiện chat — cách chiếm quyền quản trị không cần gọi setOp.",
                        "Grants wildcard '*' permissions or attaches permissions inside a chat listener — bypasses setOp checks.",
                        cls.name.clone(),
                        Some(mname.clone()),
                        format!("addAttachment/setPermission in {}::{}", cls.name, mname),
                        in_shaded,
                        shaded_lib.clone(),
                    ),
                );
            }

            // Console privilege command strings paired with dispatchCommand/getConsoleSender (word-boundary regex!)
            if (method_has_dispatch_cmd || method_has_console_sender) && !in_shaded {
                if let Some(m) = priv_cmd_regex.find(&method_strings_joined) {
                    push_finding(
                        &mut findings,
                        make_finding(
                            "MC_CONSOLE_PRIV_CMD",
                            "Force-OP & Backdoor",
                            Severity::Critical,
                            50,
                            "Chạy lệnh Console cấp quyền (OP / LuckPerms / PEX)",
                            "Executes privilege-granting console command (OP / LuckPerms)",
                            "Phát hiện lệnh cấp quyền quản trị (op / lp user / permission set *) đi kèm lời gọi dispatchCommand/getConsoleSender.",
                            "Privilege escalation command string paired with dispatchCommand/getConsoleSender.",
                            cls.name.clone(),
                            Some(mname.clone()),
                            format!(
                                "matched '{}' in {}",
                                m.as_str().trim(),
                                truncate_evidence(&method_strings_joined, 100)
                            ),
                            in_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                }
            }

            // WorldEdit anti-FP: JAR Infection requires JarOutputStream/ZipOutputStream OR explicit .jar/.class/plugin.yml target (NOT bare "plugins/" config copy!)
            let targets_jar_or_class_files = method_strings_joined.contains(".jar")
                || method_strings_joined.contains(".class")
                || method_strings_joined.contains("plugin.yml");
            let targets_plugins_or_mods = method_strings_joined.contains("plugins/")
                || method_strings_joined.contains("plugins\\")
                || method_strings_joined.contains("mods/")
                || method_strings_joined.contains("mods\\");

            if targets_jar_or_class_files && !in_shaded {
                jar_touches_jar_targets = true;
            }

            if !in_shaded
                && ((method_has_jar_out && (targets_jar_or_class_files || targets_plugins_or_mods))
                    || (method_has_zip_out && targets_jar_or_class_files)
                    || (method_has_file_out && targets_jar_or_class_files && targets_plugins_or_mods))
            {
                push_finding(
                    &mut findings,
                    make_finding(
                        "INFECT_JAR_WRITER",
                        "JAR Infection / Malware",
                        Severity::Critical,
                        55,
                        "Nghi vấn lây nhiễm / chỉnh sửa JAR plugin hoặc mod khác",
                        "Suspected JAR infection / modification of other plugins or mods",
                        "Hàm vừa ghi tệp JAR/ZIP/FileOutputStream vừa tham chiếu đến tệp .jar, .class hoặc plugin.yml (mẫu lây lan Hostflow / Fractureiser).",
                        "Method writes JAR/ZIP/file streams targeting .jar, .class, or plugin.yml — characteristic of Fractureiser/Hostflow JAR infectors.",
                        cls.name.clone(),
                        Some(mname.clone()),
                        truncate_evidence(&method_strings_joined, 140),
                        in_shaded,
                        shaded_lib.clone(),
                    ),
                );
            }

            // Dynamic ClassLoader + Network download in same method (LuckPerms anti-FP if SHA-256 verified)
            if method_has_classloader && method_has_url_call && !in_shaded && !class_has_sha256 {
                push_finding(
                    &mut findings,
                    make_finding(
                        "DROPPER_NET_CLASSLOAD",
                        "Dynamic Loading / Dropper",
                        Severity::Critical,
                        50,
                        "Tải và nạp mã từ mạng (Stage-2 Dropper)",
                        "Network download combined with dynamic ClassLoader (Stage-2 Dropper)",
                        "Cùng một phương thức kết hợp kết nối mạng và nạp class động — hành vi đặc trưng của Stage-2 Dropper tải payload từ server ngoài.",
                        "Same method combines network access with dynamic class loading — strong Stage-2 Dropper behavior.",
                        cls.name.clone(),
                        Some(mname.clone()),
                        "URL/HTTP + URLClassLoader/defineClass",
                        in_shaded,
                        shaded_lib.clone(),
                    ),
                );
            }
        }

        // Class-level Evasion & Reflection Chains (NMS-aware & ProtocolLib-safe!)
        if !in_shaded && class_has_forname && class_has_getmethod && class_has_reflect_invoke {
            let obfuscated_context = class_has_xor
                || class_has_suspicious_decoded
                || !cls.obfuscation_signals.is_empty()
                || class_has_base64;

            if obfuscated_context {
                push_finding(
                    &mut findings,
                    make_finding(
                        "EVASION_OBF_REFLECTION_CHAIN",
                        "Obfuscation / Evasion",
                        Severity::Critical,
                        45,
                        "Chuỗi gọi Reflection kết hợp mã hóa (Qua mặt bộ quét tĩnh)",
                        "Obfuscated Reflection invocation chain (Scanner evasion)",
                        "Class kết hợp Class.forName + getMethod + Method.invoke cùng giải mã XOR/Base64 hoặc làm rối tên — kỹ thuật kinh điển để giấu lời gọi Runtime.exec/setOp.",
                        "Combines Class.forName + getMethod + Method.invoke with XOR/Base64 decoding or obfuscation to hide sensitive API invocations.",
                        cls.name.clone(),
                        None,
                        "Class.forName -> getMethod -> Method.invoke (+ obfuscation/XOR/Base64)",
                        in_shaded,
                        shaded_lib.clone(),
                    ),
                );
            } else if class_references_nms || (jar_has_nms_bridge && !jar_has_obf_or_c2) {
                push_finding(
                    &mut findings,
                    make_finding(
                        "REFLECTION_NMS_COMPAT",
                        "Reflection",
                        Severity::Info,
                        0,
                        "Reflection tương thích phiên bản Minecraft (NMS / CraftBukkit)",
                        "Minecraft NMS / CraftBukkit version compatibility reflection",
                        "Dùng Reflection gọi API nội bộ CraftBukkit/NMS đa phiên bản — hành vi phổ biến của plugin Minecraft hợp pháp.",
                        "Uses reflection to access versioned CraftBukkit/NMS internals — standard pattern in multi-version Minecraft plugins.",
                        cls.name.clone(),
                        None,
                        "Class.forName -> getMethod -> invoke (CraftBukkit/NMS)",
                        in_shaded,
                        shaded_lib.clone(),
                    ),
                );
            } else {
                push_finding(
                    &mut findings,
                    make_finding(
                        "EVASION_REFLECTION_CHAIN",
                        "Reflection",
                        Severity::Medium,
                        14,
                        "Chuỗi gọi hàm động qua Reflection ngoài NMS",
                        "Dynamic reflection call chain outside NMS",
                        "Class thực hiện Class.forName -> getMethod -> invoke mà không phải tương thích NMS. Cần kiểm tra tên class/hàm đích.",
                        "Performs full Class.forName -> getMethod -> invoke chain without CraftBukkit/NMS markers.",
                        cls.name.clone(),
                        None,
                        "Class.forName -> getMethod -> Method.invoke",
                        in_shaded,
                        shaded_lib.clone(),
                    ),
                );
            }
        }

        // MethodHandles dynamic dispatch chain outside clean NMS bridges
        if !in_shaded
            && class_has_mh_lookup
            && class_has_mh_find
            && class_has_mh_invoke
            && !(class_references_nms && !class_has_xor && cls.obfuscation_signals.is_empty())
        {
            push_finding(
                &mut findings,
                make_finding(
                    "EVASION_METHODHANDLE_DYNAMIC",
                    "Obfuscation / Evasion",
                    Severity::High,
                    28,
                    "Gọi hàm ẩn qua MethodHandles.lookup() + invokeExact",
                    "Dynamic invocation via MethodHandles.lookup() + find + invoke",
                    "Dùng MethodHandles để tra cứu và gọi phương thức động — thường được dùng thay cho Reflection truyền thống để né kiểm tra.",
                    "Uses MethodHandles lookup and dynamic invocation to obscure target API calls.",
                    cls.name.clone(),
                    None,
                    "MethodHandles.lookup -> find* -> invoke*",
                    in_shaded,
                    shaded_lib.clone(),
                ),
            );
        }

        // XOR decryptor paired with Network/Base64/Reflection in same class
        if !in_shaded
            && class_has_xor
            && (class_has_suspicious_decoded
                || (class_has_base64 && (class_has_network || class_has_reflect_invoke)))
        {
            push_finding(
                &mut findings,
                make_finding(
                    "EVASION_XOR_PAYLOAD_DECRYPTOR",
                    "Obfuscated Payload",
                    Severity::High,
                    35,
                    "Hàm giải mã XOR kết hợp mạng/Reflection/Base64",
                    "XOR payload decryptor combined with Network/Base64/Reflection",
                    "Class chứa phép toán XOR cùng cơ chế giải mã Base64, gửi mạng hoặc gọi Reflection — dấu hiệu giải mã payload ẩn lúc chạy.",
                    "Class combines XOR operations with Base64, network calls, or reflection — indicative of runtime payload decryption.",
                    cls.name.clone(),
                    None,
                    "ixor/lxor + Base64/Network/Reflection",
                    in_shaded,
                    shaded_lib.clone(),
                ),
            );
        }

        // Reverse shell in same class
        if !in_shaded && class_has_socket && class_has_os_exec {
            push_finding(
                &mut findings,
                make_finding(
                    "RCE_REVERSE_SHELL",
                    "RCE / OS Execution",
                    Severity::Critical,
                    65,
                    "Nghi vấn Reverse Shell (Socket thô + Runtime/ProcessBuilder)",
                    "Suspected Reverse Shell (Raw Socket + OS Process Execution)",
                    "Cùng một class vừa mở kết nối TCP Socket thô vừa khởi chạy tiến trình hệ điều hành — dấu hiệu Reverse Shell chiếm quyền máy chủ vật lý.",
                    "Same class opens raw TCP sockets while spawning OS processes — classic Java reverse shell pattern.",
                    cls.name.clone(),
                    None,
                    "Socket/SSLSocket/SocketChannel + Runtime.exec/ProcessBuilder",
                    in_shaded,
                    shaded_lib.clone(),
                ),
            );
        }

        // Inspect all strings (constant pool + decoded strings)
        let mut all_strings: Vec<(String, Option<String>, bool, String)> = Vec::new();
        for s in &cls.constant_strings {
            all_strings.push((s.clone(), None, false, "plain".to_string()));
        }
        for d in &cls.decoded_strings {
            all_strings.push((
                d.decoded.clone(),
                d.method_name.clone(),
                true,
                d.encoding.clone(),
            ));
        }

        for (raw_str, method_opt, is_decoded, encoding) in &all_strings {
            let lower = raw_str.to_ascii_lowercase();

            // 1. Malware family IOCs (check even in shaded libraries!)
            for &(ioc, label) in MALWARE_IOC_DOMAINS {
                if lower.contains(ioc) {
                    push_finding(
                        &mut findings,
                        make_finding(
                            "MALWARE_KNOWN_IOC",
                            "Malware Family",
                            Severity::Critical,
                            70,
                            format!("Phát hiện dấu hiệu mã độc đã biết: {}", label),
                            format!("Known malware IOC detected: {}", label),
                            "Chuỗi khớp trực tiếp với máy chủ điều khiển (C2) hoặc dấu hiệu định danh của chiến dịch mã độc Minecraft đã biết.",
                            "String directly matches a known Minecraft malware C2 domain, IP, or signature.",
                            cls.name.clone(),
                            method_opt.clone(),
                            truncate_evidence(raw_str, 160),
                            in_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                }
            }

            // 2. OS Persistence & Shell payload patterns
            if !in_shaded {
                for &(pat, label) in PERSISTENCE_OR_SHELL_PATTERNS {
                    if lower.contains(pat) {
                        if let Some(acc) = caps.get_mut(&CapabilityGroup::ProcessExec) {
                            acc.record(false, format!("{}: {}", cls.name, label));
                        }
                        push_finding(
                            &mut findings,
                            make_finding(
                                "PERSISTENCE_OR_SHELL_PAYLOAD",
                                "RCE / OS Execution",
                                Severity::Critical,
                                60,
                                format!("Lệnh duy trì quyền truy cập / Shell độc hại: {}", label),
                                format!("Persistence or malicious shell payload: {}", label),
                                "Bytecode chứa lệnh tự khởi động cùng hệ điều hành hoặc lệnh PowerShell/Certutil độc hại.",
                                "Bytecode contains OS persistence mechanisms or obfuscated PowerShell/Certutil downloader commands.",
                                cls.name.clone(),
                                method_opt.clone(),
                                truncate_evidence(raw_str, 160),
                                in_shaded,
                                shaded_lib.clone(),
                            ),
                        );
                    }
                }
            }

            // 3. Discord Webhooks (DiscordSRV anti-FP: require concrete numeric ID + token; downgrade templates to Info!)
            if let Some(caps_wh) = concrete_webhook_regex.captures(raw_str) {
                let id_part = &caps_wh[1];
                let is_placeholder = id_part.chars().all(|c| c == '0')
                    || id_part.starts_with("1234567890")
                    || caps_wh[0].contains("%s");
                if !is_placeholder {
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::Network) {
                        acc.record(in_shaded, format!("{}: Discord Webhook", cls.name));
                    }
                    push_finding(
                        &mut findings,
                        make_finding(
                            "EXFIL_DISCORD_WEBHOOK",
                            "Exfiltration / Stealer",
                            Severity::Critical,
                            55,
                            "Phát hiện URL Discord Webhook (Nguy cơ đánh cắp dữ liệu)",
                            "Hardcoded Discord Webhook URL detected",
                            "Chuỗi chứa Discord Webhook tích hợp sẵn trong bytecode. Mã độc Minecraft thường dùng Discord Webhook để tuồn token, IP server hoặc file cấu hình.",
                            "Hardcoded Discord Webhook URL found in bytecode — frequently abused to exfiltrate credentials, tokens, or server configs.",
                            cls.name.clone(),
                            method_opt.clone(),
                            truncate_evidence(raw_str, 160),
                            in_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                }
            } else if (lower.contains("discord.com/api/webhooks")
                || lower.contains("discordapp.com/api/webhooks"))
                && !in_shaded
                && !lower.contains("%s")
                && !lower.contains("{")
                && !lower.contains("00000000")
            {
                // Partial hardcoded webhook prefix in primary code (e.g. concatenated token)
                if let Some(acc) = caps.get_mut(&CapabilityGroup::Network) {
                    acc.record(false, format!("{}: Discord Webhook prefix", cls.name));
                }
                push_finding(
                    &mut findings,
                    make_finding(
                        "EXFIL_DISCORD_WEBHOOK",
                        "Exfiltration / Stealer",
                        Severity::Critical,
                        50,
                        "Phát hiện URL Discord Webhook (Nguy cơ đánh cắp dữ liệu)",
                        "Hardcoded Discord Webhook endpoint prefix detected",
                        "Mã chính chứa đường dẫn API Discord Webhook không phải template định dạng.",
                        "Primary code embeds a non-template Discord Webhook endpoint.",
                        cls.name.clone(),
                        method_opt.clone(),
                        truncate_evidence(raw_str, 160),
                        false,
                        shaded_lib.clone(),
                    ),
                );
            } else if lower.contains("api.telegram.org/bot") {
                if let Some(acc) = caps.get_mut(&CapabilityGroup::Network) {
                    acc.record(in_shaded, format!("{}: Telegram Bot API", cls.name));
                }
                push_finding(
                    &mut findings,
                    make_finding(
                        "EXFIL_TELEGRAM_BOT",
                        "Exfiltration / Stealer",
                        Severity::High,
                        40,
                        "Phát hiện Telegram Bot API nhúng sẵn",
                        "Hardcoded Telegram Bot API endpoint",
                        "Plugin chứa endpoint Telegram Bot API có thể được dùng để gửi dữ liệu ra ngoài hoặc nhận lệnh từ xa.",
                        "Contains an embedded Telegram Bot API endpoint commonly used for exfiltration or C2.",
                        cls.name.clone(),
                        method_opt.clone(),
                        truncate_evidence(raw_str, 160),
                        in_shaded,
                        shaded_lib.clone(),
                    ),
                );
            } else if !in_shaded
                && (lower.contains("pastebin.com/raw")
                    || lower.contains("hastebin.com/raw")
                    || lower.contains("paste.ee/r/")
                    || lower.contains("rentry.co/"))
            {
                push_finding(
                    &mut findings,
                    make_finding(
                        "EXFIL_PASTE_RAW",
                        "Exfiltration / Dropper",
                        Severity::High,
                        30,
                        "Tải cấu hình/payload từ Pastebin/Hastebin Raw",
                        "Fetches raw payload from Pastebin/Hastebin",
                        "Truy cập trực tiếp liên kết raw từ dịch vụ paste công khai — thường dùng để lấy URL C2 động hoặc danh sách tài khoản backdoor.",
                        "Connects to a public raw paste URL — frequently used to fetch dynamic C2 addresses or backdoor allowlists.",
                        cls.name.clone(),
                        method_opt.clone(),
                        truncate_evidence(raw_str, 160),
                        in_shaded,
                        shaded_lib.clone(),
                    ),
                );
            }

            // 4. Sensitive Minecraft server admin files & credential paths (gated on FileSystem API presence in class!)
            if !in_shaded {
                if (lower.contains("ops.json")
                    || lower.contains("whitelist.json")
                    || lower.contains("banned-players.json"))
                    && class_has_fs_io
                {
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::MinecraftAdmin) {
                        acc.record(
                            in_shaded,
                            format!("{}: {}", cls.name, truncate_evidence(raw_str, 60)),
                        );
                    }
                    push_finding(
                        &mut findings,
                        make_finding(
                            "MC_ADMIN_FILE_ACCESS",
                            "Force-OP & Backdoor",
                            if class_has_fs_write {
                                Severity::High
                            } else {
                                Severity::Medium
                            },
                            if class_has_fs_write { 35 } else { 15 },
                            "Truy cập trực tiếp tệp phân quyền server (ops.json / whitelist.json)",
                            "Direct access to server privilege files (ops.json / whitelist.json)",
                            "Tham chiếu trực tiếp tới tệp quản trị cốt lõi của máy chủ Minecraft kết hợp API đọc/ghi tệp.",
                            "Directly references core server privilege JSON files alongside File I/O APIs.",
                            cls.name.clone(),
                            method_opt.clone(),
                            truncate_evidence(raw_str, 140),
                            in_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                }

                if lower.contains("launcher_accounts.json")
                    || lower.contains("discord/local storage")
                    || lower.contains("discord\\local storage")
                    || lower.contains("login data")
                    || lower.contains("cookies.sqlite")
                {
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::FileSystem) {
                        acc.record(
                            in_shaded,
                            format!("{}: {}", cls.name, truncate_evidence(raw_str, 60)),
                        );
                    }
                    push_finding(
                        &mut findings,
                        make_finding(
                            "STEALER_SENSITIVE_PATH",
                            "Exfiltration / Stealer",
                            Severity::Critical,
                            60,
                            "Truy cập tệp tài khoản / phiên đăng nhập nhạy cảm (Token Stealer)",
                            "Accesses sensitive account/token files (Credential Stealer)",
                            "Tham chiếu đến tệp lưu token Minecraft Launcher, Discord Local Storage hoặc dữ liệu đăng nhập trình duyệt.",
                            "References Minecraft Launcher accounts, Discord Local Storage, or browser credential stores.",
                            cls.name.clone(),
                            method_opt.clone(),
                            truncate_evidence(raw_str, 140),
                            in_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                }

                if lower.contains("server.properties") && class_has_fs_io {
                    if let Some(acc) = caps.get_mut(&CapabilityGroup::FileSystem) {
                        acc.record(in_shaded, format!("{}: server.properties", cls.name));
                    }
                    push_finding(
                        &mut findings,
                        make_finding(
                            "FS_SERVER_PROPERTIES",
                            "File System",
                            Severity::Medium,
                            12,
                            "Đọc/ghi tệp cấu hình server.properties",
                            "Reads/writes server.properties",
                            "Truy cập trực tiếp server.properties (có thể chứa rcon.password hoặc cấu hình online-mode).",
                            "Directly references server.properties alongside File I/O APIs.",
                            cls.name.clone(),
                            method_opt.clone(),
                            truncate_evidence(raw_str, 140),
                            in_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                }
            }

            // 5. URLs in bytecode
            for mat in url_regex.find_iter(raw_str) {
                let url = mat.as_str();
                let url_lower = url.to_ascii_lowercase();
                if let Some(acc) = caps.get_mut(&CapabilityGroup::Network) {
                    acc.record(in_shaded, url.to_string());
                }
                if in_shaded {
                    continue;
                }
                if url_lower.contains("discord.com/api/webhooks")
                    || url_lower.contains("discordapp.com/api/webhooks")
                    || url_lower.contains("api.telegram.org/bot")
                {
                    continue;
                }

                let is_executable_download =
                    [".jar", ".class", ".exe", ".ps1", ".sh", ".bat", ".dll", ".so"]
                        .iter()
                        .any(|ext| {
                            url_lower.ends_with(ext) || url_lower.contains(&format!("{}?", ext))
                        });

                let is_benign_update = BENIGN_UPDATE_HOSTS
                    .iter()
                    .any(|host| url_lower.contains(host));
                let is_maven_verified = class_has_sha256
                    && MAVEN_TRUSTED_REPOS
                        .iter()
                        .any(|host| url_lower.contains(host));
                let is_public_raw_ip = is_public_ip_url(&raw_ip_url_regex, url);

                if !is_benign_update && !is_maven_verified {
                    jar_has_primary_url = true;
                }

                if is_executable_download && !is_benign_update && !is_maven_verified {
                    push_finding(
                        &mut findings,
                        make_finding(
                            "DROPPER_EXECUTABLE_URL",
                            "Dynamic Loading / Dropper",
                            Severity::Critical,
                            45,
                            "URL tải trực tiếp tệp thực thi / JAR / Script từ mạng",
                            "URL downloads executable, JAR, or script payload",
                            "Phát hiện liên kết trỏ thẳng đến tệp .jar, .class, .exe, .ps1 hoặc .sh từ máy chủ bên ngoài.",
                            "Hardcoded URL points directly to an executable, JAR, class, or shell script payload.",
                            cls.name.clone(),
                            method_opt.clone(),
                            truncate_evidence(url, 180),
                            in_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                } else if is_public_raw_ip {
                    push_finding(
                        &mut findings,
                        make_finding(
                            "NET_RAW_IP_ENDPOINT",
                            "Network / C2",
                            Severity::High,
                            30,
                            "Kết nối trực tiếp tới địa chỉ IP công khai (nghi vấn C2)",
                            "Direct connection to raw public IP endpoint (possible C2)",
                            "Plugin kết nối thẳng tới địa chỉ IP công khai thay vì tên miền hợp lệ — đặc điểm phổ biến của máy chủ điều khiển C2/dropper.",
                            "Connects directly to a hardcoded public IPv4 address instead of a domain name — common C2/dropper indicator.",
                            cls.name.clone(),
                            method_opt.clone(),
                            truncate_evidence(url, 180),
                            in_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                } else if is_benign_update || is_maven_verified {
                    push_finding(
                        &mut findings,
                        make_finding(
                            "NET_UPDATE_CHECK",
                            "Network",
                            Severity::Info,
                            0,
                            "Kết nối kiểm tra cập nhật / tải thư viện Maven có kiểm tra SHA-256",
                            "Standard update checker, metrics, or SHA-256 verified Maven endpoint",
                            "Kết nối tới nền tảng phân phối plugin/mod hoặc kho Maven chuẩn có đối chiếu băm SHA-256.",
                            "Connects to a well-known Minecraft ecosystem endpoint or SHA-256 verified Maven repository.",
                            cls.name.clone(),
                            method_opt.clone(),
                            truncate_evidence(url, 180),
                            in_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                } else {
                    push_finding(
                        &mut findings,
                        make_finding(
                            "NET_EXTERNAL_URL",
                            "Network",
                            Severity::Info,
                            2,
                            "Kết nối URL mạng ngoài",
                            "External HTTP/HTTPS URL reference",
                            "Bytecode chứa địa chỉ URL ngoài. Nên xác minh đây là API hợp lệ của plugin.",
                            "Bytecode contains an external URL; verify that it belongs to the plugin's legitimate service.",
                            cls.name.clone(),
                            method_opt.clone(),
                            truncate_evidence(url, 180),
                            in_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                }
            }

            // 6. Decoded obfuscated payload revealing sensitive API/command
            if *is_decoded && !in_shaded {
                let reveals_rce = lower.contains("runtime")
                    || lower.contains("processbuilder")
                    || lower.contains(".exec")
                    || lower.contains("powershell")
                    || lower.contains("cmd.exe")
                    || lower.contains("/bin/sh")
                    || lower.contains("/bin/bash");
                let reveals_backdoor = lower.contains("setop")
                    || lower.contains("dispatchcommand")
                    || lower.contains("getconsolesender")
                    || lower.contains("discord.com/api/webhooks")
                    || lower.contains("discordapp.com/api/webhooks")
                    || lower.contains("urlclassloader")
                    || lower.contains("defineclass")
                    || lower.contains("ops.json")
                    || lower.contains("launcher_accounts");

                if reveals_rce || reveals_backdoor {
                    push_finding(
                        &mut findings,
                        make_finding(
                            "OBF_HIDDEN_PAYLOAD",
                            "Obfuscated Payload",
                            Severity::Critical,
                            50,
                            format!("Giải mã chuỗi ẩn ({}) lộ API/lệnh nguy hiểm", encoding),
                            format!(
                                "Decoded hidden string ({}) reveals sensitive API or command",
                                encoding
                            ),
                            "Bộ giải mã tĩnh phát hiện chuỗi bị che giấu (Base64/Hex/XOR/đảo ngược/mảng ký tự) chứa tham chiếu đến Runtime.exec, setOp, ClassLoader hoặc Webhook.",
                            "Static de-obfuscator uncovered an encoded string referencing Runtime.exec, setOp, ClassLoader, or a Webhook.",
                            cls.name.clone(),
                            method_opt.clone(),
                            format!("[{}] {}", encoding, truncate_evidence(raw_str, 150)),
                            in_shaded,
                            shaded_lib.clone(),
                        ),
                    );
                }
            }
        }
    }

    // 2. Call-Graph Reachability & Taint Analysis (<= 3 hops, missing hasPermission, PluginMessage channel, byte[]->defineClass)
    for hit in analyze_callgraph(classes, plugin_name) {
        if let Some(acc) = caps.get_mut(&CapabilityGroup::MinecraftAdmin) {
            if hit.rule_id.starts_with("CG_COVERT")
                || hit.rule_id.contains("PRIV")
                || hit.rule_id.contains("BACKDOOR")
            {
                acc.record(false, format!("{}::{}", hit.entry_class, hit.entry_method));
            }
        }
        let mut f = make_finding(
            &hit.rule_id,
            "Call-Graph / Taint",
            hit.severity,
            hit.score_impact,
            hit.title_vi,
            hit.title_en,
            hit.description_vi,
            hit.description_en,
            hit.entry_class,
            Some(hit.entry_method),
            hit.evidence,
            false,
            None,
        );
        f.call_path = hit.call_path;
        f.missing_permission_guard = hit.missing_permission_guard;
        push_finding(&mut findings, f);
    }

    // 3. Offline Trusted Signature DB Tamper Verification
    if let Some(m) = sig_match {
        if m.match_percent < 100.0
            && (!m.added_or_tampered_methods.is_empty() || !m.unexpected_classes.is_empty())
        {
            let mut details = Vec::new();
            if !m.unexpected_classes.is_empty() {
                details.push(format!(
                    "Unexpected classes ({}): {}",
                    m.unexpected_classes.len(),
                    m.unexpected_classes
                        .iter()
                        .take(5)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !m.added_or_tampered_methods.is_empty() {
                details.push(format!(
                    "Tampered/added methods ({}): {}",
                    m.added_or_tampered_methods.len(),
                    m.added_or_tampered_methods
                        .iter()
                        .take(5)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            push_finding(
                &mut findings,
                make_finding(
                    "TRUSTED_DB_TAMPER",
                    "Supply Chain / Leak Tamper",
                    Severity::Critical,
                    50,
                    format!(
                        "Sai lệch chữ ký so với bản gốc tin cậy {} v{} ({:.1}% khớp)",
                        m.matched_baseline_name, m.matched_baseline_version, m.match_percent
                    ),
                    format!(
                        "Bytecode diverges from trusted {} v{} ({:.1}% match)",
                        m.matched_baseline_name, m.matched_baseline_version, m.match_percent
                    ),
                    "Plugin khớp phần lớn với bản gốc trong Trusted DB nhưng có class hoặc method bị sửa đổi/thêm mới — dấu hiệu điển hình của bản leak bị cài backdoor.",
                    "Plugin closely matches a Trusted DB baseline but contains added or tampered classes/methods — classic trojanized leak pattern.",
                    "(JAR-wide)",
                    None,
                    details.join(" | "),
                    false,
                    None,
                ),
            );
        }
    }

    // 4. Custom Semantic DSL Rules
    for custom_finding in evaluate_custom_rules(classes, custom_rules) {
        push_finding(&mut findings, custom_finding);
    }

    // 5. JAR-level contextual amplifiers
    if jar_has_primary_classloader && jar_has_primary_url {
        push_finding(
            &mut findings,
            make_finding(
                "CTX_DROPPER_COMBO",
                "Contextual Threat",
                Severity::Critical,
                25,
                "Tổ hợp nguy hiểm: Kết nối mạng + Nạp Class động",
                "Dangerous combination: External URL + Dynamic ClassLoader",
                "Plugin vừa có URL mạng ngoài vừa có cơ chế nạp bytecode động (URLClassLoader/defineClass) trong mã chính — đặc trưng Stage-2 Dropper.",
                "Primary plugin code combines external network URLs with dynamic bytecode loading — elevated Stage-2 Dropper risk.",
                "(JAR-wide)",
                None,
                "External URL + Dynamic ClassLoader in primary code",
                false,
                None,
            ),
        );
    }

    if jar_has_raw_socket && jar_has_os_exec {
        push_finding(
            &mut findings,
            make_finding(
                "CTX_REVERSE_SHELL_COMBO",
                "Contextual Threat",
                Severity::Critical,
                30,
                "Tổ hợp nguy hiểm: Socket thô + Thực thi tiến trình hệ điều hành",
                "Dangerous combination: Raw TCP Socket + OS Process Execution",
                "Mã chính vừa mở TCP Socket vừa chạy lệnh hệ điều hành ở cấp JAR — nguy cơ Reverse Shell cao.",
                "Primary JAR code combines raw TCP sockets with OS process execution — elevated reverse shell risk.",
                "(JAR-wide)",
                None,
                "Socket + Runtime.exec/ProcessBuilder across primary classes",
                false,
                None,
            ),
        );
    }

    if jar_has_jar_writer && jar_touches_jar_targets {
        push_finding(
            &mut findings,
            make_finding(
                "CTX_JAR_INFECTOR_COMBO",
                "Contextual Threat",
                Severity::Critical,
                25,
                "Tổ hợp nguy hiểm: Ghi tệp JAR + Tham chiếu .jar/.class/plugin.yml",
                "Dangerous combination: JarOutputStream + .jar/.class/plugin.yml target",
                "Mã chính có khả năng ghi tệp nén JAR và tham chiếu tới .jar/.class/plugin.yml — cần kiểm tra kỹ hành vi lây nhiễm JAR.",
                "Primary code contains JarOutputStream alongside .jar/.class/plugin.yml references — inspect carefully for JAR infection.",
                "(JAR-wide)",
                None,
                "JarOutputStream + .jar/.class/plugin.yml",
                false,
                None,
            ),
        );
    }

    if jar_primary_obfuscated_classes >= 5 {
        push_finding(
            &mut findings,
            make_finding(
                "OBF_HEAVY_JAR",
                "Obfuscation",
                Severity::Medium,
                15,
                "Plugin bị làm rối mã (Obfuscated) trên diện rộng",
                "Heavily obfuscated JAR detected",
                format!(
                    "Có {} class chính mang dấu hiệu làm rối tên hoặc mã hóa chuỗi.",
                    jar_primary_obfuscated_classes
                ),
                format!(
                    "{} primary classes show obfuscation or high-entropy string encoding.",
                    jar_primary_obfuscated_classes
                ),
                "(JAR-wide)",
                None,
                format!("{} obfuscated primary classes", jar_primary_obfuscated_classes),
                false,
                None,
            ),
        );
    }

    // Sort findings: active first, then highest severity, then primary before shaded
    findings.sort_by(|a, b| {
        a.suppressed
            .cmp(&b.suppressed)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.in_shaded.cmp(&b.in_shaded))
            .then_with(|| b.score_impact.cmp(&a.score_impact))
            .then_with(|| a.class_name.cmp(&b.class_name))
    });

    for (idx, f) in findings.iter_mut().enumerate() {
        f.id = format!("F-{:04}", idx + 1);
    }

    // Contextual score aggregation (0..=100) with diminishing returns per rule_id
    let mut rule_hits: HashMap<&str, usize> = HashMap::new();
    let mut total_score: u32 = 0;

    for f in &findings {
        if f.suppressed {
            continue;
        }
        let count = rule_hits.entry(f.rule_id.as_str()).or_insert(0);
        *count += 1;

        let contribution = if *count == 1 {
            f.score_impact
        } else if *count <= 3 {
            f.score_impact / 4
        } else {
            0
        };
        total_score = total_score.saturating_add(contribution);
    }

    let risk_score = total_score.min(100);
    let risk_level = RiskLevel::from_score(risk_score);

    let ordered_groups = [
        CapabilityGroup::Network,
        CapabilityGroup::FileSystem,
        CapabilityGroup::ProcessExec,
        CapabilityGroup::ReflectionDynamic,
        CapabilityGroup::MinecraftAdmin,
        CapabilityGroup::NativeJni,
        CapabilityGroup::Obfuscation,
    ];

    let capabilities: Vec<CapabilitySummary> = ordered_groups
        .iter()
        .map(|g| {
            let acc = caps.remove(g).unwrap_or_else(CapabilityAcc::new);
            CapabilitySummary {
                group: *g,
                detected: acc.primary_hits > 0 || acc.shaded_hits > 0,
                primary_hits: acc.primary_hits,
                shaded_hits: acc.shaded_hits,
                examples: acc.examples,
            }
        })
        .collect();

    RuleEvaluation {
        findings,
        capabilities,
        risk_score,
        risk_level,
    }
}

fn tag_source_evidence(
    evidence: &str,
    source_entry: &str,
    is_multi_release: bool,
    is_nested_jar: bool,
) -> String {
    if is_multi_release {
        format!("{} [Multi-Release: {}]", evidence, source_entry)
    } else if is_nested_jar {
        format!("{} [Nested: {}]", evidence, source_entry)
    } else if source_entry.starts_with("disguised:") {
        format!("{} [{}]", evidence, source_entry)
    } else {
        evidence.to_string()
    }
}

fn is_public_ip_url(re: &Regex, url: &str) -> bool {
    let Some(caps) = re.captures(url) else {
        return false;
    };
    let (Ok(a), Ok(b)) = (caps[1].parse::<u8>(), caps[2].parse::<u8>()) else {
        return false;
    };
    if a == 0 || a == 10 || a == 127 {
        return false;
    }
    if a == 192 && b == 168 {
        return false;
    }
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    true
}

fn truncate_evidence(s: &str, max_len: usize) -> String {
    let cleaned = s.replace(['\r', '\n'], " ");
    if cleaned.chars().count() <= max_len {
        cleaned
    } else {
        let clipped: String = cleaned.chars().take(max_len.saturating_sub(3)).collect();
        format!("{}...", clipped)
    }
}

/// Returns true when an `invokestatic` executed inside the plugin entrypoint's `<init>`
/// BEFORE `invokespecial super.<init>()` targets a foreign package (worm bytecode-injection hook).
fn is_foreign_pre_super_hook(entrypoint: &str, target_owner: &str) -> bool {
    if target_owner.is_empty() || target_owner == entrypoint {
        return false;
    }
    const ALLOWED_PREFIXES: &[&str] = &[
        "java/",
        "javax/",
        "kotlin/",
        "kotlinx/",
        "scala/",
        "org/bukkit/",
        "io/papermc/",
        "net/minecraft/",
        "net/kyori/",
        "org/slf4j/",
        "com/google/",
        "org/apache/",
        "net/md_5/",
        "com/velocitypowered/",
        "net/fabricmc/",
        "net/minecraftforge/",
        "net/neoforged/",
    ];
    if ALLOWED_PREFIXES.iter().any(|p| target_owner.starts_with(p)) {
        return false;
    }

    let ep_parts: Vec<&str> = entrypoint.split('/').collect();
    let tgt_parts: Vec<&str> = target_owner.split('/').collect();
    if ep_parts.len() >= 3 && tgt_parts.len() >= 3 {
        if ep_parts[0] == tgt_parts[0] && ep_parts[1] == tgt_parts[1] {
            return false;
        }
    } else if ep_parts.len() >= 2 && tgt_parts.len() >= 2 && ep_parts[0] == tgt_parts[0] {
        return false;
    }
    true
}
