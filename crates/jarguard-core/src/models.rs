use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Platform {
    Paper,
    Spigot,
    Bukkit,
    BungeeCord,
    Velocity,
    Fabric,
    Forge,
    NeoForge,
    #[default]
    Unknown,
}

impl Platform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Platform::Paper => "Paper",
            Platform::Spigot => "Spigot",
            Platform::Bukkit => "Bukkit",
            Platform::BungeeCord => "BungeeCord",
            Platform::Velocity => "Velocity",
            Platform::Fabric => "Fabric",
            Platform::Forge => "Forge",
            Platform::NeoForge => "NeoForge",
            Platform::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Info => "Info",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RiskLevel {
    Safe,
    Warning,
    Danger,
    Malicious,
}

impl RiskLevel {
    pub fn from_score(score: u32) -> Self {
        match score {
            0..=19 => RiskLevel::Safe,
            20..=44 => RiskLevel::Warning,
            45..=74 => RiskLevel::Danger,
            _ => RiskLevel::Malicious,
        }
    }

    pub fn label_vi(&self) -> &'static str {
        match self {
            RiskLevel::Safe => "An toàn",
            RiskLevel::Warning => "Cảnh báo",
            RiskLevel::Danger => "Nguy hiểm",
            RiskLevel::Malicious => "Độc hại",
        }
    }

    pub fn label_en(&self) -> &'static str {
        match self {
            RiskLevel::Safe => "Safe",
            RiskLevel::Warning => "Warning",
            RiskLevel::Danger => "Danger",
            RiskLevel::Malicious => "Malicious",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CapabilityGroup {
    Network,
    FileSystem,
    ProcessExec,
    ReflectionDynamic,
    MinecraftAdmin,
    NativeJni,
    Obfuscation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitySummary {
    pub group: CapabilityGroup,
    pub detected: bool,
    pub primary_hits: usize,
    pub shaded_hits: usize,
    pub examples: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadedLibrary {
    pub prefix: String,
    pub display_name: String,
    pub class_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JarMetadata {
    pub name: String,
    pub version: String,
    pub authors: Vec<String>,
    pub description: Option<String>,
    pub platform: Platform,
    pub entrypoint: Option<String>,
    pub dependencies: Vec<String>,
    pub soft_dependencies: Vec<String>,
    pub manifest_main_class: Option<String>,
    pub metadata_source: Option<String>,
    pub file_name: String,
    pub file_path: String,
    pub file_size: u64,
    pub sha256: String,
    pub total_entries: usize,
    pub class_count: usize,
    pub primary_class_count: usize,
    pub shaded_class_count: usize,
    pub resource_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct DecodedString {
    pub encoding: String,
    pub raw_preview: String,
    pub decoded: String,
    pub suspicious: bool,
    pub class_name: String,
    pub method_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct MethodCall {
    pub opcode: String,
    pub owner: String,
    pub name: String,
    pub descriptor: String,
    pub is_dynamic: bool,
}

impl MethodCall {
    pub fn signature(&self) -> String {
        format!("{}.{}:{}", self.owner, self.name, self.descriptor)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldSummary {
    pub name: String,
    pub descriptor: String,
    pub access_flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MethodSummary {
    pub name: String,
    pub descriptor: String,
    pub access_flags: Vec<String>,
    pub annotations: Vec<String>,
    pub calls: Vec<MethodCall>,
    pub strings_referenced: Vec<String>,
    pub instruction_count: usize,
    pub disassembly: Vec<String>,
    pub is_native: bool,
    #[serde(default)]
    pub has_xor_ops: bool,
    #[serde(default)]
    pub epoch_literals: Vec<i64>,
    #[serde(default)]
    pub has_lcmp: bool,
    #[serde(default)]
    pub bitwise_ops: u32,
    #[serde(default)]
    pub array_ops: u32,
    #[serde(default)]
    pub has_backward_branch: bool,
    #[serde(default)]
    pub pre_super_invokestatic: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassDetail {
    pub name: String,
    pub package_name: String,
    pub simple_name: String,
    pub super_name: Option<String>,
    pub interfaces: Vec<String>,
    pub access_flags: Vec<String>,
    pub major_version: u16,
    pub is_shaded: bool,
    pub shaded_library: Option<String>,
    pub annotations: Vec<String>,
    pub fields: Vec<FieldSummary>,
    pub methods: Vec<MethodSummary>,
    pub constant_strings: Vec<String>,
    pub decoded_strings: Vec<DecodedString>,
    pub entropy: f64,
    pub obfuscation_signals: Vec<String>,
    #[serde(default)]
    pub source_entry: String,
    #[serde(default)]
    pub custom_indy_bootstraps: Vec<String>,
    #[serde(default)]
    pub has_condy: bool,
    #[serde(default)]
    pub condy_bootstraps: Vec<String>,
    #[serde(default)]
    pub this_class_mismatch: Option<String>,
    #[serde(default)]
    pub parse_fallback_used: bool,
}

/// Suspicious non-class or structural artifact discovered inside a JAR archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveArtifact {
    pub kind: String,
    pub entry_name: String,
    pub detail: String,
    pub in_shaded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub category: String,
    pub severity: Severity,
    pub score_impact: u32,
    pub title_vi: String,
    pub title_en: String,
    pub description_vi: String,
    pub description_en: String,
    pub class_name: String,
    pub method_name: Option<String>,
    pub evidence: String,
    pub in_shaded: bool,
    pub shaded_library: Option<String>,
    pub suppressed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_path: Vec<String>,
    #[serde(default)]
    pub missing_permission_guard: bool,
}

impl Finding {
    pub fn dedup_key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.rule_id,
            self.class_name,
            self.method_name.as_deref().unwrap_or(""),
            self.evidence
        )
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AllowlistConfig {
    pub trusted_hashes: Vec<String>,
    pub ignored_rule_ids: Vec<String>,
    pub ignored_finding_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub metadata: JarMetadata,
    pub risk_score: u32,
    pub risk_level: RiskLevel,
    pub capabilities: Vec<CapabilitySummary>,
    pub findings: Vec<Finding>,
    pub shaded_libraries: Vec<ShadedLibrary>,
    pub classes: Vec<ClassDetail>,
    pub decoded_strings: Vec<DecodedString>,
    pub warnings: Vec<String>,
    pub scanned_at: String,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_match: Option<crate::fingerprint::SignatureMatchReport>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClassDiffStatus {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassDiffEntry {
    pub class_name: String,
    pub is_shaded: bool,
    pub status: ClassDiffStatus,
    pub added_methods: Vec<String>,
    pub removed_methods: Vec<String>,
    pub modified_methods: Vec<String>,
    pub added_calls: Vec<String>,
    pub removed_calls: Vec<String>,
    pub added_strings: Vec<String>,
    pub added_decoded_strings: Vec<DecodedString>,
    pub new_findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub old_metadata: JarMetadata,
    pub new_metadata: JarMetadata,
    pub old_risk_score: u32,
    pub new_risk_score: u32,
    pub score_delta: i32,
    pub added_classes_count: usize,
    pub removed_classes_count: usize,
    pub modified_classes_count: usize,
    pub unchanged_classes_count: usize,
    pub new_findings: Vec<Finding>,
    pub resolved_findings: Vec<Finding>,
    pub class_diffs: Vec<ClassDiffEntry>,
    pub duration_ms: u64,
}
