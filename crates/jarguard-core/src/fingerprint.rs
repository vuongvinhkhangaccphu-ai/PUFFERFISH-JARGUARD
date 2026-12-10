use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::models::{ClassDetail, MethodSummary, Platform, ScanReport};

/// Current schema version for offline `.jgdb.json` signature databases.
pub const SIGNATURE_DB_SCHEMA_VERSION: u32 = 1;

/// Minimum method-hash overlap percentage required to match a baseline when plugin names differ.
const MIN_OVERLAP_PERCENT: f64 = 30.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPluginSignature {
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub platform: Platform,
    /// Map of `normalized_class::method_name:desc` -> 16-char normalized bytecode SHA-256 hash.
    pub method_hashes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureDatabase {
    pub schema_version: u32,
    pub updated_at: String,
    pub plugins: Vec<TrustedPluginSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureMatchReport {
    pub matched_baseline_name: String,
    pub matched_baseline_version: String,
    pub baseline_sha256: String,
    pub match_percent: f64,
    pub matched_methods: usize,
    pub total_target_methods: usize,
    pub added_or_tampered_methods: Vec<String>,
    pub unexpected_classes: Vec<String>,
}

impl Default for SignatureDatabase {
    fn default() -> Self {
        Self::new()
    }
}

impl SignatureDatabase {
    pub fn new() -> Self {
        Self {
            schema_version: SIGNATURE_DB_SCHEMA_VERSION,
            updated_at: Utc::now().to_rfc3339(),
            plugins: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path).map_err(|e| {
            format!(
                "Failed to read signature database '{}': {}",
                path.display(),
                e
            )
        })?;
        serde_json::from_str::<Self>(&content).map_err(|e| {
            format!(
                "Failed to parse signature database '{}': {}",
                path.display(),
                e
            )
        })
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "Failed to create parent directory '{}': {}",
                        parent.display(),
                        e
                    )
                })?;
            }
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize signature database: {}", e))?;
        fs::write(path, json).map_err(|e| {
            format!(
                "Failed to write signature database '{}': {}",
                path.display(),
                e
            )
        })
    }

    /// Indexes a trusted `ScanReport` into this database (upserting by SHA-256 or name+version).
    pub fn index_report(&mut self, report: &ScanReport) {
        let method_hashes = collect_report_method_hashes(report, None);
        let sig = TrustedPluginSignature {
            name: report.metadata.name.clone(),
            version: report.metadata.version.clone(),
            sha256: report.metadata.sha256.clone(),
            platform: report.metadata.platform,
            method_hashes,
        };

        if let Some(existing) = self.plugins.iter_mut().find(|p| {
            p.sha256.eq_ignore_ascii_case(&sig.sha256)
                || (is_meaningful_plugin_name(&p.name)
                    && p.name.eq_ignore_ascii_case(&sig.name)
                    && p.version.eq_ignore_ascii_case(&sig.version))
        }) {
            *existing = sig;
        } else {
            self.plugins.push(sig);
        }

        self.schema_version = SIGNATURE_DB_SCHEMA_VERSION;
        self.updated_at = Utc::now().to_rfc3339();
    }

    /// Verifies a scanned JAR report against all indexed baselines.
    ///
    /// Selects the best matching baseline by exact SHA-256, plugin name, or highest method-hash
    /// overlap (>= 30%). Returns `None` if no baseline matches.
    pub fn verify_report(&self, report: &ScanReport) -> Option<SignatureMatchReport> {
        if self.plugins.is_empty() {
            return None;
        }

        let target_hashes = collect_report_method_hashes(report, None);
        let target_classes = collect_classes_from_keys(target_hashes.keys());
        let total_target_methods = target_hashes.len();
        let target_name_meaningful = is_meaningful_plugin_name(&report.metadata.name);

        let mut best_candidate: Option<(bool, SignatureMatchReport)> = None;

        for baseline in &self.plugins {
            let exact_sha = !baseline.sha256.is_empty()
                && baseline.sha256.eq_ignore_ascii_case(&report.metadata.sha256);
            let name_match = target_name_meaningful
                && is_meaningful_plugin_name(&baseline.name)
                && baseline.name.eq_ignore_ascii_case(&report.metadata.name);

            let mut report_match =
                compare_exact_keys(baseline, &target_hashes, &target_classes, exact_sha);

            // If exact key overlap is below threshold, attempt relocation-resilient comparison
            // by matching `(simple_class_name, method_name, descriptor, hash)`.
            if !exact_sha && report_match.match_percent < MIN_OVERLAP_PERCENT {
                let reloc_match =
                    compare_relocated_keys(baseline, &target_hashes, &target_classes);
                if reloc_match.match_percent > report_match.match_percent {
                    report_match = reloc_match;
                }
            }

            let qualifies =
                exact_sha || name_match || report_match.match_percent >= MIN_OVERLAP_PERCENT;
            if !qualifies {
                continue;
            }

            // Ensure an exact SHA-256 match with 0 methods still reports 100.0%.
            if exact_sha && total_target_methods == 0 {
                report_match.match_percent = 100.0;
            }

            let replace = match &best_candidate {
                None => true,
                Some((best_exact_sha, best_rep)) => {
                    if exact_sha != *best_exact_sha {
                        exact_sha
                    } else if (report_match.match_percent - best_rep.match_percent).abs() > 1e-9 {
                        report_match.match_percent > best_rep.match_percent
                    } else {
                        report_match.matched_methods > best_rep.matched_methods
                    }
                }
            };

            if replace {
                best_candidate = Some((exact_sha, report_match));
            }
        }

        best_candidate.map(|(_, rep)| rep)
    }
}

/// Produces a deterministic normalized signature of a method's semantic bytecode.
///
/// Strips constant pool indices and offsets, keeps normalized `calls` (`opcode owner.name:desc`,
/// replacing any relocated prefix matching `package_prefix_to_strip` with `<REL>/`) plus the
/// opcode mnemonic skeleton extracted from `method.disassembly` and normalized `method.descriptor`,
/// hashed via SHA-256 and truncated to 16 lowercase hex characters.
pub fn normalize_method_fingerprint(
    cls: &ClassDetail,
    method: &MethodSummary,
    package_prefix_to_strip: Option<&str>,
) -> String {
    let norm_prefix = package_prefix_to_strip
        .map(normalize_package_prefix)
        .filter(|p| !p.is_empty());
    let norm_self = normalize_class_name(&cls.name, norm_prefix.as_deref());

    let mut hasher = Sha256::new();

    // 1. Normalized method descriptor & native flag
    let norm_method_desc =
        normalize_descriptor(&method.descriptor, norm_prefix.as_deref());
    hasher.update(b"desc:");
    hasher.update(norm_method_desc.as_bytes());
    hasher.update(b"\n");

    if method.is_native {
        hasher.update(b"native:true\n");
    }

    // 2. Normalized call sequence: `opcode owner.name:desc`
    hasher.update(b"calls:\n");
    for call in &method.calls {
        let norm_owner = if call.is_dynamic && call.owner.starts_with("bsm#") {
            "bsm".to_string()
        } else {
            let candidate = normalize_class_name(&call.owner, norm_prefix.as_deref());
            if candidate == norm_self {
                "<SELF>".to_string()
            } else {
                candidate
            }
        };
        let norm_call_desc = normalize_descriptor(&call.descriptor, norm_prefix.as_deref());
        let line = format!(
            "{} {}.{}:{}\n",
            call.opcode.to_ascii_lowercase(),
            norm_owner,
            call.name,
            norm_call_desc
        );
        hasher.update(line.as_bytes());
    }

    // 3. Opcode mnemonic skeleton extracted from disassembly (offsets & CP indices stripped)
    hasher.update(b"ops:\n");
    let mut first_op = true;
    for raw_line in &method.disassembly {
        if let Some(mnemonic) = extract_opcode_mnemonic(raw_line) {
            if !first_op {
                hasher.update(b",");
            }
            first_op = false;
            hasher.update(mnemonic.as_bytes());
        }
    }
    hasher.update(b"\n");

    let digest = hasher.finalize();
    let full_hex = hex::encode(digest);
    full_hex[..16].to_string()
}

fn collect_report_method_hashes(
    report: &ScanReport,
    package_prefix_to_strip: Option<&str>,
) -> BTreeMap<String, String> {
    let norm_prefix = package_prefix_to_strip
        .map(normalize_package_prefix)
        .filter(|p| !p.is_empty());

    let mut map = BTreeMap::new();
    for cls in &report.classes {
        let norm_cls = normalize_class_name(&cls.name, norm_prefix.as_deref());
        for method in &cls.methods {
            let norm_desc = normalize_descriptor(&method.descriptor, norm_prefix.as_deref());
            let key = format!("{}::{}:{}", norm_cls, method.name, norm_desc);
            let hash = normalize_method_fingerprint(cls, method, norm_prefix.as_deref());
            map.insert(key, hash);
        }
    }
    map
}

fn compare_exact_keys(
    baseline: &TrustedPluginSignature,
    target_hashes: &BTreeMap<String, String>,
    target_classes: &BTreeSet<String>,
    exact_sha: bool,
) -> SignatureMatchReport {
    let baseline_classes: HashSet<&str> = baseline
        .method_hashes
        .keys()
        .filter_map(|k| class_part(k))
        .collect();

    let total_target_methods = target_hashes.len();
    let mut matched_methods = 0usize;
    let mut added_or_tampered_methods = Vec::new();

    for (key, target_hash) in target_hashes {
        match baseline.method_hashes.get(key) {
            Some(base_hash) if base_hash == target_hash => {
                matched_methods += 1;
            }
            _ => {
                added_or_tampered_methods.push(key.clone());
            }
        }
    }

    let unexpected_classes: Vec<String> = target_classes
        .iter()
        .filter(|c| !baseline_classes.contains(c.as_str()))
        .cloned()
        .collect();

    let match_percent = if total_target_methods == 0 {
        if exact_sha {
            100.0
        } else {
            0.0
        }
    } else {
        (matched_methods as f64 * 100.0) / (total_target_methods as f64)
    };

    SignatureMatchReport {
        matched_baseline_name: baseline.name.clone(),
        matched_baseline_version: baseline.version.clone(),
        baseline_sha256: baseline.sha256.clone(),
        match_percent,
        matched_methods,
        total_target_methods,
        added_or_tampered_methods,
        unexpected_classes,
    }
}

fn compare_relocated_keys(
    baseline: &TrustedPluginSignature,
    target_hashes: &BTreeMap<String, String>,
    target_classes: &BTreeSet<String>,
) -> SignatureMatchReport {
    // Map `(simple_class::method:desc)` -> set of known hashes in baseline.
    let mut baseline_simple_map: HashMap<String, HashSet<&str>> = HashMap::new();
    let mut baseline_simple_classes: HashSet<&str> = HashSet::new();

    for (key, hash) in &baseline.method_hashes {
        if let Some(cls) = class_part(key) {
            baseline_simple_classes.insert(simple_class_name(cls));
        }
        if let Some(simple_key) = to_simple_method_key(key) {
            baseline_simple_map
                .entry(simple_key)
                .or_default()
                .insert(hash.as_str());
        }
    }

    let total_target_methods = target_hashes.len();
    let mut matched_methods = 0usize;
    let mut added_or_tampered_methods = Vec::new();

    for (key, target_hash) in target_hashes {
        let matched = to_simple_method_key(key)
            .and_then(|sk| baseline_simple_map.get(&sk))
            .is_some_and(|hashes| hashes.contains(target_hash.as_str()));

        if matched {
            matched_methods += 1;
        } else {
            added_or_tampered_methods.push(key.clone());
        }
    }

    let unexpected_classes: Vec<String> = target_classes
        .iter()
        .filter(|c| !baseline_simple_classes.contains(simple_class_name(c)))
        .cloned()
        .collect();

    let match_percent = if total_target_methods == 0 {
        0.0
    } else {
        (matched_methods as f64 * 100.0) / (total_target_methods as f64)
    };

    SignatureMatchReport {
        matched_baseline_name: baseline.name.clone(),
        matched_baseline_version: baseline.version.clone(),
        baseline_sha256: baseline.sha256.clone(),
        match_percent,
        matched_methods,
        total_target_methods,
        added_or_tampered_methods,
        unexpected_classes,
    }
}

fn normalize_package_prefix(prefix: &str) -> String {
    prefix
        .trim()
        .replace('.', "/")
        .trim_matches('/')
        .to_string()
}

fn normalize_class_name(raw: &str, norm_prefix: Option<&str>) -> String {
    let cleaned = raw
        .trim()
        .trim_end_matches(".class")
        .replace('.', "/")
        .trim_start_matches('/')
        .to_string();

    if let Some(prefix) = norm_prefix.filter(|p| !p.is_empty()) {
        if let Some(rest) = cleaned.strip_prefix(prefix) {
            if let Some(stripped) = rest.strip_prefix('/') {
                return format!("<REL>/{}", stripped);
            }
            if rest.is_empty() {
                return "<REL>".to_string();
            }
        }
    }

    cleaned
}

fn normalize_descriptor(desc: &str, norm_prefix: Option<&str>) -> String {
    let Some(prefix) = norm_prefix else {
        return desc.to_string();
    };
    if prefix.is_empty() {
        return desc.to_string();
    }
    let needle = format!("L{}/", prefix);
    desc.replace(&needle, "L<REL>/")
}

/// Extracts just the lowercase opcode mnemonic from a disassembly line,
/// stripping bytecode offsets, operands, jump targets, and constant pool indices.
fn extract_opcode_mnemonic(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("...") {
        return None;
    }

    // Strip leading offset prefix such as `0004: `
    let body = match trimmed.find(':') {
        Some(idx) if trimmed[..idx].chars().all(|c| c.is_ascii_digit()) => trimmed[idx + 1..].trim(),
        _ => trimmed,
    };

    if body.is_empty() {
        return None;
    }

    // Take only the leading opcode mnemonic token (stopping before whitespace, `(`, `{`, `#`).
    let token: String = body
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '(' && *c != '{' && *c != '#')
        .collect();

    if token.is_empty() {
        None
    } else {
        Some(token.to_ascii_lowercase())
    }
}

fn class_part(method_key: &str) -> Option<&str> {
    method_key.split_once("::").map(|(cls, _)| cls)
}

fn simple_class_name(internal_class: &str) -> &str {
    internal_class
        .rsplit('/')
        .next()
        .unwrap_or(internal_class)
}

fn to_simple_method_key(method_key: &str) -> Option<String> {
    let (cls, rest) = method_key.split_once("::")?;
    Some(format!("{}::{}", simple_class_name(cls), rest))
}

fn collect_classes_from_keys<'a, I>(keys: I) -> BTreeSet<String>
where
    I: Iterator<Item = &'a String>,
{
    keys.filter_map(|k| class_part(k).map(ToString::to_string))
        .collect()
}

fn is_meaningful_plugin_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{JarMetadata, MethodCall, RiskLevel};

    fn make_method(
        name: &str,
        desc: &str,
        calls: Vec<MethodCall>,
        disassembly: Vec<&str>,
    ) -> MethodSummary {
        MethodSummary {
            name: name.to_string(),
            descriptor: desc.to_string(),
            access_flags: vec!["public".to_string()],
            annotations: Vec::new(),
            calls,
            strings_referenced: Vec::new(),
            instruction_count: disassembly.len(),
            disassembly: disassembly.into_iter().map(String::from).collect(),
            is_native: false,
            has_xor_ops: false,
            epoch_literals: Vec::new(),
            has_lcmp: false,
            bitwise_ops: 0,
            array_ops: 0,
            has_backward_branch: false,
            pre_super_invokestatic: Vec::new(),
        }
    }

    fn make_class(name: &str, methods: Vec<MethodSummary>) -> ClassDetail {
        ClassDetail {
            name: name.to_string(),
            package_name: name
                .rsplit_once('/')
                .map(|(p, _)| p.replace('/', "."))
                .unwrap_or_else(|| "(default)".to_string()),
            simple_name: name
                .rsplit('/')
                .next()
                .unwrap_or(name)
                .to_string(),
            super_name: Some("java/lang/Object".to_string()),
            interfaces: Vec::new(),
            access_flags: vec!["public".to_string()],
            major_version: 61,
            is_shaded: false,
            shaded_library: None,
            annotations: Vec::new(),
            fields: Vec::new(),
            methods,
            constant_strings: Vec::new(),
            decoded_strings: Vec::new(),
            entropy: 3.1,
            obfuscation_signals: Vec::new(),
            source_entry: format!("{}.class", name),
            custom_indy_bootstraps: Vec::new(),
            has_condy: false,
            condy_bootstraps: Vec::new(),
            this_class_mismatch: None,
            parse_fallback_used: false,
        }
    }

    fn make_report(name: &str, version: &str, sha: &str, classes: Vec<ClassDetail>) -> ScanReport {
        ScanReport {
            metadata: JarMetadata {
                name: name.to_string(),
                version: version.to_string(),
                authors: vec!["Test".to_string()],
                description: None,
                platform: Platform::Paper,
                entrypoint: None,
                dependencies: Vec::new(),
                soft_dependencies: Vec::new(),
                manifest_main_class: None,
                metadata_source: Some("plugin.yml".to_string()),
                file_name: format!("{}-{}.jar", name, version),
                file_path: format!("{}-{}.jar", name, version),
                file_size: 1024,
                sha256: sha.to_string(),
                total_entries: classes.len(),
                class_count: classes.len(),
                primary_class_count: classes.len(),
                shaded_class_count: 0,
                resource_count: 1,
            },
            risk_score: 0,
            risk_level: RiskLevel::Safe,
            capabilities: Vec::new(),
            findings: Vec::new(),
            shaded_libraries: Vec::new(),
            classes,
            decoded_strings: Vec::new(),
            warnings: Vec::new(),
            scanned_at: "2026-01-01T00:00:00Z".to_string(),
            duration_ms: 1,
            signature_match: None,
        }
    }

    #[test]
    fn normalize_fingerprint_strips_offsets_cp_and_relocated_prefix() {
        let call_a = MethodCall {
            opcode: "invokestatic".to_string(),
            owner: "me/orig/lib/Helper".to_string(),
            name: "init".to_string(),
            descriptor: "(Lme/orig/lib/Cfg;)V".to_string(),
            is_dynamic: false,
        };
        let call_b = MethodCall {
            opcode: "invokestatic".to_string(),
            owner: "net/shaded/lib/Helper".to_string(),
            name: "init".to_string(),
            descriptor: "(Lnet/shaded/lib/Cfg;)V".to_string(),
            is_dynamic: false,
        };

        let cls_a = make_class(
            "me/orig/lib/Main",
            vec![make_method(
                "onEnable",
                "(Lme/orig/lib/Ctx;)V",
                vec![call_a],
                vec![
                    "0000: aload_0",
                    "0001: ldc \"hello\"",
                    "0003: invokestatic me/orig/lib/Helper.init:(Lme/orig/lib/Cfg;)V",
                    "0006: return",
                ],
            )],
        );
        let cls_b = make_class(
            "net/shaded/lib/Main",
            vec![make_method(
                "onEnable",
                "(Lnet/shaded/lib/Ctx;)V",
                vec![call_b],
                vec![
                    "0010: aload_0",
                    "0014: ldc #42",
                    "0020: invokestatic net/shaded/lib/Helper.init:(Lnet/shaded/lib/Cfg;)V",
                    "0025: return",
                ],
            )],
        );

        let fp_a = normalize_method_fingerprint(&cls_a, &cls_a.methods[0], Some("me/orig/lib"));
        let fp_b =
            normalize_method_fingerprint(&cls_b, &cls_b.methods[0], Some("net.shaded.lib"));

        assert_eq!(fp_a.len(), 16);
        assert_eq!(fp_a, fp_b);
    }

    #[test]
    fn signature_db_detects_tampered_method_and_unexpected_class() {
        let base_cls1 = make_class(
            "me/lucko/luckperms/Main",
            vec![
                make_method("onEnable", "()V", vec![], vec!["0000: return"]),
                make_method("onDisable", "()V", vec![], vec!["0000: return"]),
            ],
        );
        let base_cls2 = make_class(
            "me/lucko/luckperms/Storage",
            vec![make_method("load", "()V", vec![], vec!["0000: aload_0", "0001: return"])],
        );
        let baseline_report = make_report(
            "LuckPerms",
            "5.4.141",
            "aaaaaaaaaaaaaaaa",
            vec![base_cls1.clone(), base_cls2.clone()],
        );

        let mut db = SignatureDatabase::new();
        db.index_report(&baseline_report);

        // Trojanized version: onEnable modified + 1 unexpected backdoor class injected
        let mut trojan_cls1 = base_cls1;
        trojan_cls1.methods[0].calls.push(MethodCall {
            opcode: "invokeinterface".to_string(),
            owner: "org/bukkit/entity/Player".to_string(),
            name: "setOp".to_string(),
            descriptor: "(Z)V".to_string(),
            is_dynamic: false,
        });
        let backdoor_cls = make_class(
            "com/evil/Backdoor",
            vec![make_method("hack", "()V", vec![], vec!["0000: return"])],
        );

        let target_report = make_report(
            "LuckPerms-Leaked",
            "5.4.141",
            "bbbbbbbbbbbbbbbb",
            vec![trojan_cls1, base_cls2, backdoor_cls],
        );

        let match_rep = db
            .verify_report(&target_report)
            .expect("should match baseline by method overlap >= 30%");

        assert_eq!(match_rep.matched_baseline_name, "LuckPerms");
        assert_eq!(match_rep.matched_baseline_version, "5.4.141");
        assert_eq!(match_rep.matched_methods, 2);
        assert_eq!(match_rep.total_target_methods, 4);
        assert!((match_rep.match_percent - 50.0).abs() < 1e-6);
        assert_eq!(match_rep.unexpected_classes, vec!["com/evil/Backdoor"]);
        assert_eq!(match_rep.added_or_tampered_methods.len(), 2);
        assert!(match_rep
            .added_or_tampered_methods
            .contains(&"me/lucko/luckperms/Main::onEnable:()V".to_string()));
        assert!(match_rep
            .added_or_tampered_methods
            .contains(&"com/evil/Backdoor::hack:()V".to_string()));
    }

    #[test]
    fn signature_db_roundtrip_save_and_load() {
        let cls = make_class(
            "com/example/Demo",
            vec![make_method("run", "()V", vec![], vec!["0000: return"])],
        );
        let report = make_report("DemoPlugin", "1.0.0", "1234567890abcdef", vec![cls]);

        let mut db = SignatureDatabase::new();
        db.index_report(&report);

        let tmp_path = std::env::temp_dir().join("jarguard_test_sigdb.jgdb.json");
        db.save(&tmp_path).expect("save should succeed");
        let loaded = SignatureDatabase::load(&tmp_path).expect("load should succeed");
        let _ = fs::remove_file(&tmp_path);

        assert_eq!(loaded.schema_version, SIGNATURE_DB_SCHEMA_VERSION);
        assert_eq!(loaded.plugins.len(), 1);
        assert_eq!(loaded.plugins[0].name, "DemoPlugin");
        assert_eq!(loaded.plugins[0].method_hashes.len(), 1);
    }
}
