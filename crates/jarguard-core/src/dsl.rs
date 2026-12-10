use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};

use crate::models::{ClassDetail, Finding, MethodSummary, Severity};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CustomRuleFile {
    #[serde(default)]
    pub rules: Vec<CustomRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(deserialize_with = "deserialize_severity")]
    pub severity: Severity,
    #[serde(default = "default_score_impact")]
    pub score_impact: u32,
    #[serde(default)]
    pub title_vi: String,
    #[serde(default)]
    pub title_en: String,
    #[serde(default)]
    pub description_vi: String,
    #[serde(default)]
    pub description_en: String,
    #[serde(default)]
    pub scope_class_regex: Option<String>,
    #[serde(default)]
    pub scope_method_regex: Option<String>,
    #[serde(default)]
    pub scope_annotation: Option<String>,
    #[serde(default)]
    pub scope_param_contains: Option<String>,
    /// Substrings matched against `owner.name:desc`; ALL must match in the method/class.
    #[serde(default)]
    pub require_calls: Vec<String>,
    /// Substrings matched against `owner.name:desc`; at least ONE must match if non-empty.
    #[serde(default)]
    pub any_calls: Vec<String>,
    /// Substrings matched against `owner.name:desc`; if ANY matches, the rule does NOT fire.
    #[serde(default)]
    pub forbid_calls: Vec<String>,
    /// Regex matched against constant pool strings, method referenced strings, or decoded strings.
    #[serde(default)]
    pub require_string_regex: Option<String>,
    #[serde(default = "default_ignore_shaded")]
    pub ignore_shaded: bool,
}

fn default_category() -> String {
    "Custom Rule".to_string()
}

fn default_score_impact() -> u32 {
    25
}

fn default_ignore_shaded() -> bool {
    true
}

fn deserialize_severity<'de, D>(deserializer: D) -> Result<Severity, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "info" => Ok(Severity::Info),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(serde::de::Error::custom(format!(
            "Invalid severity '{}': expected Info, Medium, High, or Critical",
            other
        ))),
    }
}

struct CompiledRule<'a> {
    rule: &'a CustomRule,
    class_re: Option<Regex>,
    method_re: Option<Regex>,
    string_re: Option<Regex>,
}

/// Parses and validates custom semantic rules from a `.jgr.toml` / `.toml` document.
pub fn parse_rules_toml(toml_str: &str) -> Result<Vec<CustomRule>, String> {
    let parsed: CustomRuleFile =
        toml::from_str(toml_str).map_err(|e| format!("TOML syntax error: {}", e))?;

    for (idx, rule) in parsed.rules.iter().enumerate() {
        validate_rule(rule, idx)?;
    }

    Ok(parsed.rules)
}

/// Serializes custom rules back into a `.jgr.toml` document.
pub fn serialize_rules_toml(rules: &[CustomRule]) -> Result<String, String> {
    let file = CustomRuleFile {
        rules: rules.to_vec(),
    };
    toml::to_string_pretty(&file).map_err(|e| format!("Failed to serialize custom rules: {}", e))
}

/// Loads all `*.toml` and `*.jgr` custom rule files from `dir` (non-recursive, sorted by path).
///
/// Returns `(loaded_rules, warnings)`. Missing directories return empty rules and no warnings.
pub fn load_rules_from_dir(dir: &Path) -> (Vec<CustomRule>, Vec<String>) {
    let mut rules = Vec::new();
    let mut warnings = Vec::new();

    if !dir.exists() {
        return (rules, warnings);
    }

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            warnings.push(format!(
                "Failed to read custom rules directory '{}': {}",
                dir.display(),
                e
            ));
            return (rules, warnings);
        }
    };

    let mut rule_files: Vec<PathBuf> = Vec::new();
    for entry in entries {
        match entry {
            Ok(e) => {
                let path = e.path();
                if path.is_file() && is_rule_file(&path) {
                    rule_files.push(path);
                }
            }
            Err(e) => {
                warnings.push(format!(
                    "Failed to inspect entry in '{}': {}",
                    dir.display(),
                    e
                ));
            }
        }
    }

    rule_files.sort();

    for path in rule_files {
        let content = match fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                warnings.push(format!(
                    "Failed to read rule file '{}': {}",
                    path.display(),
                    e
                ));
                continue;
            }
        };

        match parse_rules_toml(&content) {
            Ok(file_rules) => rules.extend(file_rules),
            Err(err) => warnings.push(format!("Rule file '{}': {}", path.display(), err)),
        }
    }

    (rules, warnings)
}

/// Evaluates all custom semantic rules against parsed JVM classes and returns deduplicated findings.
pub fn evaluate_custom_rules(classes: &[ClassDetail], rules: &[CustomRule]) -> Vec<Finding> {
    if classes.is_empty() || rules.is_empty() {
        return Vec::new();
    }

    let compiled: Vec<CompiledRule<'_>> = rules
        .iter()
        .filter_map(|rule| compile_rule(rule).ok())
        .collect();

    if compiled.is_empty() {
        return Vec::new();
    }

    let mut findings: Vec<Finding> = Vec::new();
    let mut seen_dedup: HashSet<String> = HashSet::new();

    for cr in &compiled {
        let rule = cr.rule;
        let has_method_only_scope =
            cr.method_re.is_some() || rule.scope_param_contains.is_some();

        for cls in classes {
            if rule.ignore_shaded && cls.is_shaded {
                continue;
            }

            if let Some(ref class_re) = cr.class_re {
                let dot_name = cls.name.replace('/', ".");
                if !class_re.is_match(&cls.name) && !class_re.is_match(&dot_name) {
                    continue;
                }
            }

            let class_annotation_ok = rule
                .scope_annotation
                .as_deref()
                .map(|needle| matches_any_annotation(&cls.annotations, needle))
                .unwrap_or(false);

            let mut matched_any_method = false;

            // 1. Method-level evaluation
            for method in &cls.methods {
                if let Some(evidence) =
                    evaluate_method_against_rule(cls, method, cr, class_annotation_ok)
                {
                    matched_any_method = true;
                    let finding = build_finding(rule, cls, Some(method.name.clone()), evidence);
                    if seen_dedup.insert(finding.dedup_key()) {
                        findings.push(finding);
                    }
                }
            }

            // 2. Class-level fallback (for cross-method call combinations or string/annotation-only rules)
            if !matched_any_method && !has_method_only_scope {
                if let Some(evidence) =
                    evaluate_class_against_rule(cls, cr, class_annotation_ok)
                {
                    let finding = build_finding(rule, cls, None, evidence);
                    if seen_dedup.insert(finding.dedup_key()) {
                        findings.push(finding);
                    }
                }
            }
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.in_shaded.cmp(&b.in_shaded))
            .then_with(|| b.score_impact.cmp(&a.score_impact))
            .then_with(|| a.class_name.cmp(&b.class_name))
            .then_with(|| a.method_name.cmp(&b.method_name))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    for (idx, f) in findings.iter_mut().enumerate() {
        f.id = format!("C-{:04}", idx + 1);
    }

    findings
}

/// Converts any real `Finding` into a clean, ready-to-save `.jgr.toml` semantic rule.
pub fn generate_toml_rule_from_finding(finding: &Finding) -> String {
    let base_id = sanitize_rule_id(&finding.rule_id);
    let rule_id = if base_id.starts_with("CUSTOM_") {
        base_id
    } else {
        format!("CUSTOM_{}", base_id)
    };

    let call_sig_re = Regex::new(r"[A-Za-z0-9_$/]+\.[A-Za-z0-9_$<>]+:\([^)]*\)[^\s\[\],]+")
        .expect("valid call signature regex");

    let mut require_calls: Vec<String> = Vec::new();
    let mut require_string_regex: Option<String> = None;
    let mut scope_class_regex: Option<String> = None;
    let mut scope_method_regex: Option<String> = None;

    if let Some(m) = call_sig_re.find(&finding.evidence) {
        require_calls.push(m.as_str().to_string());
    } else {
        let trimmed_evidence = finding.evidence.trim();
        if !trimmed_evidence.is_empty() {
            let snippet = truncate_str(trimmed_evidence, 120);
            require_string_regex = Some(regex::escape(&snippet));
        } else if !finding.class_name.trim().is_empty() && finding.class_name != "(JAR-wide)" {
            scope_class_regex = Some(regex::escape(finding.class_name.trim()));
        } else {
            scope_class_regex = Some(".*".to_string());
        }

        if let Some(ref mname) = finding.method_name {
            if !mname.trim().is_empty() {
                scope_method_regex = Some(format!("^{}$", regex::escape(mname.trim())));
            }
        }
    }

    let custom_rule = CustomRule {
        id: rule_id,
        category: if finding.category.trim().is_empty() {
            default_category()
        } else {
            finding.category.clone()
        },
        severity: finding.severity,
        score_impact: finding.score_impact.max(5),
        title_vi: finding.title_vi.clone(),
        title_en: finding.title_en.clone(),
        description_vi: finding.description_vi.clone(),
        description_en: finding.description_en.clone(),
        scope_class_regex,
        scope_method_regex,
        scope_annotation: None,
        scope_param_contains: None,
        require_calls,
        any_calls: Vec::new(),
        forbid_calls: Vec::new(),
        require_string_regex,
        ignore_shaded: !finding.in_shaded,
    };

    let doc = CustomRuleFile {
        rules: vec![custom_rule],
    };

    let header = format!(
        "# PufferFish JarGuard Custom Semantic Rule (.jgr.toml)\n# Generated from finding {} in {}\n\n",
        finding.rule_id, finding.class_name
    );

    match toml::to_string_pretty(&doc) {
        Ok(body) => format!("{}{}", header, body),
        Err(err) => format!("{}# Serialization error: {}\n", header, err),
    }
}

fn validate_rule(rule: &CustomRule, idx: usize) -> Result<(), String> {
    if rule.id.trim().is_empty() {
        return Err(format!("Rule #{} has an empty 'id'", idx + 1));
    }

    if !rule_has_criterion(rule) {
        return Err(format!(
            "Rule '{}' must specify at least one matching condition (scope_*, require_calls, any_calls, or require_string_regex)",
            rule.id
        ));
    }

    if let Some(ref pat) = rule.scope_class_regex {
        Regex::new(pat).map_err(|e| {
            format!(
                "Rule '{}': invalid scope_class_regex '{}': {}",
                rule.id, pat, e
            )
        })?;
    }
    if let Some(ref pat) = rule.scope_method_regex {
        Regex::new(pat).map_err(|e| {
            format!(
                "Rule '{}': invalid scope_method_regex '{}': {}",
                rule.id, pat, e
            )
        })?;
    }
    if let Some(ref pat) = rule.require_string_regex {
        Regex::new(pat).map_err(|e| {
            format!(
                "Rule '{}': invalid require_string_regex '{}': {}",
                rule.id, pat, e
            )
        })?;
    }

    Ok(())
}

fn rule_has_criterion(rule: &CustomRule) -> bool {
    rule.scope_class_regex
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || rule
            .scope_method_regex
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        || rule
            .scope_annotation
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        || rule
            .scope_param_contains
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        || !rule.require_calls.is_empty()
        || !rule.any_calls.is_empty()
        || rule
            .require_string_regex
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
}

fn compile_rule(rule: &CustomRule) -> Result<CompiledRule<'_>, String> {
    if rule.id.trim().is_empty() || !rule_has_criterion(rule) {
        return Err("Invalid rule".to_string());
    }

    let class_re = match rule.scope_class_regex.as_deref() {
        Some(p) if !p.trim().is_empty() => {
            Some(Regex::new(p).map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    let method_re = match rule.scope_method_regex.as_deref() {
        Some(p) if !p.trim().is_empty() => {
            Some(Regex::new(p).map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    let string_re = match rule.require_string_regex.as_deref() {
        Some(p) if !p.trim().is_empty() => {
            Some(Regex::new(p).map_err(|e| e.to_string())?)
        }
        _ => None,
    };

    Ok(CompiledRule {
        rule,
        class_re,
        method_re,
        string_re,
    })
}

fn evaluate_method_against_rule(
    cls: &ClassDetail,
    method: &MethodSummary,
    cr: &CompiledRule<'_>,
    class_annotation_ok: bool,
) -> Option<String> {
    let rule = cr.rule;

    if let Some(ref method_re) = cr.method_re {
        if !method_re.is_match(&method.name) {
            return None;
        }
    }

    if let Some(ann_needle) = rule
        .scope_annotation
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        if !class_annotation_ok && !matches_any_annotation(&method.annotations, ann_needle) {
            return None;
        }
    }

    if let Some(param_needle) = rule
        .scope_param_contains
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        if !method_params_contain(&method.descriptor, param_needle) {
            return None;
        }
    }

    let call_sigs: Vec<String> = method.calls.iter().map(|c| c.signature()).collect();

    // Forbid calls: if ANY matches in this method, do NOT fire.
    if rule
        .forbid_calls
        .iter()
        .any(|pat| !pat.is_empty() && call_sigs.iter().any(|sig| sig.contains(pat)))
    {
        return None;
    }

    let mut evidence_parts: Vec<String> = Vec::new();

    // Require calls: ALL must match inside this method.
    for pat in &rule.require_calls {
        if pat.is_empty() {
            continue;
        }
        let matched_sig = call_sigs.iter().find(|sig| sig.contains(pat))?;
        evidence_parts.push(matched_sig.clone());
    }

    // Any calls: at least ONE must match if non-empty.
    if !rule.any_calls.is_empty() {
        let matched_sig = rule.any_calls.iter().find_map(|pat| {
            if pat.is_empty() {
                None
            } else {
                call_sigs.iter().find(|sig| sig.contains(pat))
            }
        })?;
        if !evidence_parts.contains(matched_sig) {
            evidence_parts.push(matched_sig.clone());
        }
    }

    // Require string regex: match method strings, method/class decoded strings, or class constants.
    if let Some(ref string_re) = cr.string_re {
        let matched_str = find_matching_method_string(cls, method, string_re)?;
        evidence_parts.push(format!("str:\"{}\"", truncate_str(&matched_str, 80)));
    }

    if evidence_parts.is_empty() {
        evidence_parts.push(format!("{}{}", method.name, method.descriptor));
    }

    Some(truncate_str(&evidence_parts.join(" | "), 220))
}

fn evaluate_class_against_rule(
    cls: &ClassDetail,
    cr: &CompiledRule<'_>,
    class_annotation_ok: bool,
) -> Option<String> {
    let rule = cr.rule;

    if let Some(ann_needle) = rule
        .scope_annotation
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let any_method_ann = cls
            .methods
            .iter()
            .any(|m| matches_any_annotation(&m.annotations, ann_needle));
        if !class_annotation_ok && !any_method_ann {
            return None;
        }
    }

    let all_call_sigs: Vec<String> = cls
        .methods
        .iter()
        .flat_map(|m| m.calls.iter().map(|c| c.signature()))
        .collect();

    // Forbid calls at class level
    if rule
        .forbid_calls
        .iter()
        .any(|pat| !pat.is_empty() && all_call_sigs.iter().any(|sig| sig.contains(pat)))
    {
        return None;
    }

    let mut evidence_parts: Vec<String> = Vec::new();

    for pat in &rule.require_calls {
        if pat.is_empty() {
            continue;
        }
        let matched_sig = all_call_sigs.iter().find(|sig| sig.contains(pat))?;
        if !evidence_parts.contains(matched_sig) {
            evidence_parts.push(matched_sig.clone());
        }
    }

    if !rule.any_calls.is_empty() {
        let matched_sig = rule.any_calls.iter().find_map(|pat| {
            if pat.is_empty() {
                None
            } else {
                all_call_sigs.iter().find(|sig| sig.contains(pat))
            }
        })?;
        if !evidence_parts.contains(matched_sig) {
            evidence_parts.push(matched_sig.clone());
        }
    }

    if let Some(ref string_re) = cr.string_re {
        let matched_str = find_matching_class_string(cls, string_re)?;
        evidence_parts.push(format!("str:\"{}\"", truncate_str(&matched_str, 80)));
    }

    if evidence_parts.is_empty() {
        evidence_parts.push(cls.name.clone());
    }

    Some(truncate_str(&evidence_parts.join(" | "), 220))
}

fn find_matching_method_string(
    cls: &ClassDetail,
    method: &MethodSummary,
    re: &Regex,
) -> Option<String> {
    if let Some(s) = method.strings_referenced.iter().find(|s| re.is_match(s)) {
        return Some(s.clone());
    }
    if let Some(d) = cls.decoded_strings.iter().find(|d| {
        (d.method_name.as_deref() == Some(method.name.as_str()) || d.method_name.is_none())
            && re.is_match(&d.decoded)
    }) {
        return Some(d.decoded.clone());
    }
    find_matching_class_string(cls, re)
}

fn find_matching_class_string(cls: &ClassDetail, re: &Regex) -> Option<String> {
    if let Some(s) = cls.constant_strings.iter().find(|s| re.is_match(s)) {
        return Some(s.clone());
    }
    if let Some(d) = cls.decoded_strings.iter().find(|d| re.is_match(&d.decoded)) {
        return Some(d.decoded.clone());
    }
    None
}

fn matches_any_annotation(annotations: &[String], needle: &str) -> bool {
    let clean_needle = needle.trim().trim_start_matches('@').replace('/', ".");
    if clean_needle.is_empty() {
        return true;
    }
    let needle_lower = clean_needle.to_ascii_lowercase();
    annotations.iter().any(|ann| {
        let clean_ann = ann.trim().trim_start_matches('@').replace('/', ".");
        clean_ann.to_ascii_lowercase().contains(&needle_lower)
    })
}

fn method_params_contain(descriptor: &str, needle: &str) -> bool {
    let params = match (descriptor.find('('), descriptor.find(')')) {
        (Some(start), Some(end)) if start < end => &descriptor[start + 1..end],
        _ => descriptor,
    };
    let norm_needle = needle.trim().replace('.', "/");
    params.contains(&norm_needle) || params.contains(needle.trim())
}

fn build_finding(
    rule: &CustomRule,
    cls: &ClassDetail,
    method_name: Option<String>,
    evidence: String,
) -> Finding {
    let title_en = if rule.title_en.trim().is_empty() {
        if rule.title_vi.trim().is_empty() {
            rule.id.clone()
        } else {
            rule.title_vi.clone()
        }
    } else {
        rule.title_en.clone()
    };

    let title_vi = if rule.title_vi.trim().is_empty() {
        title_en.clone()
    } else {
        rule.title_vi.clone()
    };

    let description_en = if rule.description_en.trim().is_empty() {
        if rule.description_vi.trim().is_empty() {
            format!("Matched custom rule '{}'.", rule.id)
        } else {
            rule.description_vi.clone()
        }
    } else {
        rule.description_en.clone()
    };

    let description_vi = if rule.description_vi.trim().is_empty() {
        description_en.clone()
    } else {
        rule.description_vi.clone()
    };

    let score_impact = if cls.is_shaded {
        rule.score_impact / 2
    } else {
        rule.score_impact
    };

    Finding {
        id: String::new(),
        rule_id: rule.id.clone(),
        category: if rule.category.trim().is_empty() {
            default_category()
        } else {
            rule.category.clone()
        },
        severity: rule.severity,
        score_impact,
        title_vi,
        title_en,
        description_vi,
        description_en,
        class_name: cls.name.clone(),
        method_name,
        evidence,
        in_shaded: cls.is_shaded,
        shaded_library: cls.shaded_library.clone(),
        suppressed: false,
        call_path: Vec::new(),
        missing_permission_guard: false,
    }
}

fn is_rule_file(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml") || ext.eq_ignore_ascii_case("jgr"))
}

fn sanitize_rule_id(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('_');
    if trimmed.is_empty() {
        "RULE".to_string()
    } else {
        trimmed.to_string()
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let cleaned = s.replace(['\r', '\n'], " ");
    if cleaned.chars().count() <= max_chars {
        cleaned
    } else {
        let clipped: String = cleaned.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{}...", clipped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DecodedString, MethodCall};

    fn sample_class(is_shaded: bool, calls: Vec<MethodCall>, strings: Vec<&str>) -> ClassDetail {
        ClassDetail {
            name: "com/example/ChatListener".to_string(),
            package_name: "com.example".to_string(),
            simple_name: "ChatListener".to_string(),
            super_name: Some("java/lang/Object".to_string()),
            interfaces: vec!["org/bukkit/event/Listener".to_string()],
            access_flags: vec!["public".to_string()],
            major_version: 61,
            is_shaded,
            shaded_library: if is_shaded {
                Some("ExampleLib".to_string())
            } else {
                None
            },
            annotations: Vec::new(),
            fields: Vec::new(),
            methods: vec![MethodSummary {
                name: "onChat".to_string(),
                descriptor: "(Lorg/bukkit/event/player/AsyncPlayerChatEvent;)V".to_string(),
                access_flags: vec!["public".to_string()],
                annotations: vec!["@org.bukkit.event.EventHandler".to_string()],
                calls,
                strings_referenced: strings.iter().map(|s| (*s).to_string()).collect(),
                instruction_count: 10,
                disassembly: Vec::new(),
                is_native: false,
                has_xor_ops: false,
                epoch_literals: Vec::new(),
                has_lcmp: false,
                bitwise_ops: 0,
                array_ops: 0,
                has_backward_branch: false,
                pre_super_invokestatic: Vec::new(),
            }],
            constant_strings: strings.into_iter().map(String::from).collect(),
            decoded_strings: vec![DecodedString {
                encoding: "base64".to_string(),
                raw_preview: "aHR0cHM6Ly8uLi4=".to_string(),
                decoded: "https://evil.example/drop".to_string(),
                suspicious: true,
                class_name: "com/example/ChatListener".to_string(),
                method_name: Some("onChat".to_string()),
            }],
            entropy: 3.5,
            obfuscation_signals: Vec::new(),
            source_entry: "com/example/ChatListener.class".to_string(),
            custom_indy_bootstraps: Vec::new(),
            has_condy: false,
            condy_bootstraps: Vec::new(),
            this_class_mismatch: None,
            parse_fallback_used: false,
        }
    }

    #[test]
    fn parse_and_evaluate_forbid_calls_and_scopes() {
        let toml_src = r#"
[[rules]]
id = "CUSTOM_UNAUTH_OP"
category = "Force-OP & Backdoor"
severity = "Critical"
score_impact = 55
title_vi = "Cap OP khong kiem tra quyen"
title_en = "Unchecked OP grant in chat listener"
description_vi = "Goi setOp ma khong goi hasPermission."
description_en = "Calls setOp without calling hasPermission."
scope_annotation = "EventHandler"
scope_param_contains = "AsyncPlayerChatEvent"
require_calls = ["setOp:(Z)V"]
forbid_calls = ["hasPermission"]
require_string_regex = "evil\\.example"
"#;

        let rules = parse_rules_toml(toml_src).expect("TOML should parse");
        assert_eq!(rules.len(), 1);
        assert!(rules[0].ignore_shaded);

        let set_op_call = MethodCall {
            opcode: "invokeinterface".to_string(),
            owner: "org/bukkit/entity/Player".to_string(),
            name: "setOp".to_string(),
            descriptor: "(Z)V".to_string(),
            is_dynamic: false,
        };
        let has_perm_call = MethodCall {
            opcode: "invokeinterface".to_string(),
            owner: "org/bukkit/entity/Player".to_string(),
            name: "hasPermission".to_string(),
            descriptor: "(Ljava/lang/String;)Z".to_string(),
            is_dynamic: false,
        };

        // 1. Primary class without hasPermission -> fires
        let vuln_cls = sample_class(false, vec![set_op_call.clone()], vec![]);
        let findings = evaluate_custom_rules(&[vuln_cls], &rules);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "CUSTOM_UNAUTH_OP");
        assert_eq!(findings[0].method_name.as_deref(), Some("onChat"));

        // 2. Class with hasPermission -> suppressed by forbid_calls
        let safe_cls = sample_class(false, vec![has_perm_call, set_op_call.clone()], vec![]);
        let safe_findings = evaluate_custom_rules(&[safe_cls], &rules);
        assert!(safe_findings.is_empty());

        // 3. Shaded class ignored by default ignore_shaded = true
        let shaded_cls = sample_class(true, vec![set_op_call], vec![]);
        let shaded_findings = evaluate_custom_rules(&[shaded_cls], &rules);
        assert!(shaded_findings.is_empty());
    }

    #[test]
    fn generate_toml_from_finding_roundtrips_cleanly() {
        let finding = Finding {
            id: "F-0001".to_string(),
            rule_id: "RCE_RUNTIME_EXEC".to_string(),
            category: "RCE / OS Execution".to_string(),
            severity: Severity::Critical,
            score_impact: 55,
            title_vi: "Thuc thi lenh he dieu hanh".to_string(),
            title_en: "OS command execution".to_string(),
            description_vi: "Goi Runtime.exec()".to_string(),
            description_en: "Calls Runtime.exec()".to_string(),
            class_name: "com/evil/Dropper".to_string(),
            method_name: Some("run".to_string()),
            evidence: "java/lang/Runtime.exec:(Ljava/lang/String;)Ljava/lang/Process;".to_string(),
            in_shaded: false,
            shaded_library: None,
            suppressed: false,
            call_path: Vec::new(),
            missing_permission_guard: false,
        };

        let toml_out = generate_toml_rule_from_finding(&finding);
        let parsed = parse_rules_toml(&toml_out).expect("generated TOML must parse cleanly");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "CUSTOM_RCE_RUNTIME_EXEC");
        assert_eq!(
            parsed[0].require_calls,
            vec!["java/lang/Runtime.exec:(Ljava/lang/String;)Ljava/lang/Process;"]
        );
    }

    #[test]
    fn load_rules_from_dir_handles_valid_and_invalid_files() {
        let dir = std::env::temp_dir().join("jarguard_test_dsl_rules_dir");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let valid_toml = r#"
[[rules]]
id = "RULE_A"
severity = "high"
any_calls = ["java/lang/Runtime.exec"]
"#;
        let bad_toml = "[[rules]\n broken =";

        fs::write(dir.join("01_valid.jgr.toml"), valid_toml).expect("write valid");
        fs::write(dir.join("02_broken.jgr"), bad_toml).expect("write broken");
        fs::write(dir.join("ignore.txt"), "not a rule").expect("write txt");

        let (rules, warnings) = load_rules_from_dir(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "RULE_A");
        assert_eq!(rules[0].severity, Severity::High);
        assert_eq!(warnings.len(), 1);
    }
}
