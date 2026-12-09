use std::fs;
use std::path::PathBuf;

use jarguard_core::dsl::{
    load_rules_from_dir, parse_rules_toml, serialize_rules_toml, CustomRule,
};
use jarguard_core::fingerprint::SignatureDatabase;
use jarguard_core::models::{AllowlistConfig, Platform, RiskLevel, ScanReport};
use serde::{Deserialize, Serialize};

const APP_CONFIG_DIR_NAME: &str = "PufferFish-JarGuard";
const MAX_HISTORY_ENTRIES: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub name: String,
    pub version: String,
    pub platform: Platform,
    pub file_name: String,
    pub file_path: String,
    pub sha256: String,
    pub risk_score: u32,
    pub risk_level: RiskLevel,
    pub scanned_at: String,
}

impl From<&ScanReport> for HistoryEntry {
    fn from(r: &ScanReport) -> Self {
        Self {
            name: r.metadata.name.clone(),
            version: r.metadata.version.clone(),
            platform: r.metadata.platform,
            file_name: r.metadata.file_name.clone(),
            file_path: r.metadata.file_path.clone(),
            sha256: r.metadata.sha256.clone(),
            risk_score: r.risk_score,
            risk_level: r.risk_level,
            scanned_at: r.scanned_at.clone(),
        }
    }
}

pub fn config_dir() -> Result<PathBuf, String> {
    let base = dirs::config_dir()
        .or_else(dirs::data_dir)
        .ok_or_else(|| "Unable to locate system config directory".to_string())?;
    let dir = base.join(APP_CONFIG_DIR_NAME);
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| format!("Failed to create config dir: {}", e))?;
    }
    Ok(dir)
}

pub fn custom_rules_dir() -> Result<PathBuf, String> {
    let dir = config_dir()?.join("custom_rules");
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| format!("Failed to create custom_rules dir: {}", e))?;
    }
    Ok(dir)
}

pub fn signature_db_path() -> Result<PathBuf, String> {
    Ok(config_dir()?.join("trusted.jgdb.json"))
}

pub fn load_allowlist() -> Result<AllowlistConfig, String> {
    let path = config_dir()?.join("allowlist.json");
    if !path.exists() {
        return Ok(AllowlistConfig::default());
    }
    let data = fs::read_to_string(&path)
        .map_err(|e| format!("Failed to read allowlist.json: {}", e))?;
    serde_json::from_str(&data).map_err(|e| format!("Invalid allowlist.json: {}", e))
}

pub fn save_allowlist(cfg: &AllowlistConfig) -> Result<(), String> {
    let path = config_dir()?.join("allowlist.json");
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("Failed to serialize allowlist: {}", e))?;
    fs::write(&path, json).map_err(|e| format!("Failed to write allowlist.json: {}", e))
}

pub fn load_custom_rules() -> Result<Vec<CustomRule>, String> {
    let dir = custom_rules_dir()?;
    let (rules, _) = load_rules_from_dir(&dir);
    Ok(rules)
}

pub fn save_custom_rule_toml_file(
    file_name: &str,
    toml_content: &str,
) -> Result<Vec<CustomRule>, String> {
    // Validate syntax strictly before persisting
    let parsed = parse_rules_toml(toml_content)?;
    if parsed.is_empty() {
        return Err("TOML contains no [[rules]] entries".to_string());
    }
    let dir = custom_rules_dir()?;
    let safe_name = sanitize_filename(file_name);
    let final_name = if safe_name.ends_with(".toml") || safe_name.ends_with(".jgr") {
        safe_name
    } else {
        format!("{}.jgr.toml", safe_name)
    };
    fs::write(dir.join(final_name), toml_content)
        .map_err(|e| format!("Failed to write custom rule file: {}", e))?;
    load_custom_rules()
}

pub fn delete_custom_rule_by_id(rule_id: &str) -> Result<Vec<CustomRule>, String> {
    let dir = custom_rules_dir()?;
    let Ok(entries) = fs::read_dir(&dir) else {
        return Ok(Vec::new());
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Ok(content) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(mut rules) = parse_rules_toml(&content) else {
            continue;
        };
        let before = rules.len();
        rules.retain(|r| r.id != rule_id);
        if rules.len() != before {
            if rules.is_empty() {
                let _ = fs::remove_file(&p);
            } else if let Ok(serialized) = serialize_rules_toml(&rules) {
                let _ = fs::write(&p, serialized);
            }
        }
    }
    load_custom_rules()
}

pub fn load_signature_db() -> Result<SignatureDatabase, String> {
    let path = signature_db_path()?;
    if !path.exists() {
        return Ok(SignatureDatabase::new());
    }
    SignatureDatabase::load(&path)
}

pub fn save_signature_db(db: &SignatureDatabase) -> Result<(), String> {
    let path = signature_db_path()?;
    db.save(&path)
}

pub fn load_history() -> Result<Vec<HistoryEntry>, String> {
    let path = config_dir()?.join("history.json");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let data = fs::read_to_string(&path)
        .map_err(|e| format!("Failed to read history.json: {}", e))?;
    serde_json::from_str(&data).map_err(|e| format!("Invalid history.json: {}", e))
}

pub fn record_history(reports: &[ScanReport]) -> Result<(), String> {
    if reports.is_empty() {
        return Ok(());
    }
    let mut history = load_history().unwrap_or_default();
    for r in reports {
        let entry = HistoryEntry::from(r);
        history.retain(|h| h.sha256 != entry.sha256 || h.file_path != entry.file_path);
        history.insert(0, entry);
    }
    history.truncate(MAX_HISTORY_ENTRIES);
    let path = config_dir()?.join("history.json");
    let json = serde_json::to_string_pretty(&history)
        .map_err(|e| format!("Failed to serialize history: {}", e))?;
    fs::write(&path, json).map_err(|e| format!("Failed to write history.json: {}", e))
}

pub fn clear_history_file() -> Result<(), String> {
    let path = config_dir()?.join("history.json");
    if path.exists() {
        fs::write(&path, "[]").map_err(|e| format!("Failed to clear history: {}", e))?;
    }
    Ok(())
}

fn sanitize_filename(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = s.trim_matches('.');
    if trimmed.is_empty() {
        "custom_rule".to_string()
    } else {
        trimmed.to_string()
    }
}
