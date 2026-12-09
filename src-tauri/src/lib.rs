mod storage;

use std::fs;
use std::path::{Path, PathBuf};

use jarguard_core::dsl::{generate_toml_rule_from_finding, CustomRule};
use jarguard_core::fingerprint::SignatureDatabase;
use jarguard_core::models::{AllowlistConfig, DiffReport, Finding, ScanReport};
use jarguard_core::{
    diff_jar_paths, render_diff_markdown, render_html_report, render_markdown_report,
    scan_directory_with_options, scan_jar_path, scan_jar_path_with_options, ScanOptions,
};
use storage::{
    clear_history_file, config_dir, delete_custom_rule_by_id, load_allowlist, load_custom_rules,
    load_history, load_signature_db, record_history, save_allowlist, save_custom_rule_toml_file,
    save_signature_db, HistoryEntry,
};

#[tauri::command]
fn scan_jar(path: String) -> Result<ScanReport, String> {
    eprintln!("[scanner] Scanning single JAR: {}", path);
    let allowlist = load_allowlist().unwrap_or_default();
    let custom_rules = load_custom_rules().unwrap_or_default();
    let sig_db = load_signature_db().ok().filter(|db| !db.plugins.is_empty());
    let opts = ScanOptions {
        allowlist: Some(&allowlist),
        custom_rules: &custom_rules,
        signature_db: sig_db.as_ref(),
    };
    let report = scan_jar_path_with_options(&path, opts).map_err(|e| e.to_string())?;
    let _ = record_history(std::slice::from_ref(&report));
    Ok(report)
}

#[tauri::command]
fn scan_dir(path: String) -> Result<Vec<ScanReport>, String> {
    eprintln!("[scanner] Scanning directory: {}", path);
    let allowlist = load_allowlist().unwrap_or_default();
    let custom_rules = load_custom_rules().unwrap_or_default();
    let sig_db = load_signature_db().ok().filter(|db| !db.plugins.is_empty());
    let opts = ScanOptions {
        allowlist: Some(&allowlist),
        custom_rules: &custom_rules,
        signature_db: sig_db.as_ref(),
    };
    let reports = scan_directory_with_options(&path, opts).map_err(|e| e.to_string())?;
    let _ = record_history(&reports);
    Ok(reports)
}

#[tauri::command]
fn scan_paths(paths: Vec<String>) -> Result<Vec<ScanReport>, String> {
    eprintln!("[scanner] Scanning {} dropped path(s)", paths.len());
    let allowlist = load_allowlist().unwrap_or_default();
    let custom_rules = load_custom_rules().unwrap_or_default();
    let sig_db = load_signature_db().ok().filter(|db| !db.plugins.is_empty());
    let opts = ScanOptions {
        allowlist: Some(&allowlist),
        custom_rules: &custom_rules,
        signature_db: sig_db.as_ref(),
    };
    let mut reports: Vec<ScanReport> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for raw in paths {
        let pb = PathBuf::from(&raw);
        if pb.is_dir() {
            match scan_directory_with_options(&pb, opts) {
                Ok(mut dir_reports) => reports.append(&mut dir_reports),
                Err(e) => errors.push(e.to_string()),
            }
        } else if pb
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("jar"))
            .unwrap_or(false)
        {
            match scan_jar_path_with_options(&pb, opts) {
                Ok(rep) => reports.push(rep),
                Err(e) => errors.push(e.to_string()),
            }
        }
    }

    if reports.is_empty() && !errors.is_empty() {
        return Err(errors.join("; "));
    }

    reports.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| a.metadata.name.cmp(&b.metadata.name))
    });
    let _ = record_history(&reports);
    Ok(reports)
}

#[tauri::command]
fn diff_jars(old_path: String, new_path: String) -> Result<DiffReport, String> {
    eprintln!("[scanner] Diffing '{}' vs '{}'", old_path, new_path);
    let allowlist = load_allowlist().unwrap_or_default();
    diff_jar_paths(&old_path, &new_path, &allowlist).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_allowlist() -> Result<AllowlistConfig, String> {
    load_allowlist()
}

#[tauri::command]
fn add_allowlist_finding(finding_key: String) -> Result<AllowlistConfig, String> {
    let mut cfg = load_allowlist().unwrap_or_default();
    if !cfg.ignored_finding_keys.contains(&finding_key) {
        cfg.ignored_finding_keys.push(finding_key);
        save_allowlist(&cfg)?;
    }
    eprintln!("[app] Added finding key to local allowlist");
    Ok(cfg)
}

#[tauri::command]
fn add_allowlist_rule(rule_id: String) -> Result<AllowlistConfig, String> {
    let mut cfg = load_allowlist().unwrap_or_default();
    if !cfg.ignored_rule_ids.contains(&rule_id) {
        cfg.ignored_rule_ids.push(rule_id);
        save_allowlist(&cfg)?;
    }
    eprintln!("[app] Added rule to local allowlist");
    Ok(cfg)
}

#[tauri::command]
fn add_allowlist_hash(sha256: String) -> Result<AllowlistConfig, String> {
    let mut cfg = load_allowlist().unwrap_or_default();
    if !cfg.trusted_hashes.contains(&sha256) {
        cfg.trusted_hashes.push(sha256);
        save_allowlist(&cfg)?;
    }
    eprintln!("[app] Added JAR SHA-256 to local allowlist");
    Ok(cfg)
}

#[tauri::command]
fn remove_allowlist_entry(kind: String, value: String) -> Result<AllowlistConfig, String> {
    let mut cfg = load_allowlist().unwrap_or_default();
    match kind.as_str() {
        "hash" => cfg.trusted_hashes.retain(|v| v != &value),
        "rule" => cfg.ignored_rule_ids.retain(|v| v != &value),
        "finding" => cfg.ignored_finding_keys.retain(|v| v != &value),
        _ => return Err(format!("Unknown allowlist kind: {}", kind)),
    }
    save_allowlist(&cfg)?;
    Ok(cfg)
}

#[tauri::command]
fn get_custom_rules() -> Result<Vec<CustomRule>, String> {
    load_custom_rules()
}

#[tauri::command]
fn save_custom_rule_toml(
    file_name: String,
    toml_content: String,
) -> Result<Vec<CustomRule>, String> {
    let rules = save_custom_rule_toml_file(&file_name, &toml_content)?;
    eprintln!("[app] Saved custom DSL rule file: {}", file_name);
    Ok(rules)
}

#[tauri::command]
fn delete_custom_rule(rule_id: String) -> Result<Vec<CustomRule>, String> {
    let rules = delete_custom_rule_by_id(&rule_id)?;
    eprintln!("[app] Deleted custom DSL rule: {}", rule_id);
    Ok(rules)
}

#[tauri::command]
fn generate_rule_toml(finding: Finding) -> String {
    generate_toml_rule_from_finding(&finding)
}

#[tauri::command]
fn get_signature_db() -> Result<SignatureDatabase, String> {
    load_signature_db()
}

#[tauri::command]
fn index_jar_to_db(path: String) -> Result<SignatureDatabase, String> {
    let report = scan_jar_path(&path, &AllowlistConfig::default()).map_err(|e| e.to_string())?;
    let mut db = load_signature_db().unwrap_or_else(|_| SignatureDatabase::new());
    db.index_report(&report);
    save_signature_db(&db)?;
    eprintln!(
        "[app] Indexed '{}' v{} into Trusted Signature DB",
        report.metadata.name, report.metadata.version
    );
    Ok(db)
}

#[tauri::command]
fn remove_from_signature_db(sha256: String) -> Result<SignatureDatabase, String> {
    let mut db = load_signature_db().unwrap_or_else(|_| SignatureDatabase::new());
    db.plugins.retain(|p| !p.sha256.eq_ignore_ascii_case(&sha256));
    save_signature_db(&db)?;
    Ok(db)
}

#[tauri::command]
fn import_signature_db(path: String) -> Result<SignatureDatabase, String> {
    let incoming = SignatureDatabase::load(Path::new(&path))?;
    let mut db = load_signature_db().unwrap_or_else(|_| SignatureDatabase::new());
    for sig in incoming.plugins {
        if let Some(existing) = db
            .plugins
            .iter_mut()
            .find(|p| p.sha256.eq_ignore_ascii_case(&sig.sha256))
        {
            *existing = sig;
        } else {
            db.plugins.push(sig);
        }
    }
    save_signature_db(&db)?;
    eprintln!("[app] Imported signature DB from {}", path);
    Ok(db)
}

#[tauri::command]
fn export_signature_db(out_path: String) -> Result<String, String> {
    let db = load_signature_db()?;
    db.save(Path::new(&out_path))?;
    eprintln!("[app] Exported signature DB to {}", out_path);
    Ok(out_path)
}

#[tauri::command]
fn get_history() -> Result<Vec<HistoryEntry>, String> {
    load_history()
}

#[tauri::command]
fn clear_history() -> Result<(), String> {
    clear_history_file()
}

#[tauri::command]
fn get_config_dir() -> Result<String, String> {
    Ok(config_dir()?.to_string_lossy().to_string())
}

#[tauri::command]
fn export_report(
    report: ScanReport,
    format: String,
    lang: String,
    out_path: String,
) -> Result<String, String> {
    let content = match format.to_ascii_lowercase().as_str() {
        "json" => serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?,
        "md" | "markdown" => render_markdown_report(&report, &lang),
        "html" => render_html_report(&report, &lang),
        other => return Err(format!("Unsupported export format: {}", other)),
    };
    fs::write(&out_path, content).map_err(|e| format!("Failed to write report: {}", e))?;
    eprintln!("[app] Exported {} report to {}", format, out_path);
    Ok(out_path)
}

#[tauri::command]
fn export_diff_report(
    diff: DiffReport,
    format: String,
    lang: String,
    out_path: String,
) -> Result<String, String> {
    let content = match format.to_ascii_lowercase().as_str() {
        "json" => serde_json::to_string_pretty(&diff).map_err(|e| e.to_string())?,
        "md" | "markdown" => render_diff_markdown(&diff, &lang),
        other => return Err(format!("Unsupported diff export format: {}", other)),
    };
    fs::write(&out_path, content).map_err(|e| format!("Failed to write diff report: {}", e))?;
    eprintln!("[app] Exported diff report to {}", out_path);
    Ok(out_path)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    eprintln!("[app] Starting PufferFish JarGuard (100% offline)");
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            scan_jar,
            scan_dir,
            scan_paths,
            diff_jars,
            get_allowlist,
            add_allowlist_finding,
            add_allowlist_rule,
            add_allowlist_hash,
            remove_allowlist_entry,
            get_custom_rules,
            save_custom_rule_toml,
            delete_custom_rule,
            generate_rule_toml,
            get_signature_db,
            index_jar_to_db,
            remove_from_signature_db,
            import_signature_db,
            export_signature_db,
            get_history,
            clear_history,
            get_config_dir,
            export_report,
            export_diff_report,
        ])
        .run(tauri::generate_context!())
        .expect("[app] Error while running PufferFish JarGuard");
}
