mod storage;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use jarguard_core::dsl::{generate_toml_rule_from_finding, CustomRule};
use jarguard_core::fingerprint::SignatureDatabase;
use jarguard_core::models::{AllowlistConfig, ClassDetail, DiffReport, Finding, ScanReport};
use jarguard_core::{
    collect_jar_paths, diff_jar_paths, inspect_class_in_jar, render_diff_markdown,
    render_html_report, render_markdown_report, scan_jar_path, scan_jar_path_with_progress,
    ScanOptions,
};
use serde::Serialize;
use tauri::Emitter;
use storage::{
    clear_history_file, config_dir, delete_custom_rule_by_id, load_allowlist, load_custom_rules,
    load_history, load_signature_db, record_history, save_allowlist, save_custom_rule_toml_file,
    save_signature_db, HistoryEntry,
};

#[derive(Debug, Clone, Serialize)]
pub struct ScanProgressPayload {
    pub current_index: usize,
    pub total_jars: usize,
    pub completed_jars: usize,
    pub current_file: String,
    pub stage: String,
    pub percent: f64,
    pub elapsed_ms: u64,
    pub eta_ms: Option<u64>,
}

fn compute_eta_ms(elapsed_ms: u64, percent: f64) -> Option<u64> {
    if percent >= 99.9 {
        return Some(0);
    }
    if percent < 2.0 || elapsed_ms < 120 {
        return None;
    }
    let remaining = (elapsed_ms as f64) * (100.0 - percent) / percent;
    Some(remaining.max(0.0).round() as u64)
}

fn emit_progress(app: &tauri::AppHandle, payload: &ScanProgressPayload) {
    let _ = app.emit("scan-progress", payload);
}

/// Strips heavy per-class bytecode/method/string arrays from a ScanReport before holding it
/// in batch memory or sending it over WebView2 IPC (prevents 0xe0000008 OOM on large plugin folders).
/// Full class details are loaded on-demand via `inspect_class` when viewed in Class Inspector.
fn compact_report_for_ui(report: &mut ScanReport) {
    const MAX_CLEAN_SHADED_STUBS: usize = 1500;
    const MAX_DECODED_STRINGS: usize = 500;
    const MAX_FINDINGS_PER_JAR: usize = 1500;

    let finding_classes: HashSet<String> = report
        .findings
        .iter()
        .map(|f| f.class_name.clone())
        .collect();

    let mut clean_shaded_kept = 0usize;
    report.classes.retain(|cls| {
        if !cls.is_shaded || finding_classes.contains(&cls.name) {
            return true;
        }
        if clean_shaded_kept < MAX_CLEAN_SHADED_STUBS {
            clean_shaded_kept += 1;
            true
        } else {
            false
        }
    });

    for cls in &mut report.classes {
        cls.fields.clear();
        cls.fields.shrink_to_fit();
        cls.methods.clear();
        cls.methods.shrink_to_fit();
        cls.constant_strings.clear();
        cls.constant_strings.shrink_to_fit();
        cls.decoded_strings.clear();
        cls.decoded_strings.shrink_to_fit();
        cls.interfaces.clear();
        cls.interfaces.shrink_to_fit();
        cls.annotations.clear();
        cls.annotations.shrink_to_fit();
        cls.access_flags.clear();
        cls.access_flags.shrink_to_fit();
    }
    report.classes.shrink_to_fit();

    if report.decoded_strings.len() > MAX_DECODED_STRINGS {
        report.decoded_strings.sort_by_key(|d| !d.suspicious);
        report.decoded_strings.truncate(MAX_DECODED_STRINGS);
        report.decoded_strings.shrink_to_fit();
    }

    if report.findings.len() > MAX_FINDINGS_PER_JAR {
        report.findings.truncate(MAX_FINDINGS_PER_JAR);
        report.findings.shrink_to_fit();
    }
}

fn run_batch_scan_with_progress(
    app: &tauri::AppHandle,
    jar_paths: Vec<PathBuf>,
) -> Result<Vec<ScanReport>, String> {
    let started = Instant::now();
    let total_jars = jar_paths.len();

    emit_progress(
        app,
        &ScanProgressPayload {
            current_index: if total_jars > 0 { 1 } else { 0 },
            total_jars,
            completed_jars: 0,
            current_file: jar_paths
                .first()
                .and_then(|p| p.file_name())
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default(),
            stage: "discovering".to_string(),
            percent: 0.0,
            elapsed_ms: 0,
            eta_ms: None,
        },
    );

    if total_jars == 0 {
        emit_progress(
            app,
            &ScanProgressPayload {
                current_index: 0,
                total_jars: 0,
                completed_jars: 0,
                current_file: String::new(),
                stage: "done".to_string(),
                percent: 100.0,
                elapsed_ms: started.elapsed().as_millis() as u64,
                eta_ms: Some(0),
            },
        );
        return Ok(Vec::new());
    }

    let allowlist = load_allowlist().unwrap_or_default();
    let custom_rules = load_custom_rules().unwrap_or_default();
    let sig_db = load_signature_db().ok().filter(|db| !db.plugins.is_empty());
    let opts = ScanOptions {
        allowlist: Some(&allowlist),
        custom_rules: &custom_rules,
        signature_db: sig_db.as_ref(),
    };

    // Size-weighted progress so ETA stays accurate when mixing small and large JARs
    let weights: Vec<u64> = jar_paths
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len().max(16_384)).unwrap_or(65_536))
        .collect();
    let total_weight: u64 = weights.iter().sum::<u64>().max(1);

    let mut completed_weight: u64 = 0;
    let mut reports: Vec<ScanReport> = Vec::with_capacity(total_jars);
    let mut errors: Vec<String> = Vec::new();
    let last_emit_ms = AtomicU64::new(0);

    for (idx, pb) in jar_paths.iter().enumerate() {
        let jar_weight = weights[idx];
        let file_name = pb
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| pb.to_string_lossy().to_string());

        let base_percent = (completed_weight as f64 / total_weight as f64) * 100.0;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        emit_progress(
            app,
            &ScanProgressPayload {
                current_index: idx + 1,
                total_jars,
                completed_jars: idx,
                current_file: file_name.clone(),
                stage: "parsing".to_string(),
                percent: base_percent.min(99.5),
                elapsed_ms,
                eta_ms: compute_eta_ms(elapsed_ms, base_percent),
            },
        );

        let res = scan_jar_path_with_progress(pb, opts, |done_cls, total_cls| {
            let now_ms = started.elapsed().as_millis() as u64;
            let prev = last_emit_ms.load(Ordering::Relaxed);
            if done_cls < total_cls && now_ms.saturating_sub(prev) < 55 {
                return;
            }
            last_emit_ms.store(now_ms, Ordering::Relaxed);

            // Reserve 85% of a JAR's weight for class parsing and 15% for rule/callgraph evaluation
            let cls_frac = if total_cls > 0 {
                (done_cls as f64 / total_cls as f64) * 0.85
            } else {
                0.85
            };
            let cur_weight = completed_weight as f64 + (jar_weight as f64) * cls_frac;
            let pct = ((cur_weight / total_weight as f64) * 100.0).min(99.5);
            let stage = if done_cls >= total_cls {
                "analyzing"
            } else {
                "parsing"
            };
            emit_progress(
                app,
                &ScanProgressPayload {
                    current_index: idx + 1,
                    total_jars,
                    completed_jars: idx,
                    current_file: file_name.clone(),
                    stage: stage.to_string(),
                    percent: pct,
                    elapsed_ms: now_ms,
                    eta_ms: compute_eta_ms(now_ms, pct),
                },
            );
        });

        match res {
            Ok(mut rep) => {
                compact_report_for_ui(&mut rep);
                reports.push(rep);
            }
            Err(e) => errors.push(e.to_string()),
        }

        completed_weight = completed_weight.saturating_add(jar_weight);
        let done_pct = ((completed_weight as f64 / total_weight as f64) * 100.0).min(100.0);
        let elapsed_ms = started.elapsed().as_millis() as u64;
        emit_progress(
            app,
            &ScanProgressPayload {
                current_index: idx + 1,
                total_jars,
                completed_jars: idx + 1,
                current_file: file_name,
                stage: if idx + 1 == total_jars {
                    "done".to_string()
                } else {
                    "parsing".to_string()
                },
                percent: done_pct,
                elapsed_ms,
                eta_ms: compute_eta_ms(elapsed_ms, done_pct),
            },
        );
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
async fn scan_jar(app: tauri::AppHandle, path: String) -> Result<ScanReport, String> {
    eprintln!("[scanner] Scanning single JAR: {}", path);
    tauri::async_runtime::spawn_blocking(move || {
        let mut reports = run_batch_scan_with_progress(&app, vec![PathBuf::from(&path)])?;
        reports
            .pop()
            .ok_or_else(|| format!("Failed to scan JAR: {}", path))
    })
    .await
    .map_err(|e| format!("Scan task failed: {}", e))?
}

#[tauri::command]
async fn scan_dir(app: tauri::AppHandle, path: String) -> Result<Vec<ScanReport>, String> {
    eprintln!("[scanner] Scanning directory: {}", path);
    tauri::async_runtime::spawn_blocking(move || {
        let jar_paths = collect_jar_paths(&path).map_err(|e| e.to_string())?;
        run_batch_scan_with_progress(&app, jar_paths)
    })
    .await
    .map_err(|e| format!("Scan directory task failed: {}", e))?
}

#[tauri::command]
async fn scan_paths(app: tauri::AppHandle, paths: Vec<String>) -> Result<Vec<ScanReport>, String> {
    eprintln!("[scanner] Scanning {} dropped path(s)", paths.len());
    tauri::async_runtime::spawn_blocking(move || {
        let mut jar_paths: Vec<PathBuf> = Vec::new();
        let mut errors: Vec<String> = Vec::new();

        for raw in paths {
            let pb = PathBuf::from(&raw);
            if pb.is_dir() {
                match collect_jar_paths(&pb) {
                    Ok(mut dir_jars) => jar_paths.append(&mut dir_jars),
                    Err(e) => errors.push(e.to_string()),
                }
            } else if pb
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("jar"))
                .unwrap_or(false)
            {
                jar_paths.push(pb);
            }
        }

        if jar_paths.is_empty() && !errors.is_empty() {
            return Err(errors.join("; "));
        }
        run_batch_scan_with_progress(&app, jar_paths)
    })
    .await
    .map_err(|e| format!("Scan paths task failed: {}", e))?
}

#[tauri::command]
async fn inspect_class(jar_path: String, class_name: String) -> Result<ClassDetail, String> {
    tauri::async_runtime::spawn_blocking(move || {
        inspect_class_in_jar(&jar_path, &class_name).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Inspect class task failed: {}", e))?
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
            inspect_class,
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
