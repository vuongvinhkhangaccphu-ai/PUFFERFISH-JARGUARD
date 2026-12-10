pub mod bytecode;
pub mod callgraph;
pub mod deobfuscate;
pub mod diff;
pub mod dsl;
pub mod fingerprint;
pub mod metadata;
pub mod models;
pub mod raw_class;
pub mod report;
pub mod rules;
pub mod zip_audit;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use chrono::Utc;
use rayon::prelude::*;
use regex::Regex;
use sha2::{Digest, Sha256};
use thiserror::Error;
use walkdir::WalkDir;
use zip::ZipArchive;

use crate::bytecode::parse_class_bytes;
use crate::diff::diff_reports;
use crate::metadata::{detect_shaded_library, parse_jar_metadata};
use crate::models::{
    AllowlistConfig, ArchiveArtifact, ClassDetail, DecodedString, DiffReport, JarMetadata,
    ScanReport, ShadedLibrary,
};
use crate::raw_class::{inspect_raw_class_anomalies, parse_class_fallback};
use crate::rules::evaluate_classes;
use crate::zip_audit::{audit_resource_integrity, audit_zip_structure_with_context};

pub use crate::dsl::CustomRule;
pub use crate::fingerprint::{SignatureDatabase, SignatureMatchReport};
pub use crate::report::{render_diff_markdown, render_html_report, render_markdown_report};

#[derive(Default, Clone, Copy)]
pub struct ScanOptions<'a> {
    pub allowlist: Option<&'a AllowlistConfig>,
    pub custom_rules: &'a [CustomRule],
    pub signature_db: Option<&'a SignatureDatabase>,
}

const DESCRIPTOR_FILES: &[&str] = &[
    "plugin.yml",
    "paper-plugin.yml",
    "bungee.yml",
    "velocity-plugin.json",
    "fabric.mod.json",
    "META-INF/mods.toml",
    "META-INF/neoforge.mods.toml",
    "META-INF/MANIFEST.MF",
];

const SCRIPT_EXTENSIONS: &[&str] = &[".ps1", ".bat", ".cmd", ".vbs", ".sh", ".py", ".hta"];

const TEXT_RESOURCE_EXTENSIONS: &[&str] = &[
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".properties",
    ".txt",
    ".cfg",
    ".conf",
    ".ps1",
    ".bat",
    ".cmd",
    ".sh",
    ".vbs",
];

/// Narrow shaded native binary prefixes (never use blanket `"natives/"`).
const KNOWN_SHADED_NATIVE_PREFIXES: &[&str] = &[
    "org/sqlite/native/",
    "meta-inf/native/",
    "com/sun/jna/",
    "io/netty/",
    "org/lwjgl/",
    "org/fusesource/jansi/",
    "org/jline/",
    "com/github/luben/zstd/",
    "club/minnced/opus/natives/",
];

const RESOURCE_IOC_PATTERNS: &[(&str, &str)] = &[
    ("api.telegram.org/bot", "Telegram Bot API in resource"),
    ("skyrage.de", "Fractureiser/Skyrage C2 in resource"),
    ("85.217.144.130", "Fractureiser C2 IP in resource"),
    ("107.189.3.101", "Fractureiser C2 IP in resource"),
    ("dl.mcas.gg", "Minecraft malware dropper URL in resource"),
    ("powershell -enc", "Encoded PowerShell payload in resource"),
    (
        "powershell -encodedcommand",
        "Encoded PowerShell payload in resource",
    ),
    ("invoke-webrequest", "PowerShell downloader in resource"),
];

/// Max uncompressed size per single `.class` or descriptor entry (16 MB safety guard against zip bombs).
const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
/// Max uncompressed size for a nested `.jar`/`.zip`/`.jarinjar` archive inspected recursively (24 MB).
const MAX_NESTED_JAR_BYTES: u64 = 24 * 1024 * 1024;
/// Max total class entries read from a single JAR (including nested JARs).
const MAX_CLASS_ENTRIES: usize = 30_000;
/// Max recursion depth for nested Jar-in-Jar extraction.
const MAX_NESTED_DEPTH: u8 = 3;

#[derive(Debug, Error)]
pub enum JarGuardError {
    #[error("I/O error reading '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("Invalid JAR/ZIP archive: {0}")]
    InvalidArchive(String),
    #[error("Class '{0}' not found in JAR")]
    ClassNotFound(String),
}

pub fn scan_jar_path<P: AsRef<Path>>(
    path: P,
    allowlist: &AllowlistConfig,
) -> Result<ScanReport, JarGuardError> {
    scan_jar_path_with_options(
        path,
        ScanOptions {
            allowlist: Some(allowlist),
            custom_rules: &[],
            signature_db: None,
        },
    )
}

pub fn scan_jar_path_with_options<P: AsRef<Path>>(
    path: P,
    opts: ScanOptions<'_>,
) -> Result<ScanReport, JarGuardError> {
    scan_jar_path_with_progress(path, opts, |_, _| {})
}

pub fn scan_jar_path_with_progress<P: AsRef<Path>, F: Fn(usize, usize) + Sync>(
    path: P,
    opts: ScanOptions<'_>,
    on_class_progress: F,
) -> Result<ScanReport, JarGuardError> {
    let path_ref = path.as_ref();
    let path_str = path_ref.to_string_lossy().to_string();
    let file_name = path_ref
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| path_str.clone());

    let bytes = fs::read(path_ref).map_err(|source| JarGuardError::Io {
        path: path_str.clone(),
        source,
    })?;

    scan_jar_bytes_with_progress(&bytes, &file_name, &path_str, opts, on_class_progress)
}

pub fn scan_jar_bytes(
    bytes: &[u8],
    file_name: &str,
    file_path: &str,
    allowlist: &AllowlistConfig,
) -> Result<ScanReport, JarGuardError> {
    scan_jar_bytes_with_options(
        bytes,
        file_name,
        file_path,
        ScanOptions {
            allowlist: Some(allowlist),
            custom_rules: &[],
            signature_db: None,
        },
    )
}

pub fn scan_jar_bytes_with_options(
    bytes: &[u8],
    file_name: &str,
    file_path: &str,
    opts: ScanOptions<'_>,
) -> Result<ScanReport, JarGuardError> {
    scan_jar_bytes_with_progress(bytes, file_name, file_path, opts, |_, _| {})
}

pub fn scan_jar_bytes_with_progress<F: Fn(usize, usize) + Sync>(
    bytes: &[u8],
    file_name: &str,
    file_path: &str,
    opts: ScanOptions<'_>,
    on_class_progress: F,
) -> Result<ScanReport, JarGuardError> {
    let started = Instant::now();
    let default_allowlist = AllowlistConfig::default();
    let allowlist = opts.allowlist.unwrap_or(&default_allowlist);

    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let sha256 = hex::encode(hasher.finalize());

    let mut descriptor_files: HashMap<String, Vec<u8>> = HashMap::new();
    let mut raw_classes: Vec<(String, Vec<u8>)> = Vec::new();
    let mut artifacts: Vec<ArchiveArtifact> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut resource_count = 0usize;

    // 1. Recursive ZIP / Multi-Release / Nested JAR / Resource Integrity extraction
    let total_entries = extract_archive_recursive(
        bytes,
        "",
        0,
        &mut descriptor_files,
        &mut raw_classes,
        &mut artifacts,
        &mut warnings,
        &mut resource_count,
    )?;

    // Inspect top-level MANIFEST.MF for JVM Agent hooks (case-insensitive lookup)
    let manifest_entry = descriptor_files
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("META-INF/MANIFEST.MF"))
        .map(|(_, v)| v);
    if let Some(manifest_bytes) = manifest_entry {
        record_manifest_agent_hooks("META-INF/MANIFEST.MF", manifest_bytes, &mut artifacts);
    }

    let parsed_meta = parse_jar_metadata(&descriptor_files, file_name);
    let plugin_name = parsed_meta
        .name
        .clone()
        .unwrap_or_else(|| file_name.to_string());
    let entrypoint_internal = parsed_meta
        .entrypoint
        .as_deref()
        .map(|s| s.replace('.', "/"));

    // 2. Raw ZIP structural, parser-differential, homoglyph, MRJAR, & timestamp-skew audit
    for z in audit_zip_structure_with_context(bytes, entrypoint_internal.as_deref()) {
        artifacts.push(ArchiveArtifact {
            kind: format!("zip_anomaly:{}", z.kind),
            entry_name: z.entry_name,
            detail: z.detail,
            in_shaded: false,
        });
    }

    // 3. Parse all .class files in parallel; fallback to raw_class parser on malformed attributes!
    let total_raw_classes = raw_classes.len();
    let parsed_counter = AtomicUsize::new(0);
    let parsed_results: Vec<(String, Result<ClassDetail, String>, Option<String>)> = raw_classes
        .par_iter()
        .map(|(entry_name, class_bytes)| {
            let raw_anom = inspect_raw_class_anomalies(class_bytes, entry_name);
            let mut warn_msg: Option<String> = None;
            let mut detail_res =
                parse_class_bytes(class_bytes, entrypoint_internal.as_deref(), entry_name);

            if let Err(err) = detail_res {
                warn_msg = Some(format!(
                    "cafebabe failed on '{}' ({}); recovered via fallback parser",
                    entry_name, err
                ));
                detail_res = parse_class_fallback(
                    class_bytes,
                    entrypoint_internal.as_deref(),
                    entry_name,
                );
            }

            if let Ok(ref mut cls) = detail_res {
                cls.has_condy = raw_anom.has_condy;
                if !raw_anom.condy_bootstraps.is_empty() {
                    cls.condy_bootstraps = raw_anom.condy_bootstraps;
                }
                cls.this_class_mismatch = raw_anom.this_class_mismatch;
            }

            let done = parsed_counter.fetch_add(1, Ordering::Relaxed) + 1;
            if done == total_raw_classes || done.is_multiple_of(16) {
                on_class_progress(done, total_raw_classes);
            }

            (entry_name.clone(), detail_res, warn_msg)
        })
        .collect();

    let mut classes: Vec<ClassDetail> = Vec::with_capacity(parsed_results.len());
    for (entry_name, res, warn_opt) in parsed_results {
        if let Some(warn) = warn_opt {
            if warnings.len() < 25 {
                warnings.push(warn.clone());
            }
            artifacts.push(ArchiveArtifact {
                kind: "class_parse_error_fallback".to_string(),
                entry_name: entry_name.clone(),
                detail: warn,
                in_shaded: false,
            });
        }
        match res {
            Ok(detail) => classes.push(detail),
            Err(err) => {
                if warnings.len() < 25 {
                    warnings.push(format!("Failed to parse '{}': {}", entry_name, err));
                }
            }
        }
    }

    classes.sort_by(|a, b| a.name.cmp(&b.name));

    // Aggregate shaded library statistics
    let mut shaded_map: HashMap<String, (String, usize)> = HashMap::new();
    let mut shaded_class_count = 0usize;
    for cls in &classes {
        if cls.is_shaded {
            shaded_class_count += 1;
            if let Some((prefix, display)) =
                detect_shaded_library(&cls.name, entrypoint_internal.as_deref())
            {
                let entry = shaded_map
                    .entry(prefix)
                    .or_insert_with(|| (display, 0usize));
                entry.1 += 1;
            }
        }
    }

    let mut shaded_libraries: Vec<ShadedLibrary> = shaded_map
        .into_iter()
        .map(|(prefix, (display_name, class_count))| ShadedLibrary {
            prefix,
            display_name,
            class_count,
        })
        .collect();
    shaded_libraries.sort_by(|a, b| {
        b.class_count
            .cmp(&a.class_count)
            .then_with(|| a.display_name.cmp(&b.display_name))
    });

    // Aggregate all decoded strings across classes
    let mut decoded_strings: Vec<DecodedString> = classes
        .iter()
        .filter(|c| !c.is_shaded || c.decoded_strings.iter().any(|d| d.suspicious))
        .flat_map(|c| c.decoded_strings.iter().cloned())
        .collect();
    decoded_strings.sort_by(|a, b| {
        b.suspicious
            .cmp(&a.suspicious)
            .then_with(|| a.class_name.cmp(&b.class_name))
    });

    let class_count = classes.len();
    let primary_class_count = class_count.saturating_sub(shaded_class_count);

    let metadata = JarMetadata {
        name: plugin_name.clone(),
        version: parsed_meta.version.unwrap_or_else(|| "unknown".to_string()),
        authors: parsed_meta.authors,
        description: parsed_meta.description,
        platform: parsed_meta.platform,
        entrypoint: parsed_meta.entrypoint,
        dependencies: parsed_meta.dependencies,
        soft_dependencies: parsed_meta.soft_dependencies,
        manifest_main_class: parsed_meta.manifest_main_class,
        metadata_source: parsed_meta.metadata_source,
        file_name: file_name.to_string(),
        file_path: file_path.to_string(),
        file_size: bytes.len() as u64,
        sha256: sha256.clone(),
        total_entries,
        class_count,
        primary_class_count,
        shaded_class_count,
        resource_count,
    };

    // Pre-build a provisional ScanReport if signature_db verification is enabled
    let sig_match = opts.signature_db.and_then(|db| {
        let probe = ScanReport {
            metadata: metadata.clone(),
            risk_score: 0,
            risk_level: crate::models::RiskLevel::Safe,
            capabilities: Vec::new(),
            findings: Vec::new(),
            shaded_libraries: shaded_libraries.clone(),
            classes: classes.clone(),
            decoded_strings: Vec::new(),
            warnings: Vec::new(),
            scanned_at: String::new(),
            duration_ms: 0,
            signature_match: None,
        };
        db.verify_report(&probe)
    });

    let eval = evaluate_classes(
        &classes,
        &artifacts,
        &plugin_name,
        entrypoint_internal.as_deref(),
        &sha256,
        allowlist,
        opts.custom_rules,
        sig_match.as_ref(),
    );

    Ok(ScanReport {
        metadata,
        risk_score: eval.risk_score,
        risk_level: eval.risk_level,
        capabilities: eval.capabilities,
        findings: eval.findings,
        shaded_libraries,
        classes,
        decoded_strings,
        warnings,
        scanned_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        signature_match: sig_match,
    })
}

fn record_manifest_agent_hooks(
    entry_name: &str,
    manifest_bytes: &[u8],
    artifacts: &mut Vec<ArchiveArtifact>,
) {
    let text = String::from_utf8_lossy(manifest_bytes);
    for line in text.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("premain-class:")
            || lower.starts_with("agent-class:")
            || lower.starts_with("launcher-agent-class:")
        {
            artifacts.push(ArchiveArtifact {
                kind: "jvm_agent_manifest".to_string(),
                entry_name: entry_name.to_string(),
                detail: trimmed.to_string(),
                in_shaded: false,
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_archive_recursive(
    bytes: &[u8],
    prefix: &str,
    depth: u8,
    descriptor_files: &mut HashMap<String, Vec<u8>>,
    raw_classes: &mut Vec<(String, Vec<u8>)>,
    artifacts: &mut Vec<ArchiveArtifact>,
    warnings: &mut Vec<String>,
    resource_count: &mut usize,
) -> Result<usize, JarGuardError> {
    let cursor = Cursor::new(bytes);
    let mut archive =
        ZipArchive::new(cursor).map_err(|e| JarGuardError::InvalidArchive(e.to_string()))?;

    let total_entries = archive.len();

    for i in 0..total_entries {
        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };
        let name = entry.name().to_string();
        let lower_name = name.to_ascii_lowercase();
        let full_name = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{}!{}", prefix, name)
        };

        // Handle trailing-slash class evasion (e.g. `Payload.class/`) BEFORE `is_dir()` skip!
        let is_trailing_slash_class = lower_name.ends_with(".class/");
        if entry.is_dir() && !is_trailing_slash_class {
            continue;
        }

        // Top-level descriptor files (case-insensitive for MANIFEST.MF)
        if depth == 0
            && (DESCRIPTOR_FILES.iter().any(|d| *d == name)
                || lower_name == "meta-inf/manifest.mf")
        {
            if entry.size() <= MAX_ENTRY_BYTES {
                let mut buf = Vec::with_capacity(entry.size() as usize);
                if entry.read_to_end(&mut buf).is_ok() {
                    scan_text_resource_iocs(&full_name, &buf, artifacts);
                    let canonical = if lower_name == "meta-inf/manifest.mf" {
                        "META-INF/MANIFEST.MF".to_string()
                    } else {
                        name
                    };
                    descriptor_files.insert(canonical, buf);
                }
            }
            *resource_count += 1;
            continue;
        }

        // All .class files — INCLUDING Multi-Release JAR classes & trailing-slash `.class/`!
        if lower_name.ends_with(".class") || is_trailing_slash_class {
            if raw_classes.len() >= MAX_CLASS_ENTRIES {
                if warnings.is_empty() {
                    warnings.push(format!(
                        "Class limit ({}) reached; remaining classes skipped for safety.",
                        MAX_CLASS_ENTRIES
                    ));
                }
                continue;
            }
            if entry.size() > MAX_ENTRY_BYTES {
                warnings.push(format!(
                    "Skipped oversized class entry '{}' ({} bytes).",
                    full_name,
                    entry.size()
                ));
                continue;
            }
            let mut buf = Vec::with_capacity(entry.size() as usize);
            if entry.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                raw_classes.push((full_name, buf));
            }
            continue;
        }

        // Non-class resource inspection
        *resource_count += 1;

        let is_nested_jar_ext = lower_name.ends_with(".jar")
            || lower_name.ends_with(".zip")
            || lower_name.ends_with(".jarinjar");
        let max_read = if is_nested_jar_ext {
            MAX_NESTED_JAR_BYTES
        } else {
            MAX_ENTRY_BYTES
        };

        // Check 0-byte worm/infection marker files BEFORE skipping 0-byte entries
        if entry.size() == 0 {
            let base_file = lower_name.rsplit('/').next().unwrap_or(&lower_name);
            let is_worm_marker = matches!(
                base_file,
                ".gitkeep_" | ".__v3_" | "__v3_" | ".hostflow" | ".skyrage" | ".fractureiser"
            ) || (base_file.starts_with(".gitkeep") && base_file != ".gitkeep");
            if is_worm_marker {
                artifacts.push(ArchiveArtifact {
                    kind: "worm_zero_byte_marker".to_string(),
                    entry_name: full_name.clone(),
                    detail: format!(
                        "Zero-byte JAR worm infection marker '{}' detected (known l/M/x / Hostflow marker)",
                        full_name
                    ),
                    in_shaded: false,
                });
            }
            continue;
        }

        if entry.size() > max_read {
            continue;
        }

        let mut buf = Vec::with_capacity(entry.size().min(1024 * 1024) as usize);
        if entry.read_to_end(&mut buf).is_err() {
            continue;
        }

        // Nested MANIFEST.MF agent hook check
        if depth > 0 && lower_name == "meta-inf/manifest.mf" {
            record_manifest_agent_hooks(&full_name, &buf, artifacts);
        }

        // WorldEdit SPI anti-FP: check ScriptEngineFactory body for shaded Rhino/Nashorn
        if lower_name == "meta-inf/services/javax.script.scriptenginefactory" {
            let body = String::from_utf8_lossy(&buf);
            let lines: Vec<&str> = body
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            let all_shaded_engine = !lines.is_empty()
                && lines.iter().all(|l| {
                    l.starts_with("org.mozilla.javascript.")
                        || l.starts_with("org.openjdk.nashorn.")
                });
            artifacts.push(ArchiveArtifact {
                kind: "suspicious_service_loader".to_string(),
                entry_name: full_name.clone(),
                detail: format!(
                    "Registers ScriptEngineFactory SPI: {}",
                    lines.join(", ")
                ),
                in_shaded: all_shaded_engine,
            });
            continue;
        }

        // 1. Disguised JVM .class hidden inside a non-.class resource (e.g. .png, .dat, .bin)
        if is_jvm_class_magic(&buf) {
            artifacts.push(ArchiveArtifact {
                kind: "disguised_class".to_string(),
                entry_name: full_name.clone(),
                detail: format!(
                    "Resource '{}' contains valid JVM .class bytecode (0xCAFEBABE, {} bytes)",
                    full_name,
                    buf.len()
                ),
                in_shaded: false,
            });
            if raw_classes.len() < MAX_CLASS_ENTRIES {
                raw_classes.push((format!("disguised:{}", full_name), buf));
            }
            continue;
        }

        // 2. Nested JAR / ZIP / .jarinjar / Polyglot ZIP inside resource (e.g. PNG+ZIP polyglot!)
        if depth < MAX_NESTED_DEPTH {
            let pk_offset = if is_nested_jar_ext {
                if buf.len() >= 30 && &buf[0..4] == b"PK\x03\x04" {
                    Some(0usize)
                } else {
                    None
                }
            } else if buf.len() >= 30 {
                if &buf[0..4] == b"PK\x03\x04" {
                    Some(0usize)
                } else {
                    find_pk_lfh_offset(&buf)
                }
            } else {
                None
            };

            if let Some(offset) = pk_offset {
                let slice = &buf[offset..];
                let before_classes = raw_classes.len();
                let nested_ok = extract_archive_recursive(
                    slice,
                    &full_name,
                    depth + 1,
                    descriptor_files,
                    raw_classes,
                    artifacts,
                    warnings,
                    resource_count,
                )
                .is_ok();

                if nested_ok {
                    let added_classes = raw_classes.len().saturating_sub(before_classes);
                    if !is_nested_jar_ext && added_classes > 0 {
                        artifacts.push(ArchiveArtifact {
                            kind: "disguised_jar".to_string(),
                            entry_name: full_name.clone(),
                            detail: format!(
                                "Non-archive resource '{}' embeds a hidden ZIP/JAR at offset {} containing {} .class file(s)",
                                full_name, offset, added_classes
                            ),
                            in_shaded: false,
                        });
                    }
                    if is_nested_jar_ext || added_classes > 0 {
                        // Also audit PNG integrity if it was a PNG+ZIP polyglot
                        if lower_name.ends_with(".png") {
                            for a in audit_resource_integrity(&full_name, &buf) {
                                artifacts.push(ArchiveArtifact {
                                    kind: format!("resource_anomaly:{}", a.kind),
                                    entry_name: a.entry_name,
                                    detail: a.detail,
                                    in_shaded: false,
                                });
                            }
                        }
                        continue;
                    }
                }
            }
        }

        // 3. Resource structural & entropy integrity check (PNG CRC/trailing, OGG magic, high entropy)
        if !is_nested_jar_ext {
            for a in audit_resource_integrity(&full_name, &buf) {
                artifacts.push(ArchiveArtifact {
                    kind: format!("resource_anomaly:{}", a.kind),
                    entry_name: a.entry_name,
                    detail: a.detail,
                    in_shaded: false,
                });
            }
        }

        // 4. Embedded native OS binaries (.exe, .dll, .so, .dylib, ELF, PE, Mach-O)
        let in_known_native_lib = KNOWN_SHADED_NATIVE_PREFIXES
            .iter()
            .any(|p| lower_name.starts_with(p) || lower_name.contains(&format!("/{}", p)));

        if let Some(bin_kind) = detect_native_binary_magic(&buf, &lower_name) {
            artifacts.push(ArchiveArtifact {
                kind: "embedded_native_binary".to_string(),
                entry_name: full_name.clone(),
                detail: format!("{} ({} bytes)", bin_kind, buf.len()),
                in_shaded: in_known_native_lib,
            });
            continue;
        }

        // 5. Embedded OS scripts (.ps1, .bat, .cmd, .vbs, .sh, .py)
        if SCRIPT_EXTENSIONS.iter().any(|ext| lower_name.ends_with(ext)) {
            let preview = String::from_utf8_lossy(&buf[..buf.len().min(120)])
                .replace(['\r', '\n'], " ");
            artifacts.push(ArchiveArtifact {
                kind: "embedded_script".to_string(),
                entry_name: full_name.clone(),
                detail: format!("Embedded script ({} bytes): {}", buf.len(), preview),
                in_shaded: false, // Never suppress scripts under native prefixes
            });
        }

        // 6. Text/Config resource IOC scan (<= 512 KB)
        if buf.len() <= 512 * 1024
            && TEXT_RESOURCE_EXTENSIONS
                .iter()
                .any(|ext| lower_name.ends_with(ext))
        {
            scan_text_resource_iocs(&full_name, &buf, artifacts);
        }
    }

    Ok(total_entries)
}

fn find_pk_lfh_offset(buf: &[u8]) -> Option<usize> {
    if buf.len() < 34 {
        return None;
    }
    // Search up to first 1 MB for embedded polyglot ZIP Local File Header
    let limit = buf.len().min(1024 * 1024);
    buf[..limit]
        .windows(4)
        .position(|w| w == b"PK\x03\x04")
        .filter(|&pos| pos > 0)
}

fn is_jvm_class_magic(buf: &[u8]) -> bool {
    if buf.len() < 12 {
        return false;
    }
    if &buf[0..4] != b"\xCA\xFE\xBA\xBE" {
        return false;
    }
    let major = u16::from_be_bytes([buf[6], buf[7]]);
    (45..=72).contains(&major)
}

fn detect_native_binary_magic(buf: &[u8], lower_name: &str) -> Option<&'static str> {
    if buf.len() < 4 {
        return None;
    }
    if &buf[0..4] == b"\x7FELF" {
        return Some("ELF native binary");
    }
    if &buf[0..4] == b"\xCF\xFA\xED\xFE" || &buf[0..4] == b"\xFE\xED\xFA\xCF" {
        return Some("Mach-O native binary");
    }
    if buf.len() >= 64 && &buf[0..2] == b"MZ" {
        let pe_offset = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]) as usize;
        if pe_offset + 4 <= buf.len() && &buf[pe_offset..pe_offset + 4] == b"PE\x00\x00" {
            return Some("Windows PE executable/DLL");
        }
    }
    if lower_name.ends_with(".exe")
        || lower_name.ends_with(".dll")
        || lower_name.ends_with(".so")
        || lower_name.ends_with(".dylib")
    {
        return Some("Native library file extension");
    }
    None
}

fn scan_text_resource_iocs(entry_name: &str, buf: &[u8], artifacts: &mut Vec<ArchiveArtifact>) {
    let Ok(text) = std::str::from_utf8(buf) else {
        return;
    };
    let webhook_re = Regex::new(
        r"(?i)https?://discord(?:app)?\.com/api(?:/v\d+)?/webhooks/(\d{17,20})/([A-Za-z0-9_-]{30,})",
    )
    .expect("valid webhook regex");

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        // Skip YAML/properties comments (e.g. DiscordSRV default config.yml examples)
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        for &(needle, desc) in RESOURCE_IOC_PATTERNS {
            if lower.contains(needle) {
                artifacts.push(ArchiveArtifact {
                    kind: "suspicious_resource_ioc".to_string(),
                    entry_name: entry_name.to_string(),
                    detail: format!("{}: matched '{}'", desc, needle),
                    in_shaded: false,
                });
            }
        }

        for caps in webhook_re.captures_iter(trimmed) {
            let id_part = &caps[1];
            let is_placeholder = id_part.chars().all(|c| c == '0')
                || id_part.starts_with("1234567890")
                || caps[0].contains("%s");
            if !is_placeholder {
                artifacts.push(ArchiveArtifact {
                    kind: "suspicious_resource_ioc".to_string(),
                    entry_name: entry_name.to_string(),
                    detail: format!("Concrete Discord Webhook URL in resource: {}", &caps[0]),
                    in_shaded: false,
                });
            }
        }
    }
}

/// Recursively scan a directory (e.g. `plugins/` or `mods/`) for `.jar` files in parallel.
pub fn scan_directory<P: AsRef<Path>>(
    dir: P,
    allowlist: &AllowlistConfig,
) -> Result<Vec<ScanReport>, JarGuardError> {
    scan_directory_with_options(
        dir,
        ScanOptions {
            allowlist: Some(allowlist),
            custom_rules: &[],
            signature_db: None,
        },
    )
}

/// Collect all `.jar` file paths inside a directory (up to depth 4), sorted deterministically.
pub fn collect_jar_paths<P: AsRef<Path>>(dir: P) -> Result<Vec<PathBuf>, JarGuardError> {
    let dir_ref = dir.as_ref();
    if !dir_ref.exists() {
        return Err(JarGuardError::Io {
            path: dir_ref.to_string_lossy().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "Directory does not exist"),
        });
    }

    let mut jar_paths: Vec<PathBuf> = WalkDir::new(dir_ref)
        .max_depth(4)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .filter(|p| {
            p.extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| ext.eq_ignore_ascii_case("jar"))
                .unwrap_or(false)
        })
        .collect();
    jar_paths.sort();
    Ok(jar_paths)
}

pub fn scan_directory_with_options<P: AsRef<Path>>(
    dir: P,
    opts: ScanOptions<'_>,
) -> Result<Vec<ScanReport>, JarGuardError> {
    let jar_paths = collect_jar_paths(dir)?;

    let mut reports: Vec<ScanReport> = jar_paths
        .par_iter()
        .filter_map(|p| scan_jar_path_with_options(p, opts).ok())
        .collect();

    reports.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| a.metadata.name.cmp(&b.metadata.name))
    });

    Ok(reports)
}

pub fn diff_jar_paths<P: AsRef<Path>>(
    old_path: P,
    new_path: P,
    allowlist: &AllowlistConfig,
) -> Result<DiffReport, JarGuardError> {
    let old_report = scan_jar_path(old_path, allowlist)?;
    let new_report = scan_jar_path(new_path, allowlist)?;
    Ok(diff_reports(&old_report, &new_report))
}

pub fn diff_jar_bytes(
    old_bytes: &[u8],
    old_name: &str,
    new_bytes: &[u8],
    new_name: &str,
    allowlist: &AllowlistConfig,
) -> Result<DiffReport, JarGuardError> {
    let old_report = scan_jar_bytes(old_bytes, old_name, old_name, allowlist)?;
    let new_report = scan_jar_bytes(new_bytes, new_name, new_name, allowlist)?;
    Ok(diff_reports(&old_report, &new_report))
}

pub fn inspect_class_in_jar<P: AsRef<Path>>(
    jar_path: P,
    class_query: &str,
) -> Result<ClassDetail, JarGuardError> {
    let normalized = class_query
        .trim()
        .trim_end_matches('/')
        .trim_end_matches(".class")
        .replace('.', "/");
    let exact_entry = format!("{}.class", normalized);
    let suffix_entry = format!("/{}.class", normalized);

    // Fast path: read only the requested .class entry directly from the JAR archive (<2ms)
    if let Ok(file) = fs::File::open(jar_path.as_ref()) {
        if let Ok(mut archive) = ZipArchive::new(file) {
            let mut matched_idx: Option<(usize, String)> = None;
            for i in 0..archive.len() {
                if let Ok(entry) = archive.by_index_raw(i) {
                    let raw_name = entry.name();
                    let trimmed = raw_name.trim_end_matches('/');
                    if trimmed == exact_entry {
                        matched_idx = Some((i, raw_name.to_string()));
                        break;
                    }
                    if matched_idx.is_none() && trimmed.ends_with(&suffix_entry) {
                        matched_idx = Some((i, raw_name.to_string()));
                    }
                }
            }

            if let Some((idx, entry_name)) = matched_idx {
                if let Ok(mut entry) = archive.by_index(idx) {
                    let mut class_bytes = Vec::new();
                    if entry.read_to_end(&mut class_bytes).is_ok() && !class_bytes.is_empty() {
                        let raw_anom = inspect_raw_class_anomalies(&class_bytes, &entry_name);
                        let mut detail_res = parse_class_bytes(&class_bytes, None, &entry_name);
                        if detail_res.is_err() {
                            detail_res = parse_class_fallback(&class_bytes, None, &entry_name);
                        }
                        if let Ok(mut cls) = detail_res {
                            cls.has_condy = raw_anom.has_condy;
                            if !raw_anom.condy_bootstraps.is_empty() {
                                cls.condy_bootstraps = raw_anom.condy_bootstraps;
                            }
                            cls.this_class_mismatch = raw_anom.this_class_mismatch;
                            return Ok(cls);
                        }
                    }
                }
            }
        }
    }

    // Fallback for classes inside nested JARs or disguised resources
    let report = scan_jar_path(jar_path, &AllowlistConfig::default())?;
    report
        .classes
        .into_iter()
        .find(|c| c.name == normalized || c.name.ends_with(&format!("/{}", normalized)))
        .ok_or_else(|| JarGuardError::ClassNotFound(class_query.to_string()))
}
