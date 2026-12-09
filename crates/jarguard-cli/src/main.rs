use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use jarguard_core::dsl::load_rules_from_dir;
use jarguard_core::models::{AllowlistConfig, DiffReport, ScanReport, Severity};
use jarguard_core::{
    diff_jar_paths, inspect_class_in_jar, render_diff_markdown, render_html_report,
    render_markdown_report, scan_directory_with_options, scan_jar_path_with_options, ScanOptions,
    SignatureDatabase,
};

#[derive(Parser)]
#[command(
    name = "jarguard",
    version,
    about = "PufferFish JarGuard CLI - Offline JVM Bytecode Security Scanner & Diff for Minecraft JARs"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Markdown,
    Html,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a single .jar file or a directory containing .jar files
    Scan {
        /// Path to a .jar file or directory (e.g. plugins/)
        path: PathBuf,
        /// Output format: text, json, markdown, html
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Report language (vi or en)
        #[arg(short, long, default_value = "vi")]
        lang: String,
        /// Write output to file instead of stdout
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Optional directory of custom .toml / .jgr semantic rules
        #[arg(long)]
        rules_dir: Option<PathBuf>,
        /// Optional offline Trusted Signature DB (.jgdb.json) for leak/tamper detection
        #[arg(long)]
        db: Option<PathBuf>,
        /// Exit with code 2 if any High or Critical finding is detected
        #[arg(long)]
        fail_on_high: bool,
    },
    /// Compare two JAR versions at JVM bytecode level
    Diff {
        /// Trusted baseline JAR path
        old_jar: PathBuf,
        /// New / suspect JAR path
        new_jar: PathBuf,
        /// Output format: text, json, markdown
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Report language (vi or en)
        #[arg(short, long, default_value = "vi")]
        lang: String,
        /// Write output to file instead of stdout
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Inspect a single class inside a JAR (methods, calls, strings, disassembly)
    Inspect {
        /// Path to .jar file
        jar: PathBuf,
        /// Fully qualified or simple class name (e.g. com.example.Main)
        class_name: String,
        /// Output format: text or json
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Index one JAR or a directory of trusted JARs into an offline .jgdb.json signature database
    IndexDb {
        /// Path to a trusted .jar file or directory
        path: PathBuf,
        /// Signature DB path (.jgdb.json)
        #[arg(long, default_value = "trusted.jgdb.json")]
        db: PathBuf,
    },
    /// Verify a JAR against an offline .jgdb.json signature database
    VerifyDb {
        /// Path to .jar file to verify
        jar: PathBuf,
        /// Signature DB path (.jgdb.json)
        #[arg(long, default_value = "trusted.jgdb.json")]
        db: PathBuf,
        /// Output format: text or json
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let allowlist = AllowlistConfig::default();

    match cli.command {
        Commands::Scan {
            path,
            format,
            lang,
            out,
            rules_dir,
            db,
            fail_on_high,
        } => {
            let custom_rules = if let Some(ref rdir) = rules_dir {
                let (rules, warns) = load_rules_from_dir(rdir);
                for w in warns {
                    eprintln!("[scanner] Rule warning: {}", w);
                }
                rules
            } else {
                Vec::new()
            };

            let sig_db = if let Some(ref db_path) = db {
                match SignatureDatabase::load(db_path) {
                    Ok(loaded) => Some(loaded),
                    Err(e) => {
                        eprintln!("[scanner] Signature DB error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                None
            };

            let opts = ScanOptions {
                allowlist: Some(&allowlist),
                custom_rules: &custom_rules,
                signature_db: sig_db.as_ref(),
            };

            if path.is_dir() {
                eprintln!("[scanner] Scanning directory: {}", path.display());
                match scan_directory_with_options(&path, opts) {
                    Ok(reports) => {
                        let rendered = match format {
                            OutputFormat::Json => {
                                serde_json::to_string_pretty(&reports).unwrap_or_default()
                            }
                            OutputFormat::Markdown => reports
                                .iter()
                                .map(|r| render_markdown_report(r, &lang))
                                .collect::<Vec<_>>()
                                .join("\n---\n\n"),
                            OutputFormat::Html => reports
                                .first()
                                .map(|r| render_html_report(r, &lang))
                                .unwrap_or_else(|| "<p>No JAR files found.</p>".to_string()),
                            OutputFormat::Text => format_directory_text(&reports),
                        };
                        if let Err(e) = emit_output(&rendered, out.as_ref()) {
                            eprintln!("[scanner] Failed to write output: {}", e);
                            return ExitCode::FAILURE;
                        }
                        let has_high = reports.iter().any(|r| {
                            r.findings.iter().any(|f| {
                                !f.suppressed
                                    && matches!(f.severity, Severity::Critical | Severity::High)
                            })
                        });
                        if fail_on_high && has_high {
                            return ExitCode::from(2);
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("[scanner] Error: {}", e);
                        ExitCode::FAILURE
                    }
                }
            } else {
                eprintln!("[scanner] Scanning JAR: {}", path.display());
                match scan_jar_path_with_options(&path, opts) {
                    Ok(report) => {
                        let rendered = match format {
                            OutputFormat::Json => {
                                serde_json::to_string_pretty(&report).unwrap_or_default()
                            }
                            OutputFormat::Markdown => render_markdown_report(&report, &lang),
                            OutputFormat::Html => render_html_report(&report, &lang),
                            OutputFormat::Text => format_scan_text(&report),
                        };
                        if let Err(e) = emit_output(&rendered, out.as_ref()) {
                            eprintln!("[scanner] Failed to write output: {}", e);
                            return ExitCode::FAILURE;
                        }
                        let has_high = report.findings.iter().any(|f| {
                            !f.suppressed
                                && matches!(f.severity, Severity::Critical | Severity::High)
                        });
                        if fail_on_high && has_high {
                            return ExitCode::from(2);
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("[scanner] Error: {}", e);
                        ExitCode::FAILURE
                    }
                }
            }
        }
        Commands::Diff {
            old_jar,
            new_jar,
            format,
            lang,
            out,
        } => {
            eprintln!(
                "[scanner] Diffing '{}' -> '{}'",
                old_jar.display(),
                new_jar.display()
            );
            match diff_jar_paths(&old_jar, &new_jar, &allowlist) {
                Ok(diff) => {
                    let rendered = match format {
                        OutputFormat::Json => {
                            serde_json::to_string_pretty(&diff).unwrap_or_default()
                        }
                        OutputFormat::Markdown | OutputFormat::Html => {
                            render_diff_markdown(&diff, &lang)
                        }
                        OutputFormat::Text => format_diff_text(&diff),
                    };
                    if let Err(e) = emit_output(&rendered, out.as_ref()) {
                        eprintln!("[scanner] Failed to write output: {}", e);
                        return ExitCode::FAILURE;
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[scanner] Error: {}", e);
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Inspect {
            jar,
            class_name,
            format,
        } => match inspect_class_in_jar(&jar, &class_name) {
            Ok(cls) => {
                if format == OutputFormat::Json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&cls).unwrap_or_default()
                    );
                } else {
                    println!("Class: {}", cls.name);
                    println!("Super: {}", cls.super_name.as_deref().unwrap_or("none"));
                    println!("Shaded: {}", cls.shaded_library.as_deref().unwrap_or("no"));
                    println!("Methods ({}):", cls.methods.len());
                    for m in &cls.methods {
                        println!(
                            "  {} {}{} ({} ops, {} calls)",
                            m.access_flags.join(" "),
                            m.name,
                            m.descriptor,
                            m.instruction_count,
                            m.calls.len()
                        );
                    }
                    if !cls.decoded_strings.is_empty() {
                        println!("Decoded Strings ({}):", cls.decoded_strings.len());
                        for d in &cls.decoded_strings {
                            println!("  [{}] {}", d.encoding, d.decoded);
                        }
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("[scanner] Error: {}", e);
                ExitCode::FAILURE
            }
        },
        Commands::IndexDb { path, db } => {
            let mut sig_db = if db.exists() {
                SignatureDatabase::load(&db).unwrap_or_else(|_| SignatureDatabase::new())
            } else {
                SignatureDatabase::new()
            };

            let opts = ScanOptions {
                allowlist: Some(&allowlist),
                custom_rules: &[],
                signature_db: None,
            };

            let reports = if path.is_dir() {
                match scan_directory_with_options(&path, opts) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("[scanner] Error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                match scan_jar_path_with_options(&path, opts) {
                    Ok(r) => vec![r],
                    Err(e) => {
                        eprintln!("[scanner] Error: {}", e);
                        return ExitCode::FAILURE;
                    }
                }
            };

            let indexed = reports.len();
            for r in &reports {
                sig_db.index_report(r);
            }
            if let Err(e) = sig_db.save(&db) {
                eprintln!("[scanner] Failed to save DB: {}", e);
                return ExitCode::FAILURE;
            }
            println!(
                "[scanner] Indexed {} JAR(s) into {} (total baselines: {})",
                indexed,
                db.display(),
                sig_db.plugins.len()
            );
            ExitCode::SUCCESS
        }
        Commands::VerifyDb { jar, db, format } => {
            let sig_db = match SignatureDatabase::load(&db) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("[scanner] Failed to load DB '{}': {}", db.display(), e);
                    return ExitCode::FAILURE;
                }
            };
            let opts = ScanOptions {
                allowlist: Some(&allowlist),
                custom_rules: &[],
                signature_db: Some(&sig_db),
            };
            match scan_jar_path_with_options(&jar, opts) {
                Ok(report) => {
                    if format == OutputFormat::Json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report.signature_match)
                                .unwrap_or_default()
                        );
                    } else if let Some(ref m) = report.signature_match {
                        println!(
                            "Baseline Match: {} v{} ({:.2}% | {}/{} methods)",
                            m.matched_baseline_name,
                            m.matched_baseline_version,
                            m.match_percent,
                            m.matched_methods,
                            m.total_target_methods
                        );
                        if !m.unexpected_classes.is_empty() {
                            println!("Unexpected classes ({}):", m.unexpected_classes.len());
                            for c in &m.unexpected_classes {
                                println!("  + {}", c);
                            }
                        }
                        if !m.added_or_tampered_methods.is_empty() {
                            println!(
                                "Added/Tampered methods ({}):",
                                m.added_or_tampered_methods.len()
                            );
                            for meth in &m.added_or_tampered_methods {
                                println!("  ! {}", meth);
                            }
                        }
                    } else {
                        println!("No matching baseline found in {}", db.display());
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[scanner] Error: {}", e);
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn emit_output(content: &str, out_path: Option<&PathBuf>) -> Result<(), std::io::Error> {
    if let Some(path) = out_path {
        fs::write(path, content)?;
        eprintln!("[scanner] Report written to {}", path.display());
    } else {
        println!("{}", content);
    }
    Ok(())
}

fn format_scan_text(r: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "PufferFish JarGuard Report: {} v{} [{}]\n",
        r.metadata.name,
        r.metadata.version,
        r.metadata.platform.as_str()
    ));
    out.push_str(&format!("  File:     {}\n", r.metadata.file_name));
    out.push_str(&format!("  SHA-256:  {}\n", r.metadata.sha256));
    out.push_str(&format!(
        "  Classes:  {} total ({} primary, {} shaded)\n",
        r.metadata.class_count, r.metadata.primary_class_count, r.metadata.shaded_class_count
    ));
    out.push_str(&format!(
        "  Risk:     {}/100 ({}) in {} ms\n",
        r.risk_score,
        r.risk_level.label_en(),
        r.duration_ms
    ));
    if let Some(ref m) = r.signature_match {
        out.push_str(&format!(
            "  TrustedDB: {:.1}% match vs {} v{}\n",
            m.match_percent, m.matched_baseline_name, m.matched_baseline_version
        ));
    }
    if !r.findings.is_empty() {
        out.push_str(&format!("  Findings ({}):\n", r.findings.len()));
        for f in &r.findings {
            out.push_str(&format!(
                "    [{}] {} ({}) @ {}{} :: {}\n",
                f.severity.as_str().to_uppercase(),
                f.title_en,
                f.rule_id,
                f.class_name,
                f.method_name
                    .as_deref()
                    .map(|m| format!("::{}", m))
                    .unwrap_or_default(),
                f.evidence
            ));
            if !f.call_path.is_empty() {
                out.push_str(&format!("      CallPath: {}\n", f.call_path.join(" -> ")));
            }
        }
    } else {
        out.push_str("  Findings: None\n");
    }
    out
}

fn format_directory_text(reports: &[ScanReport]) -> String {
    let mut out = String::new();
    out.push_str(&format!("Scanned {} JAR file(s):\n", reports.len()));
    for r in reports {
        let crit = r
            .findings
            .iter()
            .filter(|f| !f.suppressed && f.severity == Severity::Critical)
            .count();
        let high = r
            .findings
            .iter()
            .filter(|f| !f.suppressed && f.severity == Severity::High)
            .count();
        out.push_str(&format!(
            "  [{:3}/100 {:9}] {:28} {:10} crit={} high={} ({})\n",
            r.risk_score,
            r.risk_level.label_en(),
            r.metadata.name,
            r.metadata.platform.as_str(),
            crit,
            high,
            r.metadata.file_name
        ));
    }
    out
}

fn format_diff_text(d: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "PufferFish JarGuard Bytecode Diff: {} -> {}\n",
        d.old_metadata.file_name, d.new_metadata.file_name
    ));
    out.push_str(&format!(
        "  Risk Score: {} -> {} ({:+})\n",
        d.old_risk_score, d.new_risk_score, d.score_delta
    ));
    out.push_str(&format!(
        "  Classes:    +{} added | ~{} modified | -{} removed | {} unchanged\n",
        d.added_classes_count,
        d.modified_classes_count,
        d.removed_classes_count,
        d.unchanged_classes_count
    ));
    out.push_str(&format!("  New Findings ({}):\n", d.new_findings.len()));
    for f in &d.new_findings {
        out.push_str(&format!(
            "    [{}] {} @ {}{} :: {}\n",
            f.severity.as_str().to_uppercase(),
            f.title_en,
            f.class_name,
            f.method_name
                .as_deref()
                .map(|m| format!("::{}", m))
                .unwrap_or_default(),
            f.evidence
        ));
    }
    out
}
