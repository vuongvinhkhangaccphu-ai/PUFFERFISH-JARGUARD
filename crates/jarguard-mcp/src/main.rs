use std::io::{self, BufRead, Write};
use std::path::Path;

use jarguard_core::dsl::generate_toml_rule_from_finding;
use jarguard_core::models::{AllowlistConfig, Finding, ScanReport, Severity};
use jarguard_core::{
    diff_jar_paths, inspect_class_in_jar, scan_directory, scan_jar_path,
    scan_jar_path_with_options, ScanOptions, SignatureDatabase,
};
use serde_json::{json, Value};

const SERVER_NAME: &str = "pufferfish-jarguard";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    eprintln!("[mcp] {} v{} stdio server ready", SERVER_NAME, SERVER_VERSION);

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {}", err) }
                });
                let _ = write_json_line(&mut out, &resp);
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        if id.is_none() {
            continue;
        }
        let req_id = id.unwrap();

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION
                    }
                }
            }),
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": tool_definitions()
                }
            }),
            "tools/call" => {
                let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let call_result = handle_tool_call(tool_name, &args);
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": call_result
                })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {}", method)
                }
            }),
        };

        if write_json_line(&mut out, &response).is_err() {
            break;
        }
    }
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "scan_jar",
            "description": "Statically analyze a Minecraft plugin or mod .jar file without executing Java. Detects Force-OP backdoors, call-graph reachability, RCE, stage-2 droppers, ZIP differentials, steganography, obfuscated payloads, and computes a 0-100 risk score.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Absolute or relative file path to the .jar archive"
                    },
                    "include_classes": {
                        "type": "boolean",
                        "description": "Include full per-class method/call listing (default false for compact output)"
                    }
                },
                "required": ["path"]
            }
        },
        {
            "name": "scan_directory",
            "description": "Recursively scan all .jar files in a Minecraft plugins/ or mods/ directory in parallel and return risk summaries sorted from highest to lowest risk.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Directory path containing Minecraft .jar files"
                    }
                },
                "required": ["path"]
            }
        },
        {
            "name": "diff_jars",
            "description": "Compare two versions of a Minecraft .jar file at JVM bytecode level (trusted baseline vs new build) to detect injected classes, modified methods, new API calls, and newly introduced security findings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "old_path": {
                        "type": "string",
                        "description": "Path to the trusted baseline .jar file"
                    },
                    "new_path": {
                        "type": "string",
                        "description": "Path to the new/suspect .jar file to audit"
                    }
                },
                "required": ["old_path", "new_path"]
            }
        },
        {
            "name": "inspect_class",
            "description": "Inspect a specific JVM class inside a .jar file: fields, methods, invoke call targets, constant pool strings, auto-decoded Base64/Hex/XOR/array strings, and pseudo-disassembly.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "jar_path": {
                        "type": "string",
                        "description": "Path to the .jar file"
                    },
                    "class_name": {
                        "type": "string",
                        "description": "Fully qualified or simple class name (e.g. com.example.Main or com/example/Main)"
                    }
                },
                "required": ["jar_path", "class_name"]
            }
        },
        {
            "name": "verify_against_db",
            "description": "Verify a JAR file against an offline Trusted Signature Database (.jgdb.json) using normalized opcode fingerprinting to detect trojanized leaks or tampered methods.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "jar_path": {
                        "type": "string",
                        "description": "Path to the .jar file to verify"
                    },
                    "db_path": {
                        "type": "string",
                        "description": "Path to the offline .jgdb.json signature database"
                    }
                },
                "required": ["jar_path", "db_path"]
            }
        },
        {
            "name": "generate_custom_rule",
            "description": "Generate a ready-to-save .jgr.toml semantic rule from either a raw Finding JSON object or a specific finding ID inside a scanned JAR.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "finding_json": {
                        "type": "object",
                        "description": "Optional Finding JSON object returned by scan_jar"
                    },
                    "jar_path": {
                        "type": "string",
                        "description": "Optional .jar path (when resolving by finding_id)"
                    },
                    "finding_id": {
                        "type": "string",
                        "description": "Optional finding ID (e.g. F-0001) inside jar_path"
                    }
                }
            }
        }
    ])
}

fn handle_tool_call(name: &str, args: &Value) -> Value {
    let allowlist = AllowlistConfig::default();

    match name {
        "scan_jar" => {
            let Some(path) = args.get("path").and_then(|v| v.as_str()) else {
                return mcp_error("Missing required argument: path");
            };
            let include_classes = args
                .get("include_classes")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            match scan_jar_path(path, &allowlist) {
                Ok(report) => {
                    let payload = if include_classes {
                        serde_json::to_value(&report).unwrap_or_else(|_| json!({}))
                    } else {
                        compact_scan_json(&report)
                    };
                    mcp_ok(&payload)
                }
                Err(e) => mcp_error(&e.to_string()),
            }
        }
        "scan_directory" => {
            let Some(path) = args.get("path").and_then(|v| v.as_str()) else {
                return mcp_error("Missing required argument: path");
            };
            match scan_directory(path, &allowlist) {
                Ok(reports) => {
                    let summaries: Vec<Value> = reports
                        .iter()
                        .map(|r| {
                            let critical = r
                                .findings
                                .iter()
                                .filter(|f| f.severity == Severity::Critical)
                                .count();
                            let high = r
                                .findings
                                .iter()
                                .filter(|f| f.severity == Severity::High)
                                .count();
                            json!({
                                "name": r.metadata.name,
                                "version": r.metadata.version,
                                "platform": r.metadata.platform,
                                "file_path": r.metadata.file_path,
                                "sha256": r.metadata.sha256,
                                "risk_score": r.risk_score,
                                "risk_level": r.risk_level,
                                "critical_findings": critical,
                                "high_findings": high,
                                "total_findings": r.findings.len(),
                                "top_findings": r.findings.iter().take(5).collect::<Vec<_>>()
                            })
                        })
                        .collect();
                    mcp_ok(&json!({
                        "directory": path,
                        "total_jars": summaries.len(),
                        "results": summaries
                    }))
                }
                Err(e) => mcp_error(&e.to_string()),
            }
        }
        "diff_jars" => {
            let Some(old_path) = args.get("old_path").and_then(|v| v.as_str()) else {
                return mcp_error("Missing required argument: old_path");
            };
            let Some(new_path) = args.get("new_path").and_then(|v| v.as_str()) else {
                return mcp_error("Missing required argument: new_path");
            };
            match diff_jar_paths(old_path, new_path, &allowlist) {
                Ok(diff) => mcp_ok(&serde_json::to_value(&diff).unwrap_or_else(|_| json!({}))),
                Err(e) => mcp_error(&e.to_string()),
            }
        }
        "inspect_class" => {
            let Some(jar_path) = args.get("jar_path").and_then(|v| v.as_str()) else {
                return mcp_error("Missing required argument: jar_path");
            };
            let Some(class_name) = args.get("class_name").and_then(|v| v.as_str()) else {
                return mcp_error("Missing required argument: class_name");
            };
            match inspect_class_in_jar(jar_path, class_name) {
                Ok(detail) => mcp_ok(&serde_json::to_value(&detail).unwrap_or_else(|_| json!({}))),
                Err(e) => mcp_error(&e.to_string()),
            }
        }
        "verify_against_db" => {
            let Some(jar_path) = args.get("jar_path").and_then(|v| v.as_str()) else {
                return mcp_error("Missing required argument: jar_path");
            };
            let Some(db_path) = args.get("db_path").and_then(|v| v.as_str()) else {
                return mcp_error("Missing required argument: db_path");
            };
            let db = match SignatureDatabase::load(Path::new(db_path)) {
                Ok(d) => d,
                Err(e) => return mcp_error(&e),
            };
            let opts = ScanOptions {
                allowlist: Some(&allowlist),
                custom_rules: &[],
                signature_db: Some(&db),
            };
            match scan_jar_path_with_options(jar_path, opts) {
                Ok(report) => mcp_ok(&json!({
                    "jar": report.metadata.file_name,
                    "sha256": report.metadata.sha256,
                    "risk_score": report.risk_score,
                    "risk_level": report.risk_level,
                    "signature_match": report.signature_match,
                    "tamper_findings": report.findings.iter().filter(|f| f.rule_id == "TRUSTED_DB_TAMPER").collect::<Vec<_>>()
                })),
                Err(e) => mcp_error(&e.to_string()),
            }
        }
        "generate_custom_rule" => {
            if let Some(fval) = args.get("finding_json") {
                match serde_json::from_value::<Finding>(fval.clone()) {
                    Ok(finding) => {
                        let toml = generate_toml_rule_from_finding(&finding);
                        return mcp_ok(&json!({ "toml": toml }));
                    }
                    Err(e) => return mcp_error(&format!("Invalid finding_json: {}", e)),
                }
            }
            let Some(jar_path) = args.get("jar_path").and_then(|v| v.as_str()) else {
                return mcp_error("Provide either finding_json or (jar_path + finding_id)");
            };
            let finding_id = args
                .get("finding_id")
                .and_then(|v| v.as_str())
                .unwrap_or("F-0001");
            match scan_jar_path(jar_path, &allowlist) {
                Ok(report) => {
                    if let Some(f) = report.findings.iter().find(|f| f.id == finding_id) {
                        let toml = generate_toml_rule_from_finding(f);
                        mcp_ok(&json!({ "finding_id": f.id, "toml": toml }))
                    } else {
                        mcp_error(&format!("Finding '{}' not found in {}", finding_id, jar_path))
                    }
                }
                Err(e) => mcp_error(&e.to_string()),
            }
        }
        _ => mcp_error(&format!("Unknown tool: {}", name)),
    }
}

fn compact_scan_json(r: &ScanReport) -> Value {
    json!({
        "metadata": r.metadata,
        "risk_score": r.risk_score,
        "risk_level": r.risk_level,
        "capabilities": r.capabilities,
        "findings": r.findings,
        "shaded_libraries": r.shaded_libraries,
        "decoded_strings": r.decoded_strings,
        "signature_match": r.signature_match,
        "warnings": r.warnings,
        "scanned_at": r.scanned_at,
        "duration_ms": r.duration_ms
    })
}

fn mcp_ok(payload: &Value) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [
            { "type": "text", "text": text }
        ],
        "isError": false
    })
}

fn mcp_error(msg: &str) -> Value {
    json!({
        "content": [
            { "type": "text", "text": msg }
        ],
        "isError": true
    })
}
