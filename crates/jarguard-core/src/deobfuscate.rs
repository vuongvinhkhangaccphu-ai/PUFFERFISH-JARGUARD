use base64::Engine as _;
use std::collections::HashSet;

use crate::models::DecodedString;

const SUSPICIOUS_KEYWORDS: &[&str] = &[
    "runtime",
    "getruntime",
    "processbuilder",
    "exec(",
    ".exec",
    "setop",
    "dispatchcommand",
    "getconsolesender",
    "ops.json",
    "whitelist.json",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "api.telegram.org",
    "pastebin.com",
    "hastebin",
    "urlclassloader",
    "defineclass",
    "powershell",
    "cmd.exe",
    "/bin/sh",
    "/bin/bash",
    "curl ",
    "wget ",
    "http://",
    "https://",
    "launcher_accounts",
    "server.properties",
    "skyrage",
    "hostflow",
    "fractureiser",
    "plugins/",
    "mods/",
    "unsafe",
    "scriptengine",
    "lp user",
    "luckperms",
    "permission set *",
    "addattachment",
    "invoke-webrequest",
    "start menu\\programs\\startup",
    "currentversion\\run",
];

/// High-confidence indicators used specifically when brute-forcing single-byte XOR keys
/// so normal random strings do not produce garbage XOR matches.
const XOR_HIGH_CONFIDENCE_TARGETS: &[&str] = &[
    "java.lang.runtime",
    "java/lang/runtime",
    "getruntime",
    "processbuilder",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "api.telegram.org/bot",
    "urlclassloader",
    "defineclass",
    "dispatchcommand",
    "getconsolesender",
    "powershell",
    "cmd.exe",
    "/bin/bash",
    "/bin/sh",
    "http://",
    "https://",
    "ops.json",
    "whitelist.json",
    "launcher_accounts.json",
    "setop",
    "skyrage",
    "hostflow",
    "fractureiser",
];

/// Compute Shannon entropy in bits per byte for a string.
pub fn shannon_entropy(data: &str) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    let bytes = data.as_bytes();
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    (entropy * 1000.0).round() / 1000.0
}

pub fn is_suspicious_decoded(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SUSPICIOUS_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn is_printable_text(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 4 {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let total = text.chars().count();
    if total < 4 {
        return None;
    }
    let printable = text
        .chars()
        .filter(|c| {
            c.is_ascii_graphic()
                || *c == ' '
                || *c == '\t'
                || *c == '\n'
                || *c == '\r'
        })
        .count();

    if printable * 100 / total >= 92 {
        Some(text.trim().to_string())
    } else {
        None
    }
}

fn preview_raw(s: &str) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_control() { '.' } else { c })
        .collect();
    if clean.chars().count() <= 64 {
        clean
    } else {
        let clipped: String = clean.chars().take(61).collect();
        format!("{}...", clipped)
    }
}

/// Attempt to decode Base64, Hex, Unicode escapes, Reversed strings, and Single-Byte XOR strings.
pub fn decode_obfuscated_strings(
    strings: &[String],
    class_name: &str,
    method_name: Option<&str>,
    enable_xor_bruteforce: bool,
) -> Vec<DecodedString> {
    let mut results = Vec::new();
    let mut seen: HashSet<(&'static str, String)> = HashSet::new();

    for s in strings {
        let trimmed = s.trim();
        if trimmed.len() < 5 || trimmed.len() > 8192 {
            continue;
        }

        // 1. Unicode escapes (\u0073\u0065\u0074\u004f\u0070 -> setOp)
        if trimmed.contains("\\u") {
            if let Some(decoded) = try_decode_unicode_escapes(trimmed) {
                if decoded != trimmed && seen.insert(("unicode_escape", decoded.clone())) {
                    let suspicious = is_suspicious_decoded(&decoded);
                    if suspicious || decoded.len() >= 6 {
                        results.push(DecodedString {
                            encoding: "unicode_escape".to_string(),
                            raw_preview: preview_raw(trimmed),
                            decoded,
                            suspicious,
                            class_name: class_name.to_string(),
                            method_name: method_name.map(|m| m.to_string()),
                        });
                    }
                }
            }
        }

        // 2. Reversed sensitive strings (e.g. "pOtes", "cexe.emitnuR", "skoohbew/ipa/moc.drocsid")
        if trimmed.len() >= 5 && trimmed.len() <= 256 && !is_suspicious_decoded(trimmed) {
            let rev: String = trimmed.chars().rev().collect();
            let rev_lower = rev.to_ascii_lowercase();
            let matches_rev_target = XOR_HIGH_CONFIDENCE_TARGETS
                .iter()
                .any(|kw| rev_lower.contains(kw));
            if matches_rev_target && seen.insert(("reversed", rev.clone())) {
                results.push(DecodedString {
                    encoding: "reversed".to_string(),
                    raw_preview: preview_raw(trimmed),
                    decoded: rev,
                    suspicious: true,
                    class_name: class_name.to_string(),
                    method_name: method_name.map(|m| m.to_string()),
                });
            }
        }

        // 3. Single-byte XOR brute-force when class/method contains XOR instructions or non-ASCII/control payload
        let looks_xor_candidate = enable_xor_bruteforce
            || trimmed.bytes().any(|b| !(0x20..=0x7E).contains(&b));
        if looks_xor_candidate && trimmed.len() >= 5 && trimmed.len() <= 512 {
            if let Some((key, decoded)) = try_bruteforce_single_byte_xor(trimmed.as_bytes()) {
                if decoded != trimmed && seen.insert(("xor_recovered", decoded.clone())) {
                    results.push(DecodedString {
                        encoding: format!("xor_0x{:02x}", key),
                        raw_preview: preview_raw(trimmed),
                        decoded,
                        suspicious: true,
                        class_name: class_name.to_string(),
                        method_name: method_name.map(|m| m.to_string()),
                    });
                }
            }
        }

        if trimmed.len() < 8 {
            continue;
        }

        // Skip obvious JVM descriptors, plain URLs, or multi-word plain English sentences for Base64/Hex
        if trimmed.contains(' ')
            || trimmed.starts_with('(')
            || trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
            || trimmed.starts_with("Ljava/")
        {
            continue;
        }

        // 4. Try Hex string decoding (even length >= 10 when suspicious, >= 16 otherwise, or 0x/\x separated)
        if let Some(decoded) = try_decode_hex(trimmed) {
            if decoded != trimmed && seen.insert(("hex", decoded.clone())) {
                let suspicious = is_suspicious_decoded(&decoded);
                if suspicious || (trimmed.len() >= 16 && decoded.len() >= 8) {
                    results.push(DecodedString {
                        encoding: "hex".to_string(),
                        raw_preview: preview_raw(trimmed),
                        decoded,
                        suspicious,
                        class_name: class_name.to_string(),
                        method_name: method_name.map(|m| m.to_string()),
                    });
                }
            }
            continue;
        }

        // 5. Try Base64 decoding (supports short padded Base64 >= 8 chars like "c2V0T3A=" -> "setOp")
        if let Some(decoded) = try_decode_base64(trimmed) {
            if decoded != trimmed && seen.insert(("base64", decoded.clone())) {
                let suspicious = is_suspicious_decoded(&decoded);
                let has_padding = trimmed.ends_with('=');
                let looks_like_identifier = trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_');
                if suspicious
                    || (trimmed.len() >= 12 && has_padding && decoded.len() >= 6)
                    || (trimmed.len() >= 12 && !looks_like_identifier && decoded.len() >= 10)
                {
                    results.push(DecodedString {
                        encoding: "base64".to_string(),
                        raw_preview: preview_raw(trimmed),
                        decoded,
                        suspicious,
                        class_name: class_name.to_string(),
                        method_name: method_name.map(|m| m.to_string()),
                    });
                }
            }
        } else if trimmed.len() >= 12 {
            if let Some(raw_bytes) = try_decode_base64_raw(trimmed) {
                if raw_bytes.len() >= 5 && raw_bytes.len() <= 512 {
                    if let Some((key, decoded)) = try_bruteforce_single_byte_xor(&raw_bytes) {
                        if seen.insert(("b64_xor", decoded.clone())) {
                            results.push(DecodedString {
                                encoding: format!("base64+xor_0x{:02x}", key),
                                raw_preview: preview_raw(trimmed),
                                decoded,
                                suspicious: true,
                                class_name: class_name.to_string(),
                                method_name: method_name.map(|m| m.to_string()),
                            });
                        }
                    }
                }
            }
        }
    }

    results
}

/// Try single-byte XOR keys (1..=255) on raw bytes (from a string constant, byte[], or int[])
/// and return a match only if 100% printable ASCII AND contains a high-confidence sensitive target.
pub fn try_bruteforce_single_byte_xor(bytes: &[u8]) -> Option<(u8, String)> {
    if bytes.len() < 5 || bytes.len() > 512 {
        return None;
    }
    let orig_text = std::str::from_utf8(bytes).ok();
    let mut buf = vec![0u8; bytes.len()];
    for key in 1u8..=255u8 {
        // 0x20 simply flips ASCII uppercase/lowercase (e.g. "getRuntime" -> "GETrUNTIME"),
        // causing massive false positives on normal plaintext strings.
        if key == 0x20 {
            continue;
        }
        let mut all_printable = true;
        for (i, &b) in bytes.iter().enumerate() {
            let d = b ^ key;
            if !(0x20..=0x7E).contains(&d) && d != b'\n' && d != b'\r' && d != b'\t' {
                all_printable = false;
                break;
            }
            buf[i] = d;
        }
        if !all_printable {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(&buf) {
            if let Some(orig) = orig_text {
                if orig.eq_ignore_ascii_case(text) {
                    continue;
                }
            }
            let lower = text.to_ascii_lowercase();
            if XOR_HIGH_CONFIDENCE_TARGETS
                .iter()
                .any(|kw| lower.contains(kw))
            {
                return Some((key, text.trim().to_string()));
            }
        }
    }
    None
}

fn try_decode_unicode_escapes(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut decoded_any = false;

    while i < bytes.len() {
        if i + 5 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'u' {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 6]) {
                if let Ok(code) = u32::from_str_radix(hex_str, 16) {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                        i += 6;
                        decoded_any = true;
                        continue;
                    }
                }
            }
        }
        if let Some(ch) = s[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    if decoded_any {
        Some(out)
    } else {
        None
    }
}

fn try_decode_hex(s: &str) -> Option<String> {
    let cleaned = if s.starts_with("0x") || s.starts_with("0X") {
        &s[2..]
    } else {
        s
    };

    if cleaned.len() >= 10
        && cleaned.len() % 2 == 0
        && cleaned.bytes().all(|b| b.is_ascii_hexdigit())
    {
        if cleaned.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let bytes = hex::decode(cleaned).ok()?;
        return is_printable_text(&bytes);
    }

    if s.contains("\\x") && s.len() >= 16 {
        let mut bytes = Vec::new();
        let parts: Vec<&str> = s.split("\\x").collect();
        if parts.len() >= 5 {
            for p in &parts[1..] {
                let hex_pair = p.get(..2)?;
                let b = u8::from_str_radix(hex_pair, 16).ok()?;
                bytes.push(b);
            }
            return is_printable_text(&bytes);
        }
    }

    None
}

fn try_decode_base64_raw(s: &str) -> Option<Vec<u8>> {
    if s.len() < 8 {
        return None;
    }
    let valid_std = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=');
    let valid_url = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=');
    if !valid_std && !valid_url {
        return None;
    }

    let has_b64_symbols = s.contains('+') || s.contains('/') || s.contains('=');
    if s.len() < 12 && !s.ends_with('=') {
        return None;
    }
    if !has_b64_symbols && s.len() < 16 {
        return None;
    }

    if valid_std {
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
            .ok()
    } else {
        base64::engine::general_purpose::URL_SAFE
            .decode(s)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s))
            .ok()
    }
}

fn try_decode_base64(s: &str) -> Option<String> {
    let decoded_bytes = try_decode_base64_raw(s)?;
    is_printable_text(&decoded_bytes)
}

/// Fast raw JVM Constant Pool `CONSTANT_Utf8` scanner.
/// Recovers UTF-8 constants even if they sit in custom attributes or unreferenced pool slots.
pub fn extract_raw_cp_utf8_strings(class_bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if class_bytes.len() < 10 {
        return out;
    }
    if &class_bytes[0..4] != b"\xCA\xFE\xBA\xBE" {
        return out;
    }
    let cp_count = u16::from_be_bytes([class_bytes[8], class_bytes[9]]) as usize;
    let mut pos = 10usize;
    let mut idx = 1usize;

    while idx < cp_count && pos < class_bytes.len() {
        let tag = class_bytes[pos];
        pos += 1;
        match tag {
            1 => {
                // CONSTANT_Utf8
                if pos + 2 > class_bytes.len() {
                    break;
                }
                let len = u16::from_be_bytes([class_bytes[pos], class_bytes[pos + 1]]) as usize;
                pos += 2;
                if pos + len > class_bytes.len() {
                    break;
                }
                if let Ok(s) = std::str::from_utf8(&class_bytes[pos..pos + len]) {
                    // Only keep interesting strings (skip standard JVM descriptors / tiny tokens)
                    if s.len() >= 6
                        && !s.starts_with('(')
                        && !s.starts_with('[')
                        && (is_suspicious_decoded(s)
                            || s.contains("://")
                            || s.contains("\\u")
                            || s.ends_with('='))
                    {
                        out.push(s.to_string());
                    }
                }
                pos += len;
            }
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => pos += 4,
            5 | 6 => {
                pos += 8;
                idx += 1; // Long/Double consume two CP slots
            }
            7 | 8 | 16 | 19 | 20 => pos += 2,
            15 => pos += 3,
            _ => break,
        }
        idx += 1;
    }

    out
}

/// Detect obfuscation signals on a class name, method names, and constant strings.
pub fn detect_obfuscation_signals(
    internal_class_name: &str,
    simple_name: &str,
    method_names: &[String],
    constant_strings: &[String],
    has_xor_decryptor: bool,
    custom_indy_bootstraps: &[String],
) -> (f64, Vec<String>) {
    let mut signals = Vec::new();

    if internal_class_name
        .chars()
        .any(|c| !c.is_ascii() || c.is_control())
    {
        signals.push("Non-ASCII or hidden Unicode characters in class name".to_string());
    }

    let stripped = simple_name.split('$').next().unwrap_or(simple_name);
    if stripped.len() >= 6 {
        let il_only = stripped.chars().all(|c| matches!(c, 'I' | 'l' | '1' | 'i'));
        let o0_only = stripped.chars().all(|c| matches!(c, 'O' | '0' | 'o'));
        if il_only || o0_only {
            signals.push(format!("Homoglyph obfuscated class name: {}", simple_name));
        }
    }

    if !internal_class_name.contains('/') && stripped.len() <= 2 {
        signals.push(format!(
            "Short default-package class name: {}",
            internal_class_name
        ));
    }

    let normal_methods: Vec<&String> = method_names
        .iter()
        .filter(|m| !m.starts_with('<') && !m.contains('$'))
        .collect();
    if normal_methods.len() >= 5 {
        let short_count = normal_methods
            .iter()
            .filter(|m| m.len() <= 2 || !m.is_ascii())
            .count();
        if short_count * 100 / normal_methods.len() >= 70 {
            signals.push(format!(
                "High ratio of obfuscated method names ({}/{})",
                short_count,
                normal_methods.len()
            ));
        }
    }

    if !custom_indy_bootstraps.is_empty() {
        signals.push(format!(
            "Custom invokedynamic bootstrap(s): {}",
            custom_indy_bootstraps.join(", ")
        ));
    }

    let long_strings: String = constant_strings
        .iter()
        .filter(|s| s.len() >= 16)
        .take(40)
        .cloned()
        .collect::<Vec<_>>()
        .join("");
    let entropy = if long_strings.is_empty() {
        shannon_entropy(internal_class_name)
    } else {
        shannon_entropy(&long_strings)
    };

    if long_strings.len() >= 64 && entropy >= 5.55 {
        signals.push(format!(
            "High constant-pool string entropy ({:.2} bits/byte)",
            entropy
        ));
    }

    if has_xor_decryptor && entropy >= 4.7 {
        signals.push("XOR bytecode instruction with elevated string entropy".to_string());
    }

    (entropy, signals)
}
