//! Pure-Rust raw ZIP differential auditor and resource integrity verifier.
//!
//! Operates directly on raw archive and resource byte slices without invoking
//! any external decompression library or executing untrusted code. Detects ZIP
//! parser differentials, polyglot prefixes, trailing EOCD garbage, PNG/OGG
//! header spoofing, PNG trailing steganography, and high-entropy stage-2 blobs.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

const SIG_LFH: &[u8; 4] = b"PK\x03\x04";
const SIG_CDH: &[u8; 4] = b"PK\x01\x02";
const SIG_EOCD: &[u8; 4] = b"PK\x05\x06";
const SIG_DATA_DESC: &[u8; 4] = b"PK\x07\x08";

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const OGG_SIGNATURE: &[u8; 4] = b"OggS";

const POLYGLOT_PREFIX_THRESHOLD: usize = 64;
const TRAILING_EOCD_GARBAGE_THRESHOLD: usize = 4096;
const PNG_TRAILING_THRESHOLD: usize = 256;
const HIGH_ENTROPY_MIN_BYTES: usize = 1024;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.65;
const MAX_AUDIT_ENTRIES: usize = 200_000;
const MAX_ANOMALIES: usize = 128;

const ENTROPY_EXCLUDED_EXTENSIONS: &[&str] = &[
    ".png",
    ".jpg",
    ".jpeg",
    ".ogg",
    ".gz",
    ".xz",
    ".bz2",
    ".zst",
    ".lz4",
    ".zip",
    ".jar",
    ".woff",
    ".woff2",
    ".webp",
    ".mp3",
    ".wav",
    ".flac",
    ".ttf",
    ".otf",
    ".class",
    ".nbt",
    ".schem",
    ".schematic",
    ".litematic",
    ".mcstructure",
];

const CRITICAL_DESCRIPTOR_NAMES: &[&str] = &[
    "plugin.yml",
    "paper-plugin.yml",
    "bungee.yml",
    "velocity-plugin.json",
    "fabric.mod.json",
    "meta-inf/mods.toml",
    "meta-inf/neoforge.mods.toml",
    "meta-inf/manifest.mf",
];

/// Structural ZIP differential or resource integrity anomaly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ZipAnomaly {
    pub kind: String,
    pub entry_name: String,
    pub detail: String,
    pub severity_hint: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct EocdRecord {
    pos: usize,
    total_entries: u16,
    cd_size: usize,
    cd_offset: usize,
    comment_len: usize,
}

#[derive(Debug)]
struct LfhHeader {
    flags: u16,
    crc32: u32,
    comp_size: u32,
    uncomp_size: u32,
    name: String,
    header_total_len: usize,
}

/// Audit raw ZIP/JAR bytes for parser differentials, polyglot headers, duplicate entries,
/// LFH/CDH mismatches, fake encryption flags, trailing-slash class names, homoglyph entries,
/// bogus MRJAR versions, EOCD tampering, and Central Directory timestamp skew.
pub fn audit_zip_structure(bytes: &[u8]) -> Vec<ZipAnomaly> {
    audit_zip_structure_with_context(bytes, None)
}

pub fn audit_zip_structure_with_context(
    bytes: &[u8],
    entrypoint_internal: Option<&str>,
) -> Vec<ZipAnomaly> {
    let mut anomalies: Vec<ZipAnomaly> = Vec::new();
    if bytes.len() < 22 {
        return anomalies;
    }

    // 1. Check leading polyglot bytes before first Local File Header (PK\x03\x04)
    let first_lfh = find_signature(bytes, SIG_LFH, 0);
    if let Some(lfh_offset) = first_lfh {
        if lfh_offset >= POLYGLOT_PREFIX_THRESHOLD {
            let (magic_desc, is_exec) = describe_leading_magic(&bytes[..lfh_offset]);
            push_capped(
                &mut anomalies,
                ZipAnomaly {
                    kind: "leading_polyglot_bytes".to_string(),
                    entry_name: "<archive>".to_string(),
                    detail: format!(
                        "{} byte(s) prepended before first ZIP Local File Header ({})",
                        lfh_offset, magic_desc
                    ),
                    severity_hint: if is_exec { "Critical" } else { "High" },
                },
            );
        }
    }

    // 2. Locate plausible End of Central Directory (PK\x05\x06) records
    let plausible_eocds = find_plausible_eocds(bytes, first_lfh);
    if plausible_eocds.len() > 1 {
        let offsets: Vec<String> = plausible_eocds
            .iter()
            .take(5)
            .map(|e| format!("0x{:x}", e.pos))
            .collect();
        push_capped(
            &mut anomalies,
            ZipAnomaly {
                kind: "multiple_eocd".to_string(),
                entry_name: "<archive>".to_string(),
                detail: format!(
                    "Found {} plausible EOCD (PK\\x05\\x06) records at offsets [{}]",
                    plausible_eocds.len(),
                    offsets.join(", ")
                ),
                severity_hint: "High",
            },
        );
    }

    let Some(primary_eocd) = select_primary_eocd(bytes, &plausible_eocds) else {
        return anomalies;
    };

    // Check for large trailing garbage after EOCD comment
    let eocd_end = primary_eocd
        .pos
        .saturating_add(22)
        .saturating_add(primary_eocd.comment_len);
    let trailing = bytes.len().saturating_sub(eocd_end);
    if trailing > TRAILING_EOCD_GARBAGE_THRESHOLD {
        let trailing_slice = &bytes[eocd_end.min(bytes.len())..];
        let (magic_desc, has_suspicious_magic) = describe_trailing_magic(trailing_slice);
        push_capped(
            &mut anomalies,
            ZipAnomaly {
                kind: "trailing_garbage_after_eocd".to_string(),
                entry_name: "<archive>".to_string(),
                detail: format!(
                    "{} trailing byte(s) after EOCD comment at offset 0x{:x} ({})",
                    trailing, eocd_end, magic_desc
                ),
                severity_hint: if has_suspicious_magic || trailing > 65_536 {
                    "High"
                } else {
                    "Medium"
                },
            },
        );
    }

    // 3. Resolve Central Directory start & polyglot offset delta
    let Some((actual_cd_start, offset_delta)) =
        resolve_cd_start(bytes, primary_eocd, first_lfh)
    else {
        return anomalies;
    };

    let cd_end = actual_cd_start
        .saturating_add(primary_eocd.cd_size)
        .min(bytes.len());

    let mut pos = actual_cd_start;
    let mut entry_count = 0usize;
    let mut seen_names: HashMap<String, usize> = HashMap::new();
    let mut reported_duplicates: HashSet<String> = HashSet::new();
    let mut cd_lfh_comp_sizes: HashMap<usize, u32> = HashMap::new();
    let mut class_timestamps: Vec<(String, u32, String)> = Vec::new();
    let mut reported_invalid_mrjar: HashSet<String> = HashSet::new();

    while pos + 46 <= cd_end && entry_count < MAX_AUDIT_ENTRIES {
        if &bytes[pos..pos + 4] != SIG_CDH {
            break;
        }
        entry_count += 1;

        let cd_flags = read_u16_le(bytes, pos + 8);
        let _cd_mod_time = read_u16_le(bytes, pos + 12);
        let cd_mod_date = read_u16_le(bytes, pos + 14);
        let cd_crc32 = read_u32_le(bytes, pos + 16);
        let cd_comp_size = read_u32_le(bytes, pos + 20);
        let cd_uncomp_size = read_u32_le(bytes, pos + 24);
        let fname_len = read_u16_le(bytes, pos + 28) as usize;
        let extra_len = read_u16_le(bytes, pos + 30) as usize;
        let comment_len = read_u16_le(bytes, pos + 32) as usize;
        let lfh_rel_offset = read_u32_le(bytes, pos + 42);

        let name_start = pos + 46;
        let Some(name_end) = name_start.checked_add(fname_len) else {
            break;
        };
        let Some(next_pos) = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
        else {
            break;
        };
        if next_pos > bytes.len() {
            break;
        }

        let cd_name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
        let cd_lower = cd_name.to_ascii_lowercase();
        let is_trailing_slash_class = is_trailing_slash_class_name(&cd_lower);
        let is_class_like = cd_lower.ends_with(".class") || is_trailing_slash_class;

        // Track DOS modification date for primary (non-shaded) .class entries only
        // so older shaded libraries (e.g. Gson/Kotlin built years earlier) never cause timestamp-skew FPs.
        if is_class_like {
            let internal_name = cd_name.trim_end_matches('/').trim_end_matches(".class");
            if crate::metadata::detect_shaded_library(internal_name, entrypoint_internal).is_none()
            {
                if let Some((days, date_str)) = decode_dos_date(cd_mod_date) {
                    class_timestamps.push((cd_name.clone(), days, date_str));
                }
            }
        }

        // 3a-0. Homoglyph / Cyrillic spoofed .class name (e.g. module-info.clаss with U+0430)
        if !is_class_like && !cd_name.is_ascii() && is_homoglyph_class_name(&cd_name) {
            push_capped(
                &mut anomalies,
                ZipAnomaly {
                    kind: "homoglyph_class_entry".to_string(),
                    entry_name: cd_name.clone(),
                    detail: format!(
                        "Entry '{}' uses non-ASCII homoglyph characters to impersonate a .class file",
                        cd_name
                    ),
                    severity_hint: "High",
                },
            );
        }

        // 3a-1. Impossible/bogus Multi-Release JAR version (e.g. META-INF/versions/38/...)
        if let Some(rest) = cd_lower.strip_prefix("meta-inf/versions/") {
            if let Some(ver_seg) = rest.split('/').next() {
                if !ver_seg.is_empty() {
                    let invalid_ver = match ver_seg.parse::<u32>() {
                        Ok(v) => !(9..=26).contains(&v),
                        Err(_) => true,
                    };
                    if invalid_ver && reported_invalid_mrjar.insert(ver_seg.to_string()) {
                        push_capped(
                            &mut anomalies,
                            ZipAnomaly {
                                kind: "invalid_mrjar_version".to_string(),
                                entry_name: cd_name.clone(),
                                detail: format!(
                                    "Multi-Release JAR entry '{}' declares impossible Java version '{}' (expected 9..26)",
                                    cd_name, ver_seg
                                ),
                                severity_hint: "High",
                            },
                        );
                    }
                }
            }
        }

        // 3a. Trailing-slash class entry evasion (*.class/)
        if is_trailing_slash_class {
            push_capped(
                &mut anomalies,
                ZipAnomaly {
                    kind: "trailing_slash_class".to_string(),
                    entry_name: cd_name.clone(),
                    detail: format!(
                        "Class entry '{}' ends with a trailing slash (directory-masquerade evasion)",
                        cd_name
                    ),
                    severity_hint: "Critical",
                },
            );
        }

        // 3b. Duplicate entry names (skip benign directory placeholders except *.class/)
        let is_plain_dir = cd_name.ends_with('/') && !is_trailing_slash_class;
        if !is_plain_dir {
            let count = seen_names.entry(cd_name.clone()).or_insert(0);
            *count += 1;
            if *count == 2 && reported_duplicates.insert(cd_name.clone()) {
                let is_sensitive = is_class_like
                    || CRITICAL_DESCRIPTOR_NAMES
                        .iter()
                        .any(|d| cd_lower == *d);
                push_capped(
                    &mut anomalies,
                    ZipAnomaly {
                        kind: "duplicate_entry".to_string(),
                        entry_name: cd_name.clone(),
                        detail: format!(
                            "Duplicate ZIP Central Directory entry '{}' (ZIP parser differential risk)",
                            cd_name
                        ),
                        severity_hint: if is_sensitive { "High" } else { "Medium" },
                    },
                );
            }
        }

        // 3c. Fake encryption bit (bit 0) on .class entry
        let cd_encrypted = (cd_flags & 0x0001) != 0;
        if cd_encrypted && is_class_like {
            push_capped(
                &mut anomalies,
                ZipAnomaly {
                    kind: "fake_encryption_flag".to_string(),
                    entry_name: cd_name.clone(),
                    detail: format!(
                        "Central Directory general-purpose bit 0 (encrypted) is set on class entry '{}'",
                        cd_name
                    ),
                    severity_hint: "High",
                },
            );
        }

        // 3d. Cross-check corresponding Local File Header (skip ZIP64 sentinel offset)
        if lfh_rel_offset != 0xFFFF_FFFF {
            let lfh_pos = (lfh_rel_offset as usize).saturating_add(offset_delta);
            cd_lfh_comp_sizes.entry(lfh_pos).or_insert(cd_comp_size);

            if let Some(lfh) = parse_lfh_at(bytes, lfh_pos) {
                if lfh.name != cd_name {
                    push_capped(
                        &mut anomalies,
                        ZipAnomaly {
                            kind: "lfh_cdh_name_mismatch".to_string(),
                            entry_name: cd_name.clone(),
                            detail: format!(
                                "Local File Header name '{}' disagrees with Central Directory name '{}'",
                                lfh.name, cd_name
                            ),
                            severity_hint: "Critical",
                        },
                    );
                }

                let lfh_encrypted = (lfh.flags & 0x0001) != 0;
                if lfh_encrypted && !cd_encrypted && is_class_like {
                    push_capped(
                        &mut anomalies,
                        ZipAnomaly {
                            kind: "fake_encryption_flag".to_string(),
                            entry_name: cd_name.clone(),
                            detail: format!(
                                "Local File Header general-purpose bit 0 (encrypted) is set on class entry '{}'",
                                cd_name
                            ),
                            severity_hint: "High",
                        },
                    );
                }

                // Compare CRC32 and sizes only when Data Descriptor bit 3 is NOT set
                let has_data_descriptor = (lfh.flags & 0x0008) != 0 || (cd_flags & 0x0008) != 0;
                if !has_data_descriptor {
                    if lfh.crc32 != cd_crc32 {
                        push_capped(
                            &mut anomalies,
                            ZipAnomaly {
                                kind: "lfh_cdh_crc_mismatch".to_string(),
                                entry_name: cd_name.clone(),
                                detail: format!(
                                    "CRC32 mismatch for '{}': LFH=0x{:08x} vs CDH=0x{:08x}",
                                    cd_name, lfh.crc32, cd_crc32
                                ),
                                severity_hint: "High",
                            },
                        );
                    }

                    let comp_mismatch = lfh.comp_size != 0xFFFF_FFFF
                        && cd_comp_size != 0xFFFF_FFFF
                        && lfh.comp_size != cd_comp_size;
                    let uncomp_mismatch = lfh.uncomp_size != 0xFFFF_FFFF
                        && cd_uncomp_size != 0xFFFF_FFFF
                        && lfh.uncomp_size != cd_uncomp_size;

                    if comp_mismatch || uncomp_mismatch {
                        push_capped(
                            &mut anomalies,
                            ZipAnomaly {
                                kind: "lfh_cdh_size_mismatch".to_string(),
                                entry_name: cd_name.clone(),
                                detail: format!(
                                    "Size mismatch for '{}': LFH(comp={}, uncomp={}) vs CDH(comp={}, uncomp={})",
                                    cd_name,
                                    lfh.comp_size,
                                    lfh.uncomp_size,
                                    cd_comp_size,
                                    cd_uncomp_size
                                ),
                                severity_hint: "High",
                            },
                        );
                    }
                }
            } else {
                push_capped(
                    &mut anomalies,
                    ZipAnomaly {
                        kind: "invalid_lfh_offset".to_string(),
                        entry_name: cd_name.clone(),
                        detail: format!(
                            "Central Directory points to invalid Local File Header offset 0x{:x} for '{}'",
                            lfh_pos, cd_name
                        ),
                        severity_hint: "High",
                    },
                );
            }
        }

        pos = next_pos;
    }

    // 4. Sequential Local File Header walk to catch ghost/unreferenced entries hidden from CDH
    if let Some(start_lfh) = first_lfh {
        let mut lfh_pos = start_lfh;
        let mut walked = 0usize;
        while lfh_pos + 30 <= actual_cd_start && walked < MAX_AUDIT_ENTRIES {
            let Some(lfh) = parse_lfh_at(bytes, lfh_pos) else {
                break;
            };
            walked += 1;

            if !cd_lfh_comp_sizes.contains_key(&lfh_pos) {
                let lower = lfh.name.to_ascii_lowercase();
                let is_trailing_cls = is_trailing_slash_class_name(&lower);
                push_capped(
                    &mut anomalies,
                    ZipAnomaly {
                        kind: "unreferenced_lfh_entry".to_string(),
                        entry_name: lfh.name.clone(),
                        detail: format!(
                            "Local File Header '{}' at offset 0x{:x} is missing from Central Directory",
                            lfh.name, lfh_pos
                        ),
                        severity_hint: if lower.ends_with(".class") || is_trailing_cls {
                            "Critical"
                        } else {
                            "High"
                        },
                    },
                );
                if is_trailing_cls {
                    push_capped(
                        &mut anomalies,
                        ZipAnomaly {
                            kind: "trailing_slash_class".to_string(),
                            entry_name: lfh.name.clone(),
                            detail: format!(
                                "Unreferenced Local File Header '{}' ends with trailing slash",
                                lfh.name
                            ),
                            severity_hint: "Critical",
                        },
                    );
                }
                if (lfh.flags & 0x0001) != 0 && (lower.ends_with(".class") || is_trailing_cls) {
                    push_capped(
                        &mut anomalies,
                        ZipAnomaly {
                            kind: "fake_encryption_flag".to_string(),
                            entry_name: lfh.name.clone(),
                            detail: format!(
                                "Unreferenced Local File Header '{}' has encrypted bit 0 set",
                                lfh.name
                            ),
                            severity_hint: "High",
                        },
                    );
                }
            }

            let has_dd = (lfh.flags & 0x0008) != 0;
            let comp_size = if !has_dd && lfh.comp_size != 0xFFFF_FFFF {
                Some(lfh.comp_size as usize)
            } else {
                cd_lfh_comp_sizes
                    .get(&lfh_pos)
                    .copied()
                    .filter(|&s| s != 0xFFFF_FFFF)
                    .map(|s| s as usize)
            };

            let Some(data_len) = comp_size else {
                break;
            };

            let Some(after_data) = lfh_pos
                .checked_add(lfh.header_total_len)
                .and_then(|v| v.checked_add(data_len))
            else {
                break;
            };

            let mut next_pos = after_data;
            if has_dd && next_pos + 12 <= actual_cd_start {
                if next_pos + 16 <= actual_cd_start
                    && &bytes[next_pos..next_pos + 4] == SIG_DATA_DESC
                {
                    next_pos += 16;
                } else if next_pos + 4 <= actual_cd_start
                    && &bytes[next_pos..next_pos + 4] != SIG_LFH
                    && &bytes[next_pos..next_pos + 4] != SIG_CDH
                    && &bytes[next_pos..next_pos + 4] != SIG_EOCD
                {
                    next_pos += 12;
                }
            }

            if next_pos <= lfh_pos {
                break;
            }
            lfh_pos = next_pos;
        }
    }

    // 4b. Central Directory timestamp skew check (detects post-build worm injection / trojanized leaks)
    detect_timestamp_skew(&class_timestamps, entrypoint_internal, &mut anomalies);

    anomalies
}

/// Audit a single non-class resource entry for media format spoofing, PNG trailing
/// steganography, or high-entropy encrypted payload blobs.
pub fn audit_resource_integrity(entry_name: &str, buf: &[u8]) -> Vec<ZipAnomaly> {
    let mut anomalies = Vec::new();
    if buf.is_empty() {
        return anomalies;
    }

    let lower = entry_name.to_ascii_lowercase();

    // 1. PNG structural & CRC32 chunk integrity + post-IEND steganography check
    if lower.ends_with(".png") {
        audit_png(entry_name, buf, &mut anomalies);
        return anomalies;
    }

    // 2. OGG magic header check
    if lower.ends_with(".ogg") {
        if buf.len() < 4 || &buf[0..4] != OGG_SIGNATURE {
            anomalies.push(ZipAnomaly {
                kind: "fake_ogg_header".to_string(),
                entry_name: entry_name.to_string(),
                detail: format!(
                    "Resource '{}' has .ogg extension but missing OggS magic header ({} bytes)",
                    entry_name,
                    buf.len()
                ),
                severity_hint: "High",
            });
        }
        return anomalies;
    }

    // 3. Byte-level Shannon entropy check for unknown/custom/data resources
    let is_excluded = ENTROPY_EXCLUDED_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(ext));
    let is_known_compressed_magic = (buf.len() >= 2 && buf[0] == 0x1F && buf[1] == 0x8B) // GZIP (e.g. NBT)
        || (buf.len() >= 4 && &buf[0..4] == b"\x28\xB5\x2F\xFD") // ZSTD
        || (buf.len() >= 6 && &buf[0..6] == b"\xFD7zXZ\x00") // XZ
        || (buf.len() >= 3 && &buf[0..3] == b"BZh"); // BZIP2
    if !is_excluded && !is_known_compressed_magic && buf.len() >= HIGH_ENTROPY_MIN_BYTES {
        let entropy = shannon_entropy_bytes(buf);
        if entropy > HIGH_ENTROPY_THRESHOLD {
            anomalies.push(ZipAnomaly {
                kind: "high_entropy_resource".to_string(),
                entry_name: entry_name.to_string(),
                detail: format!(
                    "High byte-level Shannon entropy ({:.3} bits/byte, {} bytes) — possible encrypted stage-2 payload",
                    entropy,
                    buf.len()
                ),
                severity_hint: if entropy > 7.85 && buf.len() >= 4096 {
                    "High"
                } else {
                    "Medium"
                },
            });
        }
    }

    anomalies
}

fn audit_png(entry_name: &str, buf: &[u8], out: &mut Vec<ZipAnomaly>) {
    if buf.len() < 8 || &buf[0..8] != PNG_SIGNATURE {
        out.push(ZipAnomaly {
            kind: "fake_png_header".to_string(),
            entry_name: entry_name.to_string(),
            detail: format!(
                "Resource '{}' has .png extension but invalid PNG signature ({} bytes)",
                entry_name,
                buf.len()
            ),
            severity_hint: "High",
        });
        return;
    }

    let mut pos = 8usize;
    let mut saw_iend = false;
    let mut reported_crc_error = false;
    let mut reported_corrupt = false;

    while pos < buf.len() {
        if pos + 12 > buf.len() {
            reported_corrupt = true;
            out.push(ZipAnomaly {
                kind: "corrupted_png_chunk".to_string(),
                entry_name: entry_name.to_string(),
                detail: format!(
                    "Truncated PNG chunk header in '{}' at offset 0x{:x}",
                    entry_name, pos
                ),
                severity_hint: "Medium",
            });
            break;
        }

        let chunk_len = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]])
            as usize;
        let chunk_type = &buf[pos + 4..pos + 8];
        let Some(data_end) = pos.checked_add(8).and_then(|v| v.checked_add(chunk_len)) else {
            reported_corrupt = true;
            out.push(ZipAnomaly {
                kind: "corrupted_png_chunk".to_string(),
                entry_name: entry_name.to_string(),
                detail: format!("PNG chunk length overflow in '{}'", entry_name),
                severity_hint: "Medium",
            });
            break;
        };
        let Some(chunk_end) = data_end.checked_add(4) else {
            reported_corrupt = true;
            break;
        };

        if chunk_end > buf.len() {
            reported_corrupt = true;
            out.push(ZipAnomaly {
                kind: "corrupted_png_chunk".to_string(),
                entry_name: entry_name.to_string(),
                detail: format!(
                    "PNG chunk '{}' declares {} bytes exceeding file bounds in '{}'",
                    String::from_utf8_lossy(chunk_type),
                    chunk_len,
                    entry_name
                ),
                severity_hint: "Medium",
            });
            break;
        }

        let stored_crc = u32::from_be_bytes([
            buf[data_end],
            buf[data_end + 1],
            buf[data_end + 2],
            buf[data_end + 3],
        ]);
        let computed_crc = crc32_ieee(&buf[pos + 4..data_end]);
        if stored_crc != computed_crc && !reported_crc_error {
            reported_crc_error = true;
            out.push(ZipAnomaly {
                kind: "corrupted_png_crc".to_string(),
                entry_name: entry_name.to_string(),
                detail: format!(
                    "PNG chunk '{}' CRC32 mismatch in '{}' (stored=0x{:08x}, computed=0x{:08x})",
                    String::from_utf8_lossy(chunk_type),
                    entry_name,
                    stored_crc,
                    computed_crc
                ),
                severity_hint: "Medium",
            });
        }

        pos = chunk_end;

        if chunk_type == b"IEND" {
            saw_iend = true;
            let trailing = buf.len().saturating_sub(pos);
            if trailing > PNG_TRAILING_THRESHOLD {
                let tail = &buf[pos..];
                let (magic_desc, has_suspicious_magic) = describe_trailing_magic(tail);
                out.push(ZipAnomaly {
                    kind: "png_trailing_steganography".to_string(),
                    entry_name: entry_name.to_string(),
                    detail: format!(
                        "{} trailing byte(s) appended after PNG IEND chunk in '{}' ({})",
                        trailing, entry_name, magic_desc
                    ),
                    severity_hint: if has_suspicious_magic {
                        "Critical"
                    } else {
                        "High"
                    },
                });
            }
            break;
        }
    }

    if !saw_iend && !reported_corrupt {
        out.push(ZipAnomaly {
            kind: "corrupted_png_chunk".to_string(),
            entry_name: entry_name.to_string(),
            detail: format!("PNG '{}' is missing terminating IEND chunk", entry_name),
            severity_hint: "Medium",
        });
    }
}

/// Standard IEEE 802.3 CRC-32 (polynomial 0xEDB88320, reflected) in pure Rust.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Compute byte-level Shannon entropy in bits per byte (range `0.0..=8.0`).
fn shannon_entropy_bytes(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn find_signature(haystack: &[u8], sig: &[u8; 4], start: usize) -> Option<usize> {
    if start + 4 > haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(4)
        .position(|w| w == sig)
        .map(|rel| start + rel)
}

fn is_cdh_at(bytes: &[u8], offset: usize) -> bool {
    offset + 46 <= bytes.len() && &bytes[offset..offset + 4] == SIG_CDH
}

fn find_plausible_eocds(bytes: &[u8], first_lfh: Option<usize>) -> Vec<EocdRecord> {
    let mut out = Vec::new();
    let mut search = 0usize;
    while let Some(pos) = find_signature(bytes, SIG_EOCD, search) {
        search = pos + 1;
        if pos + 22 > bytes.len() {
            break;
        }
        let total_entries = read_u16_le(bytes, pos + 10);
        let cd_size = read_u32_le(bytes, pos + 12) as usize;
        let cd_offset = read_u32_le(bytes, pos + 16) as usize;
        let comment_len = read_u16_le(bytes, pos + 20) as usize;

        if pos + 22 + comment_len > bytes.len() {
            continue;
        }

        let is_empty_archive = total_entries == 0 && cd_size == 0;
        let is_zip64 = cd_offset == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF;
        let valid_cd_pointer = cd_size >= 46
            && (is_cdh_at(bytes, cd_offset)
                || pos.checked_sub(cd_size).is_some_and(|s| is_cdh_at(bytes, s))
                || first_lfh
                    .and_then(|base| base.checked_add(cd_offset))
                    .is_some_and(|s| is_cdh_at(bytes, s)));

        if is_empty_archive || is_zip64 || valid_cd_pointer {
            out.push(EocdRecord {
                pos,
                total_entries,
                cd_size,
                cd_offset,
                comment_len,
            });
        }
    }
    out
}

fn select_primary_eocd(bytes: &[u8], eocds: &[EocdRecord]) -> Option<EocdRecord> {
    if eocds.is_empty() {
        return None;
    }
    // Prefer an EOCD whose comment terminates exactly at EOF; otherwise take the last plausible EOCD.
    eocds
        .iter()
        .rev()
        .find(|e| e.pos + 22 + e.comment_len == bytes.len())
        .or_else(|| eocds.last())
        .copied()
}

fn resolve_cd_start(
    bytes: &[u8],
    eocd: EocdRecord,
    first_lfh: Option<usize>,
) -> Option<(usize, usize)> {
    if eocd.total_entries == 0 && eocd.cd_size == 0 {
        return Some((eocd.pos, 0));
    }
    if eocd.cd_offset == 0xFFFF_FFFF || eocd.cd_size == 0xFFFF_FFFF {
        return None;
    }
    if is_cdh_at(bytes, eocd.cd_offset) {
        return Some((eocd.cd_offset, 0));
    }
    if let Some(cand) = eocd.pos.checked_sub(eocd.cd_size) {
        if is_cdh_at(bytes, cand) {
            return Some((cand, cand.saturating_sub(eocd.cd_offset)));
        }
    }
    if let Some(base) = first_lfh {
        if let Some(cand) = base.checked_add(eocd.cd_offset) {
            if is_cdh_at(bytes, cand) {
                return Some((cand, base));
            }
        }
    }
    None
}

fn parse_lfh_at(bytes: &[u8], pos: usize) -> Option<LfhHeader> {
    if pos + 30 > bytes.len() || &bytes[pos..pos + 4] != SIG_LFH {
        return None;
    }
    let flags = read_u16_le(bytes, pos + 6);
    let crc32 = read_u32_le(bytes, pos + 14);
    let comp_size = read_u32_le(bytes, pos + 18);
    let uncomp_size = read_u32_le(bytes, pos + 22);
    let fname_len = read_u16_le(bytes, pos + 26) as usize;
    let extra_len = read_u16_le(bytes, pos + 28) as usize;

    let name_start = pos + 30;
    let name_end = name_start.checked_add(fname_len)?;
    let header_end = name_end.checked_add(extra_len)?;
    if header_end > bytes.len() {
        return None;
    }

    let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
    Some(LfhHeader {
        flags,
        crc32,
        comp_size,
        uncomp_size,
        name,
        header_total_len: 30 + fname_len + extra_len,
    })
}

fn is_trailing_slash_class_name(lower_name: &str) -> bool {
    lower_name.ends_with(".class/")
        || lower_name.trim_end_matches('/').ends_with(".class") && lower_name.ends_with('/')
}

fn describe_leading_magic(prefix: &[u8]) -> (&'static str, bool) {
    if prefix.len() >= 4 && &prefix[0..4] == b"\x7FELF" {
        return ("ELF executable polyglot", true);
    }
    if prefix.len() >= 4
        && (&prefix[0..4] == b"\xCF\xFA\xED\xFE" || &prefix[0..4] == b"\xFE\xED\xFA\xCF")
    {
        return ("Mach-O executable polyglot", true);
    }
    if prefix.len() >= 2 && &prefix[0..2] == b"MZ" {
        return ("Windows PE/MZ executable polyglot", true);
    }
    if prefix.len() >= 8 && &prefix[0..8] == PNG_SIGNATURE {
        return ("PNG/ZIP polyglot", false);
    }
    if prefix.len() >= 4 && &prefix[0..4] == b"%PDF" {
        return ("PDF/ZIP polyglot", false);
    }
    if prefix.len() >= 2 && &prefix[0..2] == b"#!" {
        return ("script shebang prefix", false);
    }
    ("arbitrary prepended payload", false)
}

fn describe_trailing_magic(tail: &[u8]) -> (&'static str, bool) {
    if tail.len() >= 4 && &tail[0..4] == b"\xCA\xFE\xBA\xBE" {
        return ("starts with JVM CAFEBABE magic", true);
    }
    if tail.len() >= 4 && &tail[0..4] == SIG_LFH {
        return ("starts with embedded ZIP/JAR header", true);
    }
    if tail.len() >= 4 && &tail[0..4] == b"\x7FELF" {
        return ("starts with ELF binary magic", true);
    }
    if tail.len() >= 2 && &tail[0..2] == b"MZ" {
        return ("starts with Windows PE/MZ magic", true);
    }
    if tail.windows(4).any(|w| w == SIG_LFH || w == b"\xCA\xFE\xBA\xBE") {
        return ("contains embedded ZIP or JVM class signature", true);
    }
    ("opaque binary/text data", false)
}

fn push_capped(list: &mut Vec<ZipAnomaly>, item: ZipAnomaly) {
    if list.len() < MAX_ANOMALIES {
        list.push(item);
    }
}

fn read_u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Decodes a 16-bit MS-DOS modification date into an approximate monotonic day counter
/// since 1980-01-01 and a formatted `YYYY-MM-DD` string.
fn decode_dos_date(dos_date: u16) -> Option<(u32, String)> {
    if dos_date == 0 {
        return None;
    }
    let day = (dos_date & 0x1F) as u32;
    let month = ((dos_date >> 5) & 0x0F) as u32;
    let year_offset = ((dos_date >> 9) & 0x7F) as u32;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let year = 1980 + year_offset;
    let approx_days = year_offset * 365 + (year_offset / 4) + (month - 1) * 30 + day;
    Some((approx_days, format!("{:04}-{:02}-{:02}", year, month, day)))
}

/// Folds common Cyrillic/Greek/Unicode confusables into ASCII lowercase to catch
/// spoofed `.class` entries like `module-info.clаss` (Cyrillic `а` U+0430).
fn fold_confusable_ascii(ch: char) -> char {
    match ch {
        '\u{0430}' | '\u{0410}' | '\u{03B1}' | '\u{0391}' => 'a', // а, А, α, Α
        '\u{0441}' | '\u{0421}' | '\u{03F2}' | '\u{03F9}' => 'c', // с, С, ϲ, Ϲ
        '\u{0435}' | '\u{0415}' | '\u{03B5}' | '\u{0395}' => 'e', // е, Е, ε, Ε
        '\u{043E}' | '\u{041E}' | '\u{03BF}' | '\u{039F}' => 'o', // о, О, ο, Ο
        '\u{0440}' | '\u{0420}' | '\u{03C1}' | '\u{03A1}' => 'p', // р, Р, ρ, Ρ
        '\u{0455}' | '\u{0405}' => 's',                           // ѕ, Ѕ
        '\u{0456}' | '\u{0406}' | '\u{04CF}' | '\u{217C}' | '\u{2160}' => 'l', // і, І, ӏ, ⅼ, Ⅰ
        '\u{0445}' | '\u{0425}' | '\u{03C7}' | '\u{03A7}' => 'x', // х, Х, χ, Χ
        other => other.to_ascii_lowercase(),
    }
}

fn is_homoglyph_class_name(entry_name: &str) -> bool {
    let trimmed = entry_name.trim_end_matches('/');
    let folded: String = trimmed.chars().map(fold_confusable_ascii).collect();
    folded.ends_with(".class")
}

fn is_short_obfuscated_class_entry(entry_name: &str) -> bool {
    let clean = entry_name.trim_end_matches('/').trim_end_matches(".class");
    let parts: Vec<&str> = clean.split('/').collect();
    if parts.is_empty() {
        return false;
    }
    if parts.len() == 1 {
        let base = parts[0].split('$').next().unwrap_or(parts[0]);
        return !base.is_empty() && (base.len() <= 3 || base.starts_with("__"));
    }
    let pkg_parts = &parts[..parts.len() - 1];
    let cls_base = parts
        .last()
        .copied()
        .unwrap_or("")
        .split('$')
        .next()
        .unwrap_or("");
    let all_short_pkg = pkg_parts.iter().all(|seg| !seg.is_empty() && seg.len() <= 2);
    // Multi-segment ultra-short packages like `l/M/x/__v3_` or `a/b/Main` are always obfuscated
    if pkg_parts.len() >= 2 && all_short_pkg {
        return true;
    }
    all_short_pkg && !cls_base.is_empty() && (cls_base.len() <= 3 || cls_base.starts_with("__"))
}

fn plugin_root_package_prefix(entrypoint_internal: &str) -> Option<String> {
    let clean = entrypoint_internal.replace('.', "/");
    let parts: Vec<&str> = clean.split('/').collect();
    if parts.len() >= 3 {
        Some(format!("{}/{}/", parts[0], parts[1]))
    } else if parts.len() == 2 {
        Some(format!("{}/", parts[0]))
    } else {
        None
    }
}

fn detect_timestamp_skew(
    class_timestamps: &[(String, u32, String)],
    entrypoint_internal: Option<&str>,
    anomalies: &mut Vec<ZipAnomaly>,
) {
    if class_timestamps.len() < 6 {
        return;
    }
    let mut freq: HashMap<u32, (usize, &str)> = HashMap::new();
    for (_, days, date_str) in class_timestamps {
        let entry = freq.entry(*days).or_insert((0, date_str.as_str()));
        entry.0 += 1;
    }
    let Some((&modal_days, &(modal_count, modal_date_str))) =
        freq.iter().max_by_key(|(_, (cnt, _))| *cnt)
    else {
        return;
    };
    // Require a clear build-date baseline (>= 50% of primary classes built on the same date)
    if modal_count * 100 < class_timestamps.len() * 50 {
        return;
    }

    let ep_entry = entrypoint_internal.map(|ep| format!("{}.class", ep.replace('.', "/")));
    let ep_root_pkg = entrypoint_internal.and_then(plugin_root_package_prefix);
    let newer: Vec<&(String, u32, String)> = class_timestamps
        .iter()
        .filter(|(_, days, _)| *days >= modal_days.saturating_add(1))
        .collect();

    if newer.is_empty() || newer.len() > 30 || newer.len() * 4 > class_timestamps.len() {
        return;
    }

    let mut has_entrypoint = false;
    let mut short_obf_hits: Vec<&str> = Vec::new();
    for (name, _, _) in &newer {
        let clean_name = name.trim_end_matches('/');
        if let Some(ref ep) = ep_entry {
            if clean_name == ep {
                has_entrypoint = true;
            }
        }
        if is_short_obfuscated_class_entry(clean_name) {
            short_obf_hits.push(clean_name);
        }
    }

    // Anti-FP for plugins shading unlisted dependencies: if ALL sibling classes in the
    // plugin's own root package were built on the exact same date as the entrypoint,
    // the entrypoint was NOT tampered post-build (the older modal date belongs to embedded libs).
    if has_entrypoint {
        if let (Some(ref ep), Some(ref root_pkg)) = (&ep_entry, &ep_root_pkg) {
            let siblings: Vec<&(String, u32, String)> = class_timestamps
                .iter()
                .filter(|(n, _, _)| n.trim_end_matches('/').starts_with(root_pkg.as_str()))
                .collect();
            if siblings.len() >= 2 {
                if let Some((_, ep_days, _)) = siblings
                    .iter()
                    .find(|(n, _, _)| n.trim_end_matches('/') == ep.as_str())
                {
                    let all_siblings_same_date = siblings.iter().all(|(_, d, _)| d == ep_days);
                    if all_siblings_same_date {
                        has_entrypoint = false;
                    }
                }
            }
        }
    }

    if has_entrypoint || !short_obf_hits.is_empty() {
        let max_newer_date = newer
            .iter()
            .max_by_key(|(_, d, _)| *d)
            .map(|(_, _, s)| s.as_str())
            .unwrap_or("unknown");
        let sample_names: Vec<&str> = newer
            .iter()
            .take(5)
            .map(|(n, _, _)| n.as_str())
            .collect();
        let sev = if has_entrypoint && !short_obf_hits.is_empty() {
            "Critical"
        } else {
            "High"
        };
        push_capped(
            anomalies,
            ZipAnomaly {
                kind: "zip_timestamp_skew".to_string(),
                entry_name: sample_names
                    .first()
                    .copied()
                    .unwrap_or("<archive>")
                    .to_string(),
                detail: format!(
                    "Post-build ZIP timestamp skew: baseline={} ({}/{} classes) vs {} newer class(es) up to {} [entrypoint={}, short_obf={}]: {}",
                    modal_date_str,
                    modal_count,
                    class_timestamps.len(),
                    newer.len(),
                    max_newer_date,
                    has_entrypoint,
                    short_obf_hits.len(),
                    sample_names.join(", ")
                ),
                severity_hint: sev,
            },
        );
    }
}
