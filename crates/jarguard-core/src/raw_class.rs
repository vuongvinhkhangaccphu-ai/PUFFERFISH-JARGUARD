//! Resilient pure-Rust JVM `.class` parser and raw Constant Pool inspector.
//!
//! Designed to never fail on malformed, truncated, or weaponized attributes
//! (such as corrupted `Signature`, `StackMapTable`, or `RuntimeVisibleAnnotations`
//! used to crash strict parsers like `cafebabe` or ASM). Also inspects raw
//! Constant Pool entries for `CONSTANT_Dynamic` (tag 17 / Condy) and `this_class`
//! vs archive entry name spoofing.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::deobfuscate::{
    decode_obfuscated_strings, detect_obfuscation_signals, extract_raw_cp_utf8_strings,
};
use crate::metadata::detect_shaded_library;
use crate::models::{ClassDetail, DecodedString, FieldSummary, MethodCall, MethodSummary};

const CLASS_MAGIC: &[u8; 4] = b"\xCA\xFE\xBA\xBE";
const MAX_DISASSEMBLY_LINES: usize = 250;

const STANDARD_INDY_BOOTSTRAP_PREFIXES: &[&str] = &[
    "java/lang/invoke/LambdaMetafactory.",
    "java/lang/invoke/StringConcatFactory.",
    "java/lang/runtime/ObjectMethods.",
    "java/lang/runtime/SwitchBootstraps.",
    "java/lang/invoke/ConstantBootstraps.",
    "kotlin/",
    "scala/runtime/",
    "org/codehaus/groovy/",
];

/// Anomalies discovered by raw JVM classfile header & Constant Pool inspection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RawClassAnomalies {
    pub has_condy: bool,
    pub condy_bootstraps: Vec<String>,
    pub this_class_mismatch: Option<String>,
    pub parse_fallback_used: bool,
}

#[derive(Debug, Clone)]
enum CpEntry {
    Empty,
    Utf8(String),
    Integer(i32),
    Class(u16),
    StringRef(u16),
    Fieldref(u16, u16),
    Methodref(u16, u16),
    InterfaceMethodref(u16, u16),
    NameAndType(u16, u16),
    MethodHandle(u8, u16),
    Dynamic(u16, u16),
    InvokeDynamic(u16, u16),
    Other,
}

struct ConstantPool {
    entries: Vec<CpEntry>,
}

impl ConstantPool {
    fn get(&self, idx: u16) -> Option<&CpEntry> {
        self.entries.get(idx as usize)
    }

    fn utf8(&self, idx: u16) -> Option<&str> {
        match self.get(idx)? {
            CpEntry::Utf8(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn class_name(&self, idx: u16) -> Option<String> {
        match self.get(idx)? {
            CpEntry::Class(name_idx) => self.utf8(*name_idx).map(|s| s.to_string()),
            _ => None,
        }
    }

    fn string_literal(&self, idx: u16) -> Option<String> {
        match self.get(idx)? {
            CpEntry::StringRef(utf8_idx) => self.utf8(*utf8_idx).map(|s| s.to_string()),
            _ => None,
        }
    }

    fn name_and_type(&self, idx: u16) -> Option<(String, String)> {
        match self.get(idx)? {
            CpEntry::NameAndType(n_idx, d_idx) => {
                let name = self.utf8(*n_idx)?.to_string();
                let desc = self.utf8(*d_idx)?.to_string();
                Some((name, desc))
            }
            _ => None,
        }
    }

    fn member_ref(&self, idx: u16) -> Option<(String, String, String)> {
        let (cls_idx, nat_idx) = match self.get(idx)? {
            CpEntry::Methodref(c, n)
            | CpEntry::InterfaceMethodref(c, n)
            | CpEntry::Fieldref(c, n) => (*c, *n),
            _ => return None,
        };
        let owner = self.class_name(cls_idx)?;
        let (name, desc) = self.name_and_type(nat_idx)?;
        Some((owner, name, desc))
    }

    fn method_handle_target(&self, idx: u16) -> Option<String> {
        match self.get(idx)? {
            CpEntry::MethodHandle(_kind, ref_idx) => {
                let (owner, name, _desc) = self.member_ref(*ref_idx)?;
                Some(format!("{}.{}", owner, name))
            }
            _ => None,
        }
    }
}

/// Inspect raw `.class` bytes for `CONSTANT_Dynamic` (tag 17) entries and `this_class`
/// mismatches against the archive entry name.
///
/// Ignores `META-INF/versions/<N>/`, `disguised:`, and `nested!` (or `<jar>!`) prefixes
/// when comparing `this_class` against `entry_name`.
pub fn inspect_raw_class_anomalies(bytes: &[u8], entry_name: &str) -> RawClassAnomalies {
    let mut anomalies = RawClassAnomalies::default();

    let Ok((_major, cp, mut pos)) = parse_constant_pool(bytes) else {
        return anomalies;
    };

    // access_flags (2) + this_class (2) + super_class (2)
    if pos + 6 > bytes.len() {
        return anomalies;
    }
    let this_class_idx = read_u16_be(bytes, pos + 2);
    pos += 6;

    if let Some(this_name) = cp.class_name(this_class_idx) {
        if let Some(expected_name) = normalize_class_entry_name(entry_name) {
            if !expected_name.is_empty() && this_name != expected_name {
                anomalies.this_class_mismatch = Some(format!(
                    "Archive entry '{}' declares this_class '{}'",
                    entry_name, this_name
                ));
            }
        }
    }

    // Collect CONSTANT_Dynamic (tag 17) entries
    let mut condy_entries: Vec<(u16, u16)> = Vec::new();
    for entry in &cp.entries {
        if let CpEntry::Dynamic(bsm_idx, nat_idx) = entry {
            condy_entries.push((*bsm_idx, *nat_idx));
        }
    }

    if !condy_entries.is_empty() {
        anomalies.has_condy = true;

        // Best-effort advance past interfaces, fields, and methods to read BootstrapMethods
        let bootstrap_methods = skip_to_class_bootstrap_methods(bytes, pos, &cp);
        let mut seen: HashSet<String> = HashSet::new();
        for (bsm_idx, nat_idx) in condy_entries {
            let bsm_name = bootstrap_methods
                .get(bsm_idx as usize)
                .cloned()
                .unwrap_or_else(|| format!("bsm#{}", bsm_idx));
            let formatted = match cp.name_and_type(nat_idx) {
                Some((name, desc)) => format!("{} ({}:{})", bsm_name, name, desc),
                None => bsm_name,
            };
            if seen.insert(formatted.clone()) {
                anomalies.condy_bootstraps.push(formatted);
            }
        }
    }

    anomalies
}

/// Resilient pure-Rust fallback `.class` parser producing a full [`ClassDetail`].
///
/// Extracts the Constant Pool, class hierarchy, fields, method signatures, best-effort
/// annotations, `BootstrapMethods`, and raw `Code` bytecode opcodes (`invokevirtual`,
/// `invokespecial`, `invokestatic`, `invokeinterface`, `invokedynamic`, `ldc`, `ldc_w`,
/// `ixor`, `lxor`, `lcmp`) while safely skipping all unknown or corrupted attributes.
pub fn parse_class_fallback(
    bytes: &[u8],
    entrypoint_internal: Option<&str>,
    source_entry: &str,
) -> Result<ClassDetail, String> {
    let (major_version, cp, mut pos) = parse_constant_pool(bytes)?;

    if pos + 6 > bytes.len() {
        return Err("Truncated classfile header after constant pool".to_string());
    }
    let class_flags_raw = read_u16_be(bytes, pos);
    let this_class_idx = read_u16_be(bytes, pos + 2);
    let super_class_idx = read_u16_be(bytes, pos + 4);
    pos += 6;

    let internal_name = cp
        .class_name(this_class_idx)
        .or_else(|| normalize_class_entry_name(source_entry))
        .unwrap_or_else(|| source_entry.to_string());
    let (package_name, simple_name) = split_class_name(&internal_name);
    let super_name = if super_class_idx == 0 {
        None
    } else {
        cp.class_name(super_class_idx)
    };

    // Interfaces
    if pos + 2 > bytes.len() {
        return Err("Truncated interfaces_count".to_string());
    }
    let iface_count = read_u16_be(bytes, pos) as usize;
    pos += 2;
    let mut interfaces = Vec::with_capacity(iface_count.min(64));
    for _ in 0..iface_count {
        if pos + 2 > bytes.len() {
            break;
        }
        let idx = read_u16_be(bytes, pos);
        pos += 2;
        if let Some(name) = cp.class_name(idx) {
            interfaces.push(name);
        }
    }

    // Fields (safely skip all field attributes)
    let mut fields = Vec::new();
    if pos + 2 <= bytes.len() {
        let field_count = read_u16_be(bytes, pos) as usize;
        pos += 2;
        for _ in 0..field_count {
            if pos + 8 > bytes.len() {
                break;
            }
            let f_flags = read_u16_be(bytes, pos);
            let f_name_idx = read_u16_be(bytes, pos + 2);
            let f_desc_idx = read_u16_be(bytes, pos + 4);
            let f_attr_count = read_u16_be(bytes, pos + 6) as usize;
            pos += 8;

            let f_name = cp
                .utf8(f_name_idx)
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("field_{}", f_name_idx));
            let f_desc = cp
                .utf8(f_desc_idx)
                .map(|s| s.to_string())
                .unwrap_or_default();

            fields.push(FieldSummary {
                name: f_name,
                descriptor: f_desc,
                access_flags: format_field_flags_raw(f_flags),
            });

            pos = skip_attributes(bytes, pos, f_attr_count);
        }
    }

    // Collect constant pool string literals + raw UTF-8 sweep
    let mut cp_strings_set: HashSet<String> = HashSet::new();
    let mut cp_strings: Vec<String> = Vec::new();
    for entry in &cp.entries {
        if let CpEntry::StringRef(utf8_idx) = entry {
            if let Some(s) = cp.utf8(*utf8_idx) {
                if !s.is_empty() && cp_strings_set.insert(s.to_string()) {
                    cp_strings.push(s.to_string());
                }
            }
        }
    }
    for raw_utf8 in extract_raw_cp_utf8_strings(bytes) {
        if cp_strings_set.insert(raw_utf8.clone()) {
            cp_strings.push(raw_utf8);
        }
    }

    // Methods (extract Code bytecode + best-effort annotations; skip all other attributes)
    let mut methods: Vec<MethodSummary> = Vec::new();
    let mut indy_call_indices: Vec<(usize, usize, u16)> = Vec::new();
    let mut decoded_strings: Vec<DecodedString> = Vec::new();
    let mut class_has_xor = false;

    if pos + 2 <= bytes.len() {
        let method_count = read_u16_be(bytes, pos) as usize;
        pos += 2;

        for _ in 0..method_count {
            if pos + 8 > bytes.len() {
                break;
            }
            let m_flags = read_u16_be(bytes, pos);
            let m_name_idx = read_u16_be(bytes, pos + 2);
            let m_desc_idx = read_u16_be(bytes, pos + 4);
            let m_attr_count = read_u16_be(bytes, pos + 6) as usize;
            pos += 8;

            let method_name = cp
                .utf8(m_name_idx)
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("method_{}", m_name_idx));
            let method_desc = cp
                .utf8(m_desc_idx)
                .map(|s| s.to_string())
                .unwrap_or_default();
            let is_native = (m_flags & 0x0100) != 0;

            let mut method_annotations: Vec<String> = Vec::new();
            let mut calls: Vec<MethodCall> = Vec::new();
            let mut strings_referenced: Vec<String> = Vec::new();
            let mut strings_seen: HashSet<String> = HashSet::new();
            let mut disassembly: Vec<String> = Vec::new();
            let mut instruction_count: usize = 0;
            let mut has_xor_ops = false;
            let mut has_lcmp = false;
            let mut bitwise_ops: u32 = 0;
            let current_method_idx = methods.len();
            let mut pre_super_invokestatic: Vec<String> = Vec::new();
            let is_init_method = method_name == "<init>";

            for _ in 0..m_attr_count {
                if pos + 6 > bytes.len() {
                    pos = bytes.len();
                    break;
                }
                let attr_name_idx = read_u16_be(bytes, pos);
                let attr_len = read_u32_be(bytes, pos + 2) as usize;
                pos += 6;
                let attr_end = pos.saturating_add(attr_len).min(bytes.len());
                let attr_slice = &bytes[pos..attr_end];
                pos = attr_end;

                let attr_name = cp.utf8(attr_name_idx).unwrap_or("");
                if attr_name == "Code" && attr_slice.len() >= 8 {
                    let code_len = read_u32_be(attr_slice, 4) as usize;
                    let code_end = 8usize.saturating_add(code_len).min(attr_slice.len());
                    let code = &attr_slice[8..code_end];

                    let stats = walk_raw_bytecode(
                        code,
                        &cp,
                        current_method_idx,
                        is_init_method,
                        &internal_name,
                        super_name.as_deref(),
                        &mut pre_super_invokestatic,
                        &mut calls,
                        &mut indy_call_indices,
                        &mut strings_referenced,
                        &mut strings_seen,
                        &mut cp_strings,
                        &mut cp_strings_set,
                        &mut disassembly,
                    );
                    instruction_count = stats.instruction_count;
                    if stats.has_xor_ops {
                        has_xor_ops = true;
                    }
                    if stats.has_lcmp {
                        has_lcmp = true;
                    }
                    bitwise_ops += stats.bitwise_ops;
                } else if attr_name == "RuntimeVisibleAnnotations"
                    || attr_name == "RuntimeInvisibleAnnotations"
                {
                    parse_annotations_best_effort(attr_slice, &cp, &mut method_annotations);
                }
            }

            let is_hashcode_or_equals = method_name == "hashCode" || method_name == "equals";
            let effective_xor = has_xor_ops && !is_hashcode_or_equals;
            if effective_xor {
                class_has_xor = true;
            }

            let method_decoded = decode_obfuscated_strings(
                &strings_referenced,
                &internal_name,
                Some(&method_name),
                effective_xor,
            );
            decoded_strings.extend(method_decoded);

            methods.push(MethodSummary {
                name: method_name,
                descriptor: method_desc,
                access_flags: format_method_flags_raw(m_flags),
                annotations: method_annotations,
                calls,
                strings_referenced,
                instruction_count,
                disassembly,
                is_native,
                has_xor_ops: effective_xor,
                epoch_literals: Vec::new(),
                has_lcmp,
                bitwise_ops,
                array_ops: 0,
                has_backward_branch: false,
                pre_super_invokestatic,
            });
        }
    }

    // Class-level attributes (BootstrapMethods + best-effort annotations; skip corrupted attributes)
    let mut class_annotations: Vec<String> = Vec::new();
    let mut bootstrap_methods: Vec<String> = Vec::new();
    if pos + 2 <= bytes.len() {
        let class_attr_count = read_u16_be(bytes, pos) as usize;
        pos += 2;
        for _ in 0..class_attr_count {
            if pos + 6 > bytes.len() {
                break;
            }
            let attr_name_idx = read_u16_be(bytes, pos);
            let attr_len = read_u32_be(bytes, pos + 2) as usize;
            pos += 6;
            let attr_end = pos.saturating_add(attr_len).min(bytes.len());
            let attr_slice = &bytes[pos..attr_end];
            pos = attr_end;

            let attr_name = cp.utf8(attr_name_idx).unwrap_or("");
            if attr_name == "BootstrapMethods" {
                bootstrap_methods = parse_bootstrap_methods(attr_slice, &cp);
            } else if attr_name == "RuntimeVisibleAnnotations"
                || attr_name == "RuntimeInvisibleAnnotations"
            {
                parse_annotations_best_effort(attr_slice, &cp, &mut class_annotations);
            }
        }
    }

    // Patch invokedynamic call owners with resolved BootstrapMethods
    for (m_idx, c_idx, bsm_idx) in indy_call_indices {
        if let Some(bsm_name) = bootstrap_methods.get(bsm_idx as usize) {
            if let Some(m) = methods.get_mut(m_idx) {
                if let Some(call) = m.calls.get_mut(c_idx) {
                    call.owner = bsm_name.clone();
                }
            }
        }
    }

    let mut custom_indy_set: HashSet<String> = HashSet::new();
    let mut custom_indy_bootstraps: Vec<String> = Vec::new();
    for bsm in &bootstrap_methods {
        let is_standard = STANDARD_INDY_BOOTSTRAP_PREFIXES
            .iter()
            .any(|p| bsm.starts_with(p));
        if !is_standard && custom_indy_set.insert(bsm.clone()) {
            custom_indy_bootstraps.push(bsm.clone());
        }
    }

    // Decode remaining constant pool strings not tied to a specific method
    let existing_decoded: HashSet<String> =
        decoded_strings.iter().map(|d| d.decoded.clone()).collect();
    for d in decode_obfuscated_strings(&cp_strings, &internal_name, None, class_has_xor) {
        if !existing_decoded.contains(&d.decoded) {
            decoded_strings.push(d);
        }
    }

    // Deduplicate and sort decoded strings
    let mut dedup_decoded: HashMap<(String, String), DecodedString> = HashMap::new();
    for d in decoded_strings {
        dedup_decoded
            .entry((d.encoding.clone(), d.decoded.clone()))
            .or_insert(d);
    }
    let mut final_decoded: Vec<DecodedString> = dedup_decoded.into_values().collect();
    final_decoded.sort_by(|a, b| {
        b.suspicious
            .cmp(&a.suspicious)
            .then_with(|| a.decoded.cmp(&b.decoded))
    });

    let shaded = detect_shaded_library(&internal_name, entrypoint_internal);
    let is_shaded = shaded.is_some();
    let shaded_library = shaded.map(|(_, display)| display);

    let method_names: Vec<String> = methods.iter().map(|m| m.name.clone()).collect();
    let (entropy, obfuscation_signals) = detect_obfuscation_signals(
        &internal_name,
        &simple_name,
        &method_names,
        &cp_strings,
        class_has_xor,
        &custom_indy_bootstraps,
    );

    Ok(ClassDetail {
        name: internal_name,
        package_name,
        simple_name,
        super_name,
        interfaces,
        access_flags: format_class_flags_raw(class_flags_raw),
        major_version,
        is_shaded,
        shaded_library,
        annotations: class_annotations,
        fields,
        methods,
        constant_strings: cp_strings,
        decoded_strings: final_decoded,
        entropy,
        obfuscation_signals,
        source_entry: source_entry.to_string(),
        custom_indy_bootstraps,
        has_condy: false,
        condy_bootstraps: Vec::new(),
        this_class_mismatch: None,
        parse_fallback_used: true,
    })
}

struct BytecodeWalkStats {
    instruction_count: usize,
    has_xor_ops: bool,
    has_lcmp: bool,
    bitwise_ops: u32,
}

#[allow(clippy::too_many_arguments)]
fn walk_raw_bytecode(
    code: &[u8],
    cp: &ConstantPool,
    method_idx: usize,
    is_init_method: bool,
    this_class: &str,
    super_name: Option<&str>,
    pre_super_invokestatic: &mut Vec<String>,
    calls: &mut Vec<MethodCall>,
    indy_call_indices: &mut Vec<(usize, usize, u16)>,
    strings_referenced: &mut Vec<String>,
    strings_seen: &mut HashSet<String>,
    cp_strings: &mut Vec<String>,
    cp_strings_set: &mut HashSet<String>,
    disassembly: &mut Vec<String>,
) -> BytecodeWalkStats {
    let mut pc = 0usize;
    let mut instruction_count = 0usize;
    let mut has_xor_ops = false;
    let mut has_lcmp = false;
    let mut bitwise_ops = 0u32;
    let mut seen_super_or_this_init = !is_init_method;

    while pc < code.len() {
        let op = code[pc];
        instruction_count += 1;

        match op {
            // ldc (u1 CP index)
            0x12 => {
                if pc + 2 > code.len() {
                    break;
                }
                let cp_idx = u16::from(code[pc + 1]);
                record_ldc(
                    pc,
                    "ldc",
                    cp_idx,
                    cp,
                    strings_referenced,
                    strings_seen,
                    cp_strings,
                    cp_strings_set,
                    disassembly,
                );
                pc += 2;
            }
            // ldc_w (u2 CP index)
            0x13 => {
                if pc + 3 > code.len() {
                    break;
                }
                let cp_idx = read_u16_be(code, pc + 1);
                record_ldc(
                    pc,
                    "ldc_w",
                    cp_idx,
                    cp,
                    strings_referenced,
                    strings_seen,
                    cp_strings,
                    cp_strings_set,
                    disassembly,
                );
                pc += 3;
            }
            // ldc2_w (u2 CP index)
            0x14 => {
                if pc + 3 > code.len() {
                    break;
                }
                let cp_idx = read_u16_be(code, pc + 1);
                if let Some(CpEntry::Dynamic(bsm_idx, nat_idx)) = cp.get(cp_idx) {
                    if disassembly.len() < MAX_DISASSEMBLY_LINES {
                        let name = cp
                            .name_and_type(*nat_idx)
                            .map(|(n, _)| n)
                            .unwrap_or_else(|| format!("bsm#{}", bsm_idx));
                        disassembly.push(format!("{:04}: ldc2_w Dynamic({})", pc, name));
                    }
                }
                pc += 3;
            }
            // ixor / lxor
            0x82 => {
                has_xor_ops = true;
                bitwise_ops += 1;
                if disassembly.len() < MAX_DISASSEMBLY_LINES {
                    disassembly.push(format!("{:04}: ixor", pc));
                }
                pc += 1;
            }
            0x83 => {
                has_xor_ops = true;
                bitwise_ops += 1;
                if disassembly.len() < MAX_DISASSEMBLY_LINES {
                    disassembly.push(format!("{:04}: lxor", pc));
                }
                pc += 1;
            }
            // lcmp
            0x94 => {
                has_lcmp = true;
                if disassembly.len() < MAX_DISASSEMBLY_LINES {
                    disassembly.push(format!("{:04}: lcmp", pc));
                }
                pc += 1;
            }
            // invokevirtual / invokespecial / invokestatic (u2 CP index)
            0xB6..=0xB8 => {
                if pc + 3 > code.len() {
                    break;
                }
                let cp_idx = read_u16_be(code, pc + 1);
                let op_name = match op {
                    0xB6 => "invokevirtual",
                    0xB7 => "invokespecial",
                    _ => "invokestatic",
                };
                if let Some((owner, name, descriptor)) = cp.member_ref(cp_idx) {
                    if is_init_method && !seen_super_or_this_init {
                        if op == 0xB8 {
                            pre_super_invokestatic.push(format!("{}.{}:{}", owner, name, descriptor));
                        } else if op == 0xB7
                            && name == "<init>"
                            && (owner == this_class || super_name == Some(owner.as_str()))
                        {
                            seen_super_or_this_init = true;
                        }
                    }
                    if disassembly.len() < MAX_DISASSEMBLY_LINES {
                        disassembly.push(format!(
                            "{:04}: {} {}.{}:{}",
                            pc, op_name, owner, name, descriptor
                        ));
                    }
                    calls.push(MethodCall {
                        opcode: op_name.to_string(),
                        owner,
                        name,
                        descriptor,
                        is_dynamic: false,
                    });
                }
                pc += 3;
            }
            // invokeinterface (u2 CP index, u1 count, u1 zero)
            0xB9 => {
                if pc + 5 > code.len() {
                    break;
                }
                let cp_idx = read_u16_be(code, pc + 1);
                if let Some((owner, name, descriptor)) = cp.member_ref(cp_idx) {
                    if is_init_method && !seen_super_or_this_init {
                        if op == 0xB8 {
                            pre_super_invokestatic.push(format!("{}.{}:{}", owner, name, descriptor));
                        } else if op == 0xB7
                            && name == "<init>"
                            && (owner == this_class || super_name == Some(owner.as_str()))
                        {
                            seen_super_or_this_init = true;
                        }
                    }
                    if disassembly.len() < MAX_DISASSEMBLY_LINES {
                        disassembly.push(format!(
                            "{:04}: invokeinterface {}.{}:{}",
                            pc, owner, name, descriptor
                        ));
                    }
                    calls.push(MethodCall {
                        opcode: "invokeinterface".to_string(),
                        owner,
                        name,
                        descriptor,
                        is_dynamic: false,
                    });
                }
                pc += 5;
            }
            // invokedynamic (u2 CP index, u1 zero, u1 zero)
            0xBA => {
                if pc + 5 > code.len() {
                    break;
                }
                let cp_idx = read_u16_be(code, pc + 1);
                if let Some(CpEntry::InvokeDynamic(bsm_idx, nat_idx)) = cp.get(cp_idx) {
                    if let Some((name, descriptor)) = cp.name_and_type(*nat_idx) {
                        let placeholder = format!("bsm#{}", bsm_idx);
                        if disassembly.len() < MAX_DISASSEMBLY_LINES {
                            disassembly.push(format!(
                                "{:04}: invokedynamic [{}] {}:{}",
                                pc, placeholder, name, descriptor
                            ));
                        }
                        let call_idx = calls.len();
                        calls.push(MethodCall {
                            opcode: "invokedynamic".to_string(),
                            owner: placeholder,
                            name,
                            descriptor,
                            is_dynamic: true,
                        });
                        indy_call_indices.push((method_idx, call_idx, *bsm_idx));
                    }
                }
                pc += 5;
            }
            // tableswitch (variable length, 4-byte aligned after opcode)
            0xAA => {
                let padded = (pc + 1 + 3) & !3;
                if padded + 12 > code.len() {
                    break;
                }
                let low = read_i32_be(code, padded + 4);
                let high = read_i32_be(code, padded + 8);
                if high < low {
                    break;
                }
                let count = (i64::from(high) - i64::from(low) + 1) as usize;
                let Some(next_pc) = count
                    .checked_mul(4)
                    .and_then(|bytes_len| padded.checked_add(12)?.checked_add(bytes_len))
                else {
                    break;
                };
                if next_pc > code.len() {
                    break;
                }
                pc = next_pc;
            }
            // lookupswitch (variable length, 4-byte aligned after opcode)
            0xAB => {
                let padded = (pc + 1 + 3) & !3;
                if padded + 8 > code.len() {
                    break;
                }
                let npairs = read_i32_be(code, padded + 4);
                if npairs < 0 {
                    break;
                }
                let Some(next_pc) = (npairs as usize)
                    .checked_mul(8)
                    .and_then(|bytes_len| padded.checked_add(8)?.checked_add(bytes_len))
                else {
                    break;
                };
                if next_pc > code.len() {
                    break;
                }
                pc = next_pc;
            }
            // wide prefix
            0xC4 => {
                if pc + 2 > code.len() {
                    break;
                }
                let widened_op = code[pc + 1];
                let step = if widened_op == 0x84 { 6 } else { 4 };
                if pc + step > code.len() {
                    break;
                }
                pc += step;
            }
            // multianewarray (u2 index, u1 dimensions)
            0xC5 => {
                if pc + 4 > code.len() {
                    break;
                }
                pc += 4;
            }
            // 1-byte operand instructions
            0x10 | 0x15..=0x19 | 0x36..=0x3A | 0xA9 | 0xBC => {
                pc = pc.saturating_add(2);
            }
            // 2-byte operand instructions
            0x11 | 0x84 | 0x99..=0xA8 | 0xB2..=0xB5 | 0xBB | 0xBD | 0xC0 | 0xC1 | 0xC6 | 0xC7 => {
                pc = pc.saturating_add(3);
            }
            // 4-byte operand instructions (goto_w, jsr_w)
            0xC8 | 0xC9 => {
                pc = pc.saturating_add(5);
            }
            // 0-operand instructions and reserved opcodes
            _ => {
                pc += 1;
            }
        }
    }

    if instruction_count > MAX_DISASSEMBLY_LINES && disassembly.len() >= MAX_DISASSEMBLY_LINES {
        disassembly.push(format!(
            "... ({} more instructions omitted)",
            instruction_count - MAX_DISASSEMBLY_LINES
        ));
    }

    BytecodeWalkStats {
        instruction_count,
        has_xor_ops,
        has_lcmp,
        bitwise_ops,
    }
}

#[allow(clippy::too_many_arguments)]
fn record_ldc(
    pc: usize,
    op_name: &str,
    cp_idx: u16,
    cp: &ConstantPool,
    strings_referenced: &mut Vec<String>,
    strings_seen: &mut HashSet<String>,
    cp_strings: &mut Vec<String>,
    cp_strings_set: &mut HashSet<String>,
    disassembly: &mut Vec<String>,
) {
    if let Some(s) = cp.string_literal(cp_idx) {
        if disassembly.len() < MAX_DISASSEMBLY_LINES {
            let clean = s.replace('\n', "\\n").replace('\r', "\\r");
            let preview = if clean.chars().count() > 80 {
                let clipped: String = clean.chars().take(77).collect();
                format!("\"{}...\"", clipped)
            } else {
                format!("\"{}\"", clean)
            };
            disassembly.push(format!("{:04}: {} {}", pc, op_name, preview));
        }
        if !s.is_empty() && strings_seen.insert(s.clone()) {
            strings_referenced.push(s.clone());
        }
        if !s.is_empty() && cp_strings_set.insert(s.clone()) {
            cp_strings.push(s);
        }
    } else if let Some(CpEntry::Dynamic(bsm_idx, nat_idx)) = cp.get(cp_idx) {
        if disassembly.len() < MAX_DISASSEMBLY_LINES {
            let name = cp
                .name_and_type(*nat_idx)
                .map(|(n, _)| n)
                .unwrap_or_else(|| format!("bsm#{}", bsm_idx));
            disassembly.push(format!("{:04}: {} Dynamic({})", pc, op_name, name));
        }
    } else if let Some(CpEntry::Integer(v)) = cp.get(cp_idx) {
        if disassembly.len() < MAX_DISASSEMBLY_LINES {
            disassembly.push(format!("{:04}: {} {}", pc, op_name, v));
        }
    }
}

fn parse_constant_pool(bytes: &[u8]) -> Result<(u16, ConstantPool, usize), String> {
    if bytes.len() < 10 {
        return Err("Classfile too short (< 10 bytes)".to_string());
    }
    if &bytes[0..4] != CLASS_MAGIC {
        return Err("Invalid JVM classfile magic (expected 0xCAFEBABE)".to_string());
    }
    let major_version = read_u16_be(bytes, 6);
    let cp_count = read_u16_be(bytes, 8) as usize;
    if cp_count == 0 {
        return Err("Invalid constant_pool_count (0)".to_string());
    }

    let mut entries = vec![CpEntry::Empty; cp_count];
    let mut pos = 10usize;
    let mut idx = 1usize;

    while idx < cp_count {
        if pos >= bytes.len() {
            return Err(format!("Truncated constant pool at entry #{}", idx));
        }
        let tag = bytes[pos];
        pos += 1;

        match tag {
            // CONSTANT_Utf8
            1 => {
                if pos + 2 > bytes.len() {
                    return Err(format!("Truncated CONSTANT_Utf8 length at #{}", idx));
                }
                let len = read_u16_be(bytes, pos) as usize;
                pos += 2;
                if pos + len > bytes.len() {
                    return Err(format!("Truncated CONSTANT_Utf8 bytes at #{}", idx));
                }
                entries[idx] = CpEntry::Utf8(decode_mutf8(&bytes[pos..pos + len]));
                pos += len;
                idx += 1;
            }
            // CONSTANT_Integer
            3 => {
                if pos + 4 > bytes.len() {
                    return Err(format!("Truncated CONSTANT_Integer at #{}", idx));
                }
                entries[idx] = CpEntry::Integer(read_i32_be(bytes, pos));
                pos += 4;
                idx += 1;
            }
            // CONSTANT_Float
            4 => {
                if pos + 4 > bytes.len() {
                    return Err(format!("Truncated CONSTANT_Float at #{}", idx));
                }
                entries[idx] = CpEntry::Other;
                pos += 4;
                idx += 1;
            }
            // CONSTANT_Long / CONSTANT_Double (consume 2 constant pool slots!)
            5 | 6 => {
                if pos + 8 > bytes.len() {
                    return Err(format!("Truncated 8-byte constant at #{}", idx));
                }
                entries[idx] = CpEntry::Other;
                pos += 8;
                idx += 2;
            }
            // CONSTANT_Class
            7 => {
                if pos + 2 > bytes.len() {
                    return Err(format!("Truncated CONSTANT_Class at #{}", idx));
                }
                entries[idx] = CpEntry::Class(read_u16_be(bytes, pos));
                pos += 2;
                idx += 1;
            }
            // CONSTANT_String
            8 => {
                if pos + 2 > bytes.len() {
                    return Err(format!("Truncated CONSTANT_String at #{}", idx));
                }
                entries[idx] = CpEntry::StringRef(read_u16_be(bytes, pos));
                pos += 2;
                idx += 1;
            }
            // CONSTANT_Fieldref
            9 => {
                if pos + 4 > bytes.len() {
                    return Err(format!("Truncated CONSTANT_Fieldref at #{}", idx));
                }
                entries[idx] = CpEntry::Fieldref(read_u16_be(bytes, pos), read_u16_be(bytes, pos + 2));
                pos += 4;
                idx += 1;
            }
            // CONSTANT_Methodref
            10 => {
                if pos + 4 > bytes.len() {
                    return Err(format!("Truncated CONSTANT_Methodref at #{}", idx));
                }
                entries[idx] =
                    CpEntry::Methodref(read_u16_be(bytes, pos), read_u16_be(bytes, pos + 2));
                pos += 4;
                idx += 1;
            }
            // CONSTANT_InterfaceMethodref
            11 => {
                if pos + 4 > bytes.len() {
                    return Err(format!(
                        "Truncated CONSTANT_InterfaceMethodref at #{}",
                        idx
                    ));
                }
                entries[idx] = CpEntry::InterfaceMethodref(
                    read_u16_be(bytes, pos),
                    read_u16_be(bytes, pos + 2),
                );
                pos += 4;
                idx += 1;
            }
            // CONSTANT_NameAndType
            12 => {
                if pos + 4 > bytes.len() {
                    return Err(format!("Truncated CONSTANT_NameAndType at #{}", idx));
                }
                entries[idx] =
                    CpEntry::NameAndType(read_u16_be(bytes, pos), read_u16_be(bytes, pos + 2));
                pos += 4;
                idx += 1;
            }
            // CONSTANT_MethodHandle
            15 => {
                if pos + 3 > bytes.len() {
                    return Err(format!("Truncated CONSTANT_MethodHandle at #{}", idx));
                }
                entries[idx] = CpEntry::MethodHandle(bytes[pos], read_u16_be(bytes, pos + 1));
                pos += 3;
                idx += 1;
            }
            // CONSTANT_MethodType / CONSTANT_Module / CONSTANT_Package
            16 | 19 | 20 => {
                if pos + 2 > bytes.len() {
                    return Err(format!("Truncated 2-byte constant tag {} at #{}", tag, idx));
                }
                entries[idx] = CpEntry::Other;
                pos += 2;
                idx += 1;
            }
            // CONSTANT_Dynamic (Condy)
            17 => {
                if pos + 4 > bytes.len() {
                    return Err(format!("Truncated CONSTANT_Dynamic at #{}", idx));
                }
                entries[idx] =
                    CpEntry::Dynamic(read_u16_be(bytes, pos), read_u16_be(bytes, pos + 2));
                pos += 4;
                idx += 1;
            }
            // CONSTANT_InvokeDynamic
            18 => {
                if pos + 4 > bytes.len() {
                    return Err(format!("Truncated CONSTANT_InvokeDynamic at #{}", idx));
                }
                entries[idx] =
                    CpEntry::InvokeDynamic(read_u16_be(bytes, pos), read_u16_be(bytes, pos + 2));
                pos += 4;
                idx += 1;
            }
            other => {
                return Err(format!(
                    "Unknown constant pool tag {} at entry #{}",
                    other, idx
                ));
            }
        }
    }

    Ok((major_version, ConstantPool { entries }, pos))
}

fn skip_to_class_bootstrap_methods(bytes: &[u8], mut pos: usize, cp: &ConstantPool) -> Vec<String> {
    // Skip interfaces
    if pos + 2 > bytes.len() {
        return Vec::new();
    }
    let iface_count = read_u16_be(bytes, pos) as usize;
    pos = pos.saturating_add(2).saturating_add(iface_count.saturating_mul(2));
    if pos > bytes.len() {
        return Vec::new();
    }

    // Skip fields & methods
    for _ in 0..2 {
        if pos + 2 > bytes.len() {
            return Vec::new();
        }
        let member_count = read_u16_be(bytes, pos) as usize;
        pos += 2;
        for _ in 0..member_count {
            if pos + 8 > bytes.len() {
                return Vec::new();
            }
            let attr_count = read_u16_be(bytes, pos + 6) as usize;
            pos += 8;
            pos = skip_attributes(bytes, pos, attr_count);
            if pos > bytes.len() {
                return Vec::new();
            }
        }
    }

    // Read class attributes looking for BootstrapMethods
    if pos + 2 > bytes.len() {
        return Vec::new();
    }
    let attr_count = read_u16_be(bytes, pos) as usize;
    pos += 2;
    for _ in 0..attr_count {
        if pos + 6 > bytes.len() {
            break;
        }
        let attr_name_idx = read_u16_be(bytes, pos);
        let attr_len = read_u32_be(bytes, pos + 2) as usize;
        pos += 6;
        let attr_end = pos.saturating_add(attr_len).min(bytes.len());
        if cp.utf8(attr_name_idx) == Some("BootstrapMethods") {
            return parse_bootstrap_methods(&bytes[pos..attr_end], cp);
        }
        pos = attr_end;
    }
    Vec::new()
}

fn parse_bootstrap_methods(attr: &[u8], cp: &ConstantPool) -> Vec<String> {
    let mut out = Vec::new();
    if attr.len() < 2 {
        return out;
    }
    let count = read_u16_be(attr, 0) as usize;
    let mut pos = 2usize;
    for idx in 0..count {
        if pos + 4 > attr.len() {
            break;
        }
        let bsm_ref = read_u16_be(attr, pos);
        let num_args = read_u16_be(attr, pos + 2) as usize;
        pos += 4;
        let name = cp
            .method_handle_target(bsm_ref)
            .unwrap_or_else(|| format!("bsm#{}", idx));
        out.push(name);
        pos = pos.saturating_add(num_args.saturating_mul(2));
        if pos > attr.len() {
            break;
        }
    }
    out
}

/// Best-effort extraction of top-level `@Type` descriptors from a `Runtime*Annotations` attribute.
/// Silently stops if any nested element_value is malformed or out of bounds.
fn parse_annotations_best_effort(attr: &[u8], cp: &ConstantPool, out: &mut Vec<String>) {
    if attr.len() < 2 {
        return;
    }
    let num_annotations = read_u16_be(attr, 0) as usize;
    let mut pos = 2usize;
    for _ in 0..num_annotations {
        if pos + 4 > attr.len() {
            break;
        }
        let type_idx = read_u16_be(attr, pos);
        let num_pairs = read_u16_be(attr, pos + 2) as usize;
        pos += 4;

        if let Some(raw_desc) = cp.utf8(type_idx) {
            let cleaned = raw_desc
                .trim_start_matches('L')
                .trim_end_matches(';')
                .replace('/', ".");
            if !cleaned.is_empty() {
                out.push(format!("@{}", cleaned));
            }
        }

        for _ in 0..num_pairs {
            if pos + 2 > attr.len() {
                return;
            }
            pos += 2; // element_name_index
            let Some(next_pos) = skip_element_value(attr, pos, 0) else {
                return;
            };
            pos = next_pos;
        }
    }
}

fn skip_element_value(buf: &[u8], pos: usize, depth: u8) -> Option<usize> {
    if depth > 8 || pos >= buf.len() {
        return None;
    }
    let tag = buf[pos];
    let cur = pos + 1;
    match tag {
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' | b's' | b'c' => {
            (cur + 2 <= buf.len()).then_some(cur + 2)
        }
        b'e' => (cur + 4 <= buf.len()).then_some(cur + 4),
        b'@' => {
            if cur + 4 > buf.len() {
                return None;
            }
            let num_pairs = read_u16_be(buf, cur + 2) as usize;
            let mut p = cur + 4;
            for _ in 0..num_pairs {
                if p + 2 > buf.len() {
                    return None;
                }
                p = skip_element_value(buf, p + 2, depth + 1)?;
            }
            Some(p)
        }
        b'[' => {
            if cur + 2 > buf.len() {
                return None;
            }
            let num_vals = read_u16_be(buf, cur) as usize;
            let mut p = cur + 2;
            for _ in 0..num_vals {
                p = skip_element_value(buf, p, depth + 1)?;
            }
            Some(p)
        }
        _ => None,
    }
}

fn skip_attributes(bytes: &[u8], mut pos: usize, count: usize) -> usize {
    for _ in 0..count {
        if pos + 6 > bytes.len() {
            return bytes.len();
        }
        let attr_len = read_u32_be(bytes, pos + 2) as usize;
        pos = pos.saturating_add(6).saturating_add(attr_len).min(bytes.len());
    }
    pos
}

/// Normalize an archive entry path to an expected JVM internal class name,
/// stripping `disguised:`, `nested!` / `<outer.jar>!`, and `META-INF/versions/<N>/` prefixes.
/// Returns `None` if the stripped entry does not end with `.class` (or `.class/`).
fn normalize_class_entry_name(entry_name: &str) -> Option<String> {
    let mut s = entry_name.trim();
    if let Some(rest) = s.strip_prefix("disguised:") {
        s = rest;
    }
    if let Some((_, after_bang)) = s.rsplit_once('!') {
        s = after_bang;
    }
    s = s.trim_start_matches('/');

    // Strip Multi-Release JAR prefix: META-INF/versions/<N>/
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("meta-inf/versions/") {
        let after_versions = &s["meta-inf/versions/".len()..];
        if let Some((ver_part, rest)) = after_versions.split_once('/') {
            if !ver_part.is_empty() && ver_part.bytes().all(|b| b.is_ascii_digit()) {
                s = rest;
            }
        }
    }

    let trimmed_slashes = s.trim_end_matches('/');
    trimmed_slashes
        .strip_suffix(".class")
        .or_else(|| trimmed_slashes.strip_suffix(".CLASS"))
        .map(|stem| stem.to_string())
}

fn split_class_name(internal: &str) -> (String, String) {
    match internal.rfind('/') {
        Some(idx) => (
            internal[..idx].replace('/', "."),
            internal[idx + 1..].to_string(),
        ),
        None => ("(default)".to_string(), internal.to_string()),
    }
}

/// Decode JVM Modified UTF-8 (`CONSTANT_Utf8`) safely without panicking on invalid sequences.
fn decode_mutf8(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            out.push(b0 as char);
            i += 1;
        } else if (b0 & 0xE0) == 0xC0 && i + 1 < bytes.len() {
            let b1 = bytes[i + 1];
            let cp = u32::from(b0 & 0x1F) << 6 | u32::from(b1 & 0x3F);
            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
            i += 2;
        } else if (b0 & 0xF0) == 0xE0 && i + 2 < bytes.len() {
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            let cp = u32::from(b0 & 0x0F) << 12
                | u32::from(b1 & 0x3F) << 6
                | u32::from(b2 & 0x3F);
            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
            i += 3;
        } else {
            out.push('\u{FFFD}');
            i += 1;
        }
    }
    out
}

fn format_class_flags_raw(flags: u16) -> Vec<String> {
    let mut v = Vec::new();
    if flags & 0x0001 != 0 {
        v.push("public".to_string());
    }
    if flags & 0x0010 != 0 {
        v.push("final".to_string());
    }
    if flags & 0x0400 != 0 {
        v.push("abstract".to_string());
    }
    if flags & 0x0200 != 0 {
        v.push("interface".to_string());
    }
    if flags & 0x4000 != 0 {
        v.push("enum".to_string());
    }
    if flags & 0x2000 != 0 {
        v.push("annotation".to_string());
    }
    if flags & 0x1000 != 0 {
        v.push("synthetic".to_string());
    }
    v
}

fn format_field_flags_raw(flags: u16) -> Vec<String> {
    let mut v = Vec::new();
    if flags & 0x0001 != 0 {
        v.push("public".to_string());
    }
    if flags & 0x0002 != 0 {
        v.push("private".to_string());
    }
    if flags & 0x0004 != 0 {
        v.push("protected".to_string());
    }
    if flags & 0x0008 != 0 {
        v.push("static".to_string());
    }
    if flags & 0x0010 != 0 {
        v.push("final".to_string());
    }
    if flags & 0x0040 != 0 {
        v.push("volatile".to_string());
    }
    if flags & 0x0080 != 0 {
        v.push("transient".to_string());
    }
    v
}

fn format_method_flags_raw(flags: u16) -> Vec<String> {
    let mut v = Vec::new();
    if flags & 0x0001 != 0 {
        v.push("public".to_string());
    }
    if flags & 0x0002 != 0 {
        v.push("private".to_string());
    }
    if flags & 0x0004 != 0 {
        v.push("protected".to_string());
    }
    if flags & 0x0008 != 0 {
        v.push("static".to_string());
    }
    if flags & 0x0010 != 0 {
        v.push("final".to_string());
    }
    if flags & 0x0020 != 0 {
        v.push("synchronized".to_string());
    }
    if flags & 0x0100 != 0 {
        v.push("native".to_string());
    }
    if flags & 0x0400 != 0 {
        v.push("abstract".to_string());
    }
    if flags & 0x1000 != 0 {
        v.push("synthetic".to_string());
    }
    v
}

fn read_u16_be(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32_be(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_i32_be(bytes: &[u8], offset: usize) -> i32 {
    i32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}
