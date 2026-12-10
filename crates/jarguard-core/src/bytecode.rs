use std::collections::{HashMap, HashSet};

use cafebabe::attributes::{Annotation, AttributeData, BootstrapMethodEntry};
use cafebabe::bytecode::Opcode;
use cafebabe::constant_pool::{BootstrapArgument, ConstantPoolItem, LiteralConstant, Loadable};
use cafebabe::{ClassAccessFlags, FieldAccessFlags, MethodAccessFlags};

use crate::deobfuscate::{
    decode_obfuscated_strings, detect_obfuscation_signals, extract_raw_cp_utf8_strings,
    is_suspicious_decoded, try_bruteforce_single_byte_xor,
};
use crate::metadata::detect_shaded_library;
use crate::models::{ClassDetail, DecodedString, FieldSummary, MethodCall, MethodSummary};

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

pub fn parse_class_bytes(
    bytes: &[u8],
    entrypoint_internal: Option<&str>,
    source_entry: &str,
) -> Result<ClassDetail, String> {
    let class_file = cafebabe::parse_class(bytes).map_err(|e| format!("{}", e))?;

    let internal_name = class_file.this_class.to_string();
    let (package_name, simple_name) = split_class_name(&internal_name);
    let super_name = class_file.super_class.as_ref().map(|s| s.to_string());
    let interfaces: Vec<String> = class_file.interfaces.iter().map(|i| i.to_string()).collect();

    let shaded = detect_shaded_library(&internal_name, entrypoint_internal);
    let is_shaded = shaded.is_some();
    let shaded_library = shaded.map(|(_, display)| display);

    let access_flags = format_class_flags(class_file.access_flags);
    let class_annotations = extract_annotations(&class_file.attributes);

    // Extract bootstrap methods, StringConcatFactory recipes, & custom invokedynamic bootstraps
    let mut bootstrap_methods: Vec<String> = Vec::new();
    let mut bsm_concat_strings: Vec<String> = Vec::new();
    for attr in &class_file.attributes {
        if let AttributeData::BootstrapMethods(entries) = &attr.data {
            for entry in entries {
                let formatted = format_bootstrap_method(entry);
                if formatted.starts_with("java/lang/invoke/StringConcatFactory.") {
                    for arg in &entry.arguments {
                        if let BootstrapArgument::LiteralConstant(LiteralConstant::String(s)) = arg
                        {
                            let cleaned = s.replace(['\u{0001}', '\u{0002}'], "");
                            if cleaned.len() >= 4 {
                                bsm_concat_strings.push(cleaned);
                            }
                        }
                    }
                }
                bootstrap_methods.push(formatted);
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

    // Collect constant pool string literals + raw UTF-8 sweep for hidden attribute/unreferenced strings
    let mut cp_strings_set: HashSet<String> = HashSet::new();
    let mut cp_strings: Vec<String> = Vec::new();
    for item in class_file.constantpool_iter() {
        if let ConstantPoolItem::LiteralConstant(LiteralConstant::String(s)) = item {
            let owned = s.into_owned();
            if !owned.is_empty() && cp_strings_set.insert(owned.clone()) {
                cp_strings.push(owned);
            }
        }
    }
    for raw_utf8 in extract_raw_cp_utf8_strings(bytes) {
        if cp_strings_set.insert(raw_utf8.clone()) {
            cp_strings.push(raw_utf8);
        }
    }
    for recipe in bsm_concat_strings {
        if cp_strings_set.insert(recipe.clone()) {
            cp_strings.push(recipe);
        }
    }

    // Parse fields
    let fields: Vec<FieldSummary> = class_file
        .fields
        .iter()
        .map(|f| FieldSummary {
            name: f.name.to_string(),
            descriptor: f.descriptor.to_string(),
            access_flags: format_field_flags(f.access_flags),
        })
        .collect();

    // Parse methods and walk JVM bytecode instructions
    let mut methods: Vec<MethodSummary> = Vec::with_capacity(class_file.methods.len());
    let mut decoded_strings: Vec<DecodedString> = Vec::new();
    let mut class_has_xor = false;

    for m in &class_file.methods {
        let method_name = m.name.to_string();
        let method_desc = m.descriptor.to_string();
        let method_flags = format_method_flags(m.access_flags);
        let is_native = m.access_flags.contains(MethodAccessFlags::NATIVE);
        let method_annotations = extract_annotations(&m.attributes);

        let mut calls: Vec<MethodCall> = Vec::new();
        let mut strings_referenced: Vec<String> = Vec::new();
        let mut strings_seen: HashSet<String> = HashSet::new();
        let mut disassembly: Vec<String> = Vec::new();
        let mut instruction_count: usize = 0;
        let mut has_xor_ops = false;
        let mut epoch_literals: Vec<i64> = Vec::new();
        let mut has_lcmp = false;
        let mut bitwise_ops: u32 = 0;
        let mut array_ops: u32 = 0;
        let mut has_backward_branch = false;
        let mut pre_super_invokestatic: Vec<String> = Vec::new();
        let is_init_method = method_name == "<init>";
        let mut seen_super_or_this_init = !is_init_method;
        let is_hashcode_or_equals = method_name == "hashCode" || method_name == "equals";

        // Track byte[] / char[] / int[] array construction & StringBuilder/String.concat folding
        let mut int_stack_recent: Vec<i32> = Vec::new();
        let mut byte_buf: Vec<u8> = Vec::new();
        let mut char_buf: Vec<u16> = Vec::new();
        let mut int_buf: Vec<u8> = Vec::new();
        let mut sb_chunks: Vec<String> = Vec::new();
        let mut last_ldc_str: Option<String> = None;

        for attr in &m.attributes {
            if let AttributeData::Code(code_data) = &attr.data {
                if let Some(bytecode) = &code_data.bytecode {
                    instruction_count = bytecode.opcodes.len();

                    for (offset, op) in &bytecode.opcodes {
                        if disassembly.len() < MAX_DISASSEMBLY_LINES {
                            disassembly.push(format_opcode(*offset, op, &bootstrap_methods));
                        }

                        match op {
                            Opcode::Ixor | Opcode::Lxor => {
                                bitwise_ops += 1;
                                if !is_hashcode_or_equals {
                                    has_xor_ops = true;
                                    class_has_xor = true;
                                }
                            }
                            Opcode::Iand
                            | Opcode::Land
                            | Opcode::Ior
                            | Opcode::Lor
                            | Opcode::Ishl
                            | Opcode::Ishr
                            | Opcode::Iushr
                            | Opcode::Lshl
                            | Opcode::Lshr
                            | Opcode::Lushr => {
                                bitwise_ops += 1;
                            }
                            Opcode::Newarray(_) => {
                                array_ops += 1;
                                flush_array_buffers(
                                    &mut byte_buf,
                                    &mut int_buf,
                                    &mut char_buf,
                                    has_xor_ops,
                                    &internal_name,
                                    &method_name,
                                    &mut decoded_strings,
                                );
                            }
                            Opcode::Baload
                            | Opcode::Caload
                            | Opcode::Iaload
                            | Opcode::Arraylength => {
                                array_ops += 1;
                            }
                            Opcode::Lcmp => {
                                has_lcmp = true;
                            }
                            Opcode::Goto(delta)
                            | Opcode::Ifeq(delta)
                            | Opcode::Ifne(delta)
                            | Opcode::Iflt(delta)
                            | Opcode::Ifge(delta)
                            | Opcode::Ifgt(delta)
                            | Opcode::Ifle(delta)
                            | Opcode::IfIcmpeq(delta)
                            | Opcode::IfIcmpne(delta)
                            | Opcode::IfIcmplt(delta)
                            | Opcode::IfIcmpge(delta)
                            | Opcode::IfIcmpgt(delta)
                            | Opcode::IfIcmple(delta)
                            | Opcode::IfAcmpeq(delta)
                            | Opcode::IfAcmpne(delta)
                            | Opcode::Ifnull(delta)
                            | Opcode::Ifnonnull(delta) => {
                                if *delta < 0 {
                                    has_backward_branch = true;
                                }
                            }
                            Opcode::IconstM1 => int_stack_recent.push(-1),
                            Opcode::Iconst0 => int_stack_recent.push(0),
                            Opcode::Iconst1 => int_stack_recent.push(1),
                            Opcode::Iconst2 => int_stack_recent.push(2),
                            Opcode::Iconst3 => int_stack_recent.push(3),
                            Opcode::Iconst4 => int_stack_recent.push(4),
                            Opcode::Iconst5 => int_stack_recent.push(5),
                            Opcode::Bipush(v) => int_stack_recent.push(*v as i32),
                            Opcode::Sipush(v) => int_stack_recent.push(*v as i32),
                            Opcode::Bastore => {
                                array_ops += 1;
                                if let Some(val) = int_stack_recent.pop() {
                                    let _ = int_stack_recent.pop();
                                    byte_buf.push((val & 0xFF) as u8);
                                }
                            }
                            Opcode::Castore => {
                                array_ops += 1;
                                if let Some(val) = int_stack_recent.pop() {
                                    let _ = int_stack_recent.pop();
                                    char_buf.push((val & 0xFFFF) as u16);
                                }
                            }
                            Opcode::Iastore => {
                                array_ops += 1;
                                if let Some(val) = int_stack_recent.pop() {
                                    let _ = int_stack_recent.pop();
                                    if (0..=255).contains(&val) {
                                        int_buf.push(val as u8);
                                    }
                                }
                            }
                            Opcode::Ldc(loadable)
                            | Opcode::LdcW(loadable)
                            | Opcode::Ldc2W(loadable) => match loadable {
                                Loadable::LiteralConstant(LiteralConstant::String(s)) => {
                                    let val = s.to_string();
                                    last_ldc_str = Some(val.clone());
                                    if !val.is_empty() && strings_seen.insert(val.clone()) {
                                        strings_referenced.push(val.clone());
                                    }
                                    if !val.is_empty() && cp_strings_set.insert(val.clone()) {
                                        cp_strings.push(val);
                                    }
                                }
                                Loadable::LiteralConstant(LiteralConstant::Integer(i)) => {
                                    int_stack_recent.push(*i);
                                }
                                Loadable::LiteralConstant(LiteralConstant::Long(v)) => {
                                    let is_ms_epoch =
                                        (1_672_531_200_000..=2_524_608_000_000).contains(v);
                                    let is_sec_epoch =
                                        (1_672_531_200..=2_524_608_000).contains(v);
                                    if (is_ms_epoch || is_sec_epoch) && !epoch_literals.contains(v)
                                    {
                                        epoch_literals.push(*v);
                                    }
                                }
                                _ => {}
                            },
                            Opcode::Invokevirtual(mref) => {
                                let owner = mref.class_name.to_string();
                                let name = mref.name_and_type.name.to_string();
                                let desc = mref.name_and_type.descriptor.to_string();
                                if ((owner == "java/lang/StringBuilder"
                                    || owner == "java/lang/StringBuffer")
                                    && name == "append")
                                    || (owner == "java/lang/String" && name == "concat")
                                {
                                    if let Some(chunk) = last_ldc_str.take() {
                                        if chunk.len() <= 32 {
                                            sb_chunks.push(chunk);
                                        }
                                    }
                                } else {
                                    last_ldc_str = None;
                                }
                                calls.push(MethodCall {
                                    opcode: "invokevirtual".to_string(),
                                    owner,
                                    name,
                                    descriptor: desc,
                                    is_dynamic: false,
                                });
                            }
                            Opcode::Invokestatic(mref) => {
                                last_ldc_str = None;
                                let owner = mref.class_name.to_string();
                                let name = mref.name_and_type.name.to_string();
                                let desc = mref.name_and_type.descriptor.to_string();
                                if is_init_method && !seen_super_or_this_init {
                                    pre_super_invokestatic.push(format!("{}.{}:{}", owner, name, desc));
                                }
                                calls.push(MethodCall {
                                    opcode: "invokestatic".to_string(),
                                    owner,
                                    name,
                                    descriptor: desc,
                                    is_dynamic: false,
                                });
                            }
                            Opcode::Invokespecial(mref) => {
                                last_ldc_str = None;
                                let owner = mref.class_name.to_string();
                                let name = mref.name_and_type.name.to_string();
                                let desc = mref.name_and_type.descriptor.to_string();
                                if is_init_method
                                    && !seen_super_or_this_init
                                    && name == "<init>"
                                    && (owner == internal_name
                                        || super_name.as_deref() == Some(owner.as_str()))
                                {
                                    seen_super_or_this_init = true;
                                }
                                calls.push(MethodCall {
                                    opcode: "invokespecial".to_string(),
                                    owner,
                                    name,
                                    descriptor: desc,
                                    is_dynamic: false,
                                });
                            }
                            Opcode::Invokeinterface(mref, _) => {
                                last_ldc_str = None;
                                calls.push(MethodCall {
                                    opcode: "invokeinterface".to_string(),
                                    owner: mref.class_name.to_string(),
                                    name: mref.name_and_type.name.to_string(),
                                    descriptor: mref.name_and_type.descriptor.to_string(),
                                    is_dynamic: false,
                                });
                            }
                            Opcode::Invokedynamic(indy) => {
                                last_ldc_str = None;
                                let bsm = bootstrap_methods
                                    .get(indy.attr_index as usize)
                                    .cloned()
                                    .unwrap_or_else(|| format!("bsm#{}", indy.attr_index));
                                calls.push(MethodCall {
                                    opcode: "invokedynamic".to_string(),
                                    owner: bsm,
                                    name: indy.name_and_type.name.to_string(),
                                    descriptor: indy.name_and_type.descriptor.to_string(),
                                    is_dynamic: true,
                                });
                            }
                            _ => {
                                if int_stack_recent.len() > 64 {
                                    int_stack_recent.drain(..32);
                                }
                            }
                        }
                    }

                    if instruction_count > MAX_DISASSEMBLY_LINES {
                        disassembly.push(format!(
                            "... ({} more instructions omitted)",
                            instruction_count - MAX_DISASSEMBLY_LINES
                        ));
                    }
                }
            }
        }

        // Flush any remaining reconstructed byte[] / int[] / char[] buffers
        flush_array_buffers(
            &mut byte_buf,
            &mut int_buf,
            &mut char_buf,
            has_xor_ops,
            &internal_name,
            &method_name,
            &mut decoded_strings,
        );

        // Fold StringBuilder / String.concat chunks
        if sb_chunks.len() >= 2 {
            let joined = sb_chunks.join("");
            if joined.len() >= 6 && is_suspicious_decoded(&joined) {
                decoded_strings.push(DecodedString {
                    encoding: "string_concat".to_string(),
                    raw_preview: format!("concat({} chunks)", sb_chunks.len()),
                    suspicious: true,
                    decoded: joined,
                    class_name: internal_name.clone(),
                    method_name: Some(method_name.clone()),
                });
            }
        }

        // Decode Base64 / Hex / Reversed / Unicode / XOR strings referenced in this method
        let method_decoded = decode_obfuscated_strings(
            &strings_referenced,
            &internal_name,
            Some(&method_name),
            has_xor_ops,
        );
        decoded_strings.extend(method_decoded);

        methods.push(MethodSummary {
            name: method_name,
            descriptor: method_desc,
            access_flags: method_flags,
            annotations: method_annotations,
            calls,
            strings_referenced,
            instruction_count,
            disassembly,
            is_native,
            has_xor_ops,
            epoch_literals,
            has_lcmp,
            bitwise_ops,
            array_ops,
            has_backward_branch,
            pre_super_invokestatic,
        });
    }

    // Also decode any remaining constant pool strings not tied to a specific method
    let existing_decoded: HashSet<String> = decoded_strings
        .iter()
        .map(|d| d.decoded.clone())
        .collect();
    for d in decode_obfuscated_strings(&cp_strings, &internal_name, None, class_has_xor) {
        if !existing_decoded.contains(&d.decoded) {
            decoded_strings.push(d);
        }
    }

    // Deduplicate decoded strings by (encoding, decoded)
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
        access_flags,
        major_version: class_file.major_version,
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
        parse_fallback_used: false,
    })
}

fn printable_bytes(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let total = text.chars().count();
    if total == 0 {
        return None;
    }
    let printable = text
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .count();
    if printable * 100 / total >= 90 {
        Some(text.trim().to_string())
    } else {
        None
    }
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

fn format_bootstrap_method(entry: &BootstrapMethodEntry<'_>) -> String {
    format!(
        "{}.{}",
        entry.method.class_name, entry.method.member_ref.name
    )
}

fn extract_annotations(attrs: &[cafebabe::attributes::AttributeInfo<'_>]) -> Vec<String> {
    let mut out = Vec::new();
    for attr in attrs {
        match &attr.data {
            AttributeData::RuntimeVisibleAnnotations(anns)
            | AttributeData::RuntimeInvisibleAnnotations(anns) => {
                for a in anns {
                    out.push(format_annotation(a));
                }
            }
            _ => {}
        }
    }
    out
}

fn format_annotation(a: &Annotation<'_>) -> String {
    let raw = a.type_descriptor.to_string();
    let cleaned = raw
        .trim_start_matches('L')
        .trim_end_matches(';')
        .replace('/', ".");
    format!("@{}", cleaned)
}

fn format_class_flags(flags: ClassAccessFlags) -> Vec<String> {
    let mut v = Vec::new();
    if flags.contains(ClassAccessFlags::PUBLIC) {
        v.push("public".to_string());
    }
    if flags.contains(ClassAccessFlags::FINAL) {
        v.push("final".to_string());
    }
    if flags.contains(ClassAccessFlags::ABSTRACT) {
        v.push("abstract".to_string());
    }
    if flags.contains(ClassAccessFlags::INTERFACE) {
        v.push("interface".to_string());
    }
    if flags.contains(ClassAccessFlags::ENUM) {
        v.push("enum".to_string());
    }
    if flags.contains(ClassAccessFlags::ANNOTATION) {
        v.push("annotation".to_string());
    }
    if flags.contains(ClassAccessFlags::SYNTHETIC) {
        v.push("synthetic".to_string());
    }
    v
}

fn format_field_flags(flags: FieldAccessFlags) -> Vec<String> {
    let mut v = Vec::new();
    if flags.contains(FieldAccessFlags::PUBLIC) {
        v.push("public".to_string());
    }
    if flags.contains(FieldAccessFlags::PRIVATE) {
        v.push("private".to_string());
    }
    if flags.contains(FieldAccessFlags::PROTECTED) {
        v.push("protected".to_string());
    }
    if flags.contains(FieldAccessFlags::STATIC) {
        v.push("static".to_string());
    }
    if flags.contains(FieldAccessFlags::FINAL) {
        v.push("final".to_string());
    }
    if flags.contains(FieldAccessFlags::VOLATILE) {
        v.push("volatile".to_string());
    }
    if flags.contains(FieldAccessFlags::TRANSIENT) {
        v.push("transient".to_string());
    }
    v
}

fn format_method_flags(flags: MethodAccessFlags) -> Vec<String> {
    let mut v = Vec::new();
    if flags.contains(MethodAccessFlags::PUBLIC) {
        v.push("public".to_string());
    }
    if flags.contains(MethodAccessFlags::PRIVATE) {
        v.push("private".to_string());
    }
    if flags.contains(MethodAccessFlags::PROTECTED) {
        v.push("protected".to_string());
    }
    if flags.contains(MethodAccessFlags::STATIC) {
        v.push("static".to_string());
    }
    if flags.contains(MethodAccessFlags::FINAL) {
        v.push("final".to_string());
    }
    if flags.contains(MethodAccessFlags::SYNCHRONIZED) {
        v.push("synchronized".to_string());
    }
    if flags.contains(MethodAccessFlags::NATIVE) {
        v.push("native".to_string());
    }
    if flags.contains(MethodAccessFlags::ABSTRACT) {
        v.push("abstract".to_string());
    }
    if flags.contains(MethodAccessFlags::SYNTHETIC) {
        v.push("synthetic".to_string());
    }
    v
}

fn format_opcode(offset: usize, op: &Opcode<'_>, bootstrap_methods: &[String]) -> String {
    let detail = match op {
        Opcode::Invokevirtual(m) => format!(
            "invokevirtual {}.{}:{}",
            m.class_name, m.name_and_type.name, m.name_and_type.descriptor
        ),
        Opcode::Invokestatic(m) => format!(
            "invokestatic {}.{}:{}",
            m.class_name, m.name_and_type.name, m.name_and_type.descriptor
        ),
        Opcode::Invokespecial(m) => format!(
            "invokespecial {}.{}:{}",
            m.class_name, m.name_and_type.name, m.name_and_type.descriptor
        ),
        Opcode::Invokeinterface(m, _) => format!(
            "invokeinterface {}.{}:{}",
            m.class_name, m.name_and_type.name, m.name_and_type.descriptor
        ),
        Opcode::Invokedynamic(d) => {
            let bsm = bootstrap_methods
                .get(d.attr_index as usize)
                .map(|s| s.as_str())
                .unwrap_or("bsm");
            format!(
                "invokedynamic [{}] {}:{}",
                bsm, d.name_and_type.name, d.name_and_type.descriptor
            )
        }
        Opcode::Ldc(l) => format!("ldc {}", format_loadable(l)),
        Opcode::LdcW(l) => format!("ldc_w {}", format_loadable(l)),
        Opcode::Ldc2W(l) => format!("ldc2_w {}", format_loadable(l)),
        Opcode::Getstatic(f) => format!(
            "getstatic {}.{}:{}",
            f.class_name, f.name_and_type.name, f.name_and_type.descriptor
        ),
        Opcode::Putstatic(f) => format!(
            "putstatic {}.{}:{}",
            f.class_name, f.name_and_type.name, f.name_and_type.descriptor
        ),
        Opcode::Getfield(f) => format!(
            "getfield {}.{}:{}",
            f.class_name, f.name_and_type.name, f.name_and_type.descriptor
        ),
        Opcode::Putfield(f) => format!(
            "putfield {}.{}:{}",
            f.class_name, f.name_and_type.name, f.name_and_type.descriptor
        ),
        Opcode::New(c) => format!("new {}", c),
        Opcode::Checkcast(c) => format!("checkcast {}", c),
        Opcode::Instanceof(c) => format!("instanceof {}", c),
        Opcode::Bipush(v) => format!("bipush {}", v),
        Opcode::Sipush(v) => format!("sipush {}", v),
        other => format!("{:?}", other).to_ascii_lowercase(),
    };
    format!("{:04}: {}", offset, detail)
}

fn format_loadable(l: &Loadable<'_>) -> String {
    match l {
        Loadable::LiteralConstant(LiteralConstant::String(s)) => {
            let clean = s.replace('\n', "\\n").replace('\r', "\\r");
            if clean.chars().count() > 80 {
                let truncated: String = clean.chars().take(77).collect();
                format!("\"{}...\"", truncated)
            } else {
                format!("\"{}\"", clean)
            }
        }
        Loadable::LiteralConstant(LiteralConstant::Integer(i)) => format!("{}", i),
        Loadable::LiteralConstant(LiteralConstant::Float(f)) => format!("{}f", f),
        Loadable::LiteralConstant(LiteralConstant::Long(v)) => format!("{}L", v),
        Loadable::LiteralConstant(LiteralConstant::Double(d)) => format!("{}d", d),
        Loadable::LiteralConstant(LiteralConstant::StringBytes(b)) => {
            format!("<bytes len={}>", b.len())
        }
        Loadable::ClassInfo(c) => format!("{}.class", c),
        Loadable::MethodHandle(h) => format!("MethodHandle({}.{})", h.class_name, h.member_ref.name),
        Loadable::MethodType(t) => format!("MethodType({})", t),
        Loadable::Dynamic(d) => format!("Dynamic({})", d.name_and_type.name),
    }
}

fn flush_array_buffers(
    byte_buf: &mut Vec<u8>,
    int_buf: &mut Vec<u8>,
    char_buf: &mut Vec<u16>,
    has_xor_ops: bool,
    internal_name: &str,
    method_name: &str,
    decoded_strings: &mut Vec<DecodedString>,
) {
    // 1. Flush reconstructed byte[] array (plain text AND single-byte XOR recovery)
    if byte_buf.len() >= 5 {
        let mut plain_suspicious = false;
        if let Some(trimmed) = printable_bytes(byte_buf) {
            plain_suspicious = is_suspicious_decoded(&trimmed);
            if trimmed.len() >= 6 && (plain_suspicious || !has_xor_ops) {
                decoded_strings.push(DecodedString {
                    encoding: "byte_array".to_string(),
                    raw_preview: format!("byte[{}]", byte_buf.len()),
                    suspicious: plain_suspicious,
                    decoded: trimmed,
                    class_name: internal_name.to_string(),
                    method_name: Some(method_name.to_string()),
                });
            }
        }
        if !plain_suspicious {
            if let Some((key, decoded)) = try_bruteforce_single_byte_xor(byte_buf) {
                decoded_strings.push(DecodedString {
                    encoding: format!("byte_array+xor_0x{:02x}", key),
                    raw_preview: format!("byte[{}]", byte_buf.len()),
                    suspicious: true,
                    decoded,
                    class_name: internal_name.to_string(),
                    method_name: Some(method_name.to_string()),
                });
            }
        }
    }
    byte_buf.clear();

    // 2. Flush reconstructed int[] array (plain ASCII AND XOR encrypted)
    if int_buf.len() >= 5 {
        let mut plain_suspicious = false;
        if let Some(trimmed) = printable_bytes(int_buf) {
            if trimmed.len() >= 6 && is_suspicious_decoded(&trimmed) {
                plain_suspicious = true;
                decoded_strings.push(DecodedString {
                    encoding: "int_array".to_string(),
                    raw_preview: format!("int[{}]", int_buf.len()),
                    suspicious: true,
                    decoded: trimmed,
                    class_name: internal_name.to_string(),
                    method_name: Some(method_name.to_string()),
                });
            }
        }
        if !plain_suspicious {
            if let Some((key, decoded)) = try_bruteforce_single_byte_xor(int_buf) {
                decoded_strings.push(DecodedString {
                    encoding: format!("int_array+xor_0x{:02x}", key),
                    raw_preview: format!("int[{}]", int_buf.len()),
                    suspicious: true,
                    decoded,
                    class_name: internal_name.to_string(),
                    method_name: Some(method_name.to_string()),
                });
            }
        }
    }
    int_buf.clear();

    // 3. Flush reconstructed char[] array (plain text AND single-byte XOR recovery)
    if char_buf.len() >= 5 {
        let mut plain_suspicious = false;
        if let Ok(text) = String::from_utf16(char_buf) {
            let printable = text
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .count();
            if printable * 100 / text.chars().count().max(1) >= 90 {
                let trimmed = text.trim().to_string();
                if trimmed.len() >= 6 {
                    plain_suspicious = is_suspicious_decoded(&trimmed);
                    decoded_strings.push(DecodedString {
                        encoding: "char_array".to_string(),
                        raw_preview: format!("char[{}]", char_buf.len()),
                        suspicious: plain_suspicious,
                        decoded: trimmed,
                        class_name: internal_name.to_string(),
                        method_name: Some(method_name.to_string()),
                    });
                }
            }
        }
        if !plain_suspicious && char_buf.iter().all(|&c| c <= 0xFF) {
            let low_bytes: Vec<u8> = char_buf.iter().map(|&c| c as u8).collect();
            if let Some((key, decoded)) = try_bruteforce_single_byte_xor(&low_bytes) {
                decoded_strings.push(DecodedString {
                    encoding: format!("char_array+xor_0x{:02x}", key),
                    raw_preview: format!("char[{}]", char_buf.len()),
                    suspicious: true,
                    decoded,
                    class_name: internal_name.to_string(),
                    method_name: Some(method_name.to_string()),
                });
            }
        }
    }
    char_buf.clear();
}
