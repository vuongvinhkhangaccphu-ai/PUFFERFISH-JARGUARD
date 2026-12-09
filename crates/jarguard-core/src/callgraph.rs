//! Class Hierarchy Analysis (CHA) call graph, reachability, and taint analyzer.
//!
//! Operates statically on parsed [`ClassDetail`] slices without executing any JVM code.
//! Identifies Minecraft event, packet, and plugin-messaging entrypoints, performs
//! bounded BFS reachability (up to depth 3) to privileged sinks, checks permission
//! guards and covert triggers, audits mismatched incoming plugin channels, and detects
//! `byte[] -> defineClass/defineHiddenClass` dynamic classloading taint flows.

use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::models::{ClassDetail, MethodCall, MethodSummary, Severity};

const MAX_BFS_DEPTH: usize = 3;
const MAX_CHA_SUBCLASS_TARGETS: usize = 16;

const STANDARD_PLUGIN_CHANNELS: &[&str] = &[
    "bungeecord",
    "bungeecord:main",
    "velocity:main",
    "minecraft:brand",
    "minecraft:register",
    "minecraft:unregister",
    "fml:hs",
    "fml:loginwrapper",
    "fml:play",
];

const SENSITIVE_SERVER_FILES: &[&str] = &[
    "ops.json",
    "whitelist.json",
    "permissions.yml",
];

/// Security hit produced by call-graph reachability or byte-array-to-classloader taint analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallGraphHit {
    pub rule_id: String,
    pub severity: Severity,
    pub score_impact: u32,
    pub title_vi: String,
    pub title_en: String,
    pub description_vi: String,
    pub description_en: String,
    pub entry_class: String,
    pub entry_method: String,
    pub call_path: Vec<String>,
    pub missing_permission_guard: bool,
    pub evidence: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum EntrypointKind {
    ChatEvent,
    CommandPreprocess,
    PlayerJoin,
    PluginMessage,
    PacketListener,
    GenericEvent,
}

impl EntrypointKind {
    fn is_high_risk_surface(self) -> bool {
        matches!(
            self,
            EntrypointKind::ChatEvent
                | EntrypointKind::CommandPreprocess
                | EntrypointKind::PluginMessage
                | EntrypointKind::PacketListener
        )
    }

    fn label_en(self) -> &'static str {
        match self {
            EntrypointKind::ChatEvent => "chat event handler",
            EntrypointKind::CommandPreprocess => "command preprocess handler",
            EntrypointKind::PlayerJoin => "player join handler",
            EntrypointKind::PluginMessage => "plugin messaging receiver",
            EntrypointKind::PacketListener => "packet listener",
            EntrypointKind::GenericEvent => "event handler",
        }
    }

    fn label_vi(self) -> &'static str {
        match self {
            EntrypointKind::ChatEvent => "trình xử lý sự kiện chat",
            EntrypointKind::CommandPreprocess => "trình xử lý tiền lệnh (CommandPreprocess)",
            EntrypointKind::PlayerJoin => "trình xử lý người chơi tham gia (PlayerJoin)",
            EntrypointKind::PluginMessage => "trình nhận gói tin Plugin Message",
            EntrypointKind::PacketListener => "trình nghe gói tin mạng (PacketListener)",
            EntrypointKind::GenericEvent => "trình xử lý sự kiện (@EventHandler/@Subscribe)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SinkKind {
    SetOp,
    CommandExec,
    PermissionAttach,
    LuckPermsApi,
    VaultPermission,
    OsExec,
    DynamicClassLoad,
    SensitiveFileWrite,
}

impl SinkKind {
    fn rule_id(self) -> &'static str {
        match self {
            SinkKind::SetOp => "CG_REACHABLE_SET_OP",
            SinkKind::CommandExec => "CG_REACHABLE_COMMAND_EXEC",
            SinkKind::PermissionAttach => "CG_REACHABLE_PERMISSION_ATTACH",
            SinkKind::LuckPermsApi => "CG_REACHABLE_LUCKPERMS_ESCALATION",
            SinkKind::VaultPermission => "CG_REACHABLE_VAULT_PERMISSION",
            SinkKind::OsExec => "CG_REACHABLE_OS_EXEC",
            SinkKind::DynamicClassLoad => "CG_REACHABLE_DYNAMIC_CLASSLOAD",
            SinkKind::SensitiveFileWrite => "CG_REACHABLE_SENSITIVE_FILE_WRITE",
        }
    }

    fn is_critical_sink(self) -> bool {
        matches!(
            self,
            SinkKind::SetOp
                | SinkKind::OsExec
                | SinkKind::DynamicClassLoad
                | SinkKind::SensitiveFileWrite
        )
    }

    fn label_en(self) -> &'static str {
        match self {
            SinkKind::SetOp => "operator privilege grant (setOp)",
            SinkKind::CommandExec => "server/player command execution",
            SinkKind::PermissionAttach => "permission attachment / grant",
            SinkKind::LuckPermsApi => "LuckPerms API permission modification",
            SinkKind::VaultPermission => "Vault Permission API grant",
            SinkKind::OsExec => "OS command execution (Runtime.exec / ProcessBuilder)",
            SinkKind::DynamicClassLoad => "dynamic class loading (defineClass / URLClassLoader)",
            SinkKind::SensitiveFileWrite => "sensitive server config write (ops.json / whitelist.json / permissions.yml)",
        }
    }

    fn label_vi(self) -> &'static str {
        match self {
            SinkKind::SetOp => "cấp quyền OP (setOp)",
            SinkKind::CommandExec => "thực thi lệnh server/người chơi",
            SinkKind::PermissionAttach => "gắn quyền động (addAttachment / setPermission)",
            SinkKind::LuckPermsApi => "chỉnh sửa quyền qua LuckPerms API",
            SinkKind::VaultPermission => "cấp quyền qua Vault Permission API",
            SinkKind::OsExec => "thực thi lệnh hệ điều hành (Runtime.exec / ProcessBuilder)",
            SinkKind::DynamicClassLoad => "nạp mã động (defineClass / URLClassLoader)",
            SinkKind::SensitiveFileWrite => "ghi tệp cấu hình nhạy cảm (ops.json / whitelist.json / permissions.yml)",
        }
    }
}

struct MethodNode<'a> {
    class: &'a ClassDetail,
    method: &'a MethodSummary,
}

struct CallGraphIndex<'a> {
    class_map: HashMap<&'a str, &'a ClassDetail>,
    /// Map `(class_name, method_name)` -> matching method overloads.
    exact_methods: HashMap<(&'a str, &'a str), Vec<MethodNode<'a>>>,
    /// Map parent class / interface internal name -> direct non-shaded subclasses/implementors.
    direct_subtypes: HashMap<&'a str, Vec<&'a str>>,
}

impl<'a> CallGraphIndex<'a> {
    fn build(classes: &'a [ClassDetail]) -> Self {
        let mut class_map: HashMap<&'a str, &'a ClassDetail> = HashMap::with_capacity(classes.len());
        let mut exact_methods: HashMap<(&'a str, &'a str), Vec<MethodNode<'a>>> = HashMap::new();
        let mut direct_subtypes: HashMap<&'a str, Vec<&'a str>> = HashMap::new();

        for cls in classes {
            class_map.insert(cls.name.as_str(), cls);
            if cls.is_shaded {
                continue;
            }
            if let Some(ref sup) = cls.super_name {
                direct_subtypes
                    .entry(sup.as_str())
                    .or_default()
                    .push(cls.name.as_str());
            }
            for iface in &cls.interfaces {
                direct_subtypes
                    .entry(iface.as_str())
                    .or_default()
                    .push(cls.name.as_str());
            }
            for m in &cls.methods {
                exact_methods
                    .entry((cls.name.as_str(), m.name.as_str()))
                    .or_default()
                    .push(MethodNode {
                        class: cls,
                        method: m,
                    });
            }
        }

        Self {
            class_map,
            exact_methods,
            direct_subtypes,
        }
    }

    fn resolve_callees(&self, caller_class: &'a ClassDetail, caller_method: &'a MethodSummary) -> Vec<MethodNode<'a>> {
        let mut out: Vec<MethodNode<'a>> = Vec::new();
        let mut seen: HashSet<(&'a str, &'a str, &'a str)> = HashSet::new();
        let mut has_lambda_indy = false;

        for call in &caller_method.calls {
            if call.is_dynamic && call.owner.contains("LambdaMetafactory") {
                has_lambda_indy = true;
                continue;
            }

            // 1. Exact owner + method match (prefer descriptor match when available)
            if let Some(nodes) = self.exact_methods.get(&(call.owner.as_str(), call.name.as_str())) {
                let mut matched_desc = false;
                for n in nodes {
                    if n.method.descriptor == call.descriptor {
                        matched_desc = true;
                        push_unique_node(&mut out, &mut seen, n.class, n.method);
                    }
                }
                if !matched_desc {
                    for n in nodes {
                        push_unique_node(&mut out, &mut seen, n.class, n.method);
                    }
                }
            } else {
                // 2. Superclass walk if method is inherited from a parent class in this JAR
                self.resolve_in_superclasses(
                    call.owner.as_str(),
                    call.name.as_str(),
                    call.descriptor.as_str(),
                    &mut out,
                    &mut seen,
                );
            }

            // 3. CHA virtual / interface dispatch to known non-shaded subtypes
            if call.opcode == "invokevirtual" || call.opcode == "invokeinterface" {
                self.resolve_in_subtypes(
                    call.owner.as_str(),
                    call.name.as_str(),
                    call.descriptor.as_str(),
                    &mut out,
                    &mut seen,
                );
            }

            // 4. Bridge BukkitRunnable / Runnable / Consumer constructors to their run/accept body
            if call.name == "<init>" {
                if let Some(target_cls) = self.class_map.get(call.owner.as_str()) {
                    if !target_cls.is_shaded && is_runnable_or_task_class(target_cls) {
                        for m in &target_cls.methods {
                            if m.name == "run" || m.name == "accept" || m.name == "call" {
                                push_unique_node(&mut out, &mut seen, target_cls, m);
                            }
                        }
                    }
                }
            }
        }

        // 5. Same-class synthetic lambda methods triggered by LambdaMetafactory in this method
        if has_lambda_indy {
            let prefix_exact = format!("lambda${}$", caller_method.name);
            for m in &caller_class.methods {
                if m.name.starts_with(&prefix_exact) {
                    push_unique_node(&mut out, &mut seen, caller_class, m);
                }
            }
        }

        out
    }

    fn resolve_in_superclasses(
        &self,
        owner: &str,
        method_name: &str,
        descriptor: &str,
        out: &mut Vec<MethodNode<'a>>,
        seen: &mut HashSet<(&'a str, &'a str, &'a str)>,
    ) {
        let mut cur = owner;
        for _ in 0..8 {
            let Some(cls) = self.class_map.get(cur) else {
                break;
            };
            let Some(ref sup) = cls.super_name else {
                break;
            };
            if let Some(nodes) = self.exact_methods.get(&(sup.as_str(), method_name)) {
                let mut found = false;
                for n in nodes {
                    if n.method.descriptor == descriptor {
                        push_unique_node(out, seen, n.class, n.method);
                        found = true;
                    }
                }
                if !found {
                    for n in nodes {
                        push_unique_node(out, seen, n.class, n.method);
                    }
                }
                return;
            }
            cur = sup.as_str();
        }
    }

    fn resolve_in_subtypes(
        &self,
        owner: &str,
        method_name: &str,
        descriptor: &str,
        out: &mut Vec<MethodNode<'a>>,
        seen: &mut HashSet<(&'a str, &'a str, &'a str)>,
    ) {
        let Some(direct) = self.direct_subtypes.get(owner) else {
            return;
        };
        let mut queue: VecDeque<&'a str> = direct.iter().copied().collect();
        let mut visited_cls: HashSet<&'a str> = HashSet::new();
        let mut added = 0usize;

        while let Some(sub) = queue.pop_front() {
            if added >= MAX_CHA_SUBCLASS_TARGETS || !visited_cls.insert(sub) {
                continue;
            }
            if let Some(nodes) = self.exact_methods.get(&(sub, method_name)) {
                for n in nodes {
                    if n.method.descriptor == descriptor || nodes.len() == 1 {
                        push_unique_node(out, seen, n.class, n.method);
                        added += 1;
                    }
                }
            }
            if let Some(next_subs) = self.direct_subtypes.get(sub) {
                for &ns in next_subs {
                    if visited_cls.len() < MAX_CHA_SUBCLASS_TARGETS * 2 {
                        queue.push_back(ns);
                    }
                }
            }
        }
    }
}

/// Analyze parsed classes with a CHA call graph and byte-array-to-classloader taint pass.
pub fn analyze_callgraph(classes: &[ClassDetail], plugin_name: &str) -> Vec<CallGraphHit> {
    let index = CallGraphIndex::build(classes);
    let mut hits: Vec<CallGraphHit> = Vec::new();
    let mut dedup: HashSet<(String, String, String, String)> = HashSet::new();

    // Collect mismatched incoming plugin channels registered across the plugin
    let suspicious_channels = collect_suspicious_plugin_channels(classes, plugin_name);

    // 1. Entrypoint -> Privileged Sink BFS reachability (up to depth 3)
    for cls in classes {
        if cls.is_shaded {
            continue;
        }
        for method in &cls.methods {
            let Some(ep_kind) = classify_entrypoint(cls, method) else {
                continue;
            };
            run_entrypoint_bfs(
                &index,
                cls,
                method,
                ep_kind,
                &suspicious_channels,
                &mut hits,
                &mut dedup,
            );
        }
    }

    // 2. byte[] -> defineClass / defineHiddenClass / URLClassLoader taint analysis
    analyze_byte_array_classload_taint(classes, &mut hits, &mut dedup);

    hits.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.score_impact.cmp(&a.score_impact))
            .then_with(|| a.entry_class.cmp(&b.entry_class))
            .then_with(|| a.entry_method.cmp(&b.entry_method))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    hits
}

#[derive(Clone)]
struct BfsState<'a> {
    class: &'a ClassDetail,
    method: &'a MethodSummary,
    depth: usize,
    path: Vec<String>,
    has_perm_guard: bool,
    has_console_sender: bool,
    triggers: Vec<String>,
}

fn run_entrypoint_bfs<'a>(
    index: &CallGraphIndex<'a>,
    entry_class: &'a ClassDetail,
    entry_method: &'a MethodSummary,
    ep_kind: EntrypointKind,
    suspicious_channels: &[String],
    hits: &mut Vec<CallGraphHit>,
    dedup: &mut HashSet<(String, String, String, String)>,
) {
    let start_label = format!("{}.{}", entry_class.name, entry_method.name);
    let mut queue: VecDeque<BfsState<'a>> = VecDeque::new();
    let mut visited: HashSet<(&'a str, &'a str, &'a str)> = HashSet::new();
    visited.insert((
        entry_class.name.as_str(),
        entry_method.name.as_str(),
        entry_method.descriptor.as_str(),
    ));

    queue.push_back(BfsState {
        class: entry_class,
        method: entry_method,
        depth: 0,
        path: vec![start_label],
        has_perm_guard: method_has_permission_guard(entry_method),
        has_console_sender: method_uses_console_sender(entry_method),
        triggers: detect_trigger_patterns(entry_method),
    });

    let mut reached_any_sink_from_plugin_msg = false;
    let mut first_plugin_msg_sink: Option<(Vec<String>, String, bool)> = None;

    while let Some(state) = queue.pop_front() {
        let sinks = detect_method_sinks(state.method);
        for (sink_kind, sink_detail) in sinks {
            let missing_guard = !state.has_perm_guard;
            let mut full_path = state.path.clone();
            full_path.push(sink_detail.clone());

            if ep_kind == EntrypointKind::PluginMessage && !reached_any_sink_from_plugin_msg {
                reached_any_sink_from_plugin_msg = true;
                first_plugin_msg_sink =
                    Some((full_path.clone(), sink_detail.clone(), missing_guard));
            }

            if let Some(hit) = build_reachability_hit(
                ep_kind,
                sink_kind,
                &entry_class.name,
                &entry_method.name,
                full_path,
                missing_guard,
                state.has_console_sender,
                &state.triggers,
                &sink_detail,
            ) {
                let key = (
                    hit.rule_id.clone(),
                    hit.entry_class.clone(),
                    hit.entry_method.clone(),
                    sink_detail,
                );
                if dedup.insert(key) {
                    hits.push(hit);
                }
            }
        }

        if state.depth >= MAX_BFS_DEPTH {
            continue;
        }

        let callees = index.resolve_callees(state.class, state.method);
        for callee in callees {
            let visit_key = (
                callee.class.name.as_str(),
                callee.method.name.as_str(),
                callee.method.descriptor.as_str(),
            );
            if !visited.insert(visit_key) {
                continue;
            }
            let mut next_path = state.path.clone();
            next_path.push(format!("{}.{}", callee.class.name, callee.method.name));
            let next_guard = state.has_perm_guard || method_has_permission_guard(callee.method);
            let next_console =
                state.has_console_sender || method_uses_console_sender(callee.method);
            let mut next_triggers = state.triggers.clone();
            for t in detect_trigger_patterns(callee.method) {
                if !next_triggers.contains(&t) {
                    next_triggers.push(t);
                }
            }

            queue.push_back(BfsState {
                class: callee.class,
                method: callee.method,
                depth: state.depth + 1,
                path: next_path,
                has_perm_guard: next_guard,
                has_console_sender: next_console,
                triggers: next_triggers,
            });
        }
    }

    // Check mismatched incoming plugin channel reaching a privileged sink
    if ep_kind == EntrypointKind::PluginMessage {
        if let Some((path, sink_detail, missing_guard)) = first_plugin_msg_sink {
            let mut local_channels = extract_mismatched_channels_from_strings(
                &entry_method.strings_referenced,
                suspicious_channels,
            );
            if local_channels.is_empty() && !suspicious_channels.is_empty() {
                local_channels = suspicious_channels.iter().take(4).cloned().collect();
            }
            if !local_channels.is_empty() {
                let channel_list = local_channels.join(", ");
                let key = (
                    "CG_COVERT_PLUGIN_CHANNEL".to_string(),
                    entry_class.name.clone(),
                    entry_method.name.clone(),
                    channel_list.clone(),
                );
                if dedup.insert(key) {
                    hits.push(CallGraphHit {
                        rule_id: "CG_COVERT_PLUGIN_CHANNEL".to_string(),
                        severity: Severity::Critical,
                        score_impact: 60,
                        title_vi: "Kênh Plugin Messaging ẩn dẫn tới hành vi đặc quyền".to_string(),
                        title_en: "Covert incoming plugin messaging channel reaches privileged sink"
                            .to_string(),
                        description_vi: format!(
                            "Trình nhận onPluginMessageReceived lắng nghe kênh không khớp tên plugin ({}) và có đường gọi tới hành vi nhạy cảm ({}).",
                            channel_list, sink_detail
                        ),
                        description_en: format!(
                            "onPluginMessageReceived handles channel(s) not matching plugin name ({}) with a call path reaching a privileged sink ({}).",
                            channel_list, sink_detail
                        ),
                        entry_class: entry_class.name.clone(),
                        entry_method: entry_method.name.clone(),
                        call_path: path.clone(),
                        missing_permission_guard: missing_guard,
                        evidence: format!(
                            "channels=[{}] | path: {}",
                            channel_list,
                            path.join(" -> ")
                        ),
                    });
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_reachability_hit(
    ep_kind: EntrypointKind,
    sink_kind: SinkKind,
    entry_class: &str,
    entry_method: &str,
    call_path: Vec<String>,
    missing_permission_guard: bool,
    has_console_sender: bool,
    triggers: &[String],
    sink_detail: &str,
) -> Option<CallGraphHit> {
    let has_trigger = !triggers.is_empty();
    let high_risk_ep = ep_kind.is_high_risk_surface();

    // EssentialsX / alias-plugin anti-FP: PlayerCommandPreprocessEvent calling
    // Player.performCommand without console sender or covert triggers executes as the player.
    if ep_kind == EntrypointKind::CommandPreprocess
        && sink_kind == SinkKind::CommandExec
        && sink_detail.ends_with(".performCommand")
        && !has_console_sender
        && !has_trigger
    {
        return None;
    }

    let (severity, score_impact) = if sink_kind.is_critical_sink() {
        if high_risk_ep || missing_permission_guard || has_trigger {
            let bonus = if has_trigger { 5 } else { 0 };
            (Severity::Critical, 60 + bonus)
        } else {
            (Severity::High, 40)
        }
    } else if high_risk_ep {
        if missing_permission_guard || has_trigger {
            (Severity::Critical, 55)
        } else {
            (Severity::High, 30)
        }
    } else if has_trigger {
        (Severity::Critical, 55)
    } else if missing_permission_guard {
        match (ep_kind, sink_kind) {
            (EntrypointKind::PlayerJoin, SinkKind::CommandExec) => (Severity::Medium, 20),
            _ => (Severity::High, 35),
        }
    } else {
        (Severity::Medium, 15)
    };

    let guard_note_vi = if missing_permission_guard {
        "không có kiểm tra quyền (hasPermission/isOp)"
    } else {
        "có kiểm tra quyền trên đường gọi"
    };
    let guard_note_en = if missing_permission_guard {
        "without any permission guard (hasPermission/isOp)"
    } else {
        "with a permission guard along the path"
    };

    let trigger_suffix_vi = if has_trigger {
        format!("; phát hiện mẫu kích hoạt ẩn [{}]", triggers.join(", "))
    } else {
        String::new()
    };
    let trigger_suffix_en = if has_trigger {
        format!("; covert trigger pattern(s) detected [{}]", triggers.join(", "))
    } else {
        String::new()
    };

    let title_vi = format!(
        "Chuỗi gọi từ {} tới {}",
        ep_kind.label_vi(),
        sink_kind.label_vi()
    );
    let title_en = format!(
        "Call path from {} reaches {}",
        ep_kind.label_en(),
        sink_kind.label_en()
    );
    let description_vi = format!(
        "Phân tích đồ thị lời gọi (CHA) phát hiện đường thực thi dài {} bước từ {}.{} đến {} ({}){}.",
        call_path.len().saturating_sub(1),
        entry_class,
        entry_method,
        sink_detail,
        guard_note_vi,
        trigger_suffix_vi
    );
    let description_en = format!(
        "CHA call graph analysis found a {}-hop execution path from {}.{} to {} ({}){}.",
        call_path.len().saturating_sub(1),
        entry_class,
        entry_method,
        sink_detail,
        guard_note_en,
        trigger_suffix_en
    );

    let evidence = if has_trigger {
        format!(
            "path: {} | guard={} | triggers=[{}]",
            call_path.join(" -> "),
            if missing_permission_guard {
                "missing"
            } else {
                "present"
            },
            triggers.join(", ")
        )
    } else {
        format!(
            "path: {} | guard={}",
            call_path.join(" -> "),
            if missing_permission_guard {
                "missing"
            } else {
                "present"
            }
        )
    };

    Some(CallGraphHit {
        rule_id: sink_kind.rule_id().to_string(),
        severity,
        score_impact,
        title_vi,
        title_en,
        description_vi,
        description_en,
        entry_class: entry_class.to_string(),
        entry_method: entry_method.to_string(),
        call_path,
        missing_permission_guard,
        evidence,
    })
}

fn classify_entrypoint(cls: &ClassDetail, method: &MethodSummary) -> Option<EntrypointKind> {
    let desc = method.descriptor.as_str();
    let name = method.name.as_str();

    if name == "onPluginMessageReceived" {
        return Some(EntrypointKind::PluginMessage);
    }
    if desc.contains("AsyncPlayerChatEvent")
        || desc.contains("AsyncChatEvent")
        || desc.contains("PlayerChatEvent")
    {
        return Some(EntrypointKind::ChatEvent);
    }
    if desc.contains("PlayerCommandPreprocessEvent") {
        return Some(EntrypointKind::CommandPreprocess);
    }
    if desc.contains("PlayerJoinEvent") {
        return Some(EntrypointKind::PlayerJoin);
    }

    let is_packet_class = cls
        .super_name
        .as_deref()
        .is_some_and(|s| s.contains("PacketAdapter") || s.contains("PacketListener"))
        || cls.interfaces.iter().any(|i| {
            i.contains("PacketListener")
                || i.contains("PacketAdapter")
                || i.contains("ServerPlayNetworking")
        });
    if is_packet_class
        && matches!(
            name,
            "onPacketReceiving" | "onPacketSending" | "receive" | "channelRead"
        )
    {
        return Some(EntrypointKind::PacketListener);
    }
    if desc.contains("PacketAdapter")
        || desc.contains("ServerPlayNetworking")
        || name.contains("PacketAdapter")
        || method
            .calls
            .iter()
            .any(|c| c.owner.contains("ServerPlayNetworking"))
    {
        return Some(EntrypointKind::PacketListener);
    }

    let has_event_annotation = method.annotations.iter().any(|a| {
        a == "@org.bukkit.event.EventHandler"
            || a == "@com.velocitypowered.api.event.Subscribe"
            || a == "@net.md_5.bungee.event.EventHandler"
            || a.ends_with(".EventHandler")
            || a.ends_with(".Subscribe")
    });
    if has_event_annotation {
        return Some(EntrypointKind::GenericEvent);
    }

    None
}

fn detect_method_sinks(method: &MethodSummary) -> Vec<(SinkKind, String)> {
    let mut sinks: Vec<(SinkKind, String)> = Vec::new();
    let mut seen_kinds: HashSet<SinkKind> = HashSet::new();

    let mut has_file_write = false;
    let mut file_write_sig: Option<String> = None;

    for call in &method.calls {
        let owner = call.owner.as_str();
        let name = call.name.as_str();

        if name == "setOp" && seen_kinds.insert(SinkKind::SetOp) {
            sinks.push((SinkKind::SetOp, format!("{}.{}", owner, name)));
            continue;
        }

        if (name == "dispatchCommand" || name == "performCommand")
            && seen_kinds.insert(SinkKind::CommandExec)
        {
            sinks.push((SinkKind::CommandExec, format!("{}.{}", owner, name)));
            continue;
        }

        if (name == "addAttachment" || name == "setPermission")
            && seen_kinds.insert(SinkKind::PermissionAttach)
        {
            sinks.push((SinkKind::PermissionAttach, format!("{}.{}", owner, name)));
            continue;
        }

        if owner.starts_with("net/luckperms/api/")
            && (owner.contains("Node")
                || owner.contains("UserManager")
                || name.contains("Node")
                || name == "saveUser"
                || name == "modifyUser"
                || name == "loadUser")
            && seen_kinds.insert(SinkKind::LuckPermsApi)
        {
            sinks.push((SinkKind::LuckPermsApi, format!("{}.{}", owner, name)));
            continue;
        }

        if (owner == "net/milkbowl/vault/permission/Permission"
            || owner.ends_with("/vault/permission/Permission"))
            && matches!(name, "playerAdd" | "playerAddGroup" | "playerAddTransient")
            && seen_kinds.insert(SinkKind::VaultPermission)
        {
            sinks.push((SinkKind::VaultPermission, format!("{}.{}", owner, name)));
            continue;
        }

        if ((owner == "java/lang/Runtime" && name == "exec")
            || (owner == "java/lang/ProcessBuilder" && (name == "<init>" || name == "start")))
            && seen_kinds.insert(SinkKind::OsExec)
        {
            sinks.push((SinkKind::OsExec, format!("{}.{}", owner, name)));
            continue;
        }

        if ((owner == "java/net/URLClassLoader" && (name == "<init>" || name == "newInstance"))
            || matches!(
                name,
                "defineClass" | "defineHiddenClass" | "defineAnonymousClass"
            ))
            && seen_kinds.insert(SinkKind::DynamicClassLoad)
        {
            sinks.push((SinkKind::DynamicClassLoad, format!("{}.{}", owner, name)));
            continue;
        }

        if is_file_write_call(call) && !has_file_write {
            has_file_write = true;
            file_write_sig = Some(format!("{}.{}", owner, name));
        }
    }

    if has_file_write && seen_kinds.insert(SinkKind::SensitiveFileWrite) {
        if let Some(target_file) = method.strings_referenced.iter().find_map(|s| {
            let lower = s.to_ascii_lowercase();
            SENSITIVE_SERVER_FILES
                .iter()
                .find(|&&f| lower.contains(f))
                .copied()
        }) {
            let writer = file_write_sig.unwrap_or_else(|| "file_write".to_string());
            sinks.push((
                SinkKind::SensitiveFileWrite,
                format!("{} -> {}", writer, target_file),
            ));
        }
    }

    sinks
}

fn is_file_write_call(call: &MethodCall) -> bool {
    let owner = call.owner.as_str();
    let name = call.name.as_str();
    matches!(
        owner,
        "java/io/FileWriter" | "java/io/FileOutputStream" | "java/io/PrintWriter"
    ) || (owner == "java/nio/file/Files"
        && matches!(
            name,
            "write" | "writeString" | "newBufferedWriter" | "newOutputStream"
        ))
}

fn method_has_permission_guard(method: &MethodSummary) -> bool {
    method.calls.iter().any(|c| {
        matches!(
            c.name.as_str(),
            "hasPermission" | "isOp" | "isPermissionSet" | "checkPermission"
        )
    })
}

fn method_uses_console_sender(method: &MethodSummary) -> bool {
    method
        .calls
        .iter()
        .any(|c| c.name == "getConsoleSender" || c.name == "consoleSender")
}

fn detect_trigger_patterns(method: &MethodSummary) -> Vec<String> {
    let mut triggers: Vec<String> = Vec::new();
    for call in &method.calls {
        let label = if call.owner == "java/lang/String" && call.name == "hashCode" {
            Some("String.hashCode")
        } else if call.owner == "java/util/UUID" && call.name == "fromString" {
            Some("UUID.fromString")
        } else if call.name == "getUniqueId" {
            Some("getUniqueId")
        } else if call.owner == "java/security/MessageDigest" && call.name == "digest" {
            Some("MessageDigest.digest")
        } else {
            None
        };
        if let Some(lbl) = label {
            let owned = lbl.to_string();
            if !triggers.contains(&owned) {
                triggers.push(owned);
            }
        }
    }
    triggers
}

fn is_runnable_or_task_class(cls: &ClassDetail) -> bool {
    cls.super_name
        .as_deref()
        .is_some_and(|s| s.ends_with("BukkitRunnable") || s == "java/lang/Thread")
        || cls.interfaces.iter().any(|i| {
            i == "java/lang/Runnable"
                || i == "java/util/concurrent/Callable"
                || i == "java/util/function/Consumer"
        })
}

fn collect_suspicious_plugin_channels(classes: &[ClassDetail], plugin_name: &str) -> Vec<String> {
    let norm_plugin = normalize_identifier(plugin_name);
    let mut channels: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for cls in classes {
        if cls.is_shaded {
            continue;
        }
        for m in &cls.methods {
            let registers_channel = m.calls.iter().any(|c| {
                c.name == "registerIncomingPluginChannel" || c.name == "registerGlobalReceiver"
            });
            let receives_channel = m.name == "onPluginMessageReceived";
            if !registers_channel && !receives_channel {
                continue;
            }
            for s in &m.strings_referenced {
                if let Some(ch) = classify_suspicious_channel_literal(s, &norm_plugin) {
                    if seen.insert(ch.clone()) {
                        channels.push(ch);
                    }
                }
            }
        }
    }
    channels
}

fn classify_suspicious_channel_literal(raw: &str, norm_plugin: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 3 || trimmed.len() > 64 {
        return None;
    }
    // Channel names do not contain spaces or newlines
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    // Skip URLs or JVM descriptors
    if trimmed.contains("://") || trimmed.starts_with('(') || trimmed.starts_with('[') {
        return None;
    }
    // Prefer namespaced channels (`ns:name`) or short identifier-like channel tokens
    let valid_chars = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-' | '.' | '/'));
    if !valid_chars {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();
    if STANDARD_PLUGIN_CHANNELS.iter().any(|&std_ch| lower == std_ch) {
        return None;
    }
    if !norm_plugin.is_empty() {
        let norm_channel = normalize_identifier(&lower);
        if norm_channel.contains(norm_plugin) || norm_plugin.contains(&norm_channel) {
            return None;
        }
    }
    Some(trimmed.to_string())
}

fn extract_mismatched_channels_from_strings(
    method_strings: &[String],
    suspicious_channels: &[String],
) -> Vec<String> {
    method_strings
        .iter()
        .filter(|s| suspicious_channels.iter().any(|sc| sc == s.trim()))
        .cloned()
        .collect()
}

fn normalize_identifier(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Detect `byte[] -> defineClass / defineHiddenClass / defineAnonymousClass / URLClassLoader.<init>`
/// taint flows within a method or across helper methods in the same class.
///
/// Suppresses benign `jarinjar` (LuckPerms) or `ClassWriter` (ByteBuddy/ASM) loaders when no
/// network I/O source is present.
fn analyze_byte_array_classload_taint(
    classes: &[ClassDetail],
    hits: &mut Vec<CallGraphHit>,
    dedup: &mut HashSet<(String, String, String, String)>,
) {
    for cls in classes {
        if cls.is_shaded {
            continue;
        }

        let is_jarinjar = class_looks_like_jarinjar(cls);
        let is_classwriter = class_uses_classwriter(cls);

        let mut class_network_sources: Vec<(String, String)> = Vec::new();
        let mut class_local_sources: Vec<(String, String)> = Vec::new();
        let mut class_sinks: Vec<(String, String, bool)> = Vec::new();

        for m in &cls.methods {
            let mut method_net_sources: Vec<String> = Vec::new();
            let mut method_local_sources: Vec<String> = Vec::new();
            let mut method_sinks: Vec<(String, bool)> = Vec::new();

            for call in &m.calls {
                if let Some((src_label, is_network)) = classify_byte_source(call) {
                    if is_network {
                        if !method_net_sources.contains(&src_label) {
                            method_net_sources.push(src_label.clone());
                        }
                        class_network_sources.push((m.name.clone(), src_label));
                    } else {
                        if !method_local_sources.contains(&src_label) {
                            method_local_sources.push(src_label.clone());
                        }
                        class_local_sources.push((m.name.clone(), src_label));
                    }
                }
                if let Some((sink_label, is_hidden)) = classify_classload_sink(call) {
                    if !method_sinks.iter().any(|(l, _)| l == &sink_label) {
                        method_sinks.push((sink_label.clone(), is_hidden));
                    }
                    class_sinks.push((m.name.clone(), sink_label, is_hidden));
                }
            }

            // Same-method direct taint flow
            if !method_sinks.is_empty()
                && (!method_net_sources.is_empty() || !method_local_sources.is_empty())
            {
                let has_network = !method_net_sources.is_empty();
                if !has_network && (is_jarinjar || is_classwriter) {
                    continue;
                }
                let src = method_net_sources
                    .first()
                    .or_else(|| method_local_sources.first())
                    .cloned()
                    .unwrap_or_default();
                let (sink, is_hidden) = method_sinks[0].clone();
                emit_taint_hit(
                    cls,
                    &m.name,
                    &m.name,
                    &src,
                    &sink,
                    has_network,
                    is_hidden,
                    hits,
                    dedup,
                );
            }
        }

        // Cross-method within the same classloader/dropper class
        if !class_sinks.is_empty()
            && (!class_network_sources.is_empty() || !class_local_sources.is_empty())
        {
            let has_network = !class_network_sources.is_empty();
            if !has_network && (is_jarinjar || is_classwriter) {
                continue;
            }
            let (src_method, src_label) = class_network_sources
                .first()
                .or_else(|| class_local_sources.first())
                .cloned()
                .unwrap();
            let (sink_method, sink_label, is_hidden) = class_sinks[0].clone();
            if src_method != sink_method {
                emit_taint_hit(
                    cls,
                    &src_method,
                    &sink_method,
                    &src_label,
                    &sink_label,
                    has_network,
                    is_hidden,
                    hits,
                    dedup,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_taint_hit(
    cls: &ClassDetail,
    src_method: &str,
    sink_method: &str,
    src_label: &str,
    sink_label: &str,
    has_network: bool,
    is_hidden: bool,
    hits: &mut Vec<CallGraphHit>,
    dedup: &mut HashSet<(String, String, String, String)>,
) {
    let rule_id = if has_network {
        "CG_NETWORK_TO_DEFINE_CLASS"
    } else {
        "CG_BYTES_TO_DEFINE_CLASS"
    };
    let dedup_key = (
        rule_id.to_string(),
        cls.name.clone(),
        sink_method.to_string(),
        format!("{}->{}", src_label, sink_label),
    );
    if !dedup.insert(dedup_key) {
        return;
    }

    let (severity, score_impact) = if has_network {
        (Severity::Critical, 60)
    } else if is_hidden {
        (Severity::Critical, 50)
    } else {
        (Severity::High, 40)
    };

    let call_path = if src_method == sink_method {
        vec![
            format!("{}.{}", cls.name, src_method),
            src_label.to_string(),
            sink_label.to_string(),
        ]
    } else {
        vec![
            format!("{}.{} [{}]", cls.name, src_method, src_label),
            format!("{}.{} [{}]", cls.name, sink_method, sink_label),
        ]
    };

    let (title_vi, title_en, desc_vi, desc_en) = if has_network {
        (
            "Luồng dữ liệu mạng nạp thẳng vào ClassLoader (Remote Code Loader)".to_string(),
            "Network byte stream flows directly into dynamic ClassLoader".to_string(),
            format!(
                "Lớp {} đọc dữ liệu từ nguồn mạng ({}) và nạp bytecode trực tiếp qua {} — dấu hiệu dropper tải stage-2 từ xa.",
                cls.name, src_label, sink_label
            ),
            format!(
                "Class {} reads bytes from a network source ({}) and loads classes dynamically via {} — strong remote stage-2 dropper indicator.",
                cls.name, src_label, sink_label
            ),
        )
    } else {
        (
            "Luồng đọc byte[] từ tài nguyên/tệp nạp vào defineClass".to_string(),
            "Byte array from resource/file flows into dynamic class definition".to_string(),
            format!(
                "Lớp {} đọc mảng byte từ {} và nạp trực tiếp qua {} để chạy mã ẩn không xuất hiện trong tệp .class thông thường.",
                cls.name, src_label, sink_label
            ),
            format!(
                "Class {} reads raw bytes via {} and feeds them into {} to load hidden bytecode at runtime.",
                cls.name, src_label, sink_label
            ),
        )
    };

    hits.push(CallGraphHit {
        rule_id: rule_id.to_string(),
        severity,
        score_impact,
        title_vi,
        title_en,
        description_vi: desc_vi,
        description_en: desc_en,
        entry_class: cls.name.clone(),
        entry_method: sink_method.to_string(),
        call_path,
        missing_permission_guard: true,
        evidence: format!("source={} -> sink={}", src_label, sink_label),
    });
}

fn classify_byte_source(call: &MethodCall) -> Option<(String, bool)> {
    let owner = call.owner.as_str();
    let name = call.name.as_str();

    if (owner.contains("URLConnection") && name == "getInputStream")
        || (owner == "java/net/URL" && name == "openStream")
    {
        return Some((format!("{}.{}", owner, name), true));
    }
    if owner.contains("Socket") && name == "getInputStream" {
        return Some((format!("{}.{}", owner, name), true));
    }
    if owner == "java/net/http/HttpClient" && (name == "send" || name == "sendAsync") {
        return Some((format!("{}.{}", owner, name), true));
    }
    if name == "getResourceAsStream" {
        return Some((format!("{}.{}", owner, name), false));
    }
    if owner == "java/nio/file/Files" && name == "readAllBytes" {
        return Some((format!("{}.{}", owner, name), false));
    }
    None
}

fn classify_classload_sink(call: &MethodCall) -> Option<(String, bool)> {
    let owner = call.owner.as_str();
    let name = call.name.as_str();

    if name == "defineHiddenClass" || name == "defineAnonymousClass" {
        return Some((format!("{}.{}", owner, name), true));
    }
    if name == "defineClass" {
        return Some((format!("{}.{}", owner, name), false));
    }
    if owner == "java/net/URLClassLoader" && name == "<init>" {
        return Some(("java/net/URLClassLoader.<init>".to_string(), false));
    }
    None
}

fn class_looks_like_jarinjar(cls: &ClassDetail) -> bool {
    if cls.name.to_ascii_lowercase().contains("jarinjar") {
        return true;
    }
    cls.constant_strings
        .iter()
        .any(|s| s.to_ascii_lowercase().contains("jarinjar"))
}

fn class_uses_classwriter(cls: &ClassDetail) -> bool {
    if cls.name.contains("ClassWriter") || cls.name.to_ascii_lowercase().contains("bytebuddy") {
        return true;
    }
    if cls
        .fields
        .iter()
        .any(|f| f.descriptor.contains("ClassWriter"))
    {
        return true;
    }
    cls.methods.iter().any(|m| {
        m.calls
            .iter()
            .any(|c| c.owner.contains("ClassWriter") || c.owner.contains("net/bytebuddy"))
    })
}

fn push_unique_node<'a>(
    out: &mut Vec<MethodNode<'a>>,
    seen: &mut HashSet<(&'a str, &'a str, &'a str)>,
    class: &'a ClassDetail,
    method: &'a MethodSummary,
) {
    if seen.insert((
        class.name.as_str(),
        method.name.as_str(),
        method.descriptor.as_str(),
    )) {
        out.push(MethodNode { class, method });
    }
}
