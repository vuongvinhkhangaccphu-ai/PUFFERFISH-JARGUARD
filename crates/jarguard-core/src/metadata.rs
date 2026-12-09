use std::collections::HashMap;

use crate::models::Platform;

/// Known common shaded/relocated third-party library prefixes in Minecraft plugins & mods.
pub const SHADED_LIBRARIES: &[(&str, &str)] = &[
    ("org/bstats/", "bStats Metrics"),
    ("io/netty/", "Netty"),
    ("com/google/gson/", "Google Gson"),
    ("com/google/common/", "Google Guava"),
    ("com/google/protobuf/", "Google Protobuf"),
    ("com/google/inject/", "Google Guice"),
    ("com/zaxxer/hikari/", "HikariCP"),
    ("org/sqlite/", "SQLite JDBC"),
    ("com/mysql/", "MySQL Connector"),
    ("org/mariadb/", "MariaDB Connector"),
    ("org/postgresql/", "PostgreSQL JDBC"),
    ("org/h2/", "H2 Database"),
    ("kotlin/", "Kotlin Stdlib"),
    ("kotlinx/", "Kotlinx"),
    ("net/kyori/adventure/", "Kyori Adventure"),
    ("net/kyori/examination/", "Kyori Examination"),
    ("net/kyori/option/", "Kyori Option"),
    ("okhttp3/", "OkHttp3"),
    ("okio/", "Okio"),
    ("org/apache/commons/", "Apache Commons"),
    ("org/apache/http/", "Apache HttpComponents"),
    ("org/apache/logging/", "Apache Log4j"),
    ("org/slf4j/", "SLF4J"),
    ("com/fasterxml/jackson/", "Jackson"),
    ("org/jetbrains/annotations/", "JetBrains Annotations"),
    ("org/intellij/lang/", "IntelliJ Annotations"),
    ("org/yaml/snakeyaml/", "SnakeYAML"),
    ("com/mojang/brigadier/", "Mojang Brigadier"),
    ("com/cryptomorin/xseries/", "XSeries"),
    ("de/tr7zw/changeme/nbtapi/", "NBT-API"),
    ("io/papermc/lib/", "PaperLib"),
    ("io/papermc/paperlib/", "PaperLib"),
    ("net/bytebuddy/", "ByteBuddy"),
    ("javassist/", "Javassist"),
    ("net/sf/cglib/", "CGLIB"),
    ("org/mozilla/javascript/", "Mozilla Rhino"),
    ("org/antlr/", "ANTLR"),
    ("net/dv8tion/jda/", "JDA Discord"),
    ("club/minnced/discord/", "Discord Webhooks Lib"),
    ("org/javacord/", "Javacord"),
    ("discord4j/", "Discord4J"),
    ("com/github/benmanes/caffeine/", "Caffeine Cache"),
    ("redis/clients/jedis/", "Jedis Redis"),
    ("io/lettuce/", "Lettuce Redis"),
    ("org/mongodb/", "MongoDB Driver"),
    ("org/objectweb/asm/", "ASM Bytecode"),
    ("com/j256/ormlite/", "ORMLite"),
    ("net/byteflux/libby/", "Libby"),
    ("dev/jorel/commandapi/", "CommandAPI"),
    ("cloud/commandframework/", "Cloud Commands"),
    ("org/incendo/cloud/", "Incendo Cloud"),
    ("co/aikar/commands/", "Aikar ACF"),
    ("co/aikar/locales/", "Aikar Locales"),
    ("org/json/", "org.json"),
    ("javax/annotation/", "javax.annotation"),
    ("jakarta/annotation/", "jakarta.annotation"),
    ("net/milkbowl/vault/", "Vault API"),
];

/// Keywords often found in relocated library paths (e.g. `com/myplugin/libs/bstats/...` or `.../shaded/hikari/...`).
const RELOCATED_SEGMENTS: &[(&str, &str)] = &[
    ("/libs/", "Relocated Library"),
    ("/lib/", "Relocated Library"),
    ("/shaded/", "Shaded Library"),
    ("/shadow/", "Shaded Library"),
    ("/shade/", "Shaded Library"),
    ("/deps/", "Relocated Dependency"),
    ("/dependencies/", "Relocated Dependency"),
    ("/relocated/", "Relocated Library"),
    ("/vendor/", "Vendored Library"),
    ("/bstats/", "bStats Metrics (Relocated)"),
    ("/hikari/", "HikariCP (Relocated)"),
    ("/kyori/adventure/", "Kyori Adventure (Relocated)"),
    ("/okhttp3/", "OkHttp3 (Relocated)"),
    ("/okio/", "Okio (Relocated)"),
    ("/xseries/", "XSeries (Relocated)"),
    ("/nbtapi/", "NBT-API (Relocated)"),
    ("/caffeine/", "Caffeine (Relocated)"),
    ("/paperlib/", "PaperLib (Relocated)"),
    ("/bytebuddy/", "ByteBuddy (Relocated)"),
    ("/jda/", "JDA Discord (Relocated)"),
    ("/acf/", "Aikar ACF (Relocated)"),
];

/// Identify whether an internal JVM class name (slash-separated, e.g. `org/bstats/bukkit/Metrics`)
/// belongs to a known shaded/relocated third-party library.
pub fn detect_shaded_library(
    internal_class_name: &str,
    entrypoint_internal: Option<&str>,
) -> Option<(String, String)> {
    // Never classify the plugin's own main entrypoint class as shaded.
    if let Some(ep) = entrypoint_internal {
        if internal_class_name == ep {
            return None;
        }
    }

    for &(prefix, display_name) in SHADED_LIBRARIES {
        if internal_class_name.starts_with(prefix) {
            return Some((prefix.to_string(), display_name.to_string()));
        }
    }

    let lower = internal_class_name.to_ascii_lowercase();
    for &(segment, display_name) in RELOCATED_SEGMENTS {
        if let Some(pos) = lower.find(segment) {
            // Make sure the entrypoint itself isn't inside this same segment
            if let Some(ep) = entrypoint_internal {
                let ep_lower = ep.to_ascii_lowercase();
                if ep_lower.contains(segment) {
                    continue;
                }
            }
            let prefix_end = pos + segment.len();
            let prefix = internal_class_name[..prefix_end].to_string();
            return Some((prefix, display_name.to_string()));
        }
    }

    None
}

#[derive(Debug, Default)]
pub struct ParsedDescriptor {
    pub name: Option<String>,
    pub version: Option<String>,
    pub authors: Vec<String>,
    pub description: Option<String>,
    pub platform: Platform,
    pub entrypoint: Option<String>,
    pub dependencies: Vec<String>,
    pub soft_dependencies: Vec<String>,
    pub manifest_main_class: Option<String>,
    pub metadata_source: Option<String>,
}

pub fn parse_jar_metadata(files: &HashMap<String, Vec<u8>>, fallback_name: &str) -> ParsedDescriptor {
    let mut result = ParsedDescriptor::default();

    // Parse MANIFEST.MF first for fallback metadata & Main-Class
    if let Some(manifest_bytes) = files.get("META-INF/MANIFEST.MF") {
        let text = String::from_utf8_lossy(manifest_bytes);
        let manifest = parse_manifest(&text);
        result.manifest_main_class = manifest.get("Main-Class").cloned();
        if result.name.is_none() {
            result.name = manifest
                .get("Implementation-Title")
                .or_else(|| manifest.get("Automatic-Module-Name"))
                .cloned();
        }
        if result.version.is_none() {
            result.version = manifest.get("Implementation-Version").cloned();
        }
    }

    // Priority order of Minecraft platform descriptors
    if let Some(bytes) = files.get("paper-plugin.yml") {
        if parse_yaml_plugin(bytes, Platform::Paper, "paper-plugin.yml", &mut result) {
            return finalize_descriptor(result, fallback_name);
        }
    }
    if let Some(bytes) = files.get("plugin.yml") {
        if parse_yaml_plugin(bytes, Platform::Spigot, "plugin.yml", &mut result) {
            return finalize_descriptor(result, fallback_name);
        }
    }
    if let Some(bytes) = files.get("bungee.yml") {
        if parse_yaml_plugin(bytes, Platform::BungeeCord, "bungee.yml", &mut result) {
            return finalize_descriptor(result, fallback_name);
        }
    }
    if let Some(bytes) = files.get("velocity-plugin.json") {
        if parse_velocity_json(bytes, &mut result) {
            return finalize_descriptor(result, fallback_name);
        }
    }
    if let Some(bytes) = files.get("fabric.mod.json") {
        if parse_fabric_json(bytes, &mut result) {
            return finalize_descriptor(result, fallback_name);
        }
    }
    if let Some(bytes) = files.get("META-INF/neoforge.mods.toml") {
        if parse_mods_toml(
            bytes,
            Platform::NeoForge,
            "META-INF/neoforge.mods.toml",
            &mut result,
        ) {
            return finalize_descriptor(result, fallback_name);
        }
    }
    if let Some(bytes) = files.get("META-INF/mods.toml") {
        if parse_mods_toml(bytes, Platform::Forge, "META-INF/mods.toml", &mut result) {
            return finalize_descriptor(result, fallback_name);
        }
    }

    finalize_descriptor(result, fallback_name)
}

fn finalize_descriptor(mut d: ParsedDescriptor, fallback_name: &str) -> ParsedDescriptor {
    if d.name.as_deref().unwrap_or("").trim().is_empty() {
        d.name = Some(
            fallback_name
                .strip_suffix(".jar")
                .unwrap_or(fallback_name)
                .to_string(),
        );
    }
    if d.version.as_deref().unwrap_or("").trim().is_empty() {
        d.version = Some("unknown".to_string());
    }
    if d.entrypoint.is_none() {
        d.entrypoint = d.manifest_main_class.clone();
    }
    d
}

fn parse_manifest(text: &str) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    let mut current_key: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            current_key = None;
            continue;
        }
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(ref k) = current_key {
                if let Some(val) = map.get_mut(k) {
                    val.push_str(cont);
                }
            }
        } else if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            current_key = Some(key.clone());
            map.insert(key, val);
        }
    }
    map
}

fn parse_yaml_plugin(
    bytes: &[u8],
    default_platform: Platform,
    source: &str,
    out: &mut ParsedDescriptor,
) -> bool {
    let Ok(val) = serde_yaml::from_slice::<serde_yaml::Value>(bytes) else {
        return false;
    };
    let Some(map) = val.as_mapping() else {
        return false;
    };

    out.metadata_source = Some(source.to_string());
    out.platform = default_platform;

    if let Some(name) = yaml_str(map, "name") {
        out.name = Some(name);
    }
    if let Some(ver) = yaml_str(map, "version") {
        out.version = Some(ver);
    }
    if let Some(desc) = yaml_str(map, "description") {
        out.description = Some(desc);
    }
    if let Some(main) = yaml_str(map, "main") {
        out.entrypoint = Some(main);
    }

    // Detect Paper-specific hints in plugin.yml (e.g. folia-supported or paper api-version)
    if default_platform == Platform::Spigot {
        let has_folia = map
            .get(serde_yaml::Value::String("folia-supported".to_string()))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if has_folia {
            out.platform = Platform::Paper;
        } else if yaml_str(map, "api-version").is_none() && source == "plugin.yml" {
            out.platform = Platform::Bukkit;
        }
    }

    let mut authors = Vec::new();
    if let Some(author) = yaml_str(map, "author") {
        authors.push(author);
    }
    authors.extend(yaml_string_list(map, "authors"));
    if !authors.is_empty() {
        out.authors = authors;
    }

    // Dependencies (standard plugin.yml or paper-plugin.yml nested structure)
    out.dependencies.extend(yaml_string_list(map, "depend"));
    out.dependencies.extend(yaml_string_list(map, "depends"));
    out.soft_dependencies
        .extend(yaml_string_list(map, "softdepend"));
    out.soft_dependencies
        .extend(yaml_string_list(map, "softDepends"));

    if let Some(deps_val) = map.get(serde_yaml::Value::String("dependencies".to_string())) {
        if let Some(deps_map) = deps_val.as_mapping() {
            if let Some(server_deps) = deps_map
                .get(serde_yaml::Value::String("server".to_string()))
                .and_then(|v| v.as_mapping())
            {
                for (dep_k, dep_v) in server_deps {
                    if let Some(dep_name) = dep_k.as_str() {
                        let required = dep_v
                            .as_mapping()
                            .and_then(|m| {
                                m.get(serde_yaml::Value::String("required".to_string()))
                                    .and_then(|b| b.as_bool())
                            })
                            .unwrap_or(true);
                        if required {
                            out.dependencies.push(dep_name.to_string());
                        } else {
                            out.soft_dependencies.push(dep_name.to_string());
                        }
                    }
                }
            }
        }
    }

    true
}

fn yaml_str(map: &serde_yaml::Mapping, key: &str) -> Option<String> {
    let val = map.get(serde_yaml::Value::String(key.to_string()))?;
    match val {
        serde_yaml::Value::String(s) => Some(s.trim().to_string()),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        serde_yaml::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn yaml_string_list(map: &serde_yaml::Mapping, key: &str) -> Vec<String> {
    let Some(val) = map.get(serde_yaml::Value::String(key.to_string())) else {
        return Vec::new();
    };
    match val {
        serde_yaml::Value::Sequence(seq) => seq
            .iter()
            .filter_map(|item| item.as_str().map(|s| s.trim().to_string()))
            .collect(),
        serde_yaml::Value::String(s) => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

fn parse_velocity_json(bytes: &[u8], out: &mut ParsedDescriptor) -> bool {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    out.platform = Platform::Velocity;
    out.metadata_source = Some("velocity-plugin.json".to_string());
    out.name = obj
        .get("name")
        .or_else(|| obj.get("id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    out.version = obj
        .get("version")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    out.description = obj
        .get("description")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    out.entrypoint = obj
        .get("main")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    if let Some(authors) = obj.get("authors").and_then(|v| v.as_array()) {
        out.authors = authors
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect();
    }
    if let Some(deps) = obj.get("dependencies").and_then(|v| v.as_array()) {
        for dep in deps {
            if let Some(id) = dep.get("id").and_then(|v| v.as_str()) {
                let optional = dep
                    .get("optional")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if optional {
                    out.soft_dependencies.push(id.to_string());
                } else {
                    out.dependencies.push(id.to_string());
                }
            }
        }
    }
    true
}

fn parse_fabric_json(bytes: &[u8], out: &mut ParsedDescriptor) -> bool {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    out.platform = Platform::Fabric;
    out.metadata_source = Some("fabric.mod.json".to_string());
    out.name = obj
        .get("name")
        .or_else(|| obj.get("id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    out.version = obj
        .get("version")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    out.description = obj
        .get("description")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    if let Some(authors) = obj.get("authors").and_then(|v| v.as_array()) {
        out.authors = authors
            .iter()
            .filter_map(|a| {
                a.as_str()
                    .map(|s| s.to_string())
                    .or_else(|| a.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
            })
            .collect();
    }

    if let Some(eps) = obj.get("entrypoints").and_then(|v| v.as_object()) {
        for key in ["main", "server", "client"] {
            if let Some(arr) = eps.get(key).and_then(|v| v.as_array()) {
                if let Some(first) = arr.first() {
                    let ep = first.as_str().map(|s| s.to_string()).or_else(|| {
                        first
                            .get("value")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                    });
                    if ep.is_some() {
                        out.entrypoint = ep;
                        break;
                    }
                }
            }
        }
    }

    if let Some(deps) = obj.get("depends").and_then(|v| v.as_object()) {
        out.dependencies = deps.keys().cloned().collect();
    }
    if let Some(suggests) = obj.get("suggests").and_then(|v| v.as_object()) {
        out.soft_dependencies = suggests.keys().cloned().collect();
    }

    true
}

fn parse_mods_toml(
    bytes: &[u8],
    platform: Platform,
    source: &str,
    out: &mut ParsedDescriptor,
) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Ok(val) = toml::from_str::<toml::Value>(text) else {
        return false;
    };
    let Some(table) = val.as_table() else {
        return false;
    };
    out.platform = platform;
    out.metadata_source = Some(source.to_string());

    if let Some(mods) = table.get("mods").and_then(|v| v.as_array()) {
        if let Some(first_mod) = mods.first().and_then(|v| v.as_table()) {
            out.name = first_mod
                .get("displayName")
                .or_else(|| first_mod.get("modId"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            out.version = first_mod
                .get("version")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            out.description = first_mod
                .get("description")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string());
            if let Some(authors) = first_mod.get("authors").and_then(|v| v.as_str()) {
                out.authors = authors
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
    }

    if let Some(deps_table) = table.get("dependencies").and_then(|v| v.as_table()) {
        for (_mod_id, list) in deps_table {
            if let Some(arr) = list.as_array() {
                for dep in arr {
                    if let Some(dep_id) = dep.get("modId").and_then(|v| v.as_str()) {
                        let mandatory = dep
                            .get("mandatory")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true);
                        if mandatory {
                            out.dependencies.push(dep_id.to_string());
                        } else {
                            out.soft_dependencies.push(dep_id.to_string());
                        }
                    }
                }
            }
        }
    }

    true
}
