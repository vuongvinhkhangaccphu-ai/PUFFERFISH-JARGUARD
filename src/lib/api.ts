import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  AllowlistConfig,
  ClassDetail,
  CustomRule,
  DiffReport,
  Finding,
  HistoryEntry,
  Lang,
  RiskLevel,
  ScanReport,
  Severity,
  SignatureDatabase,
} from "../types/jarguard";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function pickJarFiles(multiple = true): Promise<string[]> {
  const selected = await open({
    multiple,
    directory: false,
    filters: [{ name: "Minecraft JAR", extensions: ["jar"] }],
  });
  if (!selected) return [];
  return Array.isArray(selected) ? selected : [selected];
}

export async function pickDirectory(): Promise<string | null> {
  const selected = await open({
    multiple: false,
    directory: true,
  });
  if (!selected || Array.isArray(selected)) return null;
  return selected;
}

export async function pickExportPath(
  defaultName: string,
  ext: "html" | "json" | "md"
): Promise<string | null> {
  const filterName =
    ext === "html"
      ? "HTML Report"
      : ext === "json"
      ? "JSON Report"
      : "Markdown Report";
  const selected = await save({
    defaultPath: `${defaultName}.${ext}`,
    filters: [{ name: filterName, extensions: [ext] }],
  });
  return selected ?? null;
}

export async function scanJar(path: string): Promise<ScanReport> {
  return invoke<ScanReport>("scan_jar", { path });
}

export async function scanDir(path: string): Promise<ScanReport[]> {
  return invoke<ScanReport[]>("scan_dir", { path });
}

export async function scanPaths(paths: string[]): Promise<ScanReport[]> {
  return invoke<ScanReport[]>("scan_paths", { paths });
}

export async function inspectClass(
  jarPath: string,
  className: string
): Promise<ClassDetail> {
  return invoke<ClassDetail>("inspect_class", { jarPath, className });
}

export async function diffJars(
  oldPath: string,
  newPath: string
): Promise<DiffReport> {
  return invoke<DiffReport>("diff_jars", { oldPath, newPath });
}

export async function getAllowlist(): Promise<AllowlistConfig> {
  return invoke<AllowlistConfig>("get_allowlist");
}

export async function addAllowlistFinding(
  findingKey: string
): Promise<AllowlistConfig> {
  return invoke<AllowlistConfig>("add_allowlist_finding", { findingKey });
}

export async function addAllowlistRule(
  ruleId: string
): Promise<AllowlistConfig> {
  return invoke<AllowlistConfig>("add_allowlist_rule", { ruleId });
}

export async function addAllowlistHash(
  sha256: string
): Promise<AllowlistConfig> {
  return invoke<AllowlistConfig>("add_allowlist_hash", { sha256 });
}

export async function removeAllowlistEntry(
  kind: "hash" | "rule" | "finding",
  value: string
): Promise<AllowlistConfig> {
  return invoke<AllowlistConfig>("remove_allowlist_entry", { kind, value });
}

export async function getHistory(): Promise<HistoryEntry[]> {
  return invoke<HistoryEntry[]>("get_history");
}

export async function clearHistory(): Promise<void> {
  return invoke<void>("clear_history");
}

export async function getConfigDir(): Promise<string> {
  return invoke<string>("get_config_dir");
}

export async function getCustomRules(): Promise<CustomRule[]> {
  return invoke<CustomRule[]>("get_custom_rules");
}

export async function saveCustomRuleToml(
  fileName: string,
  tomlContent: string
): Promise<CustomRule[]> {
  return invoke<CustomRule[]>("save_custom_rule_toml", {
    fileName,
    tomlContent,
  });
}

export async function deleteCustomRule(
  ruleId: string
): Promise<CustomRule[]> {
  return invoke<CustomRule[]>("delete_custom_rule", { ruleId });
}

export async function generateRuleToml(finding: Finding): Promise<string> {
  return invoke<string>("generate_rule_toml", { finding });
}

export async function getSignatureDb(): Promise<SignatureDatabase> {
  return invoke<SignatureDatabase>("get_signature_db");
}

export async function indexJarToDb(path: string): Promise<SignatureDatabase> {
  return invoke<SignatureDatabase>("index_jar_to_db", { path });
}

export async function removeFromSignatureDb(
  sha256: string
): Promise<SignatureDatabase> {
  return invoke<SignatureDatabase>("remove_from_signature_db", { sha256 });
}

export async function importSignatureDb(
  path: string
): Promise<SignatureDatabase> {
  return invoke<SignatureDatabase>("import_signature_db", { path });
}

export async function exportSignatureDb(outPath: string): Promise<string> {
  return invoke<string>("export_signature_db", { outPath });
}

export interface ParsedCallPathNode {
  isExternal: boolean;
  className: string;
  simpleClass: string;
  methodName: string | null;
  descriptor: string | null;
  display: string;
}

const EXTERNAL_CLASS_PREFIXES = [
  "java/",
  "javax/",
  "sun/",
  "jdk/",
  "org/bukkit/",
  "org/spigotmc/",
  "io/papermc/",
  "com/destroystokyo/",
  "net/minecraft/",
  "com/mojang/",
  "net/md_5/",
  "net/kyori/",
  "net/luckperms/",
  "net/milkbowl/",
  "net/fabricmc/",
  "net/minecraftforge/",
  "net/neoforged/",
  "com/velocitypowered/",
];

export function parseCallPathNode(raw: string): ParsedCallPathNode {
  const trimmed = raw.trim();
  const arrowIdx = trimmed.indexOf(" -> ");
  const beforeArrow = arrowIdx >= 0 ? trimmed.slice(0, arrowIdx).trim() : trimmed;
  const arrowSuffix = arrowIdx >= 0 ? trimmed.slice(arrowIdx) : "";

  const bracketMatch = beforeArrow.match(/\s*(\[[^\]]+\])\s*$/);
  const bracketSuffix = bracketMatch ? ` ${bracketMatch[1]}` : "";
  const withoutBracket = bracketMatch
    ? beforeArrow.slice(0, bracketMatch.index).trim()
    : beforeArrow;

  const descIdx = withoutBracket.indexOf(":(");
  const colonIdx = descIdx >= 0 ? descIdx : withoutBracket.indexOf(":");
  const head = colonIdx >= 0 ? withoutBracket.slice(0, colonIdx) : withoutBracket;
  const descriptor =
    colonIdx >= 0 ? withoutBracket.slice(colonIdx + 1) || null : null;

  const lastDot = head.lastIndexOf(".");
  const className = lastDot > 0 ? head.slice(0, lastDot) : head;
  const methodName = lastDot > 0 ? head.slice(lastDot + 1) || null : null;
  const simpleClass = className.includes("/")
    ? className.slice(className.lastIndexOf("/") + 1)
    : className;

  const isExternal =
    EXTERNAL_CLASS_PREFIXES.some((prefix) => className.startsWith(prefix)) ||
    arrowIdx >= 0;

  const baseDisplay = methodName ? `${simpleClass}.${methodName}` : simpleClass;
  const display = `${baseDisplay}${bracketSuffix}${arrowSuffix}`;

  return {
    isExternal,
    className,
    simpleClass,
    methodName,
    descriptor,
    display,
  };
}

export async function pickSaveJsonPath(
  defaultName: string
): Promise<string | null> {
  const defaultPath = defaultName.endsWith(".json")
    ? defaultName
    : `${defaultName}.json`;
  const selected = await save({
    defaultPath,
    filters: [{ name: "JarGuard Signature DB", extensions: ["json"] }],
  });
  return selected ?? null;
}

export async function pickJsonFile(): Promise<string | null> {
  const selected = await open({
    multiple: false,
    directory: false,
    filters: [{ name: "JarGuard Signature DB", extensions: ["json"] }],
  });
  if (!selected || Array.isArray(selected)) return null;
  return selected;
}

export async function exportReport(
  report: ScanReport,
  format: "html" | "json" | "md",
  lang: Lang,
  outPath: string
): Promise<string> {
  return invoke<string>("export_report", { report, format, lang, outPath });
}

export async function exportDiffReport(
  diff: DiffReport,
  format: "json" | "md",
  lang: Lang,
  outPath: string
): Promise<string> {
  return invoke<string>("export_diff_report", { diff, format, lang, outPath });
}

export function findingDedupKey(f: Finding): string {
  return `${f.rule_id}|${f.class_name}|${f.method_name ?? ""}|${f.evidence}`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDurationMs(ms: number): string {
  if (ms < 1000) return `${Math.max(0, Math.round(ms))} ms`;
  const totalSec = ms / 1000;
  if (totalSec < 60) return `${totalSec.toFixed(1)}s`;
  const mins = Math.floor(totalSec / 60);
  const secs = Math.round(totalSec % 60);
  return `${mins}m ${secs}s`;
}

export function riskColorClasses(level: RiskLevel): {
  dot: string;
  text: string;
  badge: string;
  bar: string;
} {
  switch (level) {
    case "Safe":
      return {
        dot: "bg-emerald-500",
        text: "text-emerald-400",
        badge: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30",
        bar: "bg-emerald-500",
      };
    case "Warning":
      return {
        dot: "bg-amber-500",
        text: "text-amber-400",
        badge: "bg-amber-500/10 text-amber-400 border-amber-500/30",
        bar: "bg-amber-500",
      };
    case "Danger":
      return {
        dot: "bg-orange-500",
        text: "text-orange-400",
        badge: "bg-orange-500/10 text-orange-400 border-orange-500/30",
        bar: "bg-orange-500",
      };
    case "Malicious":
      return {
        dot: "bg-rose-500",
        text: "text-rose-400",
        badge: "bg-rose-500/15 text-rose-400 border-rose-500/40",
        bar: "bg-rose-500",
      };
  }
}

export function severityClasses(sev: Severity): string {
  switch (sev) {
    case "Critical":
      return "bg-rose-500/15 text-rose-400 border-rose-500/40";
    case "High":
      return "bg-orange-500/15 text-orange-400 border-orange-500/40";
    case "Medium":
      return "bg-amber-500/15 text-amber-400 border-amber-500/40";
    case "Info":
      return "bg-sky-500/10 text-sky-400 border-sky-500/30";
  }
}

export function javaVersionLabel(major: number): string {
  if (major >= 45) {
    return `Java ${major - 44} (v${major})`;
  }
  return `v${major}`;
}
