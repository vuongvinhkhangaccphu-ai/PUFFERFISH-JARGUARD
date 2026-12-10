export type Lang = "vi" | "en";

export type Platform =
  | "Paper"
  | "Spigot"
  | "Bukkit"
  | "BungeeCord"
  | "Velocity"
  | "Fabric"
  | "Forge"
  | "NeoForge"
  | "Unknown";

export type Severity = "Critical" | "High" | "Medium" | "Info";

export type RiskLevel = "Safe" | "Warning" | "Danger" | "Malicious";

export type CapabilityGroup =
  | "Network"
  | "FileSystem"
  | "ProcessExec"
  | "ReflectionDynamic"
  | "MinecraftAdmin"
  | "NativeJni"
  | "Obfuscation";

export interface CapabilitySummary {
  group: CapabilityGroup;
  detected: boolean;
  primary_hits: number;
  shaded_hits: number;
  examples: string[];
}

export interface ShadedLibrary {
  prefix: string;
  display_name: string;
  class_count: usize_num;
}

type usize_num = number;

export interface JarMetadata {
  name: string;
  version: string;
  authors: string[];
  description: string | null;
  platform: Platform;
  entrypoint: string | null;
  dependencies: string[];
  soft_dependencies: string[];
  manifest_main_class: string | null;
  metadata_source: string | null;
  file_name: string;
  file_path: string;
  file_size: number;
  sha256: string;
  total_entries: number;
  class_count: number;
  primary_class_count: number;
  shaded_class_count: number;
  resource_count: number;
}

export interface DecodedString {
  encoding: string;
  raw_preview: string;
  decoded: string;
  suspicious: boolean;
  class_name: string;
  method_name: string | null;
}

export interface MethodCall {
  opcode: string;
  owner: string;
  name: string;
  descriptor: string;
  is_dynamic: boolean;
}

export interface FieldSummary {
  name: string;
  descriptor: string;
  access_flags: string[];
}

export interface MethodSummary {
  name: string;
  descriptor: string;
  access_flags: string[];
  annotations: string[];
  calls: MethodCall[];
  strings_referenced: string[];
  instruction_count: number;
  disassembly: string[];
  is_native: boolean;
  has_xor_ops?: boolean;
  epoch_literals?: number[];
  has_lcmp?: boolean;
  bitwise_ops?: number;
  array_ops?: number;
  has_backward_branch?: boolean;
}

export interface ClassDetail {
  name: string;
  package_name: string;
  simple_name: string;
  super_name: string | null;
  interfaces: string[];
  access_flags: string[];
  major_version: number;
  is_shaded: boolean;
  shaded_library: string | null;
  annotations: string[];
  fields: FieldSummary[];
  methods: MethodSummary[];
  constant_strings: string[];
  decoded_strings: DecodedString[];
  entropy: number;
  obfuscation_signals: string[];
  source_entry?: string;
  custom_indy_bootstraps?: string[];
  has_condy?: boolean;
  condy_bootstraps?: string[];
  this_class_mismatch?: string | null;
  parse_fallback_used?: boolean;
}

export interface Finding {
  id: string;
  rule_id: string;
  category: string;
  severity: Severity;
  score_impact: number;
  title_vi: string;
  title_en: string;
  description_vi: string;
  description_en: string;
  class_name: string;
  method_name: string | null;
  evidence: string;
  in_shaded: boolean;
  shaded_library: string | null;
  suppressed: boolean;
  call_path?: string[];
  missing_permission_guard?: boolean;
}

export interface SignatureMatchReport {
  matched_baseline_name: string;
  matched_baseline_version: string;
  baseline_sha256: string;
  match_percent: number;
  matched_methods: number;
  total_target_methods: number;
  added_or_tampered_methods: string[];
  unexpected_classes: string[];
}

export interface ScanReport {
  metadata: JarMetadata;
  risk_score: number;
  risk_level: RiskLevel;
  capabilities: CapabilitySummary[];
  findings: Finding[];
  shaded_libraries: ShadedLibrary[];
  classes: ClassDetail[];
  decoded_strings: DecodedString[];
  warnings: string[];
  scanned_at: string;
  duration_ms: number;
  signature_match?: SignatureMatchReport | null;
}

export type ClassDiffStatus = "Added" | "Removed" | "Modified";

export interface ClassDiffEntry {
  class_name: string;
  is_shaded: boolean;
  status: ClassDiffStatus;
  added_methods: string[];
  removed_methods: string[];
  modified_methods: string[];
  added_calls: string[];
  removed_calls: string[];
  added_strings: string[];
  added_decoded_strings: DecodedString[];
  new_findings: Finding[];
}

export interface DiffReport {
  old_metadata: JarMetadata;
  new_metadata: JarMetadata;
  old_risk_score: number;
  new_risk_score: number;
  score_delta: number;
  added_classes_count: number;
  removed_classes_count: number;
  modified_classes_count: number;
  unchanged_classes_count: number;
  new_findings: Finding[];
  resolved_findings: Finding[];
  class_diffs: ClassDiffEntry[];
  duration_ms: number;
}

export interface AllowlistConfig {
  trusted_hashes: string[];
  ignored_rule_ids: string[];
  ignored_finding_keys: string[];
}

export interface HistoryEntry {
  name: string;
  version: string;
  platform: Platform;
  file_name: string;
  file_path: string;
  sha256: string;
  risk_score: number;
  risk_level: RiskLevel;
  scanned_at: string;
}

export interface TrustedPluginSignature {
  name: string;
  version: string;
  sha256: string;
  platform: Platform;
  method_hashes: Record<string, string>;
}

export interface SignatureDatabase {
  schema_version: number;
  updated_at: string;
  plugins: TrustedPluginSignature[];
}

export interface CustomRule {
  id: string;
  category: string;
  severity: Severity;
  score_impact: number;
  title_vi: string;
  title_en: string;
  description_vi: string;
  description_en: string;
  scope_class_regex?: string | null;
  scope_method_regex?: string | null;
  scope_annotation?: string | null;
  scope_param_contains?: string | null;
  require_calls: string[];
  any_calls: string[];
  forbid_calls: string[];
  require_string_regex?: string | null;
  ignore_shaded: boolean;
}

export interface InspectorFocusTarget {
  className: string;
  methodName: string | null;
  descriptor?: string | null;
  nonce: number;
}

export interface ScanProgress {
  current_index: number;
  total_jars: number;
  completed_jars: number;
  current_file: string;
  stage: string;
  percent: number;
  elapsed_ms: number;
  eta_ms: number | null;
}

export type MainTab = "overview" | "findings" | "inspector" | "diff";
