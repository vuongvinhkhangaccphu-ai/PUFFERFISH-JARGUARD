import { useEffect, useState } from "react";
import {
  Database,
  Download,
  FileCode2,
  Loader2,
  Save,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import type { Dictionary } from "../i18n/translations";
import { severityClasses } from "../lib/api";
import type {
  AllowlistConfig,
  CustomRule,
  Lang,
  SignatureDatabase,
} from "../types/jarguard";

export type PolicyTab = "allowlist" | "rules" | "sigdb";

interface PolicyModalProps {
  dict: Dictionary;
  lang: Lang;
  initialTab: PolicyTab;
  allowlist: AllowlistConfig;
  customRules: CustomRule[];
  signatureDb: SignatureDatabase;
  configDir: string;
  draftRuleFileName: string;
  draftRuleToml: string;
  onChangeDraftFileName: (value: string) => void;
  onChangeDraftToml: (value: string) => void;
  onRemoveAllowlist: (kind: "hash" | "rule" | "finding", value: string) => void;
  onSaveRuleToml: (fileName: string, tomlContent: string) => Promise<void>;
  onDeleteRule: (ruleId: string) => Promise<void>;
  onRemoveSignature: (sha256: string) => Promise<void>;
  onImportDb: () => Promise<void>;
  onExportDb: () => Promise<void>;
  onClose: () => void;
}

export function PolicyModal({
  dict,
  lang,
  initialTab,
  allowlist,
  customRules,
  signatureDb,
  configDir,
  draftRuleFileName,
  draftRuleToml,
  onChangeDraftFileName,
  onChangeDraftToml,
  onRemoveAllowlist,
  onSaveRuleToml,
  onDeleteRule,
  onRemoveSignature,
  onImportDb,
  onExportDb,
  onClose,
}: PolicyModalProps) {
  const [activeTab, setActiveTab] = useState<PolicyTab>(initialTab);
  const [savingRule, setSavingRule] = useState(false);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  const allowlistCount =
    allowlist.trusted_hashes.length +
    allowlist.ignored_rule_ids.length +
    allowlist.ignored_finding_keys.length;

  const handleSaveRule = async () => {
    if (!draftRuleFileName.trim() || !draftRuleToml.trim()) return;
    setSavingRule(true);
    try {
      await onSaveRuleToml(draftRuleFileName.trim(), draftRuleToml);
    } finally {
      setSavingRule(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
      <div className="w-full max-w-3xl bg-[#111827] border border-[#1E293B] rounded-lg shadow-2xl flex flex-col max-h-[86vh]">
        {/* Header */}
        <div className="px-4 py-3 border-b border-[#1E293B] flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-slate-100">
              {dict.policyTitle}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* 3-Tab Switcher */}
        <div className="px-4 pt-2.5 pb-0 border-b border-[#1E293B] bg-[#0B0F17]/50 flex items-center gap-1.5 shrink-0">
          <ModalTabButton
            active={activeTab === "allowlist"}
            onClick={() => setActiveTab("allowlist")}
            icon={<ShieldCheck className="w-3.5 h-3.5" />}
            label={dict.tabAllowlist}
            count={allowlistCount}
          />
          <ModalTabButton
            active={activeTab === "rules"}
            onClick={() => setActiveTab("rules")}
            icon={<FileCode2 className="w-3.5 h-3.5" />}
            label={dict.tabCustomRules}
            count={customRules.length}
          />
          <ModalTabButton
            active={activeTab === "sigdb"}
            onClick={() => setActiveTab("sigdb")}
            icon={<Database className="w-3.5 h-3.5" />}
            label={dict.tabTrustedDb}
            count={signatureDb.plugins.length}
          />
        </div>

        {/* Body */}
        <div className="p-4 overflow-y-auto space-y-4 flex-1 min-h-0">
          {activeTab === "allowlist" && (
            <>
              <div className="text-xs text-slate-400 space-y-1.5">
                <p>{dict.allowlistDesc}</p>
                {configDir && (
                  <div className="font-mono text-[11px] text-slate-500 bg-[#0B0F17] border border-[#1E293B] rounded px-2.5 py-1.5 break-all">
                    {configDir}
                  </div>
                )}
              </div>

              <AllowlistSection
                title={dict.trustedHashes}
                emptyLabel={dict.emptyList}
                items={allowlist.trusted_hashes}
                onRemove={(v) => onRemoveAllowlist("hash", v)}
              />
              <AllowlistSection
                title={dict.ignoredRules}
                emptyLabel={dict.emptyList}
                items={allowlist.ignored_rule_ids}
                onRemove={(v) => onRemoveAllowlist("rule", v)}
              />
              <AllowlistSection
                title={dict.ignoredFindings}
                emptyLabel={dict.emptyList}
                items={allowlist.ignored_finding_keys}
                onRemove={(v) => onRemoveAllowlist("finding", v)}
              />
            </>
          )}

          {activeTab === "rules" && (
            <>
              <div className="text-xs text-slate-400 space-y-1.5">
                <p>{dict.customRulesDesc}</p>
                {configDir && (
                  <div className="font-mono text-[11px] text-slate-500 bg-[#0B0F17] border border-[#1E293B] rounded px-2.5 py-1.5 break-all">
                    {configDir}
                  </div>
                )}
              </div>

              {/* Loaded Custom Rules */}
              <div className="space-y-2">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  {dict.tabCustomRules} ({customRules.length})
                </div>

                {customRules.length === 0 ? (
                  <div className="text-xs text-slate-500 bg-[#0B0F17] border border-[#1E293B] rounded px-3 py-2.5">
                    {dict.noCustomRules}
                  </div>
                ) : (
                  <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
                    {customRules.map((rule) => {
                      const title =
                        (lang === "vi" ? rule.title_vi : rule.title_en) ||
                        rule.id;
                      const scopes = [
                        rule.scope_class_regex
                          ? `class~=${rule.scope_class_regex}`
                          : null,
                        rule.scope_method_regex
                          ? `method~=${rule.scope_method_regex}`
                          : null,
                        rule.scope_annotation
                          ? `ann=${rule.scope_annotation}`
                          : null,
                        rule.scope_param_contains
                          ? `param=${rule.scope_param_contains}`
                          : null,
                      ].filter((s): s is string => s !== null);

                      return (
                        <div
                          key={rule.id}
                          className="bg-[#0B0F17] border border-[#1E293B] rounded p-2.5 flex items-start justify-between gap-3"
                        >
                          <div className="min-w-0 space-y-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-mono text-[11px] font-semibold text-emerald-400">
                                {rule.id}
                              </span>
                              <span
                                className={`px-1.5 py-0.2 rounded border text-[10px] font-semibold uppercase ${severityClasses(
                                  rule.severity
                                )}`}
                              >
                                {rule.severity}
                              </span>
                              <span className="text-[10.5px] font-mono text-slate-500">
                                +{rule.score_impact} pts
                              </span>
                            </div>
                            <div className="text-xs text-slate-200 truncate">
                              {title}
                            </div>
                            {scopes.length > 0 && (
                              <div className="font-mono text-[10.5px] text-slate-400 break-all">
                                {scopes.join(" | ")}
                              </div>
                            )}
                          </div>
                          <button
                            type="button"
                            onClick={() => void onDeleteRule(rule.id)}
                            className="text-slate-500 hover:text-rose-400 shrink-0 cursor-pointer p-1"
                            title="Delete rule"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* TOML Rule Editor */}
              <div className="bg-[#0B0F17] border border-[#1E293B] rounded-lg p-3 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    {dict.ruleFileName}
                  </label>
                  <input
                    type="text"
                    value={draftRuleFileName}
                    onChange={(e) => onChangeDraftFileName(e.target.value)}
                    placeholder="custom_rule.toml"
                    className="h-7 w-64 px-2.5 rounded bg-[#111827] border border-[#1E293B] focus:border-emerald-500/60 focus:outline-none font-mono text-xs text-slate-200"
                  />
                </div>

                <div className="space-y-1">
                  <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    {dict.ruleTomlLabel}
                  </label>
                  <textarea
                    value={draftRuleToml}
                    onChange={(e) => onChangeDraftToml(e.target.value)}
                    rows={10}
                    spellCheck={false}
                    className="w-full rounded bg-[#111827] border border-[#1E293B] focus:border-emerald-500/60 focus:outline-none p-2.5 font-mono text-[11.5px] leading-relaxed text-slate-200 resize-y"
                  />
                </div>

                <div className="flex justify-end">
                  <button
                    type="button"
                    disabled={
                      savingRule ||
                      !draftRuleFileName.trim() ||
                      !draftRuleToml.trim()
                    }
                    onClick={() => void handleSaveRule()}
                    className="h-7 px-3 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-medium flex items-center gap-1.5 cursor-pointer"
                  >
                    {savingRule ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Save className="w-3.5 h-3.5" />
                    )}
                    <span>{dict.saveAndRescan}</span>
                  </button>
                </div>
              </div>
            </>
          )}

          {activeTab === "sigdb" && (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <p className="text-xs text-slate-400 flex-1 min-w-[220px]">
                  {dict.trustedDbDesc}
                </p>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => void onImportDb()}
                    className="h-7 px-2.5 rounded bg-[#151C2C] hover:bg-[#1E293B] border border-[#1E293B] text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer"
                  >
                    <Upload className="w-3.5 h-3.5 text-emerald-400" />
                    <span>{dict.importDb}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void onExportDb()}
                    className="h-7 px-2.5 rounded bg-[#151C2C] hover:bg-[#1E293B] border border-[#1E293B] text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5 text-slate-400" />
                    <span>{dict.exportDb}</span>
                  </button>
                </div>
              </div>

              {signatureDb.plugins.length === 0 ? (
                <div className="text-xs text-slate-500 bg-[#0B0F17] border border-[#1E293B] rounded px-3 py-6 text-center">
                  {dict.noIndexedPlugins}
                </div>
              ) : (
                <div className="bg-[#0B0F17] border border-[#1E293B] rounded divide-y divide-[#1E293B]">
                  {signatureDb.plugins.map((plugin) => {
                    const methodCount = Object.keys(plugin.method_hashes).length;
                    return (
                      <div
                        key={plugin.sha256}
                        className="px-3 py-2.5 flex items-center justify-between gap-3"
                      >
                        <div className="min-w-0 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-xs font-semibold text-slate-100">
                              {plugin.name}
                            </span>
                            <span className="px-1.5 py-0.2 rounded bg-[#151C2C] border border-[#1E293B] font-mono text-[10.5px] text-slate-300">
                              v{plugin.version}
                            </span>
                            <span className="px-1.5 py-0.2 rounded bg-emerald-500/10 border border-emerald-500/30 font-mono text-[10.5px] text-emerald-300">
                              {plugin.platform}
                            </span>
                            <span className="font-mono text-[10.5px] text-slate-400">
                              {methodCount} {dict.methodsLabel}
                            </span>
                          </div>
                          <div className="font-mono text-[10.5px] text-slate-500 truncate">
                            SHA-256: {plugin.sha256.slice(0, 24)}...
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => void onRemoveSignature(plugin.sha256)}
                          className="text-slate-500 hover:text-rose-400 shrink-0 cursor-pointer p-1"
                          title="Remove from Trusted DB"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </>
          )}
        </div>

        {/* Footer */}
        <div className="px-4 py-2.5 border-t border-[#1E293B] flex justify-end shrink-0">
          <button
            type="button"
            onClick={onClose}
            className="h-7 px-3 rounded bg-[#151C2C] hover:bg-[#1E293B] border border-[#1E293B] text-xs text-slate-200 cursor-pointer"
          >
            {dict.close}
          </button>
        </div>
      </div>
    </div>
  );
}

function ModalTabButton({
  active,
  onClick,
  icon,
  label,
  count,
}: {
  active: boolean;
  onClick: () => void;
  icon: React.ReactNode;
  label: string;
  count: number;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`px-3 py-2 text-xs font-medium flex items-center gap-1.5 border-b-2 transition-colors cursor-pointer ${
        active
          ? "border-emerald-500 text-emerald-400"
          : "border-transparent text-slate-400 hover:text-slate-200"
      }`}
    >
      {icon}
      <span>{label}</span>
      <span className="px-1.5 py-0.2 rounded-full bg-[#151C2C] text-slate-400 font-mono text-[10px]">
        {count}
      </span>
    </button>
  );
}

function AllowlistSection({
  title,
  emptyLabel,
  items,
  onRemove,
}: {
  title: string;
  emptyLabel: string;
  items: string[];
  onRemove: (val: string) => void;
}) {
  return (
    <div>
      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
        {title} ({items.length})
      </div>
      {items.length === 0 ? (
        <div className="text-xs text-slate-500 bg-[#0B0F17] border border-[#1E293B] rounded px-3 py-2">
          {emptyLabel}
        </div>
      ) : (
        <div className="bg-[#0B0F17] border border-[#1E293B] rounded divide-y divide-[#1E293B]">
          {items.map((item) => (
            <div
              key={item}
              className="px-3 py-1.5 flex items-center justify-between gap-2 font-mono text-[11px] text-slate-300"
            >
              <span className="break-all">{item}</span>
              <button
                type="button"
                onClick={() => onRemove(item)}
                className="text-slate-500 hover:text-rose-400 shrink-0 cursor-pointer"
                title="Remove"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
