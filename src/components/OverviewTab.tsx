import { useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Cpu,
  Database,
  FileCode2,
  Globe,
  HardDrive,
  KeyRound,
  Layers,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import {
  capabilityLabel,
  riskLabel,
  type Dictionary,
} from "../i18n/translations";
import { formatBytes, riskColorClasses } from "../lib/api";
import type {
  CapabilityGroup,
  Lang,
  ScanReport,
  Severity,
} from "../types/jarguard";

interface OverviewTabProps {
  dict: Dictionary;
  lang: Lang;
  report: ScanReport;
  isTrustedHash: boolean;
  isIndexedInDb: boolean;
  onTrustJarHash: (sha256: string) => void;
  onIndexToDb: (filePath: string) => void;
  onOpenFindings: () => void;
}

function capabilityIcon(group: CapabilityGroup) {
  switch (group) {
    case "Network":
      return Globe;
    case "FileSystem":
      return HardDrive;
    case "ProcessExec":
      return Terminal;
    case "ReflectionDynamic":
      return Layers;
    case "MinecraftAdmin":
      return KeyRound;
    case "NativeJni":
      return Cpu;
    case "Obfuscation":
      return Lock;
  }
}

export function OverviewTab({
  dict,
  lang,
  report,
  isTrustedHash,
  isIndexedInDb,
  onTrustJarHash,
  onIndexToDb,
  onOpenFindings,
}: OverviewTabProps) {
  const [copiedHash, setCopiedHash] = useState(false);
  const colors = riskColorClasses(report.risk_level);

  const activeFindings = report.findings.filter((f) => !f.suppressed);
  const countSev = (sev: Severity) =>
    activeFindings.filter((f) => f.severity === sev).length;

  const sigMatch = report.signature_match ?? null;
  const sigMatchPerfect =
    sigMatch !== null &&
    sigMatch.match_percent >= 99.95 &&
    sigMatch.added_or_tampered_methods.length === 0 &&
    sigMatch.unexpected_classes.length === 0;

  const copySha = async () => {
    try {
      await navigator.clipboard.writeText(report.metadata.sha256);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 1800);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  return (
    <div className="p-4 space-y-4 overflow-y-auto h-full">
      {/* Top Risk Score Banner */}
      <section className="bg-[#111827] border border-[#1E293B] rounded-lg p-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h1 className="text-lg font-bold text-slate-100 tracking-tight">
                {report.metadata.name}
              </h1>
              <span className="px-2 py-0.5 rounded bg-[#151C2C] border border-[#1E293B] font-mono text-xs text-slate-300">
                v{report.metadata.version}
              </span>
              <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 font-mono text-xs text-emerald-300">
                {report.metadata.platform}
              </span>
              <span
                className={`px-2 py-0.5 rounded border text-xs font-semibold ${colors.badge}`}
              >
                {riskLabel(report.risk_level, lang)}
              </span>
            </div>
            {report.metadata.description && (
              <p className="text-xs text-slate-400 mt-1.5 max-w-3xl">
                {report.metadata.description}
              </p>
            )}
            <div className="flex items-center gap-3 mt-2 text-[11px] font-mono text-slate-500">
              <span>{report.metadata.file_name}</span>
              <span>|</span>
              <span>{formatBytes(report.metadata.file_size)}</span>
              <span>|</span>
              <span>
                {dict.scanDuration}: {report.duration_ms} ms
              </span>
            </div>
          </div>

          {/* Score Gauge */}
          <div className="flex items-center gap-4">
            <div className="text-right">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">
                {dict.riskScore}
              </div>
              <div className={`text-3xl font-mono font-bold leading-none mt-1 ${colors.text}`}>
                {report.risk_score}
                <span className="text-sm text-slate-500 font-normal">/100</span>
              </div>
            </div>
          </div>
        </div>

        {/* Score Bar */}
        <div className="mt-3.5 h-2 rounded-full bg-[#0B0F17] overflow-hidden border border-[#1E293B]">
          <div
            className={`h-full transition-all duration-300 ${colors.bar}`}
            style={{ width: `${Math.max(report.risk_score, 2)}%` }}
          />
        </div>

        {/* Severity Breakdown Strip */}
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            {(["Critical", "High", "Medium", "Info"] as Severity[]).map(
              (sev) => {
                const count = countSev(sev);
                const textColor =
                  sev === "Critical"
                    ? "text-rose-400"
                    : sev === "High"
                    ? "text-orange-400"
                    : sev === "Medium"
                    ? "text-amber-400"
                    : "text-sky-400";
                return (
                  <button
                    key={sev}
                    type="button"
                    onClick={onOpenFindings}
                    className="px-2.5 py-1 rounded bg-[#151C2C] hover:bg-[#1E293B] border border-[#1E293B] flex items-center gap-2 text-xs transition-colors cursor-pointer"
                  >
                    <span className={`font-semibold ${textColor}`}>{sev}</span>
                    <span className="font-mono text-slate-200">{count}</span>
                  </button>
                );
              }
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={isIndexedInDb}
              onClick={() => onIndexToDb(report.metadata.file_path)}
              className={`h-7 px-2.5 rounded text-xs font-medium border flex items-center gap-1.5 transition-colors ${
                isIndexedInDb
                  ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30 cursor-default"
                  : "bg-[#151C2C] hover:bg-[#1E293B] text-slate-200 border-[#1E293B] cursor-pointer"
              }`}
            >
              <Database className="w-3.5 h-3.5 text-emerald-400" />
              <span>{isIndexedInDb ? dict.indexedInDb : dict.indexToDb}</span>
            </button>

            <button
              type="button"
              disabled={isTrustedHash}
              onClick={() => onTrustJarHash(report.metadata.sha256)}
              className={`h-7 px-2.5 rounded text-xs font-medium border flex items-center gap-1.5 transition-colors ${
                isTrustedHash
                  ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30 cursor-default"
                  : "bg-[#151C2C] hover:bg-[#1E293B] text-slate-200 border-[#1E293B] cursor-pointer"
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
              <span>{isTrustedHash ? dict.trustedJar : dict.trustThisJar}</span>
            </button>
          </div>
        </div>
      </section>

      {/* Signature DB Verification Banner */}
      {sigMatch && (
        <section
          className={`rounded-lg border p-3.5 ${
            sigMatchPerfect
              ? "bg-emerald-500/5 border-emerald-500/35"
              : "bg-rose-500/10 border-rose-500/40"
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {sigMatchPerfect ? (
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
              ) : (
                <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
              )}
              <span
                className={`text-xs font-semibold ${
                  sigMatchPerfect ? "text-emerald-300" : "text-rose-300"
                }`}
              >
                {sigMatchPerfect ? dict.dbMatchPerfect : dict.dbMatchTamper}
              </span>
              <span className="px-2 py-0.5 rounded bg-[#0B0F17] border border-[#1E293B] font-mono text-[11px] text-slate-300">
                {sigMatch.matched_baseline_name} v
                {sigMatch.matched_baseline_version}
              </span>
            </div>

            <div className="flex items-center gap-2 font-mono text-[11px]">
              <span
                className={`px-2 py-0.5 rounded border font-semibold ${
                  sigMatchPerfect
                    ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                    : "bg-rose-500/15 text-rose-300 border-rose-500/40"
                }`}
              >
                {sigMatch.match_percent.toFixed(1)}%
              </span>
              <span className="text-slate-400">
                {sigMatch.matched_methods}/{sigMatch.total_target_methods}{" "}
                {dict.methodsLabel}
              </span>
            </div>
          </div>

          {!sigMatchPerfect &&
            (sigMatch.unexpected_classes.length > 0 ||
              sigMatch.added_or_tampered_methods.length > 0) && (
              <div className="mt-2.5 grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {sigMatch.unexpected_classes.length > 0 && (
                  <div className="bg-[#0B0F17] border border-rose-500/30 rounded p-2.5">
                    <div className="text-[10.5px] font-semibold uppercase tracking-wider text-rose-400 mb-1">
                      {dict.unexpectedClassesLabel} (
                      {sigMatch.unexpected_classes.length})
                    </div>
                    <div className="max-h-28 overflow-y-auto space-y-0.5 font-mono text-[11px] text-rose-200/90">
                      {sigMatch.unexpected_classes.map((cls) => (
                        <div key={cls} className="break-all">
                          {cls}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {sigMatch.added_or_tampered_methods.length > 0 && (
                  <div className="bg-[#0B0F17] border border-rose-500/30 rounded p-2.5">
                    <div className="text-[10.5px] font-semibold uppercase tracking-wider text-rose-400 mb-1">
                      {dict.tamperedMethodsLabel} (
                      {sigMatch.added_or_tampered_methods.length})
                    </div>
                    <div className="max-h-28 overflow-y-auto space-y-0.5 font-mono text-[11px] text-rose-200/90">
                      {sigMatch.added_or_tampered_methods.map((m) => (
                        <div key={m} className="break-all">
                          {m}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
        </section>
      )}

      {/* Capabilities Matrix (7 groups) */}
      <section className="bg-[#111827] border border-[#1E293B] rounded-lg p-4">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-emerald-400" />
          <span>{dict.capabilitiesTitle}</span>
        </h2>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7 gap-2.5">
          {report.capabilities.map((cap) => {
            const Icon = capabilityIcon(cap.group);
            const hasPrimary = cap.primary_hits > 0;
            const hasShaded = cap.shaded_hits > 0;
            const isHighRiskGroup =
              cap.group === "ProcessExec" ||
              cap.group === "MinecraftAdmin" ||
              cap.group === "NativeJni";

            const borderClass = hasPrimary
              ? isHighRiskGroup
                ? "border-rose-500/50 bg-rose-500/5"
                : "border-amber-500/40 bg-amber-500/5"
              : hasShaded
              ? "border-[#334155] bg-[#151C2C]"
              : "border-[#1E293B] bg-[#0B0F17]/60";

            const iconColor = hasPrimary
              ? isHighRiskGroup
                ? "text-rose-400"
                : "text-amber-400"
              : hasShaded
              ? "text-slate-400"
              : "text-slate-600";

            return (
              <div
                key={cap.group}
                className={`rounded-md border p-2.5 flex flex-col justify-between ${borderClass}`}
                title={cap.examples.join("\n")}
              >
                <div className="flex items-start justify-between gap-1.5">
                  <Icon className={`w-4 h-4 shrink-0 ${iconColor}`} />
                  {hasPrimary && (
                    <span className="font-mono text-[11px] font-bold text-slate-100">
                      {cap.primary_hits}
                    </span>
                  )}
                </div>
                <div className="mt-2">
                  <div className="text-xs font-medium text-slate-200 leading-snug">
                    {capabilityLabel(cap.group, lang)}
                  </div>
                  <div className="text-[10.5px] font-mono text-slate-500 mt-1">
                    {cap.detected ? (
                      <>
                        {cap.primary_hits} {dict.primaryHits}
                        {cap.shaded_hits > 0
                          ? ` / ${cap.shaded_hits} ${dict.shadedHits}`
                          : ""}
                      </>
                    ) : (
                      dict.noSignals
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Two-Column Metadata & Shaded Libraries */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Metadata Card */}
        <section className="lg:col-span-2 bg-[#111827] border border-[#1E293B] rounded-lg p-4 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <FileCode2 className="w-4 h-4 text-emerald-400" />
            <span>{dict.metadataTitle}</span>
          </h2>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <MetaRow
              label={dict.entrypoint}
              value={report.metadata.entrypoint || "-"}
              mono
            />
            <MetaRow
              label={dict.authors}
              value={
                report.metadata.authors.length > 0
                  ? report.metadata.authors.join(", ")
                  : "-"
              }
            />
            <MetaRow
              label={dict.classes}
              value={`${report.metadata.class_count} (${report.metadata.primary_class_count} ${dict.primaryClasses} / ${report.metadata.shaded_class_count} ${dict.shadedClasses})`}
              mono
            />
            <MetaRow
              label={dict.dependencies}
              value={
                [
                  ...report.metadata.dependencies,
                  ...report.metadata.soft_dependencies.map((d) => `${d} (soft)`),
                ].join(", ") || "-"
              }
            />
          </div>

          {/* SHA-256 Box */}
          <div className="bg-[#0B0F17] border border-[#1E293B] rounded-md p-2.5 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-[10px] uppercase tracking-wider text-slate-500">
                {dict.sha256}
              </div>
              <div className="text-xs font-mono text-slate-300 break-all mt-0.5">
                {report.metadata.sha256}
              </div>
            </div>
            <button
              type="button"
              onClick={copySha}
              className="h-7 px-2.5 rounded bg-[#151C2C] hover:bg-[#1E293B] border border-[#1E293B] text-xs text-slate-300 flex items-center gap-1.5 shrink-0 cursor-pointer"
            >
              {copiedHash ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="text-emerald-400">{dict.copied}</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>
        </section>

        {/* Shaded Libraries Card */}
        <section className="bg-[#111827] border border-[#1E293B] rounded-lg p-4 flex flex-col">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3 flex items-center justify-between">
            <span className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-emerald-400" />
              <span>{dict.shadedLibrariesTitle}</span>
            </span>
            <span className="font-mono text-slate-500">
              {report.shaded_libraries.length}
            </span>
          </h2>

          {report.shaded_libraries.length === 0 ? (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500 py-6 text-center">
              {dict.noShadedLibraries}
            </div>
          ) : (
            <div className="space-y-1.5 overflow-y-auto max-h-56 pr-1">
              {report.shaded_libraries.map((lib) => (
                <div
                  key={lib.prefix}
                  className="px-2.5 py-1.5 rounded bg-[#151C2C] border border-[#1E293B] flex items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-slate-200 truncate">
                      {lib.display_name}
                    </div>
                    <div className="text-[10.5px] font-mono text-slate-500 truncate">
                      {lib.prefix}
                    </div>
                  </div>
                  <span className="px-1.5 py-0.5 rounded bg-[#0B0F17] text-[11px] font-mono text-slate-400 shrink-0">
                    {lib.class_count}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Warnings if any */}
      {report.warnings.length > 0 && (
        <section className="bg-amber-500/5 border border-amber-500/30 rounded-lg p-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-amber-400 mb-1.5">
            <AlertTriangle className="w-4 h-4" />
            <span>
              {dict.warningsTitle} ({report.warnings.length})
            </span>
          </div>
          <ul className="space-y-1 text-xs font-mono text-amber-200/80 list-disc pl-5">
            {report.warnings.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function MetaRow({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="bg-[#151C2C] border border-[#1E293B] rounded-md px-3 py-2">
      <div className="text-[10px] uppercase tracking-wider text-slate-500">
        {label}
      </div>
      <div
        className={`text-xs text-slate-200 mt-0.5 break-all ${
          mono ? "font-mono" : ""
        }`}
      >
        {value}
      </div>
    </div>
  );
}
