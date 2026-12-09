import { useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  FileArchive,
  GitCompare,
  Loader2,
  ShieldAlert,
} from "lucide-react";
import type { Dictionary } from "../i18n/translations";
import { pickJarFiles, severityClasses } from "../lib/api";
import type {
  ClassDiffStatus,
  DiffReport,
  Lang,
  ScanReport,
} from "../types/jarguard";

interface DiffTabProps {
  dict: Dictionary;
  lang: Lang;
  scannedReports: ScanReport[];
  oldPath: string;
  newPath: string;
  diffResult: DiffReport | null;
  isDiffing: boolean;
  onChangeOldPath: (p: string) => void;
  onChangeNewPath: (p: string) => void;
  onRunDiff: () => void;
}

export function DiffTab({
  dict,
  lang,
  scannedReports,
  oldPath,
  newPath,
  diffResult,
  isDiffing,
  onChangeOldPath,
  onChangeNewPath,
  onRunDiff,
}: DiffTabProps) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [hideShaded, setHideShaded] = useState(true);

  const pickFile = async (setter: (p: string) => void) => {
    const files = await pickJarFiles(false);
    if (files[0]) {
      setter(files[0]);
    }
  };

  const visibleClassDiffs = (diffResult?.class_diffs ?? []).filter(
    (c) => !hideShaded || !c.is_shaded || c.new_findings.length > 0
  );

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4">
      {/* Selector Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <JarPickerCard
          title={dict.diffOldTitle}
          path={oldPath}
          pickLabel={dict.diffPickFile}
          scannedLabel={dict.diffOrPickScanned}
          scannedReports={scannedReports}
          accent="emerald"
          onPick={() => pickFile(onChangeOldPath)}
          onSelectScanned={onChangeOldPath}
        />
        <JarPickerCard
          title={dict.diffNewTitle}
          path={newPath}
          pickLabel={dict.diffPickFile}
          scannedLabel={dict.diffOrPickScanned}
          scannedReports={scannedReports}
          accent="amber"
          onPick={() => pickFile(onChangeNewPath)}
          onSelectScanned={onChangeNewPath}
        />
      </div>

      {/* Run Button */}
      <div className="flex items-center justify-center">
        <button
          type="button"
          disabled={!oldPath || !newPath || isDiffing}
          onClick={onRunDiff}
          className="h-9 px-5 rounded-md bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 disabled:cursor-not-allowed text-white font-semibold text-xs flex items-center gap-2 transition-colors cursor-pointer"
        >
          {isDiffing ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>{dict.diffRunning}</span>
            </>
          ) : (
            <>
              <GitCompare className="w-4 h-4" />
              <span>{dict.diffRunBtn}</span>
            </>
          )}
        </button>
      </div>

      {/* Diff Results */}
      {diffResult && (
        <>
          {/* Summary Stats */}
          <section className="grid grid-cols-2 md:grid-cols-5 gap-2.5">
            <div className="bg-[#111827] border border-[#1E293B] rounded-lg p-3">
              <div className="text-[10.5px] uppercase tracking-wider text-slate-400">
                {dict.riskScore}
              </div>
              <div className="mt-1 flex items-center gap-1.5 font-mono text-sm font-bold">
                <span className="text-slate-300">
                  {diffResult.old_risk_score}
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
                <span
                  className={
                    diffResult.score_delta > 0
                      ? "text-rose-400"
                      : diffResult.score_delta < 0
                      ? "text-emerald-400"
                      : "text-slate-200"
                  }
                >
                  {diffResult.new_risk_score}
                </span>
                <span
                  className={`text-xs ml-1 ${
                    diffResult.score_delta > 0
                      ? "text-rose-400"
                      : diffResult.score_delta < 0
                      ? "text-emerald-400"
                      : "text-slate-500"
                  }`}
                >
                  ({diffResult.score_delta >= 0 ? "+" : ""}
                  {diffResult.score_delta})
                </span>
              </div>
            </div>

            <StatBox
              label={dict.diffAdded}
              value={`+${diffResult.added_classes_count}`}
              color="text-emerald-400"
            />
            <StatBox
              label={dict.diffModified}
              value={`~${diffResult.modified_classes_count}`}
              color="text-amber-400"
            />
            <StatBox
              label={dict.diffRemoved}
              value={`-${diffResult.removed_classes_count}`}
              color="text-slate-400"
            />
            <StatBox
              label={dict.diffNewFindingsTitle.split(" ")[0] + " Findings"}
              value={`${diffResult.new_findings.length}`}
              color={
                diffResult.new_findings.length > 0
                  ? "text-rose-400"
                  : "text-emerald-400"
              }
            />
          </section>

          {/* Newly Introduced Findings (Red Alert) */}
          <section
            className={`rounded-lg border p-4 ${
              diffResult.new_findings.length > 0
                ? "bg-rose-500/5 border-rose-500/40"
                : "bg-[#111827] border-[#1E293B]"
            }`}
          >
            <div className="flex items-center justify-between mb-3">
              <h2
                className={`text-xs font-semibold uppercase tracking-wider flex items-center gap-2 ${
                  diffResult.new_findings.length > 0
                    ? "text-rose-400"
                    : "text-emerald-400"
                }`}
              >
                {diffResult.new_findings.length > 0 ? (
                  <ShieldAlert className="w-4 h-4" />
                ) : (
                  <CheckCircle2 className="w-4 h-4" />
                )}
                <span>
                  {dict.diffNewFindingsTitle} ({diffResult.new_findings.length})
                </span>
              </h2>
              <span className="font-mono text-[11px] text-slate-500">
                {diffResult.duration_ms} ms
              </span>
            </div>

            {diffResult.new_findings.length === 0 ? (
              <p className="text-xs text-slate-400">{dict.diffNoNewFindings}</p>
            ) : (
              <div className="space-y-2">
                {diffResult.new_findings.map((f) => (
                  <div
                    key={f.id}
                    className="rounded bg-[#0B0F17] border border-rose-500/30 p-3 space-y-1"
                  >
                    <div className="flex items-center gap-2 flex-wrap">
                      <span
                        className={`px-1.5 py-0.5 rounded border text-[10px] font-bold uppercase ${severityClasses(
                          f.severity
                        )}`}
                      >
                        {f.severity}
                      </span>
                      <span className="text-xs font-semibold text-rose-200">
                        {lang === "vi" ? f.title_vi : f.title_en}
                      </span>
                      <span className="font-mono text-[10.5px] text-slate-500 ml-auto">
                        {f.rule_id}
                      </span>
                    </div>
                    <div className="font-mono text-[11px] text-emerald-400 break-all">
                      {f.class_name}
                      {f.method_name ? `::${f.method_name}` : ""}
                    </div>
                    <div className="font-mono text-[11px] text-slate-300 break-all">
                      {f.evidence}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Class Diff Table */}
          <section className="bg-[#111827] border border-[#1E293B] rounded-lg overflow-hidden">
            <div className="px-4 py-2.5 border-b border-[#1E293B] flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                {dict.diffClassTableTitle} ({visibleClassDiffs.length})
              </h2>
              <label className="flex items-center gap-1.5 text-xs text-slate-400 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={hideShaded}
                  onChange={(e) => setHideShaded(e.target.checked)}
                  className="accent-emerald-500 rounded"
                />
                <span>{dict.hideShadedClasses}</span>
              </label>
            </div>

            {visibleClassDiffs.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                {dict.diffNoChanges}
              </div>
            ) : (
              <div className="divide-y divide-[#1E293B]">
                {visibleClassDiffs.map((entry) => {
                  const isOpen = !!expanded[entry.class_name];
                  const hasRisk = entry.new_findings.length > 0;
                  return (
                    <div
                      key={entry.class_name}
                      className={hasRisk ? "bg-rose-500/5" : ""}
                    >
                      <button
                        type="button"
                        onClick={() =>
                          setExpanded((prev) => ({
                            ...prev,
                            [entry.class_name]: !prev[entry.class_name],
                          }))
                        }
                        className="w-full px-3.5 py-2 flex items-center justify-between gap-3 hover:bg-[#151C2C] text-left cursor-pointer"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          {isOpen ? (
                            <ChevronDown className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                          )}
                          <StatusBadge status={entry.status} dict={dict} />
                          <span className="font-mono text-xs text-slate-200 truncate">
                            {entry.class_name}
                          </span>
                        </div>

                        <div className="flex items-center gap-2 shrink-0 font-mono text-[11px]">
                          {entry.added_methods.length > 0 && (
                            <span className="text-emerald-400">
                              +{entry.added_methods.length}m
                            </span>
                          )}
                          {entry.modified_methods.length > 0 && (
                            <span className="text-amber-400">
                              ~{entry.modified_methods.length}m
                            </span>
                          )}
                          {entry.removed_methods.length > 0 && (
                            <span className="text-slate-500">
                              -{entry.removed_methods.length}m
                            </span>
                          )}
                          {hasRisk && (
                            <span className="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/40 font-sans font-semibold text-[10px]">
                              +{entry.new_findings.length} risk
                            </span>
                          )}
                        </div>
                      </button>

                      {isOpen && (
                        <div className="px-8 pb-3 pt-1 space-y-2 font-mono text-[11px] bg-[#0B0F17]/70 border-t border-[#1E293B]/60">
                          {entry.added_methods.length > 0 && (
                            <div>
                              <div className="text-emerald-400 font-semibold mb-0.5">
                                + Methods ({entry.added_methods.length})
                              </div>
                              {entry.added_methods.map((m, i) => (
                                <div key={i} className="text-emerald-300/90 pl-2">
                                  + {m}
                                </div>
                              ))}
                            </div>
                          )}
                          {entry.modified_methods.length > 0 && (
                            <div>
                              <div className="text-amber-400 font-semibold mb-0.5">
                                ~ Modified Methods ({entry.modified_methods.length})
                              </div>
                              {entry.modified_methods.map((m, i) => (
                                <div key={i} className="text-amber-300/90 pl-2">
                                  ~ {m}
                                </div>
                              ))}
                            </div>
                          )}
                          {entry.removed_methods.length > 0 && (
                            <div>
                              <div className="text-slate-400 font-semibold mb-0.5">
                                - Removed Methods ({entry.removed_methods.length})
                              </div>
                              {entry.removed_methods.map((m, i) => (
                                <div key={i} className="text-slate-500 pl-2">
                                  - {m}
                                </div>
                              ))}
                            </div>
                          )}
                          {entry.added_calls.length > 0 && (
                            <div>
                              <div className="text-sky-400 font-semibold mb-0.5">
                                + New Calls ({entry.added_calls.length})
                              </div>
                              <div className="max-h-36 overflow-y-auto space-y-0.5 pl-2">
                                {entry.added_calls.slice(0, 30).map((c, i) => (
                                  <div key={i} className="text-slate-300 break-all">
                                    + {c}
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}
                          {entry.added_strings.length > 0 && (
                            <div>
                              <div className="text-slate-400 font-semibold mb-0.5">
                                + New Strings ({entry.added_strings.length})
                              </div>
                              <div className="max-h-32 overflow-y-auto space-y-0.5 pl-2">
                                {entry.added_strings.slice(0, 20).map((s, i) => (
                                  <div key={i} className="text-slate-400 break-all">
                                    "{s}"
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}

function JarPickerCard({
  title,
  path,
  pickLabel,
  scannedLabel,
  scannedReports,
  accent,
  onPick,
  onSelectScanned,
}: {
  title: string;
  path: string;
  pickLabel: string;
  scannedLabel: string;
  scannedReports: ScanReport[];
  accent: "emerald" | "amber";
  onPick: () => void;
  onSelectScanned: (p: string) => void;
}) {
  const accentBorder =
    accent === "emerald" ? "border-emerald-500/30" : "border-amber-500/30";
  const accentText =
    accent === "emerald" ? "text-emerald-400" : "text-amber-400";

  return (
    <div
      className={`bg-[#111827] border ${
        path ? accentBorder : "border-[#1E293B]"
      } rounded-lg p-3.5 space-y-2.5`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className={`text-xs font-semibold ${accentText}`}>{title}</span>
        <button
          type="button"
          onClick={onPick}
          className="h-7 px-2.5 rounded bg-[#151C2C] hover:bg-[#1E293B] border border-[#1E293B] text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer"
        >
          <FileArchive className="w-3.5 h-3.5" />
          <span>{pickLabel}</span>
        </button>
      </div>

      <div className="px-2.5 py-2 rounded bg-[#0B0F17] border border-[#1E293B] font-mono text-[11.5px] text-slate-300 truncate min-h-[34px] flex items-center">
        {path ? path : <span className="text-slate-600">No file selected</span>}
      </div>

      {scannedReports.length > 0 && (
        <select
          value={
            scannedReports.some((r) => r.metadata.file_path === path)
              ? path
              : ""
          }
          onChange={(e) => {
            if (e.target.value) onSelectScanned(e.target.value);
          }}
          className="w-full h-7 px-2 rounded bg-[#151C2C] border border-[#1E293B] text-xs text-slate-300 focus:outline-none focus:border-emerald-500/50"
        >
          <option value="">{scannedLabel}...</option>
          {scannedReports.map((r) => (
            <option
              key={`${r.metadata.file_path}-${r.metadata.sha256}`}
              value={r.metadata.file_path}
            >
              {r.metadata.name} v{r.metadata.version} ({r.metadata.file_name})
            </option>
          ))}
        </select>
      )}
    </div>
  );
}

function StatBox({
  label,
  value,
  color,
}: {
  label: string;
  value: string;
  color: string;
}) {
  return (
    <div className="bg-[#111827] border border-[#1E293B] rounded-lg p-3">
      <div className="text-[10.5px] uppercase tracking-wider text-slate-400">
        {label}
      </div>
      <div className={`mt-1 font-mono text-lg font-bold ${color}`}>{value}</div>
    </div>
  );
}

function StatusBadge({
  status,
  dict,
}: {
  status: ClassDiffStatus;
  dict: Dictionary;
}) {
  if (status === "Added") {
    return (
      <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 text-[10px] font-semibold uppercase">
        {dict.diffAdded}
      </span>
    );
  }
  if (status === "Modified") {
    return (
      <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-400 border border-amber-500/30 text-[10px] font-semibold uppercase">
        {dict.diffModified}
      </span>
    );
  }
  return (
    <span className="px-1.5 py-0.5 rounded bg-slate-700/40 text-slate-400 border border-slate-600/40 text-[10px] font-semibold uppercase">
      {dict.diffRemoved}
    </span>
  );
}
