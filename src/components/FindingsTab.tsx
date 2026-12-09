import { useMemo, useState } from "react";
import {
  CheckCircle2,
  ChevronRight,
  Code2,
  EyeOff,
  FilePlus2,
  Filter,
  GitBranch,
  ShieldAlert,
  ShieldOff,
} from "lucide-react";
import type { Dictionary } from "../i18n/translations";
import { findingDedupKey, parseCallPathNode, severityClasses } from "../lib/api";
import type { Finding, Lang, ScanReport, Severity } from "../types/jarguard";

interface FindingsTabProps {
  dict: Dictionary;
  lang: Lang;
  report: ScanReport;
  onInspectClass: (
    className: string,
    methodName?: string | null,
    descriptor?: string | null
  ) => void;
  onIgnoreFinding: (findingKey: string) => void;
  onCreateRuleFromFinding: (finding: Finding) => void;
}

const SEVERITIES: Severity[] = ["Critical", "High", "Medium", "Info"];

export function FindingsTab({
  dict,
  lang,
  report,
  onInspectClass,
  onIgnoreFinding,
  onCreateRuleFromFinding,
}: FindingsTabProps) {
  const [selectedSeverity, setSelectedSeverity] = useState<Severity | "ALL">(
    "ALL"
  );
  const [showSuppressed, setShowSuppressed] = useState(false);
  const [showShaded, setShowShaded] = useState(true);

  const classNameSet = useMemo(
    () => new Set(report.classes.map((c) => c.name)),
    [report.classes]
  );

  const visibleFindings = useMemo(() => {
    return report.findings.filter((f) => {
      if (!showSuppressed && f.suppressed) return false;
      if (!showShaded && f.in_shaded) return false;
      if (selectedSeverity !== "ALL" && f.severity !== selectedSeverity) {
        return false;
      }
      return true;
    });
  }, [report.findings, selectedSeverity, showSuppressed, showShaded]);

  const grouped = useMemo(() => {
    const map: Record<Severity, Finding[]> = {
      Critical: [],
      High: [],
      Medium: [],
      Info: [],
    };
    for (const f of visibleFindings) {
      map[f.severity].push(f);
    }
    return map;
  }, [visibleFindings]);

  const countBySev = (sev: Severity) =>
    report.findings.filter(
      (f) => f.severity === sev && (showSuppressed || !f.suppressed)
    ).length;

  return (
    <div className="h-full flex flex-col min-h-0">
      {/* Filter Toolbar */}
      <div className="px-4 py-2.5 bg-[#111827] border-b border-[#1E293B] flex flex-wrap items-center justify-between gap-2 shrink-0">
        <div className="flex flex-wrap items-center gap-1.5">
          <Filter className="w-3.5 h-3.5 text-slate-500 mr-1" />
          <button
            type="button"
            onClick={() => setSelectedSeverity("ALL")}
            className={`px-2.5 py-1 rounded text-xs font-medium border cursor-pointer ${
              selectedSeverity === "ALL"
                ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                : "bg-[#151C2C] text-slate-400 border-[#1E293B] hover:text-slate-200"
            }`}
          >
            {dict.filterAll} ({report.findings.filter((f) => showSuppressed || !f.suppressed).length})
          </button>

          {SEVERITIES.map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSelectedSeverity(sev)}
              className={`px-2.5 py-1 rounded text-xs font-medium border cursor-pointer ${
                selectedSeverity === sev
                  ? severityClasses(sev)
                  : "bg-[#151C2C] text-slate-400 border-[#1E293B] hover:text-slate-200"
              }`}
            >
              {sev} ({countBySev(sev)})
            </button>
          ))}
        </div>

        <div className="flex items-center gap-4 text-xs text-slate-400">
          <label className="flex items-center gap-1.5 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={showShaded}
              onChange={(e) => setShowShaded(e.target.checked)}
              className="accent-emerald-500 rounded"
            />
            <span>{dict.showShadedFindings}</span>
          </label>
          <label className="flex items-center gap-1.5 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={showSuppressed}
              onChange={(e) => setShowSuppressed(e.target.checked)}
              className="accent-emerald-500 rounded"
            />
            <span>{dict.showSuppressed}</span>
          </label>
        </div>
      </div>

      {/* Findings List */}
      <div className="flex-1 overflow-y-auto p-4 space-y-5">
        {visibleFindings.length === 0 ? (
          <div className="h-64 flex flex-col items-center justify-center text-center bg-[#111827] border border-[#1E293B] rounded-lg p-6">
            <CheckCircle2 className="w-9 h-9 text-emerald-500 mb-2.5" />
            <p className="text-sm font-medium text-slate-200">
              {dict.findingsEmpty}
            </p>
          </div>
        ) : (
          SEVERITIES.map((sev) => {
            const list = grouped[sev];
            if (list.length === 0) return null;
            return (
              <section key={sev} className="space-y-2">
                <div className="flex items-center gap-2">
                  <span
                    className={`px-2 py-0.5 rounded border text-[11px] font-bold uppercase tracking-wider ${severityClasses(
                      sev
                    )}`}
                  >
                    {sev}
                  </span>
                  <span className="text-xs font-mono text-slate-500">
                    {list.length}
                  </span>
                </div>

                <div className="space-y-2">
                  {list.map((f) => {
                    const title = lang === "vi" ? f.title_vi : f.title_en;
                    const desc =
                      lang === "vi" ? f.description_vi : f.description_en;
                    const canInspect = f.class_name !== "(JAR-wide)";
                    return (
                      <article
                        key={f.id}
                        className={`rounded-lg border p-3.5 transition-colors ${
                          f.suppressed
                            ? "bg-[#111827]/50 border-[#1E293B] opacity-60"
                            : "bg-[#111827] border-[#1E293B] hover:border-[#334155]"
                        }`}
                      >
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="flex items-center gap-2 flex-wrap min-w-0">
                            <ShieldAlert
                              className={`w-4 h-4 shrink-0 ${
                                f.severity === "Critical"
                                  ? "text-rose-400"
                                  : f.severity === "High"
                                  ? "text-orange-400"
                                  : f.severity === "Medium"
                                  ? "text-amber-400"
                                  : "text-sky-400"
                              }`}
                            />
                            <h3 className="text-[13px] font-semibold text-slate-100">
                              {title}
                            </h3>
                            <span className="px-1.5 py-0.5 rounded bg-[#151C2C] border border-[#1E293B] font-mono text-[10.5px] text-slate-400">
                              {f.rule_id}
                            </span>
                            {f.missing_permission_guard && (
                              <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-400 border border-rose-500/40 text-[10px] font-semibold inline-flex items-center gap-1">
                                <ShieldOff className="w-3 h-3" />
                                <span>{dict.noPermissionGuard}</span>
                              </span>
                            )}
                            {f.in_shaded && (
                              <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 font-mono text-[10px]">
                                {dict.shadedBadge}
                                {f.shaded_library
                                  ? `: ${f.shaded_library}`
                                  : ""}
                              </span>
                            )}
                            {f.suppressed && (
                              <span className="px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 text-[10px]">
                                {dict.suppressedBadge}
                              </span>
                            )}
                          </div>

                          <span className="text-[11px] font-mono text-slate-500 shrink-0">
                            +{f.score_impact} pts
                          </span>
                        </div>

                        <p className="text-xs text-slate-300 mt-2 leading-relaxed">
                          {desc}
                        </p>

                        {/* Interactive Call Path Trace */}
                        {(f.call_path?.length ?? 0) > 0 && (
                          <div className="mt-2.5 bg-[#0B0F17] border border-[#1E293B] rounded px-3 py-2 space-y-1.5">
                            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                              <span className="font-semibold text-slate-400 flex items-center gap-1.5">
                                <GitBranch className="w-3.5 h-3.5 text-emerald-400" />
                                <span>{dict.callPathLabel}</span>
                              </span>
                              {f.missing_permission_guard && (
                                <span className="text-rose-400 font-mono text-[10.5px]">
                                  {dict.uncheckedEntryToSink}
                                </span>
                              )}
                            </div>

                            <div className="flex flex-wrap items-center gap-1 font-mono text-[11px]">
                              {f.call_path!.map((rawNode, idx) => {
                                const node = parseCallPathNode(rawNode);
                                const isFirst = idx === 0;
                                const isLast = idx === f.call_path!.length - 1;
                                const clickable =
                                  !node.isExternal &&
                                  classNameSet.has(node.className);

                                const nodeStyle = isFirst
                                  ? "bg-sky-500/15 text-sky-300 border-sky-500/40"
                                  : isLast
                                  ? "bg-rose-500/15 text-rose-300 border-rose-500/40"
                                  : "bg-[#151C2C] text-slate-300 border-[#1E293B]";

                                return (
                                  <div
                                    key={`${rawNode}-${idx}`}
                                    className="flex items-center gap-1"
                                  >
                                    {idx > 0 && (
                                      <ChevronRight className="w-3.5 h-3.5 text-slate-600 shrink-0" />
                                    )}
                                    {clickable ? (
                                      <button
                                        type="button"
                                        title={rawNode}
                                        onClick={() =>
                                          onInspectClass(
                                            node.className,
                                            node.methodName,
                                            node.descriptor
                                          )
                                        }
                                        className={`px-2 py-0.5 rounded border hover:border-emerald-400/70 hover:text-emerald-300 transition-colors cursor-pointer ${nodeStyle}`}
                                      >
                                        {node.display}
                                      </button>
                                    ) : (
                                      <span
                                        title={rawNode}
                                        className={`px-2 py-0.5 rounded border ${nodeStyle}`}
                                      >
                                        {node.display}
                                      </span>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          </div>
                        )}

                        {/* Location & Evidence */}
                        <div className="mt-2.5 bg-[#0B0F17] border border-[#1E293B] rounded px-3 py-2 font-mono text-[11.5px] space-y-1">
                          <div className="text-emerald-400 break-all">
                            {f.class_name}
                            {f.method_name ? `::${f.method_name}` : ""}
                          </div>
                          <div className="text-slate-300 break-all">
                            {f.evidence}
                          </div>
                        </div>

                        {/* Actions */}
                        <div className="mt-2.5 flex flex-wrap items-center gap-2">
                          {canInspect && (
                            <button
                              type="button"
                              onClick={() =>
                                onInspectClass(f.class_name, f.method_name)
                              }
                              className="h-7 px-2.5 rounded bg-[#151C2C] hover:bg-[#1E293B] border border-[#1E293B] text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer"
                            >
                              <Code2 className="w-3.5 h-3.5 text-emerald-400" />
                              <span>{dict.inspectClassBtn}</span>
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => onCreateRuleFromFinding(f)}
                            className="h-7 px-2.5 rounded bg-[#151C2C] hover:bg-[#1E293B] border border-[#1E293B] text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer"
                          >
                            <FilePlus2 className="w-3.5 h-3.5 text-emerald-400" />
                            <span>{dict.createRuleBtn}</span>
                          </button>
                          {!f.suppressed && (
                            <button
                              type="button"
                              onClick={() =>
                                onIgnoreFinding(findingDedupKey(f))
                              }
                              className="h-7 px-2.5 rounded bg-[#151C2C] hover:bg-[#1E293B] border border-[#1E293B] text-xs text-slate-400 hover:text-slate-200 flex items-center gap-1.5 cursor-pointer"
                            >
                              <EyeOff className="w-3.5 h-3.5" />
                              <span>{dict.ignoreFindingBtn}</span>
                            </button>
                          )}
                        </div>
                      </article>
                    );
                  })}
                </div>
              </section>
            );
          })
        )}
      </div>
    </div>
  );
}
