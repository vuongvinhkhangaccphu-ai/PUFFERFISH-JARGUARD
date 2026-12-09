import { useMemo, useState } from "react";
import {
  Clock,
  FileArchive,
  RefreshCw,
  Search,
  Trash2,
  X,
} from "lucide-react";
import { riskLabel, type Dictionary } from "../i18n/translations";
import { riskColorClasses } from "../lib/api";
import type {
  HistoryEntry,
  Lang,
  RiskLevel,
  ScanReport,
} from "../types/jarguard";

interface SidebarProps {
  dict: Dictionary;
  lang: Lang;
  reports: ScanReport[];
  selectedKey: string | null;
  history: HistoryEntry[];
  onSelectReport: (key: string) => void;
  onRemoveReport: (key: string) => void;
  onRescanPath: (filePath: string) => void;
  onClearHistory: () => void;
}

const FILTER_LEVELS: Array<RiskLevel | "ALL"> = [
  "ALL",
  "Malicious",
  "Danger",
  "Warning",
  "Safe",
];

export function Sidebar({
  dict,
  lang,
  reports,
  selectedKey,
  history,
  onSelectReport,
  onRemoveReport,
  onRescanPath,
  onClearHistory,
}: SidebarProps) {
  const [query, setQuery] = useState("");
  const [levelFilter, setLevelFilter] = useState<RiskLevel | "ALL">("ALL");
  const [historyOpen, setHistoryOpen] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return reports.filter((r) => {
      if (levelFilter !== "ALL" && r.risk_level !== levelFilter) {
        return false;
      }
      if (!q) return true;
      return (
        r.metadata.name.toLowerCase().includes(q) ||
        r.metadata.file_name.toLowerCase().includes(q) ||
        r.metadata.platform.toLowerCase().includes(q)
      );
    });
  }, [reports, query, levelFilter]);

  return (
    <aside className="w-72 shrink-0 bg-[#111827] border-r border-[#1E293B] flex flex-col min-h-0">
      {/* Header & Search */}
      <div className="p-2.5 border-b border-[#1E293B] space-y-2">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            {dict.scannedJars}
          </span>
          <span className="text-[11px] font-mono text-slate-500">
            {filtered.length}/{reports.length}
          </span>
        </div>

        <div className="relative">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={dict.searchPlaceholder}
            className="w-full h-7 pl-8 pr-6 rounded bg-[#0B0F17] border border-[#1E293B] focus:border-emerald-500/60 focus:outline-none text-xs text-slate-200 placeholder:text-slate-500"
          />
          {query && (
            <button
              type="button"
              onClick={() => setQuery("")}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300 cursor-pointer"
            >
              <X className="w-3 h-3" />
            </button>
          )}
        </div>

        {/* Risk Filter Pills */}
        <div className="flex flex-wrap gap-1">
          {FILTER_LEVELS.map((lvl) => {
            const active = levelFilter === lvl;
            const label =
              lvl === "ALL" ? dict.filterAll : riskLabel(lvl, lang);
            return (
              <button
                key={lvl}
                type="button"
                onClick={() => setLevelFilter(lvl)}
                className={`px-2 py-0.5 rounded text-[11px] font-medium border transition-colors cursor-pointer ${
                  active
                    ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                    : "bg-[#151C2C] text-slate-400 border-[#1E293B] hover:text-slate-200"
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Scanned JAR List */}
      <div className="flex-1 overflow-y-auto p-2 space-y-1">
        {filtered.length === 0 ? (
          <div className="p-4 text-center rounded-lg border border-dashed border-[#1E293B] bg-[#0B0F17]/50 mt-2">
            <FileArchive className="w-6 h-6 text-slate-600 mx-auto mb-2" />
            <p className="text-xs text-slate-400 leading-relaxed">
              {dict.emptySidebar}
            </p>
          </div>
        ) : (
          filtered.map((rep) => {
            const key = `${rep.metadata.file_path}::${rep.metadata.sha256}`;
            const selected = key === selectedKey;
            const colors = riskColorClasses(rep.risk_level);
            return (
              <div
                key={key}
                onClick={() => onSelectReport(key)}
                className={`group rounded-md px-2.5 py-2 border transition-colors cursor-pointer ${
                  selected
                    ? "bg-[#151C2C] border-emerald-500/50"
                    : "bg-[#0B0F17]/50 border-transparent hover:bg-[#151C2C]/70 hover:border-[#1E293B]"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`w-2 h-2 rounded-full shrink-0 ${colors.dot}`}
                      />
                      <span className="text-xs font-semibold text-slate-100 truncate">
                        {rep.metadata.name}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 truncate mt-0.5 pl-3.5">
                      {rep.metadata.file_name}
                    </div>
                  </div>
                  <div className="flex flex-col items-end shrink-0">
                    <span
                      className={`text-xs font-mono font-bold ${colors.text}`}
                    >
                      {rep.risk_score}
                    </span>
                    <span className="text-[10px] text-slate-500">
                      {riskLabel(rep.risk_level, lang)}
                    </span>
                  </div>
                </div>

                <div className="flex items-center justify-between mt-1.5 pl-3.5">
                  <div className="flex items-center gap-1.5">
                    <span className="px-1.5 py-0.2 rounded bg-[#1E293B] text-slate-300 text-[10px] font-mono">
                      {rep.metadata.platform}
                    </span>
                    <span className="text-[10px] text-slate-500 font-mono">
                      v{rep.metadata.version}
                    </span>
                  </div>
                  <div className="opacity-0 group-hover:opacity-100 flex items-center gap-1 transition-opacity">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onRescanPath(rep.metadata.file_path);
                      }}
                      title={dict.rescanBtn}
                      className="p-0.5 text-slate-400 hover:text-emerald-400 cursor-pointer"
                    >
                      <RefreshCw className="w-3 h-3" />
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onRemoveReport(key);
                      }}
                      title="Remove"
                      className="p-0.5 text-slate-400 hover:text-rose-400 cursor-pointer"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Local History Collapsible Footer */}
      <div className="border-t border-[#1E293B] bg-[#0B0F17]/70">
        <div className="px-2.5 py-2 flex items-center justify-between">
          <button
            type="button"
            onClick={() => setHistoryOpen((v) => !v)}
            className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            <Clock className="w-3.5 h-3.5" />
            <span>
              {dict.recentHistory} ({history.length})
            </span>
          </button>
          {history.length > 0 && historyOpen && (
            <button
              type="button"
              onClick={onClearHistory}
              className="text-[11px] text-slate-500 hover:text-rose-400 cursor-pointer"
            >
              {dict.clearHistory}
            </button>
          )}
        </div>

        {historyOpen && history.length > 0 && (
          <div className="max-h-44 overflow-y-auto px-2 pb-2 space-y-1">
            {history.slice(0, 15).map((h) => {
              const colors = riskColorClasses(h.risk_level);
              return (
                <button
                  key={`${h.file_path}-${h.sha256}`}
                  type="button"
                  onClick={() => onRescanPath(h.file_path)}
                  className="w-full text-left px-2 py-1.5 rounded bg-[#111827] hover:bg-[#151C2C] border border-[#1E293B]/60 flex items-center justify-between gap-2 cursor-pointer"
                  title={h.file_path}
                >
                  <div className="min-w-0">
                    <div className="text-[11px] font-medium text-slate-200 truncate">
                      {h.name}
                    </div>
                    <div className="text-[10px] font-mono text-slate-500 truncate">
                      {h.file_name}
                    </div>
                  </div>
                  <span className={`text-[11px] font-mono font-bold ${colors.text}`}>
                    {h.risk_score}
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </div>
    </aside>
  );
}
