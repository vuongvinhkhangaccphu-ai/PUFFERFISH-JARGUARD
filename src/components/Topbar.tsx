import { useEffect, useRef, useState } from "react";
import {
  Download,
  FileArchive,
  FolderSearch,
  GitCompare,
  Languages,
  ShieldCheck,
  ChevronDown,
  Loader2,
} from "lucide-react";
import type { Dictionary } from "../i18n/translations";
import type { Lang, MainTab, ScanProgress } from "../types/jarguard";

interface TopbarProps {
  dict: Dictionary;
  lang: Lang;
  activeTab: MainTab;
  hasActiveReport: boolean;
  hasActiveDiff: boolean;
  isScanning: boolean;
  scanProgress: ScanProgress | null;
  policyCount: number;
  onToggleLang: () => void;
  onScanJarClick: () => void;
  onScanFolderClick: () => void;
  onSwitchDiff: () => void;
  onExport: (format: "html" | "json" | "md") => void;
  onOpenPolicy: () => void;
}

export function Topbar({
  dict,
  lang,
  activeTab,
  hasActiveReport,
  hasActiveDiff,
  isScanning,
  scanProgress,
  policyCount,
  onToggleLang,
  onScanJarClick,
  onScanFolderClick,
  onSwitchDiff,
  onExport,
  onOpenPolicy,
}: TopbarProps) {
  const [exportOpen, setExportOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setExportOpen(false);
      }
    };
    window.addEventListener("mousedown", handleClick);
    return () => window.removeEventListener("mousedown", handleClick);
  }, []);

  const canExport =
    (activeTab === "diff" && hasActiveDiff) ||
    (activeTab !== "diff" && hasActiveReport);

  return (
    <header className="h-11 shrink-0 bg-[#111827] border-b border-[#1E293B] px-3 flex items-center justify-between gap-3 select-none">
      {/* Left: Branding */}
      <div className="flex items-center gap-2.5 min-w-0">
        <img
          src="/logo.png"
          alt="PufferFish JarGuard"
          className="w-6 h-6 rounded-md shrink-0"
        />
        <div className="flex items-center gap-2 min-w-0">
          <span className="font-semibold text-[13.5px] tracking-tight text-slate-100 truncate">
            PufferFish JarGuard
          </span>
          <span className="hidden xl:inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono font-semibold uppercase tracking-wider rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/25">
            {dict.offlineBadge}
          </span>
        </div>
      </div>

      {/* Center / Right: Primary Actions */}
      <div className="flex items-center gap-1.5">
        {isScanning && (
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs font-mono mr-1">
            <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
            <span>
              {scanProgress ? `${Math.round(scanProgress.percent)}%` : "..."}
            </span>
          </div>
        )}

        <button
          type="button"
          onClick={onScanJarClick}
          disabled={isScanning}
          className="h-7 px-2.5 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-medium text-xs flex items-center gap-1.5 transition-colors cursor-pointer"
        >
          <FileArchive className="w-3.5 h-3.5" />
          <span>{dict.scanJar}</span>
        </button>

        <button
          type="button"
          onClick={onScanFolderClick}
          disabled={isScanning}
          className="h-7 px-2.5 rounded bg-[#151C2C] hover:bg-[#1E293B] disabled:opacity-50 text-slate-200 border border-[#1E293B] text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
        >
          <FolderSearch className="w-3.5 h-3.5 text-emerald-400" />
          <span>{dict.scanFolder}</span>
        </button>

        <button
          type="button"
          onClick={onSwitchDiff}
          className={`h-7 px-2.5 rounded text-xs font-medium flex items-center gap-1.5 border transition-colors cursor-pointer ${
            activeTab === "diff"
              ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
              : "bg-[#151C2C] hover:bg-[#1E293B] text-slate-200 border-[#1E293B]"
          }`}
        >
          <GitCompare className="w-3.5 h-3.5" />
          <span className="hidden sm:inline">{dict.diffMode}</span>
        </button>

        <div className="h-4 w-px bg-[#1E293B] mx-0.5" />

        {/* Export Dropdown */}
        <div className="relative" ref={menuRef}>
          <button
            type="button"
            disabled={!canExport}
            onClick={() => setExportOpen((v) => !v)}
            className="h-7 px-2.5 rounded bg-[#151C2C] hover:bg-[#1E293B] disabled:opacity-40 disabled:cursor-not-allowed text-slate-200 border border-[#1E293B] text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-slate-400" />
            <span className="hidden md:inline">{dict.exportReport}</span>
            <ChevronDown className="w-3 h-3 text-slate-400" />
          </button>

          {exportOpen && canExport && (
            <div className="absolute right-0 mt-1.5 w-44 rounded-md bg-[#151C2C] border border-[#1E293B] shadow-xl py-1 z-40">
              {activeTab !== "diff" && (
                <button
                  type="button"
                  onClick={() => {
                    setExportOpen(false);
                    onExport("html");
                  }}
                  className="w-full px-3 py-1.5 text-left text-xs text-slate-200 hover:bg-[#1E293B] flex items-center justify-between cursor-pointer"
                >
                  <span>HTML Report</span>
                  <span className="font-mono text-[10px] text-emerald-400">.html</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setExportOpen(false);
                  onExport("md");
                }}
                className="w-full px-3 py-1.5 text-left text-xs text-slate-200 hover:bg-[#1E293B] flex items-center justify-between cursor-pointer"
              >
                <span>Markdown</span>
                <span className="font-mono text-[10px] text-slate-400">.md</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setExportOpen(false);
                  onExport("json");
                }}
                className="w-full px-3 py-1.5 text-left text-xs text-slate-200 hover:bg-[#1E293B] flex items-center justify-between cursor-pointer"
              >
                <span>JSON Data</span>
                <span className="font-mono text-[10px] text-slate-400">.json</span>
              </button>
            </div>
          )}
        </div>

        {/* Policy / Allowlist / Custom Rules / Signature DB Button */}
        <button
          type="button"
          onClick={onOpenPolicy}
          className="h-7 px-2.5 rounded bg-[#151C2C] hover:bg-[#1E293B] text-slate-200 border border-[#1E293B] text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
          title={dict.policyTitle}
        >
          <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
          <span className="hidden lg:inline">{dict.policyBtn}</span>
          {policyCount > 0 && (
            <span className="px-1.5 py-0.2 rounded-full bg-emerald-500/20 text-emerald-300 font-mono text-[10px]">
              {policyCount}
            </span>
          )}
        </button>

        {/* VI / EN Toggle */}
        <button
          type="button"
          onClick={onToggleLang}
          className="h-7 px-2 rounded bg-[#151C2C] hover:bg-[#1E293B] text-slate-200 border border-[#1E293B] text-xs font-mono font-semibold flex items-center gap-1 transition-colors cursor-pointer"
          title="Switch Language (VI / EN)"
        >
          <Languages className="w-3.5 h-3.5 text-slate-400" />
          <span>{lang.toUpperCase()}</span>
        </button>
      </div>
    </header>
  );
}
