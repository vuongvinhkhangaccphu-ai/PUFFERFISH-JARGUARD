import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Code2,
  FileArchive,
  FolderSearch,
  GitCompare,
  LayoutDashboard,
  Loader2,
  ShieldAlert,
  Upload,
  X,
} from "lucide-react";
import { DiffTab } from "./components/DiffTab";
import { FindingsTab } from "./components/FindingsTab";
import { InspectorTab } from "./components/InspectorTab";
import { OverviewTab } from "./components/OverviewTab";
import { PolicyModal, type PolicyTab } from "./components/PolicyModal";
import { Sidebar } from "./components/Sidebar";
import { Topbar } from "./components/Topbar";
import { getDict } from "./i18n/translations";
import {
  addAllowlistFinding,
  addAllowlistHash,
  clearHistory,
  deleteCustomRule,
  diffJars,
  exportDiffReport,
  exportReport,
  exportSignatureDb,
  formatDurationMs,
  generateRuleToml,
  getAllowlist,
  getConfigDir,
  getCustomRules,
  getHistory,
  getSignatureDb,
  importSignatureDb,
  indexJarToDb,
  isTauriRuntime,
  pickDirectory,
  pickExportPath,
  pickJarFiles,
  pickJsonFile,
  pickSaveJsonPath,
  removeAllowlistEntry,
  removeFromSignatureDb,
  saveCustomRuleToml,
  scanDir,
  scanJar,
  scanPaths,
} from "./lib/api";
import type {
  AllowlistConfig,
  CustomRule,
  DiffReport,
  Finding,
  HistoryEntry,
  InspectorFocusTarget,
  Lang,
  MainTab,
  ScanProgress,
  ScanReport,
  SignatureDatabase,
} from "./types/jarguard";

const DEFAULT_RULE_TEMPLATE = `[[rules]]
id = "CUSTOM_RULE_001"
category = "Custom Rule"
severity = "High"
score_impact = 35
title_vi = "Quy tắc phát hiện tùy chỉnh"
title_en = "Custom security detection rule"
description_vi = "Mô tả lý do mẫu bytecode này đáng ngờ."
description_en = "Describe why this bytecode pattern is suspicious."
scope_class_regex = ".*"
require_calls = ["java/lang/Runtime.exec"]
any_calls = []
forbid_calls = []
ignore_shaded = true
`;

function reportKey(r: ScanReport): string {
  return `${r.metadata.file_path}::${r.metadata.sha256}`;
}

export default function App() {
  const [lang, setLang] = useState<Lang>(() => {
    const saved = localStorage.getItem("jarguard_lang");
    return saved === "en" ? "en" : "vi";
  });
  const dict = useMemo(() => getDict(lang), [lang]);

  const [reports, setReports] = useState<ScanReport[]>([]);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<MainTab>("overview");
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState<ScanProgress | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  // Class Inspector focus state
  const focusNonceRef = useRef(0);
  const [focusTarget, setFocusTarget] = useState<InspectorFocusTarget | null>(
    null
  );

  // Diff state
  const [diffOldPath, setDiffOldPath] = useState("");
  const [diffNewPath, setDiffNewPath] = useState("");
  const [diffResult, setDiffResult] = useState<DiffReport | null>(null);
  const [isDiffing, setIsDiffing] = useState(false);

  // Local Allowlist, Custom Rules, Signature DB & History
  const [allowlist, setAllowlist] = useState<AllowlistConfig>({
    trusted_hashes: [],
    ignored_rule_ids: [],
    ignored_finding_keys: [],
  });
  const [customRules, setCustomRules] = useState<CustomRule[]>([]);
  const [signatureDb, setSignatureDb] = useState<SignatureDatabase>({
    schema_version: 1,
    updated_at: "",
    plugins: [],
  });
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [configDir, setConfigDir] = useState("");
  const [policyModalOpen, setPolicyModalOpen] = useState(false);
  const [policyTab, setPolicyTab] = useState<PolicyTab>("allowlist");
  const [draftRuleFileName, setDraftRuleFileName] =
    useState("custom_rule.toml");
  const [draftRuleToml, setDraftRuleToml] = useState(DEFAULT_RULE_TEMPLATE);

  // Toast notice
  const [notice, setNotice] = useState<{
    kind: "info" | "error";
    text: string;
  } | null>(null);

  const showNotice = useCallback((kind: "info" | "error", text: string) => {
    setNotice({ kind, text });
  }, []);

  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => setNotice(null), 5000);
    return () => clearTimeout(t);
  }, [notice]);

  const activeReport = useMemo(
    () => reports.find((r) => reportKey(r) === selectedKey) ?? null,
    [reports, selectedKey]
  );

  const refreshMetadataStores = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const [al, hist, dir, rules, sigDb] = await Promise.all([
        getAllowlist(),
        getHistory(),
        getConfigDir(),
        getCustomRules(),
        getSignatureDb(),
      ]);
      setAllowlist(al);
      setHistory(hist);
      setConfigDir(dir);
      setCustomRules(rules);
      setSignatureDb(sigDb);
    } catch {
      // Ignore startup store read failure
    }
  }, []);

  useEffect(() => {
    refreshMetadataStores();
  }, [refreshMetadataStores]);

  const mergeScannedReports = useCallback(
    (incoming: ScanReport[]) => {
      if (incoming.length === 0) return;
      setReports((prev) => {
        const byPath = new Map<string, ScanReport>();
        for (const r of prev) {
          byPath.set(r.metadata.file_path, r);
        }
        for (const r of incoming) {
          byPath.set(r.metadata.file_path, r);
        }
        const merged = Array.from(byPath.values());
        merged.sort(
          (a, b) =>
            b.risk_score - a.risk_score ||
            a.metadata.name.localeCompare(b.metadata.name)
        );
        return merged;
      });
      setSelectedKey(reportKey(incoming[0]));
      setActiveTab((tab) => (tab === "diff" ? "overview" : tab));
    },
    []
  );

  useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlisten: (() => void) | undefined;
    listen<ScanProgress>("scan-progress", (event) => {
      setScanProgress(event.payload);
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {
        // Ignore outside Tauri
      });
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  const handleScanPaths = useCallback(
    async (paths: string[]) => {
      if (paths.length === 0) return;
      setScanProgress(null);
      setIsScanning(true);
      try {
        const res = await scanPaths(paths);
        mergeScannedReports(res);
        await refreshMetadataStores();
      } catch (err) {
        showNotice("error", String(err));
      } finally {
        setIsScanning(false);
        setScanProgress(null);
      }
    },
    [mergeScannedReports, refreshMetadataStores, showNotice]
  );

  const handleScanJarClick = useCallback(async () => {
    try {
      const files = await pickJarFiles(true);
      if (files.length > 0) {
        await handleScanPaths(files);
      }
    } catch (err) {
      showNotice("error", String(err));
    }
  }, [handleScanPaths, showNotice]);

  const handleScanFolderClick = useCallback(async () => {
    try {
      const dir = await pickDirectory();
      if (!dir) return;
      setScanProgress(null);
      setIsScanning(true);
      const res = await scanDir(dir);
      mergeScannedReports(res);
      await refreshMetadataStores();
    } catch (err) {
      showNotice("error", String(err));
    } finally {
      setIsScanning(false);
      setScanProgress(null);
    }
  }, [mergeScannedReports, refreshMetadataStores, showNotice]);

  const handleRescanPath = useCallback(
    async (filePath: string) => {
      setScanProgress(null);
      setIsScanning(true);
      try {
        const rep = await scanJar(filePath);
        mergeScannedReports([rep]);
        await refreshMetadataStores();
      } catch (err) {
        showNotice("error", String(err));
      } finally {
        setIsScanning(false);
        setScanProgress(null);
      }
    },
    [mergeScannedReports, refreshMetadataStores, showNotice]
  );

  const handleRunDiff = useCallback(async () => {
    if (!diffOldPath || !diffNewPath) return;
    setIsDiffing(true);
    try {
      const res = await diffJars(diffOldPath, diffNewPath);
      setDiffResult(res);
    } catch (err) {
      showNotice("error", String(err));
    } finally {
      setIsDiffing(false);
    }
  }, [diffOldPath, diffNewPath, showNotice]);

  // Native Tauri v2 Drag & Drop listener across the entire window
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlisten: (() => void) | undefined;

    getCurrentWebview()
      .onDragDropEvent((event) => {
        const type = event.payload.type;
        if (type === "enter" || type === "over") {
          setIsDragging(true);
        } else if (type === "leave") {
          setIsDragging(false);
        } else if (type === "drop") {
          setIsDragging(false);
          const dropped = event.payload.paths;
          if (!dropped || dropped.length === 0) return;

          if (activeTab === "diff" && dropped.length === 2) {
            setDiffOldPath(dropped[0]);
            setDiffNewPath(dropped[1]);
          } else {
            void handleScanPaths(dropped);
          }
        }
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {
        // Ignore outside Tauri
      });

    return () => {
      if (unlisten) unlisten();
    };
  }, [activeTab, handleScanPaths]);

  const handleToggleLang = () => {
    setLang((prev) => {
      const next: Lang = prev === "vi" ? "en" : "vi";
      localStorage.setItem("jarguard_lang", next);
      return next;
    });
  };

  const handleExport = async (format: "html" | "json" | "md") => {
    try {
      if (activeTab === "diff" && diffResult) {
        const diffFmt = format === "json" ? "json" : "md";
        const defaultBase = `jarguard-diff-${diffResult.new_metadata.name}`;
        const outPath = await pickExportPath(defaultBase, diffFmt);
        if (!outPath) return;
        const saved = await exportDiffReport(diffResult, diffFmt, lang, outPath);
        showNotice("info", `${dict.exportSuccess} ${saved}`);
      } else if (activeReport) {
        const defaultBase = `jarguard-${activeReport.metadata.name}`;
        const outPath = await pickExportPath(defaultBase, format);
        if (!outPath) return;
        const saved = await exportReport(activeReport, format, lang, outPath);
        showNotice("info", `${dict.exportSuccess} ${saved}`);
      }
    } catch (err) {
      showNotice("error", String(err));
    }
  };

  const handleIgnoreFinding = async (findingKey: string) => {
    try {
      const updated = await addAllowlistFinding(findingKey);
      setAllowlist(updated);
      if (activeReport) {
        await handleRescanPath(activeReport.metadata.file_path);
      }
    } catch (err) {
      showNotice("error", String(err));
    }
  };

  const handleTrustJarHash = async (sha256: string) => {
    try {
      const updated = await addAllowlistHash(sha256);
      setAllowlist(updated);
      if (activeReport) {
        await handleRescanPath(activeReport.metadata.file_path);
      }
    } catch (err) {
      showNotice("error", String(err));
    }
  };

  const handleRemoveAllowlist = async (
    kind: "hash" | "rule" | "finding",
    value: string
  ) => {
    try {
      const updated = await removeAllowlistEntry(kind, value);
      setAllowlist(updated);
      if (activeReport) {
        await handleRescanPath(activeReport.metadata.file_path);
      }
    } catch (err) {
      showNotice("error", String(err));
    }
  };

  const handleInspectClass = useCallback(
    (
      className: string,
      methodName?: string | null,
      descriptor?: string | null
    ) => {
      focusNonceRef.current += 1;
      setFocusTarget({
        className,
        methodName: methodName ?? null,
        descriptor: descriptor ?? null,
        nonce: focusNonceRef.current,
      });
      setActiveTab("inspector");
    },
    []
  );

  const handleCreateRuleFromFinding = async (finding: Finding) => {
    try {
      const toml = await generateRuleToml(finding);
      const safeName = finding.rule_id
        .toLowerCase()
        .replace(/[^a-z0-9_-]+/g, "_");
      setDraftRuleFileName(`custom_${safeName || "rule"}.toml`);
      setDraftRuleToml(toml);
      setPolicyTab("rules");
      setPolicyModalOpen(true);
    } catch (err) {
      showNotice("error", String(err));
    }
  };

  const handleSaveRuleToml = async (
    fileName: string,
    tomlContent: string
  ) => {
    try {
      const updatedRules = await saveCustomRuleToml(fileName, tomlContent);
      setCustomRules(updatedRules);
      showNotice("info", dict.ruleSavedMsg);
      if (activeReport) {
        await handleRescanPath(activeReport.metadata.file_path);
      }
    } catch (err) {
      showNotice("error", String(err));
    }
  };

  const handleDeleteRule = async (ruleId: string) => {
    try {
      const updatedRules = await deleteCustomRule(ruleId);
      setCustomRules(updatedRules);
      if (activeReport) {
        await handleRescanPath(activeReport.metadata.file_path);
      }
    } catch (err) {
      showNotice("error", String(err));
    }
  };

  const handleIndexToDb = async (filePath: string) => {
    try {
      const updatedDb = await indexJarToDb(filePath);
      setSignatureDb(updatedDb);
      if (activeReport) {
        await handleRescanPath(activeReport.metadata.file_path);
      }
    } catch (err) {
      showNotice("error", String(err));
    }
  };

  const handleRemoveSignature = async (sha256: string) => {
    try {
      const updatedDb = await removeFromSignatureDb(sha256);
      setSignatureDb(updatedDb);
      if (activeReport) {
        await handleRescanPath(activeReport.metadata.file_path);
      }
    } catch (err) {
      showNotice("error", String(err));
    }
  };

  const handleImportDb = async () => {
    try {
      const path = await pickJsonFile();
      if (!path) return;
      const updatedDb = await importSignatureDb(path);
      setSignatureDb(updatedDb);
      if (activeReport) {
        await handleRescanPath(activeReport.metadata.file_path);
      }
    } catch (err) {
      showNotice("error", String(err));
    }
  };

  const handleExportDb = async () => {
    try {
      const outPath = await pickSaveJsonPath("jarguard-trusted-db.jgdb.json");
      if (!outPath) return;
      const saved = await exportSignatureDb(outPath);
      showNotice("info", `${dict.exportSuccess} ${saved}`);
    } catch (err) {
      showNotice("error", String(err));
    }
  };

  const handleRemoveReport = (key: string) => {
    setReports((prev) => {
      const next = prev.filter((r) => reportKey(r) !== key);
      if (selectedKey === key) {
        setSelectedKey(next[0] ? reportKey(next[0]) : null);
      }
      return next;
    });
  };

  const handleClearHistory = async () => {
    try {
      await clearHistory();
      setHistory([]);
    } catch (err) {
      showNotice("error", String(err));
    }
  };

  const allowlistCount =
    allowlist.trusted_hashes.length +
    allowlist.ignored_rule_ids.length +
    allowlist.ignored_finding_keys.length;

  const policyCount =
    allowlistCount + customRules.length + signatureDb.plugins.length;

  const activeFindingsCount = activeReport
    ? activeReport.findings.filter((f) => !f.suppressed).length
    : 0;

  return (
    <div className="h-screen w-screen flex flex-col bg-[#0B0F17] text-slate-100 overflow-hidden relative">
      {/* Topbar (44px) */}
      <Topbar
        dict={dict}
        lang={lang}
        activeTab={activeTab}
        hasActiveReport={activeReport !== null}
        hasActiveDiff={diffResult !== null}
        isScanning={isScanning}
        scanProgress={scanProgress}
        policyCount={policyCount}
        onToggleLang={handleToggleLang}
        onScanJarClick={handleScanJarClick}
        onScanFolderClick={handleScanFolderClick}
        onSwitchDiff={() => setActiveTab("diff")}
        onExport={handleExport}
        onOpenPolicy={() => setPolicyModalOpen(true)}
      />

      {/* Live Scan Progress & ETA Banner */}
      {isScanning && (
        <div className="shrink-0 bg-[#111827] border-b border-emerald-500/30 px-4 py-2 space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 min-w-0">
              <Loader2 className="w-3.5 h-3.5 text-emerald-400 animate-spin shrink-0" />
              <span className="font-medium text-slate-200 truncate">
                {scanProgress?.stage === "discovering"
                  ? dict.scanStageDiscovering
                  : scanProgress?.stage === "analyzing"
                  ? `${dict.scanStageAnalyzing}: ${scanProgress.current_file}`
                  : scanProgress?.stage === "done"
                  ? dict.scanStageDone
                  : scanProgress?.current_file
                  ? `${dict.scanStageParsing}: ${scanProgress.current_file}`
                  : dict.scanningStatus}
              </span>
              {scanProgress && scanProgress.total_jars > 0 && (
                <span className="px-1.5 py-0.5 rounded bg-[#151C2C] border border-[#1E293B] font-mono text-[11px] text-slate-300 shrink-0">
                  {scanProgress.current_index}/{scanProgress.total_jars} JAR
                </span>
              )}
            </div>

            <div className="flex items-center gap-3 font-mono text-[11.5px] shrink-0">
              <span className="text-slate-400">
                {dict.scanElapsed}:{" "}
                <span className="text-slate-200">
                  {formatDurationMs(scanProgress?.elapsed_ms ?? 0)}
                </span>
              </span>
              <span className="text-slate-400 flex items-center gap-1">
                <Clock className="w-3 h-3 text-emerald-400" />
                <span>{dict.scanEta}:</span>
                <span className="text-emerald-300 font-semibold">
                  {scanProgress && scanProgress.eta_ms !== null
                    ? `~${formatDurationMs(scanProgress.eta_ms)}`
                    : dict.scanCalculatingEta}
                </span>
              </span>
              <span className="text-emerald-400 font-bold w-12 text-right">
                {scanProgress ? `${scanProgress.percent.toFixed(1)}%` : "0.0%"}
              </span>
            </div>
          </div>

          <div className="h-1.5 w-full rounded-full bg-[#0B0F17] border border-[#1E293B] overflow-hidden">
            <div
              className="h-full bg-emerald-500 transition-all duration-150"
              style={{
                width: `${Math.max(
                  2,
                  Math.min(100, scanProgress?.percent ?? 2)
                )}%`,
              }}
            />
          </div>
        </div>
      )}

      {/* Main Split Body */}
      <div className="flex-1 flex min-h-0">
        {/* Left Sidebar */}
        <Sidebar
          dict={dict}
          lang={lang}
          reports={reports}
          selectedKey={selectedKey}
          history={history}
          onSelectReport={(key) => {
            setSelectedKey(key);
            if (activeTab === "diff") {
              setActiveTab("overview");
            }
          }}
          onRemoveReport={handleRemoveReport}
          onRescanPath={handleRescanPath}
          onClearHistory={handleClearHistory}
        />

        {/* Right Workspace Area */}
        <main className="flex-1 flex flex-col min-w-0 min-h-0 bg-[#0B0F17]">
          {/* 4-Tab Bar */}
          <nav className="h-10 shrink-0 bg-[#111827] border-b border-[#1E293B] px-3 flex items-center gap-1 select-none">
            <TabButton
              active={activeTab === "overview"}
              disabled={!activeReport}
              onClick={() => setActiveTab("overview")}
              icon={<LayoutDashboard className="w-3.5 h-3.5" />}
              label={dict.tabOverview}
            />
            <TabButton
              active={activeTab === "findings"}
              disabled={!activeReport}
              onClick={() => setActiveTab("findings")}
              icon={<ShieldAlert className="w-3.5 h-3.5" />}
              label={dict.tabFindings}
              badge={activeReport ? activeFindingsCount : undefined}
              badgeAlert={
                activeReport?.findings.some(
                  (f) => !f.suppressed && f.severity === "Critical"
                ) ?? false
              }
            />
            <TabButton
              active={activeTab === "inspector"}
              disabled={!activeReport}
              onClick={() => setActiveTab("inspector")}
              icon={<Code2 className="w-3.5 h-3.5" />}
              label={dict.tabInspector}
              badge={activeReport?.metadata.primary_class_count}
            />
            <TabButton
              active={activeTab === "diff"}
              onClick={() => setActiveTab("diff")}
              icon={<GitCompare className="w-3.5 h-3.5" />}
              label={dict.tabDiff}
              badge={diffResult ? diffResult.new_findings.length : undefined}
              badgeAlert={(diffResult?.new_findings.length ?? 0) > 0}
            />
          </nav>

          {/* Active View */}
          <div className="flex-1 min-h-0 overflow-hidden">
            {activeTab === "diff" ? (
              <DiffTab
                dict={dict}
                lang={lang}
                scannedReports={reports}
                oldPath={diffOldPath}
                newPath={diffNewPath}
                diffResult={diffResult}
                isDiffing={isDiffing}
                onChangeOldPath={setDiffOldPath}
                onChangeNewPath={setDiffNewPath}
                onRunDiff={handleRunDiff}
              />
            ) : !activeReport ? (
              <EmptyWorkspace
                dict={dict}
                onScanJar={handleScanJarClick}
                onScanFolder={handleScanFolderClick}
                onOpenDiff={() => setActiveTab("diff")}
              />
            ) : activeTab === "overview" ? (
              <OverviewTab
                dict={dict}
                lang={lang}
                report={activeReport}
                isTrustedHash={allowlist.trusted_hashes.includes(
                  activeReport.metadata.sha256
                )}
                isIndexedInDb={signatureDb.plugins.some(
                  (p) =>
                    p.sha256.toLowerCase() ===
                    activeReport.metadata.sha256.toLowerCase()
                )}
                onTrustJarHash={handleTrustJarHash}
                onIndexToDb={handleIndexToDb}
                onOpenFindings={() => setActiveTab("findings")}
              />
            ) : activeTab === "findings" ? (
              <FindingsTab
                dict={dict}
                lang={lang}
                report={activeReport}
                onInspectClass={handleInspectClass}
                onIgnoreFinding={handleIgnoreFinding}
                onCreateRuleFromFinding={handleCreateRuleFromFinding}
              />
            ) : (
              <InspectorTab
                dict={dict}
                report={activeReport}
                focusTarget={focusTarget}
              />
            )}
          </div>
        </main>
      </div>

      {/* Drag & Drop Global Overlay */}
      {isDragging && (
        <div className="fixed inset-0 z-50 bg-[#0B0F17]/85 backdrop-blur-xs flex items-center justify-center p-8 pointer-events-none">
          <div className="w-full max-w-lg rounded-xl border-2 border-dashed border-emerald-500 bg-[#111827]/95 p-10 text-center shadow-2xl">
            <Upload className="w-10 h-10 text-emerald-400 mx-auto mb-3" />
            <h2 className="text-base font-semibold text-slate-100">
              {dict.dropOverlayTitle}
            </h2>
            <p className="text-xs text-slate-400 mt-1.5">
              {dict.dropOverlaySub}
            </p>
          </div>
        </div>
      )}

      {/* Policy / Allowlist / Custom Rules / Signature DB Modal */}
      {policyModalOpen && (
        <PolicyModal
          dict={dict}
          lang={lang}
          initialTab={policyTab}
          allowlist={allowlist}
          customRules={customRules}
          signatureDb={signatureDb}
          configDir={configDir}
          draftRuleFileName={draftRuleFileName}
          draftRuleToml={draftRuleToml}
          onChangeDraftFileName={setDraftRuleFileName}
          onChangeDraftToml={setDraftRuleToml}
          onRemoveAllowlist={handleRemoveAllowlist}
          onSaveRuleToml={handleSaveRuleToml}
          onDeleteRule={handleDeleteRule}
          onRemoveSignature={handleRemoveSignature}
          onImportDb={handleImportDb}
          onExportDb={handleExportDb}
          onClose={() => setPolicyModalOpen(false)}
        />
      )}

      {/* Toast Notification */}
      {notice && (
        <div
          className={`fixed bottom-4 right-4 z-50 max-w-md rounded-lg border px-3.5 py-2.5 shadow-xl flex items-center gap-2.5 text-xs ${
            notice.kind === "error"
              ? "bg-rose-950/95 border-rose-500/50 text-rose-200"
              : "bg-[#151C2C] border-emerald-500/40 text-slate-100"
          }`}
        >
          {notice.kind === "error" ? (
            <AlertCircle className="w-4 h-4 text-rose-400 shrink-0" />
          ) : (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          )}
          <span className="break-all flex-1">{notice.text}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}
    </div>
  );
}

function TabButton({
  active,
  disabled = false,
  onClick,
  icon,
  label,
  badge,
  badgeAlert = false,
}: {
  active: boolean;
  disabled?: boolean;
  onClick: () => void;
  icon: React.ReactNode;
  label: string;
  badge?: number;
  badgeAlert?: boolean;
}) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      className={`h-7 px-3 rounded text-xs font-medium flex items-center gap-1.5 transition-colors ${
        disabled
          ? "text-slate-600 cursor-not-allowed"
          : active
          ? "bg-[#151C2C] text-emerald-400 border border-[#1E293B] cursor-pointer"
          : "text-slate-400 hover:text-slate-200 hover:bg-[#151C2C]/60 border border-transparent cursor-pointer"
      }`}
    >
      {icon}
      <span>{label}</span>
      {badge !== undefined && (
        <span
          className={`px-1.5 py-0.2 rounded-full font-mono text-[10px] ${
            badgeAlert
              ? "bg-rose-500/20 text-rose-400"
              : "bg-[#0B0F17] text-slate-400"
          }`}
        >
          {badge}
        </span>
      )}
    </button>
  );
}

function EmptyWorkspace({
  dict,
  onScanJar,
  onScanFolder,
  onOpenDiff,
}: {
  dict: ReturnType<typeof getDict>;
  onScanJar: () => void;
  onScanFolder: () => void;
  onOpenDiff: () => void;
}) {
  return (
    <div className="h-full flex items-center justify-center p-6">
      <div className="max-w-xl w-full bg-[#111827] border border-[#1E293B] rounded-xl p-8 text-center">
        <img
          src="/logo.png"
          alt="PufferFish JarGuard"
          className="w-14 h-14 rounded-xl mx-auto mb-4 shadow-lg"
        />
        <h1 className="text-base font-semibold text-slate-100">
          {dict.noSelectionTitle}
        </h1>
        <p className="text-xs text-slate-400 mt-2 leading-relaxed">
          {dict.noSelectionDesc}
        </p>

        <div className="mt-6 flex flex-wrap items-center justify-center gap-2.5">
          <button
            type="button"
            onClick={onScanJar}
            className="h-8 px-4 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold flex items-center gap-2 transition-colors cursor-pointer"
          >
            <FileArchive className="w-4 h-4" />
            <span>{dict.scanJar}</span>
          </button>
          <button
            type="button"
            onClick={onScanFolder}
            className="h-8 px-4 rounded-md bg-[#151C2C] hover:bg-[#1E293B] border border-[#1E293B] text-slate-200 text-xs font-medium flex items-center gap-2 transition-colors cursor-pointer"
          >
            <FolderSearch className="w-4 h-4 text-emerald-400" />
            <span>{dict.scanFolder}</span>
          </button>
          <button
            type="button"
            onClick={onOpenDiff}
            className="h-8 px-4 rounded-md bg-[#151C2C] hover:bg-[#1E293B] border border-[#1E293B] text-slate-200 text-xs font-medium flex items-center gap-2 transition-colors cursor-pointer"
          >
            <GitCompare className="w-4 h-4 text-amber-400" />
            <span>{dict.diffMode}</span>
          </button>
        </div>

        <div className="mt-6 pt-4 border-t border-[#1E293B] flex items-center justify-center gap-2 text-[11px] font-mono text-slate-500">
          <span>{dict.dropHintSub}</span>
        </div>
      </div>
    </div>
  );
}
