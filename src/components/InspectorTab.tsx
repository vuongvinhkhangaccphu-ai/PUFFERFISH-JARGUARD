import { useEffect, useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Code2,
  FileCode,
  Folder,
  KeyRound,
  Search,
  ShieldAlert,
  Sparkles,
  Terminal,
} from "lucide-react";
import type { Dictionary } from "../i18n/translations";
import { inspectClass, isTauriRuntime, javaVersionLabel } from "../lib/api";
import type {
  ClassDetail,
  InspectorFocusTarget,
  ScanReport,
} from "../types/jarguard";

interface InspectorTabProps {
  dict: Dictionary;
  report: ScanReport;
  focusTarget: InspectorFocusTarget | null;
}

type InspectorSubTab = "methods" | "fields" | "strings" | "decoded";

export function InspectorTab({
  dict,
  report,
  focusTarget,
}: InspectorTabProps) {
  const [hideShaded, setHideShaded] = useState(true);
  const [classFilter, setClassFilter] = useState("");
  const [selectedClassName, setSelectedClassName] = useState<string | null>(
    focusTarget?.className ?? null
  );
  const [selectedMethodIdx, setSelectedMethodIdx] = useState<number>(0);
  const [subTab, setSubTab] = useState<InspectorSubTab>("methods");
  const [collapsedPkgs, setCollapsedPkgs] = useState<Record<string, boolean>>(
    {}
  );
  const [stringQuery, setStringQuery] = useState("");
  const [loadedClasses, setLoadedClasses] = useState<
    Record<string, ClassDetail>
  >({});
  const [loadingClassKey, setLoadingClassKey] = useState<string | null>(null);

  // Findings count map per class for quick visual markers in tree
  const findingsByClass = useMemo(() => {
    const map: Record<string, number> = {};
    for (const f of report.findings) {
      if (!f.suppressed) {
        map[f.class_name] = (map[f.class_name] || 0) + 1;
      }
    }
    return map;
  }, [report.findings]);

  // Sync when user jumps from FindingsTab or Call Path node
  useEffect(() => {
    if (!focusTarget) return;
    const target = report.classes.find(
      (c) => c.name === focusTarget.className
    );
    if (!target) return;

    if (target.is_shaded) {
      setHideShaded(false);
    }
    setSelectedClassName(target.name);
    setSubTab("methods");

    if (focusTarget.methodName) {
      const exactIdx = focusTarget.descriptor
        ? target.methods.findIndex(
            (m) =>
              m.name === focusTarget.methodName &&
              m.descriptor === focusTarget.descriptor
          )
        : -1;
      if (exactIdx >= 0) {
        setSelectedMethodIdx(exactIdx);
      } else {
        const nameIdx = target.methods.findIndex(
          (m) => m.name === focusTarget.methodName
        );
        setSelectedMethodIdx(nameIdx >= 0 ? nameIdx : 0);
      }
    } else {
      setSelectedMethodIdx(0);
    }
  }, [focusTarget, report.classes]);

  const visibleClasses = useMemo(() => {
    const q = classFilter.trim().toLowerCase();
    return report.classes.filter((c) => {
      if (hideShaded && c.is_shaded) return false;
      if (!q) return true;
      return c.name.toLowerCase().includes(q);
    });
  }, [report.classes, hideShaded, classFilter]);

  // Auto-select first visible class if nothing selected
  useEffect(() => {
    if (
      visibleClasses.length > 0 &&
      (!selectedClassName ||
        !report.classes.some((c) => c.name === selectedClassName))
    ) {
      setSelectedClassName(visibleClasses[0].name);
      setSelectedMethodIdx(0);
    }
  }, [visibleClasses, selectedClassName, report.classes]);

  const packageGroups = useMemo(() => {
    const map = new Map<string, ClassDetail[]>();
    for (const c of visibleClasses) {
      const list = map.get(c.package_name) ?? [];
      list.push(c);
      map.set(c.package_name, list);
    }
    return Array.from(map.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  }, [visibleClasses]);

  const stubClass = useMemo(
    () => report.classes.find((c) => c.name === selectedClassName) ?? null,
    [report.classes, selectedClassName]
  );

  const classCacheKey = selectedClassName
    ? `${report.metadata.file_path}::${selectedClassName}`
    : null;

  const activeClass = useMemo(() => {
    if (!stubClass) return null;
    if (classCacheKey && loadedClasses[classCacheKey]) {
      return loadedClasses[classCacheKey];
    }
    return stubClass;
  }, [stubClass, classCacheKey, loadedClasses]);

  // Lazy-load full class bytecode/methods/strings on demand when stub was compacted for IPC
  useEffect(() => {
    if (!stubClass || !classCacheKey || !selectedClassName) return;
    if (loadedClasses[classCacheKey]) return;
    if (!isTauriRuntime() || !report.metadata.file_path) return;

    const looksCompacted =
      stubClass.methods.length === 0 &&
      stubClass.fields.length === 0 &&
      stubClass.constant_strings.length === 0;
    if (!looksCompacted) return;

    let cancelled = false;
    setLoadingClassKey(classCacheKey);
    inspectClass(report.metadata.file_path, selectedClassName)
      .then((detail) => {
        if (cancelled) return;
        setLoadedClasses((prev) => ({ ...prev, [classCacheKey]: detail }));
        if (
          focusTarget &&
          focusTarget.className === selectedClassName &&
          focusTarget.methodName
        ) {
          const exactIdx = focusTarget.descriptor
            ? detail.methods.findIndex(
                (m) =>
                  m.name === focusTarget.methodName &&
                  m.descriptor === focusTarget.descriptor
              )
            : -1;
          if (exactIdx >= 0) {
            setSelectedMethodIdx(exactIdx);
          } else {
            const nameIdx = detail.methods.findIndex(
              (m) => m.name === focusTarget.methodName
            );
            setSelectedMethodIdx(nameIdx >= 0 ? nameIdx : 0);
          }
        }
      })
      .catch(() => {
        // Keep stub gracefully if class file cannot be re-read
      })
      .finally(() => {
        if (!cancelled) {
          setLoadingClassKey((cur) => (cur === classCacheKey ? null : cur));
        }
      });

    return () => {
      cancelled = true;
    };
  }, [
    stubClass,
    classCacheKey,
    selectedClassName,
    loadedClasses,
    report.metadata.file_path,
    focusTarget,
  ]);

  const activeMethod = activeClass?.methods[selectedMethodIdx] ?? null;

  const filteredStrings = useMemo(() => {
    if (!activeClass) return [];
    const q = stringQuery.trim().toLowerCase();
    if (!q) return activeClass.constant_strings;
    return activeClass.constant_strings.filter((s) =>
      s.toLowerCase().includes(q)
    );
  }, [activeClass, stringQuery]);

  return (
    <div className="h-full flex min-h-0">
      {/* Left Package / Class Tree */}
      <div className="w-72 shrink-0 bg-[#111827] border-r border-[#1E293B] flex flex-col min-h-0">
        <div className="p-2.5 border-b border-[#1E293B] space-y-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={classFilter}
              onChange={(e) => setClassFilter(e.target.value)}
              placeholder={dict.searchClassPlaceholder}
              className="w-full h-7 pl-8 pr-2 rounded bg-[#0B0F17] border border-[#1E293B] focus:border-emerald-500/60 focus:outline-none text-xs text-slate-200 placeholder:text-slate-500"
            />
          </div>
          <label className="flex items-center justify-between text-xs text-slate-400 cursor-pointer select-none">
            <span className="flex items-center gap-1.5">
              <input
                type="checkbox"
                checked={hideShaded}
                onChange={(e) => setHideShaded(e.target.checked)}
                className="accent-emerald-500 rounded"
              />
              <span>{dict.hideShadedClasses}</span>
            </span>
            <span className="font-mono text-[10.5px] text-slate-500">
              {visibleClasses.length}
            </span>
          </label>
        </div>

        <div className="flex-1 overflow-y-auto p-1.5 space-y-1">
          {packageGroups.map(([pkg, classes]) => {
            const collapsed = !!collapsedPkgs[pkg];
            return (
              <div key={pkg}>
                <button
                  type="button"
                  onClick={() =>
                    setCollapsedPkgs((prev) => ({ ...prev, [pkg]: !prev[pkg] }))
                  }
                  className="w-full px-1.5 py-1 rounded hover:bg-[#151C2C] flex items-center gap-1.5 text-left text-[11.5px] font-mono text-slate-400 cursor-pointer"
                >
                  {collapsed ? (
                    <ChevronRight className="w-3.5 h-3.5 shrink-0 text-slate-500" />
                  ) : (
                    <ChevronDown className="w-3.5 h-3.5 shrink-0 text-slate-500" />
                  )}
                  <Folder className="w-3.5 h-3.5 shrink-0 text-emerald-500/70" />
                  <span className="truncate flex-1">{pkg}</span>
                  <span className="text-[10px] text-slate-600">
                    {classes.length}
                  </span>
                </button>

                {!collapsed && (
                  <div className="pl-4 mt-0.5 space-y-0.5">
                    {classes.map((cls) => {
                      const selected = cls.name === selectedClassName;
                      const fCount = findingsByClass[cls.name] || 0;
                      return (
                        <button
                          key={cls.name}
                          type="button"
                          onClick={() => {
                            setSelectedClassName(cls.name);
                            setSelectedMethodIdx(0);
                          }}
                          className={`w-full px-2 py-1 rounded text-left text-xs font-mono flex items-center justify-between gap-1.5 cursor-pointer ${
                            selected
                              ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/40"
                              : "text-slate-300 hover:bg-[#151C2C] border border-transparent"
                          }`}
                        >
                          <span className="flex items-center gap-1.5 min-w-0">
                            <FileCode className="w-3.5 h-3.5 shrink-0 text-slate-500" />
                            <span className="truncate">{cls.simple_name}</span>
                          </span>
                          <span className="flex items-center gap-1 shrink-0">
                            {cls.decoded_strings.some((d) => d.suspicious) && (
                              <Sparkles className="w-3 h-3 text-amber-400" />
                            )}
                            {fCount > 0 && (
                              <span className="px-1.5 py-0.2 rounded-full bg-rose-500/20 text-rose-400 text-[10px] font-bold">
                                {fCount}
                              </span>
                            )}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Right Class Detail Pane */}
      <div className="flex-1 flex flex-col min-w-0 min-h-0 bg-[#0B0F17]">
        {!activeClass ? (
          <div className="flex-1 flex flex-col items-center justify-center text-slate-500 text-xs">
            <Code2 className="w-8 h-8 mb-2 text-slate-600" />
            <p>{dict.selectClassPrompt}</p>
          </div>
        ) : (
          <>
            {/* Class Header */}
            <div className="px-4 py-3 bg-[#111827] border-b border-[#1E293B] shrink-0">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono text-xs min-w-0">
                  <span className="text-emerald-400 mr-1.5">
                    {activeClass.access_flags.join(" ") || "class"}
                  </span>
                  <span className="text-slate-100 font-semibold text-[13px] break-all">
                    {activeClass.name.replace(/\//g, ".")}
                  </span>
                  {activeClass.super_name &&
                    activeClass.super_name !== "java/lang/Object" && (
                      <span className="text-slate-400 ml-1.5">
                        extends {activeClass.super_name.replace(/\//g, ".")}
                      </span>
                    )}
                </div>
                <div className="flex items-center gap-2 text-[11px] font-mono">
                  <span className="px-2 py-0.5 rounded bg-[#151C2C] border border-[#1E293B] text-slate-400">
                    {javaVersionLabel(activeClass.major_version)}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-[#151C2C] border border-[#1E293B] text-slate-400">
                    H={activeClass.entropy.toFixed(2)}
                  </span>
                  {activeClass.is_shaded && (
                    <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                      {activeClass.shaded_library ?? dict.shadedBadge}
                    </span>
                  )}
                  {loadingClassKey === classCacheKey && (
                    <span className="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">
                      Loading...
                    </span>
                  )}
                </div>
              </div>

              {activeClass.interfaces.length > 0 && (
                <div className="text-[11px] font-mono text-slate-500 mt-1 break-all">
                  implements{" "}
                  {activeClass.interfaces
                    .map((i) => i.replace(/\//g, "."))
                    .join(", ")}
                </div>
              )}

              {activeClass.obfuscation_signals.length > 0 && (
                <div className="mt-2 px-2.5 py-1.5 rounded bg-amber-500/10 border border-amber-500/30 text-[11.5px] text-amber-300 flex items-center gap-2">
                  <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                  <span>{activeClass.obfuscation_signals.join(" | ")}</span>
                </div>
              )}

              {/* Sub-tabs */}
              <div className="flex items-center gap-1 mt-3">
                {(
                  [
                    [
                      "methods",
                      `${dict.subTabMethods} (${activeClass.methods.length})`,
                    ],
                    [
                      "fields",
                      `${dict.subTabFields} (${activeClass.fields.length})`,
                    ],
                    [
                      "strings",
                      `${dict.subTabStrings} (${activeClass.constant_strings.length})`,
                    ],
                    [
                      "decoded",
                      `${dict.subTabDecoded} (${activeClass.decoded_strings.length})`,
                    ],
                  ] as Array<[InspectorSubTab, string]>
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setSubTab(id)}
                    className={`px-2.5 py-1 rounded text-xs font-medium border cursor-pointer ${
                      subTab === id
                        ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                        : "bg-[#151C2C] text-slate-400 border-[#1E293B] hover:text-slate-200"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {/* Sub-tab Body */}
            <div className="flex-1 min-h-0 overflow-hidden">
              {subTab === "methods" && (
                <div className="h-full flex min-h-0">
                  {/* Method List */}
                  <div className="w-72 shrink-0 border-r border-[#1E293B] bg-[#111827]/60 overflow-y-auto p-2 space-y-1">
                    {activeClass.methods.map((m, idx) => {
                      const active = idx === selectedMethodIdx;
                      return (
                        <button
                          key={`${m.name}-${m.descriptor}-${idx}`}
                          type="button"
                          onClick={() => setSelectedMethodIdx(idx)}
                          className={`w-full text-left px-2.5 py-2 rounded border font-mono text-xs cursor-pointer ${
                            active
                              ? "bg-[#151C2C] border-emerald-500/50 text-emerald-300"
                              : "bg-transparent border-transparent hover:bg-[#151C2C]/60 text-slate-300"
                          }`}
                        >
                          <div className="font-semibold truncate flex items-center justify-between gap-1">
                            <span className="truncate">{m.name}</span>
                            {m.is_native && (
                              <span className="px-1 rounded bg-rose-500/20 text-rose-400 text-[9.5px]">
                                native
                              </span>
                            )}
                          </div>
                          <div className="text-[10.5px] text-slate-500 truncate mt-0.5">
                            {m.descriptor}
                          </div>
                          <div className="text-[10px] text-slate-500 mt-1">
                            {m.instruction_count} ops | {m.calls.length} calls
                          </div>
                        </button>
                      );
                    })}
                  </div>

                  {/* Method Disassembly & Invocations */}
                  <div className="flex-1 overflow-y-auto p-4 space-y-4">
                    {activeMethod && (
                      <>
                        <div className="bg-[#111827] border border-[#1E293B] rounded-lg p-3">
                          <div className="font-mono text-xs text-slate-200 break-all">
                            <span className="text-emerald-400 mr-1.5">
                              {activeMethod.access_flags.join(" ")}
                            </span>
                            <span className="font-bold">
                              {activeMethod.name}
                            </span>
                            <span className="text-slate-400">
                              {activeMethod.descriptor}
                            </span>
                          </div>
                          {activeMethod.annotations.length > 0 && (
                            <div className="mt-1.5 flex flex-wrap gap-1.5">
                              {activeMethod.annotations.map((a, i) => (
                                <span
                                  key={i}
                                  className="px-1.5 py-0.5 rounded bg-amber-500/10 text-amber-300 font-mono text-[10.5px]"
                                >
                                  {a}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>

                        {/* Notable Calls */}
                        {activeMethod.calls.length > 0 && (
                          <div className="bg-[#111827] border border-[#1E293B] rounded-lg p-3">
                            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
                              <Terminal className="w-3.5 h-3.5 text-emerald-400" />
                              <span>
                                {dict.notableCalls} ({activeMethod.calls.length})
                              </span>
                            </div>
                            <div className="space-y-1 max-h-48 overflow-y-auto">
                              {activeMethod.calls.map((c, idx) => {
                                const sig = `${c.owner}.${c.name}:${c.descriptor}`;
                                const hot =
                                  c.name === "setOp" ||
                                  c.name === "exec" ||
                                  c.owner.includes("ProcessBuilder") ||
                                  c.owner.includes("URLClassLoader") ||
                                  c.name === "defineClass";
                                return (
                                  <div
                                    key={idx}
                                    className={`px-2 py-1 rounded font-mono text-[11px] break-all ${
                                      hot
                                        ? "bg-rose-500/15 text-rose-300 border border-rose-500/30"
                                        : "bg-[#0B0F17] text-slate-300"
                                    }`}
                                  >
                                    <span className="text-emerald-400 mr-2">
                                      {c.opcode}
                                    </span>
                                    <span>{sig}</span>
                                  </div>
                                );
                              })}
                            </div>
                          </div>
                        )}

                        {/* Pseudo-Disassembly */}
                        <div className="bg-[#111827] border border-[#1E293B] rounded-lg p-3">
                          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-2">
                            {dict.disassembly}
                          </div>
                          {activeMethod.disassembly.length === 0 ? (
                            <p className="text-xs text-slate-500 font-mono">
                              (abstract / native / no Code attribute)
                            </p>
                          ) : (
                            <pre className="bg-[#0B0F17] border border-[#1E293B] rounded p-3 font-mono text-[11.5px] leading-relaxed text-slate-300 overflow-x-auto">
                              {activeMethod.disassembly.join("\n")}
                            </pre>
                          )}
                        </div>
                      </>
                    )}
                  </div>
                </div>
              )}

              {subTab === "fields" && (
                <div className="h-full overflow-y-auto p-4">
                  <div className="bg-[#111827] border border-[#1E293B] rounded-lg divide-y divide-[#1E293B]">
                    {activeClass.fields.length === 0 ? (
                      <div className="p-6 text-center text-xs text-slate-500">
                        {dict.emptyList}
                      </div>
                    ) : (
                      activeClass.fields.map((f, idx) => (
                        <div
                          key={idx}
                          className="px-3.5 py-2 font-mono text-xs flex items-center justify-between gap-4"
                        >
                          <span className="text-slate-200">
                            <span className="text-emerald-400 mr-2">
                              {f.access_flags.join(" ")}
                            </span>
                            {f.name}
                          </span>
                          <span className="text-slate-400">{f.descriptor}</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}

              {subTab === "strings" && (
                <div className="h-full flex flex-col p-4 gap-3 min-h-0">
                  <input
                    type="text"
                    value={stringQuery}
                    onChange={(e) => setStringQuery(e.target.value)}
                    placeholder="Filter constant strings..."
                    className="h-8 px-3 rounded bg-[#111827] border border-[#1E293B] focus:border-emerald-500/60 focus:outline-none text-xs text-slate-200 font-mono"
                  />
                  <div className="flex-1 overflow-y-auto bg-[#111827] border border-[#1E293B] rounded-lg divide-y divide-[#1E293B]">
                    {filteredStrings.length === 0 ? (
                      <div className="p-6 text-center text-xs text-slate-500">
                        {dict.emptyList}
                      </div>
                    ) : (
                      filteredStrings.map((s, idx) => (
                        <div
                          key={idx}
                          className="px-3 py-1.5 font-mono text-[11.5px] text-slate-300 break-all hover:bg-[#151C2C]"
                        >
                          {s}
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}

              {subTab === "decoded" && (
                <div className="h-full overflow-y-auto p-4 space-y-2">
                  {activeClass.decoded_strings.length === 0 ? (
                    <div className="p-8 text-center bg-[#111827] border border-[#1E293B] rounded-lg text-xs text-slate-500">
                      <KeyRound className="w-7 h-7 mx-auto mb-2 text-slate-600" />
                      <p>{dict.noDecodedStrings}</p>
                    </div>
                  ) : (
                    activeClass.decoded_strings.map((d, idx) => (
                      <div
                        key={idx}
                        className={`rounded-lg border p-3 font-mono text-xs space-y-1.5 ${
                          d.suspicious
                            ? "bg-rose-500/5 border-rose-500/40"
                            : "bg-[#111827] border-[#1E293B]"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="px-1.5 py-0.5 rounded bg-[#151C2C] border border-[#1E293B] text-[10.5px] uppercase text-emerald-400">
                              {d.encoding}
                            </span>
                            {d.method_name && (
                              <span className="text-[11px] text-slate-400">
                                {d.method_name}()
                              </span>
                            )}
                          </div>
                          {d.suspicious && (
                            <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-400 border border-rose-500/40 text-[10.5px] font-sans font-semibold">
                              {dict.suspiciousTag}
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-slate-500 break-all">
                          Raw: {d.raw_preview}
                        </div>
                        <div className="text-slate-100 bg-[#0B0F17] border border-[#1E293B] rounded px-2.5 py-1.5 break-all">
                          {d.decoded}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
