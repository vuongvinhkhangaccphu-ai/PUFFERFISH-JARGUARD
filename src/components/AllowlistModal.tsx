import { ShieldCheck, Trash2, X } from "lucide-react";
import type { Dictionary } from "../i18n/translations";
import type { AllowlistConfig } from "../types/jarguard";

interface AllowlistModalProps {
  dict: Dictionary;
  allowlist: AllowlistConfig;
  configDir: string;
  onRemove: (kind: "hash" | "rule" | "finding", value: string) => void;
  onClose: () => void;
}

export function AllowlistModal({
  dict,
  allowlist,
  configDir,
  onRemove,
  onClose,
}: AllowlistModalProps) {
  return (
    <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
      <div className="w-full max-w-2xl bg-[#111827] border border-[#1E293B] rounded-lg shadow-2xl flex flex-col max-h-[82vh]">
        <div className="px-4 py-3 border-b border-[#1E293B] flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-slate-100">
              {dict.allowlistTitle}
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

        <div className="p-4 overflow-y-auto space-y-4">
          <div className="text-xs text-slate-400 space-y-1">
            <p>{dict.allowlistDesc}</p>
            {configDir && (
              <div className="font-mono text-[11px] text-slate-500 bg-[#0B0F17] border border-[#1E293B] rounded px-2.5 py-1.5">
                {configDir}
              </div>
            )}
          </div>

          <AllowlistSection
            title={dict.trustedHashes}
            emptyLabel={dict.emptyList}
            items={allowlist.trusted_hashes}
            onRemove={(v) => onRemove("hash", v)}
          />
          <AllowlistSection
            title={dict.ignoredRules}
            emptyLabel={dict.emptyList}
            items={allowlist.ignored_rule_ids}
            onRemove={(v) => onRemove("rule", v)}
          />
          <AllowlistSection
            title={dict.ignoredFindings}
            emptyLabel={dict.emptyList}
            items={allowlist.ignored_finding_keys}
            onRemove={(v) => onRemove("finding", v)}
          />
        </div>

        <div className="px-4 py-2.5 border-t border-[#1E293B] flex justify-end">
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
