import React from "react";
import {
  AlertTriangle,
  Download,
  FolderSearch,
  KeyRound,
  RefreshCw,
  Shield,
  Sparkles,
} from "lucide-react";
import type { ScanResult, TargetInfo } from "../types";

interface OverviewHeaderProps {
  targets: TargetInfo[];
  selectedTargetId: string;
  customTargetPath: string;
  scan: ScanResult | null;
  loading: boolean;
  hasEnvOverrides: boolean;
  unsavedPatchCount: number;
  geminiKeySet: boolean;
  geminiEnvConfigured: boolean;
  geminiModel: string;
  onSelectTarget: (id: string) => void;
  onRescan: () => void;
  onOpenScanModal: () => void;
  onOpenExportModal: () => void;
  onOpenSettingsModal: () => void;
}

export const OverviewHeader: React.FC<OverviewHeaderProps> = ({
  targets,
  selectedTargetId,
  customTargetPath,
  scan,
  loading,
  hasEnvOverrides,
  unsavedPatchCount,
  geminiKeySet,
  geminiEnvConfigured,
  geminiModel,
  onSelectTarget,
  onRescan,
  onOpenScanModal,
  onOpenExportModal,
  onOpenSettingsModal,
}) => {
  const geminiReady = geminiKeySet || geminiEnvConfigured || scan?.llm_mode === "gemini";

  return (
    <header className="border-b border-slate-800/80 bg-[#080d1a]/95 backdrop-blur sticky top-0 z-30">
      <div className="max-w-[1680px] mx-auto px-4 sm:px-6 py-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          {/* Brand + Engine Status */}
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="h-8 w-8 rounded-xl bg-gradient-to-br from-cyan-500/20 to-indigo-500/20 border border-cyan-500/40 flex items-center justify-center shrink-0">
              <Shield className="h-4 w-4 text-cyan-400" />
            </div>
            <div className="flex items-center gap-2 flex-wrap min-w-0">
              <h1 className="text-sm sm:text-base font-semibold tracking-tight text-white">
                TriageGraph
              </h1>
              <span
                className={`text-[11px] font-mono px-2 py-0.5 rounded-full border inline-flex items-center gap-1 ${
                  geminiReady
                    ? "bg-violet-500/15 text-violet-300 border-violet-500/35"
                    : "bg-slate-800/90 text-slate-300 border-slate-700"
                }`}
              >
                <Sparkles className="h-3 w-3" />
                {geminiReady ? geminiModel : "Offline Z3"}
              </span>
              {hasEnvOverrides && (
                <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/40 inline-flex items-center gap-1">
                  <AlertTriangle className="h-3 w-3" />
                  Env Drift
                </span>
              )}
              {unsavedPatchCount > 0 && (
                <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/35">
                  {unsavedPatchCount} unsaved edit{unsavedPatchCount > 1 ? "s" : ""}
                </span>
              )}
            </div>
          </div>

          {/* Target + Actions */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center bg-slate-900/90 border border-slate-700/80 rounded-lg px-2.5 py-1.5">
              <span className="text-[11px] uppercase tracking-wider text-slate-400 mr-2 font-medium hidden sm:inline">
                Target
              </span>
              <select
                value={customTargetPath ? "__custom_path__" : selectedTargetId}
                onChange={(e) => {
                  if (e.target.value !== "__custom_path__") {
                    onSelectTarget(e.target.value);
                  }
                }}
                aria-label="Select target repository"
                className="bg-transparent text-xs font-medium text-slate-100 cursor-pointer pr-1 max-w-[200px] sm:max-w-[260px] truncate rounded"
              >
                {targets.map((t) => (
                  <option key={t.id} value={t.id} className="bg-slate-900">
                    {t.name}
                  </option>
                ))}
                {customTargetPath && (
                  <option value="__custom_path__" className="bg-slate-900">
                    Local: {customTargetPath}
                  </option>
                )}
              </select>
            </div>

            <button
              onClick={onOpenScanModal}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700/80 transition cursor-pointer"
            >
              <FolderSearch className="h-3.5 w-3.5 text-cyan-400" />
              <span className="hidden sm:inline">Scan</span>
            </button>

            <button
              onClick={onOpenExportModal}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700/80 transition cursor-pointer"
            >
              <Download className="h-3.5 w-3.5 text-emerald-400" />
              <span className="hidden sm:inline">Export</span>
            </button>

            <button
              onClick={onOpenSettingsModal}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium border transition cursor-pointer ${
                geminiReady
                  ? "bg-violet-500/15 text-violet-200 border-violet-500/40 hover:bg-violet-500/25"
                  : "bg-slate-900 text-slate-300 border-slate-700/80 hover:bg-slate-800"
              }`}
              title={
                geminiKeySet
                  ? "Using session Gemini key"
                  : geminiEnvConfigured
                  ? "Using GEMINI_API_KEY from .env"
                  : "Configure Gemini API Key"
              }
            >
              <KeyRound className="h-3.5 w-3.5" />
              <span className="hidden md:inline">
                {geminiKeySet ? "Key Set" : geminiEnvConfigured ? ".env Key" : "API Key"}
              </span>
            </button>

            <button
              onClick={onRescan}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition disabled:opacity-50 cursor-pointer"
              title="Re-run AST + Z3 verification (preserves current edits & env overrides)"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              {loading ? "Proving..." : "Re-Verify"}
            </button>
          </div>
        </div>
      </div>
    </header>
  );
};
