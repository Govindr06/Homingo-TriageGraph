import React from "react";
import {
  AlertTriangle,
  Download,
  Flame,
  FolderSearch,
  KeyRound,
  MessageSquareText,
  RefreshCw,
  Shield,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { ScanResult, TargetInfo, ThreatLevel } from "../types";

const THREAT_BADGE: Record<ThreatLevel, { cls: string; label: string }> = {
  CRITICAL: {
    cls: "bg-rose-500/20 text-rose-200 border-rose-500/50 shadow-sm shadow-rose-950/60",
    label: "CRITICAL THREAT",
  },
  HIGH: {
    cls: "bg-amber-500/20 text-amber-200 border-amber-500/50",
    label: "HIGH THREAT",
  },
  MEDIUM: {
    cls: "bg-sky-500/15 text-sky-200 border-sky-500/40",
    label: "MEDIUM THREAT",
  },
  LOW: {
    cls: "bg-emerald-500/15 text-emerald-200 border-emerald-500/40",
    label: "LOW RESIDUAL",
  },
  NONE: {
    cls: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
    label: "SECURE",
  },
};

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
  copilotOpen: boolean;
  onSelectTarget: (id: string) => void;
  onRescan: () => void;
  onOpenScanModal: () => void;
  onOpenExportModal: () => void;
  onOpenSettingsModal: () => void;
  onToggleCopilot: () => void;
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
  copilotOpen,
  onSelectTarget,
  onRescan,
  onOpenScanModal,
  onOpenExportModal,
  onOpenSettingsModal,
  onToggleCopilot,
}) => {
  const geminiReady = geminiKeySet || geminiEnvConfigured || scan?.llm_mode === "gemini";
  const threatLevel: ThreatLevel = scan?.metrics.threat_level ?? "NONE";
  const riskScore = scan?.metrics.risk_score ?? 0;
  const threatMeta = THREAT_BADGE[threatLevel];

  return (
    <header className="border-b border-slate-800/90 bg-[#070b15]/95 backdrop-blur-md sticky top-0 z-30">
      <div className="max-w-[1720px] mx-auto px-4 sm:px-6 py-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          {/* Brand + Live Threat Gauge */}
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="h-8 w-8 rounded-xl bg-gradient-to-br from-cyan-400/20 via-indigo-500/20 to-emerald-400/10 border border-cyan-400/40 flex items-center justify-center shrink-0">
              <Shield className="h-4 w-4 text-cyan-300" aria-hidden="true" />
            </div>
            <div className="flex items-center gap-2 flex-wrap min-w-0">
              <h1 className="text-sm sm:text-base font-bold tracking-tight text-white">
                TriageGraph
              </h1>
              {scan && (
                <span
                  className={`text-[11px] font-mono font-semibold px-2.5 py-0.5 rounded-full border inline-flex items-center gap-1.5 tabular-nums ${threatMeta.cls}`}
                  title="Dynamic threat level computed from currently reachable Z3 SAT vulnerabilities"
                >
                  {threatLevel === "CRITICAL" || threatLevel === "HIGH" ? (
                    <Flame className="h-3 w-3" aria-hidden="true" />
                  ) : (
                    <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                  )}
                  {threatMeta.label} · {riskScore}/100
                </span>
              )}
              <span
                className={`text-[11px] font-mono px-2 py-0.5 rounded-full border inline-flex items-center gap-1 ${
                  geminiReady
                    ? "bg-violet-500/15 text-violet-200 border-violet-500/35"
                    : "bg-slate-900 text-slate-300 border-slate-700"
                }`}
              >
                <Sparkles className="h-3 w-3" aria-hidden="true" />
                {geminiReady ? geminiModel : "Offline Z3"}
              </span>
              {hasEnvOverrides && (
                <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/40 inline-flex items-center gap-1">
                  <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                  Env Drift
                </span>
              )}
              {unsavedPatchCount > 0 && (
                <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/35">
                  {unsavedPatchCount} unsaved
                </span>
              )}
            </div>
          </div>

          {/* Target + Actions */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center bg-[#0c1324] border border-slate-700/80 rounded-xl px-2.5 py-1.5">
              <span className="text-[10px] uppercase tracking-wider text-slate-400 mr-2 font-semibold hidden sm:inline">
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
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium bg-[#0c1324] hover:bg-slate-800 text-slate-200 border border-slate-700/80 transition cursor-pointer"
            >
              <FolderSearch className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
              <span className="hidden sm:inline">Scan Repo / URL</span>
            </button>

            <button
              onClick={onOpenExportModal}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium bg-[#0c1324] hover:bg-slate-800 text-slate-200 border border-slate-700/80 transition cursor-pointer"
            >
              <Download className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              <span className="hidden sm:inline">Export</span>
            </button>

            <button
              onClick={onOpenSettingsModal}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs font-medium border transition cursor-pointer ${
                geminiReady
                  ? "bg-violet-500/15 text-violet-200 border-violet-500/40 hover:bg-violet-500/25"
                  : "bg-[#0c1324] text-slate-300 border-slate-700/80 hover:bg-slate-800"
              }`}
              title={
                geminiKeySet
                  ? "Using session Gemini key"
                  : geminiEnvConfigured
                  ? "Using GEMINI_API_KEY from .env"
                  : "Configure Gemini API Key"
              }
            >
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden md:inline">
                {geminiKeySet ? "Key Set" : geminiEnvConfigured ? ".env Key" : "API Key"}
              </span>
            </button>

            <button
              onClick={onToggleCopilot}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border transition cursor-pointer ${
                copilotOpen
                  ? "bg-violet-500/20 text-violet-100 border-violet-400/60"
                  : "bg-[#0c1324] text-slate-200 border-slate-700/80 hover:bg-slate-800"
              }`}
              title="Open Proof-Grounded Security Copilot"
            >
              <MessageSquareText className="h-3.5 w-3.5 text-violet-400" aria-hidden="true" />
              <span className="hidden sm:inline">Copilot AI</span>
            </button>

            <button
              onClick={onRescan}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl text-xs font-semibold bg-cyan-400 hover:bg-cyan-300 text-slate-950 transition disabled:opacity-50 cursor-pointer"
              title="Re-run AST + Z3 verification (preserves current edits & env overrides)"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
              {loading ? "Proving..." : "Re-Verify"}
            </button>
          </div>
        </div>
      </div>
    </header>
  );
};
