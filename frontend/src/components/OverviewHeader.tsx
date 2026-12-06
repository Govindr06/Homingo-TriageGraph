import React from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Download,
  FolderSearch,
  KeyRound,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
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
  geminiKeySet: boolean;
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
  geminiKeySet,
  geminiModel,
  onSelectTarget,
  onRescan,
  onOpenScanModal,
  onOpenExportModal,
  onOpenSettingsModal,
}) => {
  const m = scan?.metrics;

  return (
    <header className="border-b border-slate-800/80 bg-[#080d1a]/95 backdrop-blur sticky top-0 z-30">
      <div className="max-w-[1680px] mx-auto px-4 sm:px-6 py-3">
        {/* Top Row: Brand, Target Switcher, Actions */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="h-9 w-9 rounded-xl bg-gradient-to-br from-cyan-500/20 to-indigo-500/20 border border-cyan-500/40 flex items-center justify-center shadow-lg shadow-cyan-950/40">
              <Shield className="h-5 w-5 text-cyan-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-semibold tracking-tight text-white">
                  TriageGraph
                </h1>
                <span className="text-[11px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">
                  AST + Z3 SMT
                </span>
                {scan && (
                  <span
                    className={`text-[11px] font-mono px-2 py-0.5 rounded-full border flex items-center gap-1 ${
                      scan.llm_mode === "gemini"
                        ? "bg-violet-500/15 text-violet-300 border-violet-500/35"
                        : "bg-slate-800 text-slate-300 border-slate-700"
                    }`}
                  >
                    <Sparkles className="h-3 w-3" />
                    {scan.llm_mode === "gemini"
                      ? `${geminiModel} Active`
                      : "Deterministic Compiler"}
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-400">
                Neuro-Symbolic CVE Reachability &amp; Formal Proof Verification
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Target Repo Selector */}
            <div className="flex items-center bg-slate-900/90 border border-slate-700/80 rounded-lg px-2.5 py-1.5">
              <span className="text-[11px] uppercase tracking-wider text-slate-400 mr-2 font-medium">
                Target
              </span>
              <select
                value={customTargetPath ? "__custom_path__" : selectedTargetId}
                onChange={(e) => {
                  if (e.target.value !== "__custom_path__") {
                    onSelectTarget(e.target.value);
                  }
                }}
                className="bg-transparent text-xs font-medium text-slate-100 focus:outline-none cursor-pointer pr-2"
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

            {hasEnvOverrides && (
              <span className="text-[11px] font-mono px-2.5 py-1.5 rounded-lg bg-amber-500/15 text-amber-300 border border-amber-500/40 flex items-center gap-1.5">
                <AlertTriangle className="h-3.5 w-3.5" />
                What-If Env Active
              </span>
            )}

            <button
              onClick={onOpenScanModal}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700/80 transition cursor-pointer"
            >
              <FolderSearch className="h-3.5 w-3.5 text-cyan-400" />
              Scan Repo / Code
            </button>

            <button
              onClick={onOpenExportModal}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700/80 transition cursor-pointer"
            >
              <Download className="h-3.5 w-3.5 text-emerald-400" />
              OpenVEX / SARIF / CI
            </button>

            <button
              onClick={onOpenSettingsModal}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition cursor-pointer ${
                geminiKeySet
                  ? "bg-violet-500/15 text-violet-200 border-violet-500/40 hover:bg-violet-500/25"
                  : "bg-slate-900 text-slate-300 border-slate-700/80 hover:bg-slate-800"
              }`}
            >
              <KeyRound className="h-3.5 w-3.5" />
              {geminiKeySet ? "Gemini Key Ready" : "API Key"}
            </button>

            <button
              onClick={onRescan}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              {loading ? "Proving..." : "Re-Verify"}
            </button>
          </div>
        </div>

        {/* Executive KPI Strip */}
        {m && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 mt-3">
            <div className="rounded-xl bg-slate-900/70 border border-slate-800 px-3 py-2">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>Noise Eliminated</span>
                <Activity className="h-3.5 w-3.5 text-cyan-400" />
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-lg font-bold font-mono text-cyan-300">
                  {m.noise_reduction_pct}%
                </span>
                <span className="text-[11px] text-slate-400">
                  {m.mitigated_count + m.unreachable_count}/{m.total_cves} safe
                </span>
              </div>
            </div>

            <div className="rounded-xl bg-rose-950/25 border border-rose-500/35 px-3 py-2">
              <div className="flex items-center justify-between text-[11px] text-rose-300">
                <span>Reachable (Z3 SAT)</span>
                <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-lg font-bold font-mono text-rose-400">
                  {m.reachable_count}
                </span>
                <span className="text-[11px] text-rose-300/70">
                  exploit witness
                </span>
              </div>
            </div>

            <div className="rounded-xl bg-emerald-950/20 border border-emerald-500/30 px-3 py-2">
              <div className="flex items-center justify-between text-[11px] text-emerald-300">
                <span>Mitigated (Z3 UNSAT)</span>
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-lg font-bold font-mono text-emerald-400">
                  {m.mitigated_count}
                </span>
                <span className="text-[11px] text-emerald-300/70">
                  guard/env proven
                </span>
              </div>
            </div>

            <div className="rounded-xl bg-slate-900/70 border border-slate-800 px-3 py-2">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>Unreachable (Dead)</span>
                <CheckCircle2 className="h-3.5 w-3.5 text-slate-400" />
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-lg font-bold font-mono text-slate-200">
                  {m.unreachable_count}
                </span>
                <span className="text-[11px] text-slate-400">0 paths</span>
              </div>
            </div>

            <div className="rounded-xl bg-slate-900/70 border border-slate-800 px-3 py-2">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>Call Graph Scope</span>
                <Cpu className="h-3.5 w-3.5 text-indigo-400" />
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-lg font-bold font-mono text-slate-100">
                  {m.total_functions}
                </span>
                <span className="text-[11px] text-slate-400">
                  fns · {m.total_entrypoints} routes
                </span>
              </div>
            </div>

            <div className="rounded-xl bg-slate-900/70 border border-slate-800 px-3 py-2">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>Z3 Solve &amp; Savings</span>
                <Clock className="h-3.5 w-3.5 text-amber-400" />
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-lg font-bold font-mono text-amber-300">
                  {m.z3_total_ms}ms
                </span>
                <span className="text-[11px] text-slate-400">
                  ~{m.estimated_hours_saved}h saved
                </span>
              </div>
            </div>
          </div>
        )}
      </div>
    </header>
  );
};
