import React, { useState } from "react";
import {
  ArrowRight,
  ChevronDown,
  ChevronUp,
  Filter,
  GitBranch,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { ScanMetrics } from "../types";

interface EliminationFunnelProps {
  metrics: ScanMetrics;
  onFilterReachable?: () => void;
}

export const EliminationFunnel: React.FC<EliminationFunnelProps> = ({
  metrics,
  onFilterReachable,
}) => {
  const [expanded, setExpanded] = useState(false);
  const total = Math.max(1, metrics.total_cves);
  const afterCallGraph = metrics.total_cves - metrics.unreachable_count;

  const deadPct = Math.round((metrics.unreachable_count / total) * 100);
  const mitPct = Math.round((metrics.mitigated_count / total) * 100);
  const reachPct =
    metrics.reachable_count > 0
      ? Math.max(4, Math.round((metrics.reachable_count / total) * 100))
      : 0;

  return (
    <div className="mb-4 rounded-2xl border border-slate-800/90 bg-[#0a1122] shadow-md shadow-black/25 overflow-hidden">
      <div className="p-3 grid grid-cols-2 lg:grid-cols-5 gap-2.5 items-stretch">
        <div className="rounded-xl bg-slate-950/75 border border-slate-800/90 px-3.5 py-2.5 flex flex-col justify-between">
          <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
            Manifest CVEs
          </span>
          <div className="mt-1 flex items-baseline justify-between gap-2">
            <span className="text-lg font-bold font-mono text-white tabular-nums">
              {metrics.total_cves}
            </span>
            <span className="text-[11px] text-slate-400">Flagged by SCA</span>
          </div>
        </div>

        <div className="rounded-xl bg-slate-950/75 border border-slate-800/90 px-3.5 py-2.5 flex flex-col justify-between">
          <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
            Dead / Unreachable
          </span>
          <div className="mt-1 flex items-baseline justify-between gap-2">
            <span className="text-lg font-bold font-mono text-slate-200 tabular-nums">
              {metrics.unreachable_count}
            </span>
            <span className="text-[11px] text-slate-400">{deadPct}% dropped</span>
          </div>
        </div>

        <div className="rounded-xl bg-emerald-950/20 border border-emerald-500/30 px-3.5 py-2.5 flex flex-col justify-between">
          <span className="text-[10px] font-mono uppercase tracking-wider text-emerald-300">
            Guarded (UNSAT)
          </span>
          <div className="mt-1 flex items-baseline justify-between gap-2">
            <span className="text-lg font-bold font-mono text-emerald-300 tabular-nums">
              {metrics.mitigated_count}
            </span>
            <span className="text-[11px] text-emerald-200/80">
              {mitPct}% proven safe
            </span>
          </div>
        </div>

        <button
          type="button"
          onClick={onFilterReachable}
          className={`text-left rounded-xl px-3.5 py-2.5 border flex flex-col justify-between transition cursor-pointer ${
            metrics.reachable_count > 0
              ? "bg-rose-950/30 hover:bg-rose-950/45 border-rose-500/45"
              : "bg-emerald-950/25 border-emerald-500/40"
          }`}
          title="Focus exploitable vulnerabilities"
        >
          <span
            className={`text-[10px] font-mono uppercase tracking-wider ${
              metrics.reachable_count > 0 ? "text-rose-300" : "text-emerald-300"
            }`}
          >
            Exploitable (SAT)
          </span>
          <div className="mt-1 flex items-baseline justify-between gap-2">
            <span
              className={`text-lg font-bold font-mono tabular-nums ${
                metrics.reachable_count > 0 ? "text-rose-400" : "text-emerald-400"
              }`}
            >
              {metrics.reachable_count}
            </span>
            <span className="text-[11px] text-slate-300 underline">
              {metrics.reachable_count > 0 ? "Fix now →" : "All clear"}
            </span>
          </div>
        </button>

        <div className="col-span-2 lg:col-span-1 rounded-xl bg-cyan-950/20 border border-cyan-500/30 px-3.5 py-2.5 flex flex-col justify-between">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[10px] font-mono uppercase tracking-wider text-cyan-300">
              Noise Removed
            </span>
            <button
              onClick={() => setExpanded((v) => !v)}
              className="inline-flex items-center gap-1 text-[10px] font-mono text-slate-300 hover:text-white cursor-pointer"
            >
              <Filter className="h-3 w-3 text-cyan-400" />
              {expanded ? "Hide" : "Pipeline"}
              {expanded ? (
                <ChevronUp className="h-3 w-3" />
              ) : (
                <ChevronDown className="h-3 w-3" />
              )}
            </button>
          </div>
          <div className="mt-1 flex items-baseline justify-between gap-2">
            <span className="text-lg font-bold font-mono text-cyan-300 tabular-nums">
              {metrics.noise_reduction_pct}%
            </span>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              Z3 {metrics.z3_total_ms}ms
            </span>
          </div>
        </div>
      </div>

      {expanded && (
        <div className="px-4 pb-3.5 pt-1 space-y-3 border-t border-slate-800/70">
          {/* 4-Stage Visual Funnel */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5 items-stretch pt-2">
            {/* Stage 1: Legacy Scanner */}
            <div className="rounded-xl bg-slate-950/75 border border-slate-800 p-3 flex flex-col justify-between">
              <div className="flex items-center justify-between text-[10px] font-mono uppercase text-slate-400">
                <span>1. Regular SCA Scanner</span>
                <span className="text-rose-300">Noisy</span>
              </div>
              <div className="mt-1.5 flex items-baseline justify-between">
                <span className="text-xl font-bold font-mono text-slate-100">
                  {metrics.total_cves} CVEs
                </span>
                <span className="text-[11px] text-slate-500">
                  Dependabot / Trivy
                </span>
              </div>
              <p className="text-[11px] text-slate-400 mt-1">
                Flags every package in manifest regardless of code paths.
              </p>
            </div>

            {/* Stage 2: AST Dead Code Filter */}
            <div className="rounded-xl bg-slate-950/75 border border-slate-800 p-3 flex flex-col justify-between relative">
              <ArrowRight className="hidden md:block h-4 w-4 text-slate-600 absolute -left-3.5 top-1/2 -translate-y-1/2" />
              <div className="flex items-center justify-between text-[10px] font-mono uppercase text-slate-400">
                <span className="flex items-center gap-1">
                  <GitBranch className="h-3 w-3 text-cyan-400" />
                  2. AST Call Graph
                </span>
                <span className="text-slate-300">-{metrics.unreachable_count}</span>
              </div>
              <div className="mt-1.5 flex items-baseline justify-between">
                <span className="text-xl font-bold font-mono text-cyan-300">
                  {afterCallGraph} Paths
                </span>
                <span className="text-[11px] text-slate-400">
                  {deadPct}% dead code
                </span>
              </div>
              <p className="text-[11px] text-slate-400 mt-1">
                Drops unused symbols &amp; dev-only scripts (0 prod routes).
              </p>
            </div>

            {/* Stage 3: Z3 SMT Guard & Config Prover */}
            <div className="rounded-xl bg-emerald-950/20 border border-emerald-500/30 p-3 flex flex-col justify-between relative">
              <ArrowRight className="hidden md:block h-4 w-4 text-slate-600 absolute -left-3.5 top-1/2 -translate-y-1/2" />
              <div className="flex items-center justify-between text-[10px] font-mono uppercase text-emerald-300">
                <span className="flex items-center gap-1">
                  <ShieldCheck className="h-3 w-3" />
                  3. Z3 Formal Prover
                </span>
                <span>-{metrics.mitigated_count} UNSAT</span>
              </div>
              <div className="mt-1.5 flex items-baseline justify-between">
                <span className="text-xl font-bold font-mono text-emerald-400">
                  {metrics.mitigated_count} Blocked
                </span>
                <span className="text-[11px] text-emerald-300/70">
                  {mitPct}% proven safe
                </span>
              </div>
              <p className="text-[11px] text-emerald-100/75 mt-1">
                Even regular SAST misses that code guards / <code className="text-emerald-300">prod.env</code> block these!
              </p>
            </div>

            {/* Stage 4: Truly Exploitable Now */}
            <button
              type="button"
              onClick={onFilterReachable}
              className="text-left rounded-xl bg-rose-950/30 hover:bg-rose-950/45 border border-rose-500/45 p-3 flex flex-col justify-between relative transition cursor-pointer"
            >
              <ArrowRight className="hidden md:block h-4 w-4 text-slate-600 absolute -left-3.5 top-1/2 -translate-y-1/2" />
              <div className="flex items-center justify-between text-[10px] font-mono uppercase text-rose-300">
                <span className="flex items-center gap-1">
                  <ShieldAlert className="h-3 w-3" />
                  4. Actionable Now
                </span>
                <span className="flex items-center gap-1">
                  <Sparkles className="h-3 w-3" /> SAT Witness
                </span>
              </div>
              <div className="mt-1.5 flex items-baseline justify-between">
                <span className="text-xl font-bold font-mono text-rose-400">
                  {metrics.reachable_count} Exploitable
                </span>
                <span className="text-[11px] text-rose-200 underline">
                  Inspect &amp; Fix →
                </span>
              </div>
              <p className="text-[11px] text-rose-100/80 mt-1">
                Concrete attack route + 1-click Z3-verified patch ready.
              </p>
            </button>
          </div>

          {/* Stacked Proportion Bar */}
          <div className="h-2 w-full rounded-full bg-slate-900 overflow-hidden flex border border-slate-800">
            {metrics.reachable_count > 0 && (
              <div
                style={{ width: `${reachPct}%` }}
                className="bg-rose-500 h-full transition-all duration-500"
                title={`Exploitable (Z3 SAT): ${metrics.reachable_count}`}
              />
            )}
            {metrics.mitigated_count > 0 && (
              <div
                style={{ width: `${mitPct}%` }}
                className="bg-emerald-500 h-full transition-all duration-500"
                title={`Proven Blocked (Z3 UNSAT): ${metrics.mitigated_count}`}
              />
            )}
            {metrics.unreachable_count > 0 && (
              <div
                style={{ width: `${Math.max(0, 100 - reachPct - mitPct)}%` }}
                className="bg-slate-600 h-full transition-all duration-500"
                title={`Unreachable Dead Code: ${metrics.unreachable_count}`}
              />
            )}
          </div>
        </div>
      )}
    </div>
  );
};
