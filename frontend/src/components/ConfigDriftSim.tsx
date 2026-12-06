import React from "react";
import { AlertTriangle, RotateCcw, ShieldAlert, ShieldCheck, Sliders } from "lucide-react";
import type { ScanResult } from "../types";

interface ConfigDriftSimProps {
  scan: ScanResult;
  baselineScan: ScanResult | null;
  envOverrides: Record<string, boolean | string | number>;
  loading: boolean;
  onToggleEnv: (key: string, nextVal: boolean | string | number) => void;
  onResetEnv: () => void;
}

export const ConfigDriftSim: React.FC<ConfigDriftSimProps> = ({
  scan,
  baselineScan,
  envOverrides,
  loading,
  onToggleEnv,
  onResetEnv,
}) => {
  const entries = Object.entries(scan.env_config);

  const baselineMap = new Map<string, string>();
  if (baselineScan) {
    baselineScan.findings.forEach((f) => baselineMap.set(f.contract.cve_id, f.verdict));
  }

  const driftedFindings = scan.findings.filter((f) => {
    const base = baselineMap.get(f.contract.cve_id);
    return base && base !== f.verdict;
  });

  return (
    <div className="space-y-4">
      <div className="bg-[#0a1020] border border-slate-800/80 rounded-2xl p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200 flex items-center gap-2">
              <Sliders className="h-4 w-4 text-amber-400" />
              What-If Production Config Drift Simulator
            </h3>
            <p className="text-xs text-slate-400 mt-1">
              Toggle deployment feature flags from <code className="text-cyan-300">prod.env</code>{" "}
              and watch Z3 recompute CVE reachability blast radius in milliseconds.
            </p>
          </div>

          {Object.keys(envOverrides).length > 0 && (
            <button
              onClick={onResetEnv}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset to Baseline prod.env
            </button>
          )}
        </div>

        {entries.length === 0 ? (
          <div className="p-4 rounded-xl bg-slate-900/50 border border-slate-800 text-xs text-slate-400">
            No <code className="text-slate-200">.env</code> or YAML feature flags detected in this target.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {entries.map(([key, val]) => {
              const isBool = typeof val === "boolean";
              const isOverridden = key in envOverrides;
              return (
                <div
                  key={key}
                  className={`rounded-xl p-3 border flex items-center justify-between gap-3 transition ${
                    isOverridden
                      ? "bg-amber-950/20 border-amber-500/40"
                      : "bg-slate-900/60 border-slate-800"
                  }`}
                >
                  <div className="min-w-0">
                    <div className="text-xs font-mono font-semibold text-slate-100 truncate">
                      {key}
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                      Current: <span className="text-cyan-300">{String(val)}</span>
                      {isOverridden && (
                        <span className="ml-2 text-amber-300">(simulated)</span>
                      )}
                    </div>
                  </div>

                  {isBool ? (
                    <button
                      type="button"
                      role="switch"
                      aria-checked={val}
                      aria-label={`Toggle ${key}`}
                      disabled={loading}
                      onClick={() => onToggleEnv(key, !val)}
                      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition cursor-pointer ${
                        val ? "bg-rose-500" : "bg-slate-700"
                      }`}
                      title={`Toggle ${key}`}
                    >
                      <span
                        className={`inline-block h-4 w-4 transform rounded-full bg-white transition ${
                          val ? "translate-x-6" : "translate-x-1"
                        }`}
                      />
                    </button>
                  ) : (
                    <input
                      type="text"
                      defaultValue={String(val)}
                      key={`${key}:${String(val)}`}
                      onBlur={(e) => {
                        if (e.target.value !== String(val)) {
                          onToggleEnv(key, e.target.value);
                        }
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          onToggleEnv(key, (e.target as HTMLInputElement).value);
                        }
                      }}
                      className="w-32 px-2 py-1 text-xs font-mono rounded bg-slate-950 border border-slate-700 text-slate-200"
                    />
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Verdict Drift Impact Panel */}
      <div className="bg-[#0a1020] border border-slate-800/80 rounded-2xl p-4">
        <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
          Live Z3 Drift Analysis
        </h4>
        {driftedFindings.length > 0 ? (
          <div className="space-y-2">
            {driftedFindings.map((f) => {
              const prev = baselineMap.get(f.contract.cve_id);
              const regressed = f.verdict === "REACHABLE";
              return (
                <div
                  key={f.id}
                  className={`p-3 rounded-xl border flex flex-wrap items-center justify-between gap-2 ${
                    regressed
                      ? "bg-rose-950/30 border-rose-500/45"
                      : "bg-emerald-950/25 border-emerald-500/40"
                  }`}
                >
                  <div className="flex items-center gap-2.5">
                    {regressed ? (
                      <AlertTriangle className="h-4 w-4 text-rose-400" />
                    ) : (
                      <ShieldCheck className="h-4 w-4 text-emerald-400" />
                    )}
                    <div>
                      <div className="text-xs font-mono font-semibold text-white">
                        {f.contract.cve_id} ({f.contract.package})
                      </div>
                      <div className="text-[11px] text-slate-300">
                        {f.impact_summary}
                      </div>
                    </div>
                  </div>
                  <div className="text-xs font-mono flex items-center gap-1.5">
                    <span className="px-2 py-0.5 rounded bg-slate-900 text-slate-300 border border-slate-700">
                      {prev}
                    </span>
                    <span className="text-slate-500">→</span>
                    <span
                      className={`px-2 py-0.5 rounded font-semibold border ${
                        regressed
                          ? "bg-rose-500/20 text-rose-300 border-rose-500/40"
                          : "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                      }`}
                    >
                      {f.verdict}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="flex items-center gap-2 text-xs text-slate-400 bg-slate-900/50 border border-slate-800 rounded-xl p-3">
            <ShieldAlert className="h-4 w-4 text-slate-500" />
            Toggle any boolean feature flag above (e.g.{" "}
            <code className="text-cyan-300">ENABLE_LEGACY_YAML_IMPORT</code> or{" "}
            <code className="text-cyan-300">DISABLE_SSRF_GUARD</code>) to simulate
            a production config drift event.
          </div>
        )}
      </div>
    </div>
  );
};
