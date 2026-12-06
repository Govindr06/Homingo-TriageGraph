import React, { useEffect, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  GitPullRequest,
  Play,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { fetchPRPresets, runPRGate } from "../api";
import type { PRGateResult, PRPreset } from "../types";

interface PRGateSimulatorProps {
  targetId: string;
  customTargetPath?: string;
}

export const PRGateSimulator: React.FC<PRGateSimulatorProps> = ({
  targetId,
  customTargetPath,
}) => {
  const [presets, setPresets] = useState<PRPreset[]>([]);
  const [selectedPresetId, setSelectedPresetId] = useState<string>("");
  const [prTitle, setPrTitle] = useState("PR #418: Proposed Code Change");
  const [editFilePath, setEditFilePath] = useState("app/main.py");
  const [editCode, setEditCode] = useState("");
  const [extraEdits, setExtraEdits] = useState<Record<string, string>>({});
  const [envOverrides, setEnvOverrides] = useState<Record<string, boolean | string | number>>({});
  const [result, setResult] = useState<PRGateResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setResult(null);
    setError(null);
    fetchPRPresets({ targetId, targetPath: customTargetPath || undefined })
      .then((list) => {
        setPresets(list);
        if (list.length > 0) {
          const first = list[0];
          setSelectedPresetId(first.id);
          setPrTitle(first.title);
          setEditFilePath(first.file_path);
          setEditCode(first.patched_code);
          setExtraEdits(first.file_edits || {});
          setEnvOverrides(first.env_overrides || {});
        }
      })
      .catch(() => setPresets([]));
  }, [targetId, customTargetPath]);

  const applyPreset = (p: PRPreset) => {
    setSelectedPresetId(p.id);
    setPrTitle(p.title);
    setEditFilePath(p.file_path);
    setEditCode(p.patched_code);
    setExtraEdits(p.file_edits || {});
    setEnvOverrides(p.env_overrides || {});
    setResult(null);
  };

  const handleEvaluatePR = async () => {
    setLoading(true);
    setError(null);
    try {
      const edits: Record<string, string> = { ...extraEdits };
      if (editFilePath.trim() && editCode) {
        edits[editFilePath.trim()] = editCode;
      }
      const res = await runPRGate({
        targetId,
        targetPath: customTargetPath || undefined,
        prTitle,
        fileEdits: edits,
        envOverrides,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "PR Gate evaluation failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-[#0a1020] border border-slate-800/80 rounded-2xl p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200 flex items-center gap-2">
              <GitPullRequest className="h-4 w-4 text-cyan-400" />
              CI/CD Pull Request Blast-Radius Merge Gate
            </h3>
            <p className="text-xs text-slate-400 mt-1">
              Test whether a Pull Request introduces a new reachable CVE or eliminates existing ones using differential Z3 verification before merge.
            </p>
          </div>
          <button
            onClick={handleEvaluatePR}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold bg-gradient-to-r from-cyan-500 to-indigo-500 hover:from-cyan-400 hover:to-indigo-400 text-slate-950 transition disabled:opacity-50 cursor-pointer"
          >
            <Play className="h-3.5 w-3.5" />
            {loading ? "Evaluating PR Diff with Z3..." : "Run Z3 PR Merge Gate"}
          </button>
        </div>

        {/* Preset Scenarios */}
        {presets.length > 0 && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {presets.map((p) => {
              const active = p.id === selectedPresetId;
              const isFix = p.id.includes("fix");
              return (
                <button
                  key={p.id}
                  onClick={() => applyPreset(p)}
                  className={`text-left p-3 rounded-xl border transition cursor-pointer ${
                    active
                      ? isFix
                        ? "bg-emerald-950/25 border-emerald-500/45"
                        : "bg-rose-950/25 border-rose-500/45"
                      : "bg-slate-900/60 border-slate-800 hover:border-slate-700"
                  }`}
                >
                  <div className="text-xs font-semibold text-white">{p.title}</div>
                  <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                    {p.description}
                  </p>
                </button>
              );
            })}
          </div>
        )}

        {/* Editable PR Diff Payload */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">PR Title</label>
            <input
              value={prTitle}
              onChange={(e) => setPrTitle(e.target.value)}
              className="w-full px-3 py-1.5 text-xs bg-slate-950 border border-slate-700 rounded-lg text-white"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Modified File Path</label>
            <input
              value={editFilePath}
              onChange={(e) => setEditFilePath(e.target.value)}
              className="w-full px-3 py-1.5 text-xs font-mono bg-slate-950 border border-slate-700 rounded-lg text-white"
            />
          </div>
        </div>

        <div>
          <label className="block text-[11px] text-slate-400 mb-1">
            Proposed File Content in PR ({Object.keys(extraEdits).length > 1 ? `+${Object.keys(extraEdits).length - 1} additional modified file(s) included` : editFilePath})
          </label>
          <textarea
            rows={7}
            value={editCode}
            onChange={(e) => setEditCode(e.target.value)}
            spellCheck={false}
            className="w-full p-3 text-xs font-mono bg-[#050811] border border-slate-700 rounded-xl text-slate-100 focus:outline-none focus:border-cyan-500"
          />
        </div>

        {error && (
          <div className="p-3 rounded-xl bg-rose-950/30 border border-rose-500/40 text-xs text-rose-300">
            {error}
          </div>
        )}
      </div>

      {/* PR Gate Result */}
      {result && (
        <div className="space-y-4">
          <div
            className={`rounded-2xl p-4 border flex flex-wrap items-center justify-between gap-3 ${
              result.decision === "PASS"
                ? "bg-emerald-950/30 border-emerald-500/45"
                : "bg-rose-950/30 border-rose-500/50"
            }`}
          >
            <div className="flex items-center gap-3">
              {result.decision === "PASS" ? (
                <CheckCircle2 className="h-6 w-6 text-emerald-400" />
              ) : (
                <ShieldAlert className="h-6 w-6 text-rose-400" />
              )}
              <div>
                <div className="text-sm font-bold text-white flex items-center gap-2">
                  <span>
                    PR Gate: {result.decision === "PASS" ? "MERGE APPROVED" : "MERGE BLOCKED"}
                  </span>
                  <span className="text-xs font-mono px-2 py-0.5 rounded bg-slate-950/80 border border-slate-700">
                    exit {result.exit_code}
                  </span>
                </div>
                <div className="text-xs text-slate-300 mt-0.5 flex items-center gap-2 font-mono">
                  <span>Reachable CVEs: {result.before_reachable}</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                  <span
                    className={
                      result.after_reachable > result.before_reachable
                        ? "text-rose-300 font-bold"
                        : result.after_reachable === 0
                        ? "text-emerald-300 font-bold"
                        : "text-amber-300 font-bold"
                    }
                  >
                    {result.after_reachable}
                  </span>
                </div>
              </div>
            </div>
            <span className="text-xs font-mono text-slate-300">
              {result.pr_title}
            </span>
          </div>

          {/* Changed Verdicts Table */}
          <div className="bg-[#0a1020] border border-slate-800/80 rounded-2xl p-4">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">
              Z3 Differential Impact Across CVEs
            </h4>
            <div className="space-y-2">
              {result.deltas
                .filter((d) => d.change !== "unchanged" || d.after_verdict === "REACHABLE")
                .map((d) => (
                  <div
                    key={d.cve_id}
                    className={`p-3 rounded-xl border flex flex-wrap items-center justify-between gap-2 ${
                      d.change === "introduced_reachable"
                        ? "bg-rose-950/30 border-rose-500/45"
                        : d.change === "resolved_reachable"
                        ? "bg-emerald-950/25 border-emerald-500/40"
                        : "bg-slate-900/60 border-slate-800"
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      {d.after_verdict === "REACHABLE" ? (
                        <ShieldAlert className="h-4 w-4 text-rose-400" />
                      ) : (
                        <ShieldCheck className="h-4 w-4 text-emerald-400" />
                      )}
                      <div>
                        <div className="text-xs font-mono font-semibold text-white">
                          {d.cve_id} · {d.package} ({d.severity})
                        </div>
                        <div className="text-[11px] text-slate-400">{d.summary}</div>
                      </div>
                    </div>
                    <div className="text-xs font-mono flex items-center gap-1.5">
                      <span className="px-2 py-0.5 rounded bg-slate-900 text-slate-300 border border-slate-700">
                        {d.before_verdict}
                      </span>
                      <span className="text-slate-500">→</span>
                      <span
                        className={`px-2 py-0.5 rounded font-semibold border ${
                          d.after_verdict === "REACHABLE"
                            ? "bg-rose-500/20 text-rose-300 border-rose-500/40"
                            : "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                        }`}
                      >
                        {d.after_verdict}
                      </span>
                    </div>
                  </div>
                ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
