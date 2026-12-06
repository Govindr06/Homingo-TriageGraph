import React, { useCallback, useEffect, useRef, useState } from "react";
import { Cpu, GitBranch, GitPullRequest, KeyRound, Sliders, Wrench, X } from "lucide-react";
import {
  fetchHealth,
  fetchTargets,
  runScan,
  saveFileAndRescan,
  simulateEnv,
} from "./api";
import { CallGraphViewer } from "./components/CallGraphViewer";
import { ConfigDriftSim } from "./components/ConfigDriftSim";
import { CopilotChat } from "./components/CopilotChat";
import { EliminationFunnel } from "./components/EliminationFunnel";
import { ExportModal } from "./components/ExportModal";
import { FindingsList } from "./components/FindingsList";
import { OverviewHeader } from "./components/OverviewHeader";
import { PRGateSimulator } from "./components/PRGateSimulator";
import { RemediationStudio } from "./components/RemediationStudio";
import { ScanTargetModal } from "./components/ScanTargetModal";
import { Z3ProofInspector } from "./components/Z3ProofInspector";
import type {
  PatchProposal,
  ScanResult,
  TargetInfo,
  ThreatLevel,
  Verdict,
} from "./types";

function computeRepoThreat(
  findings: ScanResult["findings"]
): { threat_level: ThreatLevel; risk_score: number } {
  const reachable = findings.filter((f) => f.verdict === "REACHABLE");
  const mitigated = findings.filter((f) => f.verdict === "MITIGATED");
  if (reachable.length === 0) {
    const residual = Math.min(15, Math.round(mitigated.length * 2.5 * 10) / 10);
    return {
      threat_level: mitigated.length > 0 ? "LOW" : "NONE",
      risk_score: residual,
    };
  }
  const maxCvss = Math.max(...reachable.map((f) => f.contract.cvss_score));
  const extra = reachable
    .slice(1)
    .reduce((acc, f) => acc + f.contract.cvss_score * 1.2, 0);
  const riskScore = Math.min(100, Math.round((maxCvss * 8.5 + extra) * 10) / 10);
  const sevs = new Set(reachable.map((f) => f.contract.severity));
  let threatLevel: ThreatLevel = "LOW";
  if (sevs.has("CRITICAL") || riskScore >= 85) threatLevel = "CRITICAL";
  else if (sevs.has("HIGH") || riskScore >= 60) threatLevel = "HIGH";
  else if (sevs.has("MEDIUM") || riskScore >= 35) threatLevel = "MEDIUM";
  return { threat_level: threatLevel, risk_score: riskScore };
}

type CenterTab = "graph" | "proof" | "remediation" | "prgate" | "drift";

export function App() {
  const [targets, setTargets] = useState<TargetInfo[]>([]);
  const [selectedTargetId, setSelectedTargetId] = useState("finpay_core");
  const [customTargetPath, setCustomTargetPath] = useState("");
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [baselineScan, setBaselineScan] = useState<ScanResult | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [findingFilter, setFindingFilter] = useState<"ALL" | Verdict>("ALL");
  const [activeTab, setActiveTab] = useState<CenterTab>("graph");
  const [envOverrides, setEnvOverrides] = useState<
    Record<string, boolean | string | number>
  >({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [geminiKey, setGeminiKey] = useState("");
  const [geminiEnvConfigured, setGeminiEnvConfigured] = useState(false);
  const [geminiModel, setGeminiModel] = useState("gemini-4-hydrogen");
  const geminiModelRef = useRef(geminiModel);
  geminiModelRef.current = geminiModel;
  const [proposalsByFindingId, setProposalsByFindingId] = useState<
    Record<string, PatchProposal>
  >({});
  const [patchedFiles, setPatchedFiles] = useState<Record<string, string>>({});
  const [savedFiles, setSavedFiles] = useState<Record<string, boolean>>({});
  const [scanModalOpen, setScanModalOpen] = useState(false);
  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);

  const loadTargets = useCallback(async () => {
    try {
      const list = await fetchTargets();
      setTargets(list);
    } catch {
      // handled in scan
    }
  }, []);

  const executeScan = useCallback(
    async (
      tid: string,
      tpath: string,
      key: string,
      model?: string,
      useGemini = true
    ) => {
      setLoading(true);
      setError(null);
      try {
        const res = await runScan({
          targetId: tpath ? undefined : tid,
          targetPath: tpath || undefined,
          apiKey: key,
          model: model || geminiModelRef.current,
          useGemini,
        });
        setScan(res);
        setBaselineScan(res);
        setEnvOverrides({});
        setProposalsByFindingId({});
        setPatchedFiles({});
        setSavedFiles({});
        setSelectedFindingId((prev) =>
          prev && res.findings.some((f) => f.id === prev)
            ? prev
            : res.findings[0]?.id ?? null
        );
        await loadTargets();
      } catch (e) {
        setError(e instanceof Error ? e.message : "Scan failed");
      } finally {
        setLoading(false);
      }
    },
    [loadTargets]
  );

  useEffect(() => {
    loadTargets();
    // Instant AST + Z3 render (~1.5s), then automatically enrich via 1 batched Gemini call if env key is set
    executeScan("finpay_core", "", "", undefined, false).then(() => {
      fetchHealth()
        .then((h) => {
          setGeminiEnvConfigured(Boolean(h.gemini_env_configured));
          if (h.gemini_env_configured) {
            executeScan("finpay_core", "", "", undefined, true);
          }
        })
        .catch(() => {});
    });
  }, [loadTargets, executeScan]);

  const handleSelectTarget = (id: string) => {
    setSelectedTargetId(id);
    setCustomTargetPath("");
    executeScan(id, "", geminiKey);
  };

  const handleToggleEnv = async (
    key: string,
    nextVal: boolean | string | number
  ) => {
    const nextOverrides = { ...envOverrides, [key]: nextVal };
    setEnvOverrides(nextOverrides);
    setLoading(true);
    try {
      const res = await simulateEnv({
        targetId: selectedTargetId,
        targetPath: customTargetPath || undefined,
        envOverrides: nextOverrides,
        fileOverrides: patchedFiles,
      });
      setScan(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Simulation failed");
    } finally {
      setLoading(false);
    }
  };

  const handleResetEnv = async () => {
    setEnvOverrides({});
    if (Object.keys(patchedFiles).length > 0) {
      setLoading(true);
      try {
        const res = await simulateEnv({
          targetId: selectedTargetId,
          targetPath: customTargetPath || undefined,
          envOverrides: {},
          fileOverrides: patchedFiles,
        });
        setScan(res);
      } catch (e) {
        setError(e instanceof Error ? e.message : "Reset failed");
      } finally {
        setLoading(false);
      }
      return;
    }
    if (baselineScan) {
      setScan(baselineScan);
    } else {
      executeScan(selectedTargetId, customTargetPath, geminiKey);
    }
  };

  const handleReverify = async () => {
    if (
      Object.keys(patchedFiles).length > 0 ||
      Object.keys(envOverrides).length > 0
    ) {
      setLoading(true);
      setError(null);
      try {
        const res = await simulateEnv({
          targetId: selectedTargetId,
          targetPath: customTargetPath || undefined,
          envOverrides,
          fileOverrides: patchedFiles,
        });
        setScan(res);
      } catch (e) {
        setError(e instanceof Error ? e.message : "Re-verification failed");
      } finally {
        setLoading(false);
      }
      return;
    }
    executeScan(selectedTargetId, customTargetPath, geminiKey);
  };

  const handleSaveFile = async (filePath: string, content: string) => {
    setError(null);
    const res = await saveFileAndRescan({
      targetId: selectedTargetId,
      targetPath: customTargetPath || undefined,
      filePath,
      content,
      envOverrides,
      fileOverrides: patchedFiles,
      apiKey: geminiKey,
      model: geminiModel,
    });
    setScan(res);
    if (Object.keys(envOverrides).length === 0 && Object.keys(patchedFiles).length <= 1) {
      setBaselineScan(res);
    }
    setPatchedFiles((prev) => {
      const next = { ...prev };
      delete next[filePath];
      return next;
    });
    setSavedFiles((prev) => ({ ...prev, [filePath]: true }));
    setProposalsByFindingId((prev) => {
      const next = { ...prev };
      for (const f of res.findings) {
        const existing = next[f.id];
        if (existing && existing.file_path === filePath) {
          next[f.id] = {
            ...existing,
            patched_code: content,
            after_verdict: f.verdict,
            after_proof: f.proof,
            verified_mitigated: f.verdict !== "REACHABLE",
          };
        }
      }
      return next;
    });
  };

  const handlePatchVerified = useCallback((proposal: PatchProposal) => {
    setProposalsByFindingId((prev) => ({
      ...prev,
      [proposal.finding_id]: proposal,
    }));

    if (!proposal.verified_mitigated) {
      return;
    }

    setPatchedFiles((prev) => ({
      ...prev,
      [proposal.file_path]: proposal.patched_code,
    }));

    setScan((prev) => {
      if (!prev) return prev;
      const targetFinding = prev.findings.find(
        (f) => f.id === proposal.finding_id
      );
      if (!targetFinding) return prev;

      const updatedFindings = prev.findings.map((f) => {
        if (f.id !== proposal.finding_id) return f;
        const reason =
          proposal.after_proof.blocking_reasons[0] ||
          "Patched guard/configuration";
        const impactSummary =
          proposal.after_verdict === "MITIGATED"
            ? `Static path exists for \`${f.contract.package}\`, but Z3 proved exploitation UNSAT (${reason}).`
            : proposal.after_verdict === "UNREACHABLE"
            ? `Unreachable in production: 0 call paths from production entrypoints reach vulnerable \`${f.contract.package}\` symbols.`
            : f.impact_summary;
        const effectiveThreat: ThreatLevel =
          proposal.after_verdict === "REACHABLE"
            ? f.contract.severity
            : proposal.after_verdict === "MITIGATED"
            ? f.contract.severity === "LOW"
              ? "NONE"
              : "LOW"
            : "NONE";
        return {
          ...f,
          verdict: proposal.after_verdict,
          effective_threat: effectiveThreat,
          proof: proposal.after_proof,
          impact_summary: impactSummary,
        };
      });

      const total = updatedFindings.length;
      const reachableCount = updatedFindings.filter(
        (f) => f.verdict === "REACHABLE"
      ).length;
      const mitigatedCount = updatedFindings.filter(
        (f) => f.verdict === "MITIGATED"
      ).length;
      const unreachableCount = updatedFindings.filter(
        (f) => f.verdict === "UNREACHABLE"
      ).length;
      const nonReachable = mitigatedCount + unreachableCount;
      const noiseReductionPct =
        total > 0 ? Math.round((nonReachable / total) * 1000) / 10 : 0;
      const estimatedHoursSaved = Math.round(nonReachable * 2.5 * 10) / 10;
      const { threat_level, risk_score } = computeRepoThreat(updatedFindings);

      const sinkId = `sink:${targetFinding.contract.cve_id}`;
      const newEdgeStatus =
        proposal.after_verdict === "MITIGATED"
          ? "mitigated"
          : proposal.after_verdict === "UNREACHABLE"
          ? "neutral"
          : "reachable";

      const pathEdgeIds = new Set<string>();
      const afterEdgeGuards = new Map<string, string[]>();
      const oldPath = targetFinding.proof.reachable_path;
      if (oldPath) {
        let prevId = oldPath.entrypoint.id;
        oldPath.edges.forEach((edge, idx) => {
          const isLast = idx === oldPath.edges.length - 1;
          const targetId = isLast
            ? sinkId
            : edge.callee_id || `fn:${edge.callee_symbol}`;
          pathEdgeIds.add(`${prevId}->${targetId}@${edge.line}`);
          prevId = targetId;
        });
      }
      const afterPath = proposal.after_proof.reachable_path;
      if (afterPath) {
        let prevId = afterPath.entrypoint.id;
        afterPath.edges.forEach((edge, idx) => {
          const isLast = idx === afterPath.edges.length - 1;
          const targetId = isLast
            ? sinkId
            : edge.callee_id || `fn:${edge.callee_symbol}`;
          const eid = `${prevId}->${targetId}@${edge.line}`;
          pathEdgeIds.add(eid);
          afterEdgeGuards.set(
            eid,
            edge.guards.map((g) => g.label).filter(Boolean)
          );
          prevId = targetId;
        });
      }

      const updatedNodes = prev.graph_nodes.map((node) =>
        node.id === sinkId
          ? { ...node, verdict: proposal.after_verdict }
          : node
      );
      const updatedEdges = prev.graph_edges.map((edge) => {
        if (pathEdgeIds.has(edge.id) || edge.target === sinkId) {
          const updatedGuards = afterEdgeGuards.get(edge.id);
          return {
            ...edge,
            status: newEdgeStatus as "reachable" | "mitigated" | "neutral",
            guards:
              updatedGuards && updatedGuards.length > 0
                ? updatedGuards
                : edge.guards,
          };
        }
        return edge;
      });

      return {
        ...prev,
        findings: updatedFindings,
        graph_nodes: updatedNodes,
        graph_edges: updatedEdges,
        metrics: {
          ...prev.metrics,
          reachable_count: reachableCount,
          mitigated_count: mitigatedCount,
          unreachable_count: unreachableCount,
          noise_reduction_pct: noiseReductionPct,
          estimated_hours_saved: estimatedHoursSaved,
          threat_level,
          risk_score,
        },
      };
    });
  }, []);

  const activeFinding =
    scan?.findings.find((f) => f.id === selectedFindingId) ||
    scan?.findings[0] ||
    null;

  const nextReachableFinding =
    scan?.findings.find(
      (f) => f.verdict === "REACHABLE" && f.id !== activeFinding?.id
    ) || null;

  return (
    <div className="min-h-screen bg-[#060913] bg-[radial-gradient(ellipse_at_top,_rgba(34,211,238,0.08),transparent_55%)] text-slate-100 flex flex-col">
      <OverviewHeader
        targets={targets}
        selectedTargetId={selectedTargetId}
        customTargetPath={customTargetPath}
        scan={scan}
        loading={loading}
        hasEnvOverrides={Object.keys(envOverrides).length > 0}
        unsavedPatchCount={Object.keys(patchedFiles).length}
        geminiKeySet={Boolean(geminiKey.trim())}
        geminiEnvConfigured={geminiEnvConfigured}
        geminiModel={geminiModel}
        onSelectTarget={handleSelectTarget}
        onRescan={handleReverify}
        onOpenScanModal={() => setScanModalOpen(true)}
        onOpenExportModal={() => setExportModalOpen(true)}
        onOpenSettingsModal={() => setSettingsOpen(true)}
      />

      <main className="flex-1 max-w-[1680px] w-full mx-auto px-4 sm:px-6 py-4">
        {error && (
          <div className="mb-4 p-3 rounded-xl bg-rose-950/30 border border-rose-500/40 text-xs text-rose-200">
            {error}
          </div>
        )}

        {scan && activeFinding ? (
          <>
            <EliminationFunnel
              metrics={scan.metrics}
              onFilterReachable={() => {
                setFindingFilter("REACHABLE");
                const firstReachable = scan.findings.find(
                  (f) => f.verdict === "REACHABLE"
                );
                if (firstReachable) {
                  setSelectedFindingId(firstReachable.id);
                  setActiveTab("remediation");
                }
              }}
            />

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
              {/* Left Queue */}
              <div className="xl:col-span-3">
                <FindingsList
                  findings={scan.findings}
                  selectedFindingId={activeFinding.id}
                  filter={findingFilter}
                  onChangeFilter={setFindingFilter}
                  onSelectFinding={(id) => setSelectedFindingId(id)}
                />
              </div>

            {/* Center Workbench */}
            <section className="xl:col-span-6 space-y-3 min-w-0">
              {/* Active Finding Header + Tabs */}
              <div className="bg-[#0a1020] border border-slate-800/80 rounded-2xl p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 flex-wrap min-w-0">
                    <span className="text-sm font-mono font-bold text-white">
                      {activeFinding.contract.cve_id}
                    </span>
                    <span className="text-xs font-mono text-cyan-300">
                      {activeFinding.contract.package}@{activeFinding.installed_version || "*"}
                    </span>
                    <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300">
                      {activeFinding.contract.cwe_id}
                    </span>
                  </div>
                  <span
                    className={`text-[11px] font-mono font-semibold px-2.5 py-0.5 rounded-full border ${
                      activeFinding.verdict === "REACHABLE"
                        ? "bg-rose-500/15 text-rose-300 border-rose-500/40"
                        : activeFinding.verdict === "MITIGATED"
                        ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                        : "bg-slate-800 text-slate-300 border-slate-700"
                    }`}
                  >
                    {activeFinding.verdict}
                  </span>
                </div>
                <h2 className="text-xs sm:text-sm font-medium text-slate-300 mt-1.5 truncate">
                  {activeFinding.contract.title}
                </h2>

                <div
                  role="tablist"
                  aria-label="Finding Analysis Views"
                  className="flex gap-1.5 mt-3 pt-2.5 border-t border-slate-800/80 overflow-x-auto whitespace-nowrap"
                >
                  {[
                    { id: "graph", label: "Call Graph & Code", icon: GitBranch },
                    { id: "proof", label: "Z3 Proof & PoC", icon: Cpu },
                    { id: "remediation", label: "Auto-Fix & Verify", icon: Wrench },
                    { id: "prgate", label: "PR Merge Gate", icon: GitPullRequest },
                    { id: "drift", label: "What-If Config Drift", icon: Sliders },
                  ].map((tab) => {
                    const Icon = tab.icon;
                    const active = activeTab === tab.id;
                    return (
                      <button
                        key={tab.id}
                        role="tab"
                        aria-selected={active}
                        onClick={() => setActiveTab(tab.id as CenterTab)}
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold transition cursor-pointer shrink-0 ${
                          active
                            ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/40"
                            : "bg-slate-900/60 text-slate-300 hover:text-white border border-slate-800"
                        }`}
                      >
                        <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                        {tab.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              {activeTab === "graph" && (
                <CallGraphViewer
                  scan={scan}
                  finding={activeFinding}
                  targetId={selectedTargetId}
                  customTargetPath={customTargetPath || undefined}
                  patchedFiles={patchedFiles}
                  onSelectFindingById={(id) => setSelectedFindingId(id)}
                  onGoToFix={() => setActiveTab("remediation")}
                />
              )}

              {activeTab === "proof" && (
                <Z3ProofInspector finding={activeFinding} />
              )}

              {activeTab === "remediation" && (
                <RemediationStudio
                  finding={activeFinding}
                  targetId={selectedTargetId}
                  customTargetPath={customTargetPath || undefined}
                  envOverrides={envOverrides}
                  fileOverrides={patchedFiles}
                  geminiKey={geminiKey}
                  geminiModel={geminiModel}
                  savedProposal={proposalsByFindingId[activeFinding.id] ?? null}
                  patchedFileContent={
                    activeFinding.proof.reachable_path?.sink_file
                      ? patchedFiles[
                          activeFinding.proof.reachable_path.sink_file
                        ]
                      : undefined
                  }
                  isUnsavedFile={Boolean(
                    activeFinding.proof.reachable_path?.sink_file &&
                      patchedFiles[
                        activeFinding.proof.reachable_path.sink_file
                      ] !== undefined
                  )}
                  isSavedRecently={Boolean(
                    activeFinding.proof.reachable_path?.sink_file &&
                      savedFiles[activeFinding.proof.reachable_path.sink_file]
                  )}
                  nextReachableCve={nextReachableFinding?.contract.cve_id ?? null}
                  onPatchVerified={handlePatchVerified}
                  onSaveFile={handleSaveFile}
                  onSelectNextReachable={
                    nextReachableFinding
                      ? () => setSelectedFindingId(nextReachableFinding.id)
                      : undefined
                  }
                />
              )}

              {activeTab === "prgate" && (
                <PRGateSimulator
                  targetId={selectedTargetId}
                  customTargetPath={customTargetPath || undefined}
                />
              )}

              {activeTab === "drift" && (
                <ConfigDriftSim
                  scan={scan}
                  baselineScan={baselineScan}
                  envOverrides={envOverrides}
                  loading={loading}
                  onToggleEnv={handleToggleEnv}
                  onResetEnv={handleResetEnv}
                />
              )}
            </section>

            {/* Right Security Copilot */}
            <div className="xl:col-span-3">
              <CopilotChat
                targetId={selectedTargetId}
                customTargetPath={customTargetPath || undefined}
                selectedFinding={activeFinding}
                envOverrides={envOverrides}
                fileOverrides={patchedFiles}
                geminiKey={geminiKey}
                geminiEnvConfigured={geminiEnvConfigured}
                geminiModel={geminiModel}
              />
            </div>
            </div>
          </>
        ) : scan && !activeFinding ? (
          <div className="py-20 text-center bg-[#0a1020] border border-slate-800/80 rounded-2xl max-w-2xl mx-auto mt-8 p-6">
            <p className="text-sm font-semibold text-emerald-300">
              0 Known Dependency CVEs Found in {scan.target_name}
            </p>
            <p className="text-xs text-slate-400 mt-2">
              Parsed {scan.metrics.total_functions} functions and {scan.metrics.total_entrypoints} production entrypoints across {scan.languages.join(", ") || "repo"}.
            </p>
          </div>
        ) : (
          <div className="py-24 text-center text-sm font-mono text-slate-400">
            {loading
              ? "Building AST call graph and running Z3 formal reachability solver..."
              : "No findings loaded."}
          </div>
        )}
      </main>

      <ScanTargetModal
        open={scanModalOpen}
        geminiKey={geminiKey}
        geminiModel={geminiModel}
        onClose={() => setScanModalOpen(false)}
        onScanComplete={(res, pathUsed) => {
          setScan(res);
          setBaselineScan(res);
          setEnvOverrides({});
          setProposalsByFindingId({});
          setPatchedFiles({});
          setSelectedFindingId(res.findings[0]?.id ?? null);
          if (pathUsed) {
            setCustomTargetPath(pathUsed);
          } else {
            const safeCustomId =
              res.target_path.split(/[\\/]/).pop() ||
              `custom-${res.target_name.toLowerCase().replaceAll(" ", "-").slice(0, 24)}`;
            setSelectedTargetId(safeCustomId);
            setCustomTargetPath("");
          }
          loadTargets();
        }}
      />

      <ExportModal
        open={exportModalOpen}
        targetId={selectedTargetId}
        customTargetPath={customTargetPath || undefined}
        onClose={() => setExportModalOpen(false)}
      />

      {settingsOpen && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#0b1120] border border-slate-700 rounded-2xl w-full max-w-md p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-violet-400" />
                <h2 className="text-sm font-semibold text-white">
                  Gemini API Configuration (Optional)
                </h2>
              </div>
              <button
                onClick={() => setSettingsOpen(false)}
                aria-label="Close Gemini API settings"
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              TriageGraph runs full AST + Z3 verification out-of-the-box with zero
              keys. Add a <code className="text-violet-300">GEMINI_API_KEY</code>{" "}
              for this session to enable live{" "}
              <code className="text-violet-300">gemini-4-hydrogen</code> advisory
              compilation, CEGIS patch synthesis, and multi-turn Security Copilot.
            </p>
            <div className="space-y-3">
              <div>
                <label className="block text-[11px] font-medium text-slate-400 mb-1">
                  Gemini API Key
                </label>
                <input
                  type="password"
                  value={geminiKey}
                  onChange={(e) => setGeminiKey(e.target.value)}
                  placeholder="AQ... or AIza..."
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-950 border border-slate-700 rounded-xl text-white focus:outline-none focus:border-violet-500"
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-400 mb-1">
                  Model
                </label>
                <select
                  value={geminiModel}
                  onChange={(e) => setGeminiModel(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-950 border border-slate-700 rounded-xl text-white focus:outline-none focus:border-violet-500"
                >
                  <option value="gemini-4-hydrogen">
                    gemini-4-hydrogen (Free Tier · Recommended)
                  </option>
                  <option value="gemini-3.5-flash-lite">
                    gemini-3.5-flash-lite (Free Tier · Fastest)
                  </option>
                </select>
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => {
                  setGeminiKey("");
                  setSettingsOpen(false);
                }}
                className="px-3 py-1.5 rounded-lg text-xs text-slate-300 bg-slate-900 border border-slate-700 cursor-pointer"
              >
                Clear
              </button>
              <button
                onClick={() => {
                  setSettingsOpen(false);
                  executeScan(selectedTargetId, customTargetPath, geminiKey, geminiModel);
                }}
                className="px-4 py-1.5 rounded-lg text-xs font-semibold bg-violet-500 hover:bg-violet-400 text-white cursor-pointer"
              >
                Save &amp; Re-Scan
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
