import React, { useCallback, useEffect, useRef, useState } from "react";
import { Cpu, GitBranch, GitPullRequest, KeyRound, Sliders, Wrench, X } from "lucide-react";
import { fetchHealth, fetchTargets, runScan, simulateEnv } from "./api";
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
import type { ScanResult, TargetInfo, Verdict } from "./types";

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
  const [geminiModel, setGeminiModel] = useState("gemini-4-hydrogen");
  const geminiModelRef = useRef(geminiModel);
  geminiModelRef.current = geminiModel;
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
    if (baselineScan) {
      setScan(baselineScan);
    } else {
      executeScan(selectedTargetId, customTargetPath, geminiKey);
    }
  };

  const activeFinding =
    scan?.findings.find((f) => f.id === selectedFindingId) ||
    scan?.findings[0] ||
    null;

  return (
    <div className="min-h-screen bg-[#060913] bg-[radial-gradient(ellipse_at_top,_rgba(34,211,238,0.08),transparent_55%)] text-slate-100 flex flex-col">
      <OverviewHeader
        targets={targets}
        selectedTargetId={selectedTargetId}
        customTargetPath={customTargetPath}
        scan={scan}
        loading={loading}
        hasEnvOverrides={Object.keys(envOverrides).length > 0}
        geminiKeySet={Boolean(geminiKey.trim())}
        geminiModel={geminiModel}
        onSelectTarget={handleSelectTarget}
        onRescan={() => executeScan(selectedTargetId, customTargetPath, geminiKey)}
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
            <section className="xl:col-span-6 space-y-4">
              {/* Active Finding Header + Tabs */}
              <div className="bg-[#0a1020] border border-slate-800/80 rounded-2xl p-4">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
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
                    <h2 className="text-sm font-semibold text-slate-200 mt-1">
                      {activeFinding.contract.title}
                    </h2>
                    <p className="text-xs text-slate-400 mt-1">
                      {activeFinding.impact_summary}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap gap-1.5 mt-3 pt-3 border-t border-slate-800/80">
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
                        onClick={() => setActiveTab(tab.id as CenterTab)}
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold transition cursor-pointer ${
                          active
                            ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/40"
                            : "bg-slate-900/60 text-slate-400 hover:text-slate-200 border border-slate-800"
                        }`}
                      >
                        <Icon className="h-3.5 w-3.5" />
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
                  geminiKey={geminiKey}
                  geminiModel={geminiModel}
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
                geminiKey={geminiKey}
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
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" />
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
