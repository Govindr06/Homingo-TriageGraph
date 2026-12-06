import React, { useEffect, useRef, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  Code2,
  Play,
  Save,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
} from "lucide-react";
import {
  fetchSourceFile,
  generateAndVerifyPatch,
  verifyCustomPatch,
} from "../api";
import type { Finding, PatchProposal } from "../types";

interface RemediationStudioProps {
  finding: Finding;
  targetId: string;
  customTargetPath?: string;
  envOverrides: Record<string, boolean | string | number>;
  fileOverrides?: Record<string, string>;
  geminiKey: string;
  geminiModel: string;
  savedProposal?: PatchProposal | null;
  patchedFileContent?: string;
  isUnsavedFile?: boolean;
  isSavedRecently?: boolean;
  nextReachableCve?: string | null;
  onPatchVerified?: (proposal: PatchProposal) => void;
  onSaveFile?: (filePath: string, content: string) => Promise<void>;
  onSelectNextReachable?: () => void;
}

export const RemediationStudio: React.FC<RemediationStudioProps> = ({
  finding,
  targetId,
  customTargetPath,
  envOverrides,
  fileOverrides,
  geminiKey,
  geminiModel,
  savedProposal = null,
  patchedFileContent,
  isUnsavedFile = false,
  isSavedRecently = false,
  nextReachableCve,
  onPatchVerified,
  onSaveFile,
  onSelectNextReachable,
}) => {
  const [proposal, setProposal] = useState<PatchProposal | null>(savedProposal);
  const [editorCode, setEditorCode] = useState<string>(
    savedProposal?.patched_code ?? patchedFileContent ?? ""
  );
  const [loadingGen, setLoadingGen] = useState(false);
  const [loadingVerify, setLoadingVerify] = useState(false);
  const [loadingSave, setLoadingSave] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const savedProposalRef = useRef(savedProposal);
  savedProposalRef.current = savedProposal;
  const patchedContentRef = useRef(patchedFileContent);
  patchedContentRef.current = patchedFileContent;

  const sinkFile =
    finding.proof.reachable_path?.sink_file || savedProposal?.file_path || null;

  useEffect(() => {
    const restoredProposal = savedProposalRef.current ?? null;
    const restoredContent = patchedContentRef.current;
    setProposal(restoredProposal);
    setError(null);
    if (restoredProposal?.patched_code !== undefined) {
      setEditorCode(restoredProposal.patched_code);
      return;
    }
    if (restoredContent !== undefined) {
      setEditorCode(restoredContent);
      return;
    }
    if (!sinkFile) {
      setEditorCode("");
      return;
    }
    let cancelled = false;
    fetchSourceFile({
      targetId,
      targetPath: customTargetPath || undefined,
      filePath: sinkFile,
    })
      .then((res) => {
        if (!cancelled) {
          setEditorCode(res.content);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setEditorCode("");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [finding.id, sinkFile, targetId, customTargetPath]);

  const handleSynthesize = async () => {
    setLoadingGen(true);
    setError(null);
    try {
      const res = await generateAndVerifyPatch({
        findingId: finding.id,
        targetId,
        targetPath: customTargetPath || undefined,
        envOverrides,
        fileOverrides,
        useGemini: true,
        apiKey: geminiKey,
        model: geminiModel,
      });
      setProposal(res);
      setEditorCode(res.patched_code);
      onPatchVerified?.(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to synthesize patch");
    } finally {
      setLoadingGen(false);
    }
  };

  const handleVerifyManual = async () => {
    if (!sinkFile) return;
    setLoadingVerify(true);
    setError(null);
    try {
      const res = await verifyCustomPatch({
        findingId: finding.id,
        targetId,
        targetPath: customTargetPath || undefined,
        filePath: sinkFile,
        patchedCode: editorCode,
        envOverrides,
        fileOverrides,
      });
      setProposal(res);
      onPatchVerified?.(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to verify custom patch");
    } finally {
      setLoadingVerify(false);
    }
  };

  const handleSaveToDisk = async () => {
    if (!sinkFile || !onSaveFile) return;
    setLoadingSave(true);
    setError(null);
    try {
      await onSaveFile(sinkFile, editorCode);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to save file");
    } finally {
      setLoadingSave(false);
    }
  };

  if (!sinkFile && !proposal) {
    return (
      <div className="bg-[#0a1020] border border-slate-800/80 rounded-2xl p-6 text-center">
        <ShieldCheck className="h-8 w-8 text-emerald-400 mx-auto mb-2" />
        <h3 className="text-sm font-semibold text-white">
          No Patch Required — Unreachable in Production
        </h3>
        <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto">
          {finding.contract.cve_id} has zero paths from production entrypoints.
          Export an OpenVEX attestation to automatically suppress this alert in
          CI/CD.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="bg-[#0a1020] border border-slate-800/80 rounded-2xl p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200 flex items-center gap-2">
              <Wrench className="h-4 w-4 text-cyan-400" />
              Neuro-Symbolic Auto-Remediation &amp; Z3 CEGIS Verifier
            </h3>
            <p className="text-xs text-slate-400 mt-1">
              {finding.contract.remediation_guidance}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={handleSynthesize}
              disabled={loadingGen}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold bg-gradient-to-r from-cyan-500 to-indigo-500 hover:from-cyan-400 hover:to-indigo-400 text-slate-950 transition disabled:opacity-50 cursor-pointer"
            >
              <Sparkles className="h-3.5 w-3.5" />
              {loadingGen
                ? "Synthesizing & Solving..."
                : "Synthesize & Verify Patch"}
            </button>
          </div>
        </div>

        {error && (
          <div className="mt-3 p-3 rounded-xl bg-rose-950/30 border border-rose-500/40 text-xs text-rose-300">
            {error}
          </div>
        )}

        {proposal && (
          <div className="mt-4 space-y-3">
            {/* Before -> After Verification Banner */}
            <div
              className={`rounded-xl p-3.5 border flex flex-wrap items-center justify-between gap-3 ${
                proposal.verified_mitigated
                  ? "bg-emerald-950/25 border-emerald-500/40"
                  : "bg-rose-950/25 border-rose-500/40"
              }`}
            >
              <div className="flex items-center gap-2.5 text-xs font-mono">
                <span
                  className={`px-2 py-1 rounded border ${
                    proposal.before_verdict === "REACHABLE"
                      ? "bg-rose-500/20 text-rose-300 border-rose-500/40"
                      : "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                  }`}
                >
                  BEFORE: {proposal.before_verdict} ({proposal.before_proof.solver_status.toUpperCase()})
                </span>
                <ArrowRight className="h-4 w-4 text-slate-400" />
                <span
                  className={`px-2 py-1 rounded border font-semibold ${
                    proposal.verified_mitigated
                      ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
                      : "bg-rose-500/20 text-rose-300 border-rose-500/40"
                  }`}
                >
                  AFTER: {proposal.after_verdict} ({proposal.after_proof.solver_status.toUpperCase()})
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2 text-xs font-semibold">
                {proposal.verified_mitigated ? (
                  <>
                    <span className="text-emerald-300 flex items-center gap-1.5">
                      <CheckCircle2 className="h-4 w-4" />
                      Formally Verified Safe by Z3 ({proposal.after_proof.solve_time_ms}ms)
                    </span>
                    {nextReachableCve && onSelectNextReachable && (
                      <button
                        onClick={onSelectNextReachable}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/40 transition cursor-pointer"
                      >
                        Next Reachable ({nextReachableCve})
                        <ArrowRight className="h-3 w-3" />
                      </button>
                    )}
                  </>
                ) : (
                  <span className="text-rose-300 flex items-center gap-1.5">
                    <ShieldAlert className="h-4 w-4" />
                    Still Reachable — Z3 found counterexample!
                  </span>
                )}
              </div>
            </div>

            <div className="text-xs text-slate-300 bg-slate-900/70 border border-slate-800 rounded-xl p-3">
              <span className="font-mono text-[10px] uppercase text-violet-300 mr-2">
                [{proposal.generator_mode}]
              </span>
              {proposal.explanation}
            </div>

            {/* Unified Diff */}
            <div className="rounded-xl border border-slate-800 bg-[#050811] overflow-hidden">
              <div className="px-3 py-2 border-b border-slate-800 bg-slate-900/60 text-[11px] font-mono text-slate-300">
                Unified Diff · {proposal.file_path}
              </div>
              <pre className="p-3 text-[11px] font-mono overflow-x-auto leading-5">
                {(proposal.unified_diff || "No diff changes.").split("\n").map((line, i) => {
                  const cls = line.startsWith("+") && !line.startsWith("+++")
                    ? "text-emerald-300 bg-emerald-500/10 block px-1"
                    : line.startsWith("-") && !line.startsWith("---")
                    ? "text-rose-300 bg-rose-500/10 block px-1"
                    : line.startsWith("@@")
                    ? "text-cyan-400 block px-1"
                    : "text-slate-400 block px-1";
                  return (
                    <span key={i} className={cls}>
                      {line}
                    </span>
                  );
                })}
              </pre>
            </div>
          </div>
        )}
      </div>

      {/* Live Interactive Sandbox Editor */}
      <div className="bg-[#0a1020] border border-slate-800/80 rounded-2xl overflow-hidden">
        <div className="px-4 py-2.5 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2 bg-slate-900/50">
          <div className="flex items-center gap-2 text-xs font-mono text-slate-200 min-w-0">
            <Code2 className="h-4 w-4 text-cyan-400 shrink-0" />
            <span className="truncate">{sinkFile}</span>
            {isUnsavedFile && (
              <span className="text-[10px] px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/35">
                Unsaved
              </span>
            )}
            {!isUnsavedFile && isSavedRecently && (
              <span className="text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/35">
                Saved to disk
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={handleVerifyManual}
              disabled={loadingVerify || loadingSave || !editorCode}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/40 transition cursor-pointer disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {loadingVerify ? "Solving..." : "Re-Verify Edit"}
            </button>
            {onSaveFile && (
              <button
                onClick={handleSaveToDisk}
                disabled={loadingSave || loadingVerify || !editorCode}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition cursor-pointer disabled:opacity-50"
                title="Write this file to workspace disk and re-scan"
              >
                <Save className="h-3.5 w-3.5" />
                {loadingSave ? "Saving..." : "Save Changes"}
              </button>
            )}
          </div>
        </div>
        <textarea
          value={editorCode}
          onChange={(e) => setEditorCode(e.target.value)}
          aria-label={`Patch sandbox editor for ${sinkFile}`}
          spellCheck={false}
          rows={11}
          className="w-full p-3.5 bg-[#050811] text-slate-100 font-mono text-xs leading-5 resize-y"
        />
      </div>
    </div>
  );
};
