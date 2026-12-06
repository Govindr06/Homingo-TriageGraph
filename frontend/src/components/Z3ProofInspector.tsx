import React, { useMemo, useState } from "react";
import {
  Check,
  Copy,
  Cpu,
  FileCode2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import type { Finding } from "../types";

interface Z3ProofInspectorProps {
  finding: Finding;
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    return true;
  } catch {
    return false;
  }
}

export const Z3ProofInspector: React.FC<Z3ProofInspectorProps> = ({ finding }) => {
  const [copiedSmt, setCopiedSmt] = useState(false);
  const [copiedPoc, setCopiedPoc] = useState(false);
  const { contract, proof } = finding;

  const pocCurl = useMemo(() => {
    if (proof.solver_status !== "sat" || !proof.reachable_path) return null;
    const routeRaw = proof.reachable_path.entrypoint.route || "POST /";
    const parts = routeRaw.split(" ");
    const method = parts.length > 1 ? parts[0] : "POST";
    const path = parts.length > 1 ? parts[1] : routeRaw;

    const pkg = contract.package.toLowerCase();
    let samplePayload: Record<string, string> = { input: "<untrusted_payload>" };
    if (pkg === "jinja2") {
      samplePayload = {
        template_str: "<script>alert('XSS')</script> Hello {{ customer_name }}",
        customer_name: "Alice",
      };
    } else if (pkg === "lodash") {
      samplePayload = {
        layout: "${global.process.mainModule.require('child_process').execSync('id')}",
        tenant: "demo",
      };
    } else if (pkg === "pyyaml") {
      samplePayload = {
        raw_yaml: "!!python/object/apply:os.system ['id']",
      };
    } else if (pkg === "requests" || pkg === "axios") {
      samplePayload = {
        target_url: "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
      };
    }

    return `curl -X ${method} http://localhost:8080${path} \\\n  -H "Content-Type: application/json" \\\n  -d '${JSON.stringify(samplePayload)}'`;
  }, [proof.solver_status, proof.reachable_path, contract.package]);

  const plainExplanation = useMemo(() => {
    if (finding.verdict === "REACHABLE") {
      const ep = proof.reachable_path?.entrypoint.route || "a public API route";
      return `An attacker can reach ${contract.package} from ${ep} without hitting any blocking safety guard. Z3 proved all exploit conditions hold simultaneously (SAT).`;
    }
    if (finding.verdict === "MITIGATED") {
      const reason = proof.blocking_reasons[0] || "a code guard or prod.env setting";
      return `Although code references ${contract.package}, Z3 mathematically proved exploitation is impossible (UNSAT) because ${reason} contradicts the exploit requirement.`;
    }
    return `No production API route, worker, or CLI entrypoint ever calls ${contract.vulnerable_symbols.join(", ")}. It is unreachable dead code in production.`;
  }, [finding.verdict, proof, contract]);

  return (
    <div className="space-y-4">
      {/* Plain-English Proof Summary */}
      <div
        className={`rounded-2xl p-4 border ${
          finding.verdict === "REACHABLE"
            ? "bg-rose-950/20 border-rose-500/40"
            : finding.verdict === "MITIGATED"
            ? "bg-emerald-950/20 border-emerald-500/35"
            : "bg-slate-900/70 border-slate-800"
        }`}
      >
        <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-1">
          Plain-English Verdict Summary
        </div>
        <p className="text-xs text-slate-100 leading-relaxed">{plainExplanation}</p>
      </div>

      {/* Stage 1: LLM-Compiled Vulnerability Contract */}
      <div className="bg-[#0a1020] border border-slate-800/80 rounded-2xl p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-violet-400" />
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Stage 1 · Advisory-to-Contract Specification
            </h3>
          </div>
          <span className="text-[11px] font-mono px-2.5 py-0.5 rounded-full bg-violet-500/15 text-violet-300 border border-violet-500/30">
            {contract.compiler_mode === "gemini"
              ? "Compiled by Gemini LLM"
              : "Compiled by Deterministic Rule Engine"}{" "}
            ({Math.round(contract.compiler_confidence * 100)}%)
          </span>
        </div>

        <p className="text-xs text-slate-300 leading-relaxed mb-3">
          {contract.advisory_text}
        </p>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div className="rounded-xl bg-slate-950/70 border border-slate-800 p-3">
            <div className="text-[10px] font-mono uppercase text-slate-400 mb-1.5">
              Extracted Vulnerable Symbols ({contract.cwe_id})
            </div>
            <div className="flex flex-wrap gap-1.5">
              {contract.vulnerable_symbols.map((sym) => (
                <code
                  key={sym}
                  className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-900 text-cyan-300 border border-slate-700"
                >
                  {sym}
                </code>
              ))}
            </div>
          </div>

          <div className="rounded-xl bg-slate-950/70 border border-slate-800 p-3">
            <div className="text-[10px] font-mono uppercase text-slate-400 mb-1.5">
              Formal Exploit Preconditions
            </div>
            <div className="space-y-1">
              {contract.exploit_preconditions.map((pre, i) => (
                <div
                  key={i}
                  className="text-[11px] font-mono text-amber-200 flex items-center justify-between gap-2"
                >
                  <span>
                    {pre.var} == {String(pre.value)}
                  </span>
                  <span className="text-slate-500 truncate">{pre.label}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Stage 3: Z3 SMT Formal Proof Certificate */}
      <div className="bg-[#0a1020] border border-slate-800/80 rounded-2xl p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2">
            <Cpu className="h-4 w-4 text-cyan-400" />
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Stage 3 · Z3 Formal Proof &amp; Attack Witness
            </h3>
          </div>
          <div className="flex items-center gap-2 font-mono text-[11px]">
            <span className="px-2 py-0.5 rounded bg-slate-900 text-slate-300 border border-slate-700">
              {proof.evaluated_paths_count} path(s) solved in {proof.solve_time_ms} ms
            </span>
            <span
              className={`px-2.5 py-0.5 rounded-full font-semibold border ${
                proof.solver_status === "sat"
                  ? "bg-rose-500/15 text-rose-300 border-rose-500/40"
                  : "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
              }`}
            >
              z3.check() = {proof.solver_status.toUpperCase()}
            </span>
          </div>
        </div>

        {proof.solver_status === "sat" ? (
          <div className="space-y-3 mb-4">
            <div className="rounded-xl bg-rose-950/20 border border-rose-500/35 p-3.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-rose-300 mb-2">
                <ShieldAlert className="h-4 w-4" />
                Concrete Z3 SAT Exploit Witness (Values Reaching Sink)
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {Object.entries(proof.sat_witness).map(([k, v]) => (
                  <div
                    key={k}
                    className="flex items-center justify-between bg-slate-950/70 border border-rose-500/20 rounded-lg px-2.5 py-1.5 text-xs font-mono"
                  >
                    <span className="text-slate-300 truncate mr-2">{k}</span>
                    <span
                      className={
                        v === true
                          ? "text-rose-300 font-semibold"
                          : v === false
                          ? "text-amber-300 font-semibold"
                          : "text-cyan-300"
                      }
                    >
                      {String(v)}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            {pocCurl && (
              <div className="rounded-xl border border-rose-500/30 bg-[#050811] overflow-hidden">
                <div className="px-3 py-2 border-b border-rose-500/20 flex items-center justify-between bg-rose-950/20">
                  <div className="flex items-center gap-2 text-[11px] font-mono text-rose-200">
                    <Terminal className="h-3.5 w-3.5 text-rose-400" />
                    Reproducible Proof-of-Concept Request (From Z3 Witness)
                  </div>
                  <button
                    onClick={async () => {
                      if (await copyText(pocCurl)) {
                        setCopiedPoc(true);
                        setTimeout(() => setCopiedPoc(false), 1600);
                      }
                    }}
                    className="inline-flex items-center gap-1 text-[11px] font-mono text-rose-200 hover:text-white px-2 py-0.5 rounded bg-slate-900 border border-rose-500/30 cursor-pointer"
                  >
                    {copiedPoc ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                    {copiedPoc ? "Copied PoC" : "Copy curl"}
                  </button>
                </div>
                <pre className="p-3 text-[11px] font-mono text-rose-100 overflow-x-auto leading-5">
                  {pocCurl}
                </pre>
              </div>
            )}
          </div>
        ) : (
          <div className="rounded-xl bg-emerald-950/20 border border-emerald-500/35 p-3.5 mb-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300 mb-2">
              <ShieldCheck className="h-4 w-4" />
              Formal UNSAT Core / Contradicting Safety Guarantees
            </div>
            <ul className="space-y-1.5 mb-3">
              {proof.blocking_reasons.map((r, i) => (
                <li key={i} className="text-xs text-emerald-100 flex items-start gap-2">
                  <span className="text-emerald-400 font-mono">✓</span>
                  <span>{r}</span>
                </li>
              ))}
            </ul>
            <div className="flex flex-wrap gap-1.5">
              {proof.unsat_core.map((u, i) => (
                <span
                  key={i}
                  className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950/80 text-emerald-300 border border-emerald-500/30"
                >
                  {u}
                </span>
              ))}
            </div>
          </div>
        )}

        {/* SMT-LIB2 Formula Viewer */}
        <div className="rounded-xl border border-slate-800 bg-[#050811] overflow-hidden">
          <div className="px-3 py-2 border-b border-slate-800 flex items-center justify-between bg-slate-900/60">
            <div className="flex items-center gap-2 text-[11px] font-mono text-slate-300">
              <FileCode2 className="h-3.5 w-3.5 text-cyan-400" />
              Machine-Checkable SMT-LIB2 Proof Script
            </div>
            <button
              onClick={async () => {
                if (await copyText(proof.smt2_formula)) {
                  setCopiedSmt(true);
                  setTimeout(() => setCopiedSmt(false), 1600);
                }
              }}
              className="inline-flex items-center gap-1 text-[11px] font-mono text-slate-300 hover:text-white px-2 py-0.5 rounded bg-slate-800 border border-slate-700 cursor-pointer"
            >
              {copiedSmt ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
              {copiedSmt ? "Copied" : "Copy SMT2"}
            </button>
          </div>
          <pre className="p-3 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-[250px] leading-relaxed">
            {proof.smt2_formula}
          </pre>
        </div>
      </div>
    </div>
  );
};
