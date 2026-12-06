import React, { useMemo, useState } from "react";
import { Search, ShieldAlert, ShieldCheck, ShieldOff } from "lucide-react";
import type { Finding, Verdict } from "../types";

interface FindingsListProps {
  findings: Finding[];
  selectedFindingId: string | null;
  filter: "ALL" | Verdict;
  onChangeFilter: (tab: "ALL" | Verdict) => void;
  onSelectFinding: (id: string) => void;
}

const VERDICT_META: Record<
  Verdict,
  { label: string; badge: string; icon: React.ReactNode }
> = {
  REACHABLE: {
    label: "REACHABLE · SAT",
    badge: "bg-rose-500/15 text-rose-300 border-rose-500/40",
    icon: <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />,
  },
  MITIGATED: {
    label: "MITIGATED · UNSAT",
    badge: "bg-emerald-500/15 text-emerald-300 border-emerald-500/35",
    icon: <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />,
  },
  UNREACHABLE: {
    label: "UNREACHABLE",
    badge: "bg-slate-800 text-slate-300 border-slate-700",
    icon: <ShieldOff className="h-3.5 w-3.5 text-slate-400" />,
  },
};

const SEV_STYLE: Record<string, string> = {
  CRITICAL: "text-rose-200 bg-rose-500/15 border-rose-500/40",
  HIGH: "text-amber-200 bg-amber-500/15 border-amber-500/40",
  MEDIUM: "text-sky-200 bg-sky-500/15 border-sky-500/35",
  LOW: "text-emerald-300 bg-emerald-500/10 border-emerald-500/30",
  NONE: "text-slate-400 bg-slate-800/80 border-slate-700",
};

export const FindingsList: React.FC<FindingsListProps> = ({
  findings,
  selectedFindingId,
  filter,
  onChangeFilter,
  onSelectFinding,
}) => {
  const [query, setQuery] = useState("");

  const counts = useMemo(
    () => ({
      ALL: findings.length,
      REACHABLE: findings.filter((f) => f.verdict === "REACHABLE").length,
      MITIGATED: findings.filter((f) => f.verdict === "MITIGATED").length,
      UNREACHABLE: findings.filter((f) => f.verdict === "UNREACHABLE").length,
    }),
    [findings]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (filter !== "ALL" && f.verdict !== filter) return false;
      if (!q) return true;
      return (
        f.contract.cve_id.toLowerCase().includes(q) ||
        f.contract.package.toLowerCase().includes(q) ||
        f.contract.title.toLowerCase().includes(q)
      );
    });
  }, [findings, filter, query]);

  return (
    <aside className="flex flex-col bg-[#0a1020] border border-slate-800/80 rounded-2xl overflow-hidden lg:max-h-[calc(100vh-170px)] min-h-[420px]">
      <div className="p-3.5 border-b border-slate-800/80 space-y-2.5">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Dependency CVE Queue
          </h2>
          <span className="text-[11px] font-mono text-slate-400">
            {filtered.length} shown
          </span>
        </div>

        <div className="relative">
          <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Filter CVEs by ID, package, or title"
            placeholder="Filter CVE, package, CWE..."
            className="w-full pl-8 pr-3 py-1.5 text-xs bg-slate-950/70 border border-slate-800 rounded-lg text-slate-100 placeholder:text-slate-400 focus:border-cyan-500/60"
          />
        </div>

        <div className="grid grid-cols-4 gap-1 bg-slate-950/60 p-1 rounded-lg border border-slate-800/80">
          {(["ALL", "REACHABLE", "MITIGATED", "UNREACHABLE"] as const).map((tab) => (
            <button
              key={tab}
              onClick={() => onChangeFilter(tab)}
              className={`text-[10px] font-semibold py-1.5 rounded-md transition cursor-pointer ${
                filter === tab
                  ? "bg-slate-800 text-white shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              {tab === "ALL"
                ? `All (${counts.ALL})`
                : tab === "REACHABLE"
                ? `Hit (${counts.REACHABLE})`
                : tab === "MITIGATED"
                ? `Safe (${counts.MITIGATED})`
                : `Dead (${counts.UNREACHABLE})`}
            </button>
          ))}
        </div>
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-2.5">
        {filtered.map((f) => {
          const active = f.id === selectedFindingId;
          const vmeta = VERDICT_META[f.verdict];
          const route = f.proof.reachable_path?.entrypoint.route;
          return (
            <button
              key={f.id}
              onClick={() => onSelectFinding(f.id)}
              aria-pressed={active}
              className={`w-full text-left p-3.5 rounded-xl border transition cursor-pointer space-y-2 ${
                active
                  ? "bg-cyan-500/10 border-cyan-500/55 shadow-md shadow-cyan-950/40"
                  : "bg-slate-900/50 border-slate-800/80 hover:border-slate-700 hover:bg-slate-900/90"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 min-w-0">
                  {vmeta.icon}
                  <span className="font-mono text-xs font-semibold text-white truncate">
                    {f.contract.cve_id}
                  </span>
                </div>
                <span
                  className={`shrink-0 text-[10px] font-mono px-1.5 py-0.5 rounded border tabular-nums ${
                    SEV_STYLE[f.effective_threat || f.contract.severity] || SEV_STYLE.MEDIUM
                  }`}
                  title={`Base CVSS ${f.contract.cvss_score} (${f.contract.severity}) -> Effective Threat: ${f.effective_threat}`}
                >
                  {f.verdict === "REACHABLE"
                    ? `${f.effective_threat} · ${f.contract.cvss_score}`
                    : `${f.effective_threat} RISK`}
                </span>
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-200 truncate">
                  {f.contract.package}
                  <span className="text-slate-500 font-mono text-[11px] ml-1">
                    @{f.installed_version || "*"}
                  </span>
                </span>
                <span className="text-[10px] font-mono text-slate-400 shrink-0">
                  {f.contract.ecosystem}
                </span>
              </div>

              <div className="flex items-center justify-between gap-2 pt-0.5">
                <span
                  className={`text-[10px] font-mono font-semibold px-2 py-0.5 rounded-full border shrink-0 ${vmeta.badge}`}
                >
                  {vmeta.label}
                </span>
                {route ? (
                  <span className="text-[10px] font-mono text-slate-400 truncate max-w-[155px]">
                    {route}
                  </span>
                ) : (
                  <span className="text-[10px] font-mono text-slate-500">
                    0 prod paths
                  </span>
                )}
              </div>
            </button>
          );
        })}
        {filtered.length === 0 && (
          <div className="text-center py-10 text-xs text-slate-500">
            No CVEs match the current filter.
          </div>
        )}
      </div>
    </aside>
  );
};
