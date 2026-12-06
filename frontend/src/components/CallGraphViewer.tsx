import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Code2,
  GitBranch,
  Maximize2,
  Minimize2,
  ShieldAlert,
  ShieldCheck,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { fetchSourceFile } from "../api";
import type { Finding, GraphEdgeDTO, GraphNodeDTO, ScanResult } from "../types";

interface CallGraphViewerProps {
  scan: ScanResult;
  finding: Finding;
  targetId: string;
  customTargetPath?: string;
  patchedFiles?: Record<string, string>;
  onSelectFindingById: (id: string) => void;
  onGoToFix?: () => void;
}

interface PositionedNode extends GraphNodeDTO {
  x: number;
  y: number;
  col: number;
}

export const CallGraphViewer: React.FC<CallGraphViewerProps> = ({
  scan,
  finding,
  targetId,
  customTargetPath,
  patchedFiles,
  onSelectFindingById,
  onGoToFix,
}) => {
  const [zoom, setZoom] = useState(1);
  const [sourceCache, setSourceCache] = useState<Record<string, string>>({});
  const sourceCacheRef = useRef<Record<string, string>>({});
  sourceCacheRef.current = sourceCache;
  const [activeFile, setActiveFile] = useState<string | null>(null);
  const [activeLine, setActiveLine] = useState<number | null>(null);
  const [expandedGraph, setExpandedGraph] = useState(false);

  const activePath = finding.proof.reachable_path;

  useEffect(() => {
    if (activePath) {
      setActiveFile(activePath.sink_file);
      setActiveLine(activePath.sink_line);
    } else {
      setActiveFile(null);
      setActiveLine(null);
    }
  }, [finding.id, activePath]);

  useEffect(() => {
    if (!activeFile) return;
    const cacheKey = `${scan.scan_id}:${activeFile}`;
    if (sourceCacheRef.current[cacheKey]) return;
    let cancelled = false;
    fetchSourceFile({
      targetId,
      targetPath: customTargetPath || undefined,
      filePath: activeFile,
    })
      .then((res) => {
        if (!cancelled) {
          setSourceCache((prev) => ({ ...prev, [cacheKey]: res.content }));
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [activeFile, scan.scan_id, targetId, customTargetPath]);

  const { nodes, edges, width, height } = useMemo(() => {
    const rawNodes = scan.graph_nodes;
    const rawEdges = scan.graph_edges;

    // Assign topological columns: entrypoints (0) -> internal functions (1) -> sinks (2)
    const cols: Record<number, GraphNodeDTO[]> = { 0: [], 1: [], 2: [] };
    for (const n of rawNodes) {
      if (n.kind === "entrypoint") cols[0].push(n);
      else if (n.kind === "sink") cols[2].push(n);
      else cols[1].push(n);
    }

    const colX: Record<number, number> =
      cols[1].length > 0 ? { 0: 140, 1: 450, 2: 760 } : { 0: 180, 1: 450, 2: 690 };
    const rowGap = 92;
    const maxRows = Math.max(cols[0].length, cols[1].length, cols[2].length, 3);
    const totalH = Math.max(360, maxRows * rowGap + 60);
    const totalW = 940;

    const positioned: Record<string, PositionedNode> = {};
    ([0, 1, 2] as const).forEach((c) => {
      const list = cols[c];
      const startY = (totalH - (list.length - 1) * rowGap) / 2;
      list.forEach((n, idx) => {
        positioned[n.id] = {
          ...n,
          x: colX[c],
          y: startY + idx * rowGap,
          col: c,
        };
      });
    });

    return {
      nodes: positioned,
      edges: rawEdges,
      width: totalW,
      height: totalH,
    };
  }, [scan.graph_nodes, scan.graph_edges]);

  // Highlighted node & edge IDs for currently selected finding
  const highlightedIds = useMemo(() => {
    const nodeSet = new Set<string>();
    const edgePairSet = new Set<string>();
    const sinkId = `sink:${finding.contract.cve_id}`;
    nodeSet.add(sinkId);
    if (activePath) {
      nodeSet.add(activePath.entrypoint.id);
      let prev = activePath.entrypoint.id;
      activePath.edges.forEach((e, idx) => {
        const tgt = idx === activePath.edges.length - 1 ? sinkId : e.callee_id || `fn:${e.callee_symbol}`;
        nodeSet.add(tgt);
        edgePairSet.add(`${prev}->${tgt}`);
        prev = tgt;
      });
    }
    return { nodeSet, edgePairSet };
  }, [finding.contract.cve_id, activePath]);

  const currentSource = activeFile
    ? patchedFiles?.[activeFile] ?? sourceCache[`${scan.scan_id}:${activeFile}`]
    : null;

  return (
    <div className="space-y-4">
      {/* Interactive SVG Call Graph Canvas */}
      <div className="bg-[#070b16] border border-slate-800/90 rounded-2xl overflow-hidden">
        <div className="px-4 py-2.5 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2 bg-slate-900/50">
          <div className="flex items-center gap-2">
            <GitBranch className="h-4 w-4 text-cyan-400" />
            <span className="text-xs font-semibold text-slate-200">
              Production AST Call Graph &amp; Guard Topology
            </span>
            <span className="text-[11px] font-mono text-slate-400">
              ({Object.keys(nodes).length} nodes · {edges.length} edges)
            </span>
          </div>
          <div className="flex items-center gap-2 text-[11px]">
            <span className="flex items-center gap-1 text-rose-300">
              <span className="h-2 w-2 rounded-full bg-rose-500" /> SAT Path
            </span>
            <span className="flex items-center gap-1 text-emerald-300">
              <span className="h-2 w-2 rounded-full bg-emerald-500" /> Guarded UNSAT
            </span>
            <div className="flex items-center border border-slate-700 rounded-lg ml-2 overflow-hidden">
              <button
                onClick={() => setZoom((z) => Math.max(0.65, Number((z - 0.1).toFixed(2))))}
                className="p-1 hover:bg-slate-800 text-slate-300 cursor-pointer"
                title="Zoom out"
              >
                <ZoomOut className="h-3.5 w-3.5" />
              </button>
              <span className="px-2 font-mono text-slate-300">{Math.round(zoom * 100)}%</span>
              <button
                onClick={() => setZoom((z) => Math.min(1.5, Number((z + 0.1).toFixed(2))))}
                className="p-1 hover:bg-slate-800 text-slate-300 cursor-pointer"
                title="Zoom in"
              >
                <ZoomIn className="h-3.5 w-3.5" />
              </button>
              <button
                onClick={() => setExpandedGraph((v) => !v)}
                className="p-1 hover:bg-slate-800 text-slate-300 border-l border-slate-700 cursor-pointer"
                title="Toggle height"
              >
                {expandedGraph ? (
                  <Minimize2 className="h-3.5 w-3.5" />
                ) : (
                  <Maximize2 className="h-3.5 w-3.5" />
                )}
              </button>
            </div>
          </div>
        </div>

        <div
          className={`overflow-auto bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:18px_18px] ${
            expandedGraph ? "h-[520px]" : "h-[340px]"
          }`}
        >
          <svg
            width={width * zoom}
            height={height * zoom}
            viewBox={`0 0 ${width} ${height}`}
            className="mx-auto"
          >
            <defs>
              <marker
                id="arrow-rose"
                markerWidth="8"
                markerHeight="8"
                refX="7"
                refY="4"
                orient="auto"
              >
                <path d="M0,1 L7,4 L0,7 Z" fill="#f43f5e" />
              </marker>
              <marker
                id="arrow-emerald"
                markerWidth="8"
                markerHeight="8"
                refX="7"
                refY="4"
                orient="auto"
              >
                <path d="M0,1 L7,4 L0,7 Z" fill="#10b981" />
              </marker>
              <marker
                id="arrow-slate"
                markerWidth="8"
                markerHeight="8"
                refX="7"
                refY="4"
                orient="auto"
              >
                <path d="M0,1 L7,4 L0,7 Z" fill="#64748b" />
              </marker>
            </defs>

            {/* Column Headers */}
            <text x={140} y={24} textAnchor="middle" fill="#64748b" fontSize="11" fontFamily="monospace">
              PRODUCTION ENTRYPOINTS
            </text>
            <text x={450} y={24} textAnchor="middle" fill="#64748b" fontSize="11" fontFamily="monospace">
              SERVICES &amp; HANDLERS
            </text>
            <text x={760} y={24} textAnchor="middle" fill="#64748b" fontSize="11" fontFamily="monospace">
              CVE SINKS
            </text>

            {/* Edges */}
            {edges.map((e: GraphEdgeDTO) => {
              const src = nodes[e.source];
              const tgt = nodes[e.target];
              if (!src || !tgt) return null;
              const x1 = src.x + 108;
              const y1 = src.y;
              const x2 = tgt.x - 108;
              const y2 = tgt.y;
              const dx = (x2 - x1) * 0.5;
              const pathD = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;

              const isFocused = highlightedIds.edgePairSet.has(`${e.source}->${e.target}`);
              const stroke =
                e.status === "reachable"
                  ? "#f43f5e"
                  : e.status === "mitigated"
                  ? "#10b981"
                  : "#475569";
              const marker =
                e.status === "reachable"
                  ? "url(#arrow-rose)"
                  : e.status === "mitigated"
                  ? "url(#arrow-emerald)"
                  : "url(#arrow-slate)";

              const midX = (x1 + x2) / 2;
              const midY = (y1 + y2) / 2 - 8;

              return (
                <g key={e.id} opacity={isFocused ? 1 : 0.42}>
                  <path
                    d={pathD}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={isFocused ? 2.8 : 1.6}
                    className={e.status === "reachable" && isFocused ? "animate-attack-flow" : undefined}
                    strokeDasharray={
                      e.status === "mitigated"
                        ? "5 4"
                        : e.status === "reachable" && !isFocused
                        ? "6 4"
                        : undefined
                    }
                    markerEnd={marker}
                  />
                  {e.guards.length > 0 && (
                    <g transform={`translate(${midX}, ${midY})`}>
                      <rect
                        x={-58}
                        y={-10}
                        width={116}
                        height={18}
                        rx={5}
                        fill="#064e3b"
                        stroke="#10b981"
                        strokeWidth={1}
                      />
                      <text
                        textAnchor="middle"
                        y={3}
                        fill="#a7f3d0"
                        fontSize="9"
                        fontFamily="monospace"
                      >
                        LOCKED BY GUARD
                      </text>
                    </g>
                  )}
                </g>
              );
            })}

            {/* Nodes */}
            {Object.values(nodes).map((n) => {
              const isFocused = highlightedIds.nodeSet.has(n.id);
              const fill =
                n.kind === "sink"
                  ? n.verdict === "REACHABLE"
                    ? "#3b0a18"
                    : n.verdict === "MITIGATED"
                    ? "#052e22"
                    : "#0f172a"
                  : n.kind === "entrypoint"
                  ? "#0c1c33"
                  : "#111827";
              const border =
                n.kind === "sink"
                  ? n.verdict === "REACHABLE"
                    ? "#f43f5e"
                    : n.verdict === "MITIGATED"
                    ? "#10b981"
                    : "#475569"
                  : isFocused
                  ? "#22d3ee"
                  : "#334155";

              const lines = n.label.split("\n");
              return (
                <g
                  key={n.id}
                  transform={`translate(${n.x}, ${n.y})`}
                  className="cursor-pointer"
                  opacity={isFocused || n.kind === "sink" ? 1 : 0.72}
                  onClick={() => {
                    const fid = n.meta?.finding_id;
                    if (typeof fid === "string") {
                      onSelectFindingById(fid);
                    } else if (n.file_path) {
                      setActiveFile(n.file_path);
                      setActiveLine(n.line || 1);
                    }
                  }}
                >
                  <rect
                    x={-106}
                    y={-27}
                    width={212}
                    height={54}
                    rx={10}
                    fill={fill}
                    stroke={border}
                    strokeWidth={isFocused ? 2.2 : 1.3}
                  />
                  <text
                    textAnchor="middle"
                    y={lines.length > 1 ? -4 : 1}
                    fill="#f8fafc"
                    fontSize="11"
                    fontWeight="600"
                    fontFamily="monospace"
                  >
                    {lines[0].length > 26 ? `${lines[0].slice(0, 24)}…` : lines[0]}
                  </text>
                  {lines[1] ? (
                    <text
                      textAnchor="middle"
                      y={13}
                      fill="#94a3b8"
                      fontSize="10"
                      fontFamily="monospace"
                    >
                      {lines[1]}
                    </text>
                  ) : n.file_path ? (
                    <text
                      textAnchor="middle"
                      y={16}
                      fill="#64748b"
                      fontSize="9"
                      fontFamily="monospace"
                    >
                      {n.file_path}:{n.line}
                    </text>
                  ) : null}
                </g>
              );
            })}
          </svg>
        </div>
      </div>

      {/* Call-Path Hop Trace + Inline Source Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 bg-[#0a1020] border border-slate-800/80 rounded-2xl p-4">
          <div className="flex items-center justify-between gap-2 mb-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              {finding.verdict === "REACHABLE" ? (
                <ShieldAlert className="h-4 w-4 text-rose-400" />
              ) : (
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
              )}
              AST Call-Path &amp; Guard Chain
            </h3>
            {finding.verdict === "REACHABLE" && onGoToFix && (
              <button
                onClick={onGoToFix}
                className="text-[11px] font-mono font-semibold px-2.5 py-1 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 border border-rose-500/40 transition cursor-pointer"
              >
                Auto-Fix with Z3 →
              </button>
            )}
          </div>

          {activePath ? (
            <div className="space-y-2.5">
              <button
                onClick={() => {
                  setActiveFile(activePath.entrypoint.file_path);
                  setActiveLine(activePath.entrypoint.line);
                }}
                className="w-full text-left p-2.5 rounded-xl bg-cyan-950/30 border border-cyan-500/30 hover:border-cyan-400/60 transition cursor-pointer"
              >
                <div className="text-[10px] uppercase font-mono text-cyan-300">
                  Entrypoint ({activePath.entrypoint.language})
                </div>
                <div className="text-xs font-mono font-semibold text-white mt-0.5">
                  {activePath.entrypoint.route || activePath.entrypoint.name}
                </div>
                <div className="text-[11px] font-mono text-slate-400">
                  {activePath.entrypoint.file_path}:{activePath.entrypoint.line}
                </div>
              </button>

              {activePath.edges.map((edge, idx) => (
                <button
                  key={`${edge.file_path}:${edge.line}:${idx}`}
                  onClick={() => {
                    setActiveFile(edge.file_path);
                    setActiveLine(edge.line);
                  }}
                  className="w-full text-left p-2.5 rounded-xl bg-slate-900/70 border border-slate-800 hover:border-slate-600 transition cursor-pointer"
                >
                  <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
                    <span>Hop #{idx + 1} · {edge.file_path}:{edge.line}</span>
                    {edge.tainted && (
                      <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                        TAINTED
                      </span>
                    )}
                  </div>
                  <div className="text-xs font-mono text-slate-100 mt-1">
                    → {edge.callee_symbol}
                  </div>
                  {edge.guards.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap gap-1">
                      {edge.guards.map((g, gi) => (
                        <span
                          key={gi}
                          className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                        >
                          guard: {g.label}
                        </span>
                      ))}
                    </div>
                  )}
                  {edge.arg_facts.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap gap-1">
                      {edge.arg_facts.map((af, ai) => (
                        <span
                          key={ai}
                          className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/30"
                        >
                          {af.label}
                        </span>
                      ))}
                    </div>
                  )}
                </button>
              ))}
            </div>
          ) : (
            <div className="rounded-xl bg-slate-900/60 border border-slate-800 p-4 text-xs text-slate-300 leading-relaxed">
              <p className="font-semibold text-slate-100 mb-1">
                Zero Production Entrypoint Paths
              </p>
              <p className="text-slate-400">
                TriageGraph scanned all {scan.metrics.total_functions} functions and{" "}
                {scan.metrics.total_entrypoints} production entrypoints. No execution path
                reaches{" "}
                <span className="font-mono text-cyan-300">
                  {finding.contract.vulnerable_symbols.join(", ")}
                </span>
                .
              </p>
            </div>
          )}
        </div>

        {/* Source Code Viewer */}
        <div className="lg:col-span-7 bg-[#0a1020] border border-slate-800/80 rounded-2xl overflow-hidden flex flex-col">
          <div className="px-4 py-2.5 border-b border-slate-800/80 flex items-center justify-between bg-slate-900/50">
            <div className="flex items-center gap-2 text-xs font-mono text-slate-200">
              <Code2 className="h-4 w-4 text-cyan-400" />
              {activeFile || "Select a call hop or node to inspect source"}
            </div>
            {activeLine && (
              <span className="text-[11px] font-mono text-cyan-300">
                Line {activeLine}
              </span>
            )}
          </div>
          <div className="p-3 overflow-auto max-h-[340px] bg-[#060913] font-mono text-xs leading-5">
            {currentSource ? (
              currentSource.split("\n").map((lineText, idx) => {
                const ln = idx + 1;
                const isTarget = ln === activeLine;
                return (
                  <div
                    key={ln}
                    className={`flex gap-3 px-2 py-0.5 rounded ${
                      isTarget
                        ? finding.verdict === "REACHABLE"
                          ? "bg-rose-500/20 border-l-2 border-rose-400"
                          : "bg-emerald-500/15 border-l-2 border-emerald-400"
                        : ""
                    }`}
                  >
                    <span className="w-7 text-right text-slate-600 select-none shrink-0">
                      {ln}
                    </span>
                    <span className="text-slate-200 whitespace-pre">
                      {lineText || " "}
                    </span>
                  </div>
                );
              })
            ) : (
              <div className="py-12 text-center text-slate-500">
                No source sink location for unreachable CVEs.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
