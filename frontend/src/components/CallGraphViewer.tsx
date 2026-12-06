import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  CheckCircle2,
  Code2,
  GitBranch,
  Maximize2,
  Minimize2,
  RotateCcw,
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
  w: number;
  h: number;
  col: number;
}

const NODE_WIDTH = 240;
const NODE_HEIGHT = 96;

const FULL_LANG_LABEL: Record<string, string> = {
  python: "PYTHON",
  typescript: "TYPESCRIPT",
  javascript: "JAVASCRIPT",
  go: "GO",
  rust: "RUST",
  java: "JAVA",
};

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
  const [scopeMode, setScopeMode] = useState<"active" | "all">("active");
  const [sourceCache, setSourceCache] = useState<Record<string, string>>({});
  const sourceCacheRef = useRef<Record<string, string>>({});
  sourceCacheRef.current = sourceCache;
  const [activeFile, setActiveFile] = useState<string | null>(null);
  const [activeLine, setActiveLine] = useState<number | null>(null);
  const [expandedGraph, setExpandedGraph] = useState(false);
  const stageRef = useRef<HTMLDivElement | null>(null);
  const [stageWidth, setStageWidth] = useState(980);

  const activePath = finding.proof.reachable_path;

  useEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    const updateWidth = () => {
      if (el.clientWidth > 100) setStageWidth(el.clientWidth);
    };
    updateWidth();
    const ro = new ResizeObserver(updateWidth);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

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

  const highlightedIds = useMemo(() => {
    const nodeSet = new Set<string>();
    const edgePairSet = new Set<string>();
    const sinkId = `sink:${finding.contract.cve_id}`;
    nodeSet.add(sinkId);
    if (activePath) {
      nodeSet.add(activePath.entrypoint.id);
      let prev = activePath.entrypoint.id;
      activePath.edges.forEach((e, idx) => {
        const tgt =
          idx === activePath.edges.length - 1
            ? sinkId
            : e.callee_id || `fn:${e.callee_symbol}`;
        nodeSet.add(tgt);
        edgePairSet.add(`${prev}->${tgt}`);
        prev = tgt;
      });
    }
    return { nodeSet, edgePairSet };
  }, [finding.contract.cve_id, activePath]);

  const { nodes, edges, width, height, colCenters, hasMiddleCol } = useMemo(() => {
    const useActiveOnly = scopeMode === "active" && activePath !== null;
    const rawNodes = useActiveOnly
      ? scan.graph_nodes.filter((n) => highlightedIds.nodeSet.has(n.id))
      : scan.graph_nodes;
    const rawEdges = useActiveOnly
      ? scan.graph_edges.filter((e) =>
          highlightedIds.edgePairSet.has(`${e.source}->${e.target}`)
        )
      : scan.graph_edges;

    const cols: Record<number, GraphNodeDTO[]> = { 0: [], 1: [], 2: [] };
    for (const n of rawNodes) {
      if (n.kind === "entrypoint") cols[0].push(n);
      else if (n.kind === "sink") cols[2].push(n);
      else cols[1].push(n);
    }

    const middleExists = cols[1].length > 0;
    const colGap = middleExists ? 104 : 172;
    const padX = 24;
    const colX: Record<number, number> = middleExists
      ? {
          0: padX,
          1: padX + NODE_WIDTH + colGap,
          2: padX + (NODE_WIDTH + colGap) * 2,
        }
      : {
          0: padX,
          1: padX + NODE_WIDTH + colGap,
          2: padX + NODE_WIDTH + colGap,
        };

    const totalW = middleExists
      ? padX * 2 + NODE_WIDTH * 3 + colGap * 2
      : padX * 2 + NODE_WIDTH * 2 + colGap;

    const rowGap = 28;
    const topPad = 56;
    const bottomPad = 36;
    const maxRows = Math.max(cols[0].length, cols[1].length, cols[2].length, 1);
    const contentH = maxRows * NODE_HEIGHT + Math.max(0, maxRows - 1) * rowGap;
    const totalH = Math.max(useActiveOnly ? 240 : 340, topPad + contentH + bottomPad);

    const positioned: Record<string, PositionedNode> = {};
    ([0, 1, 2] as const).forEach((c) => {
      const list = cols[c];
      const colBlockH =
        list.length * NODE_HEIGHT + Math.max(0, list.length - 1) * rowGap;
      const startY = topPad + (totalH - topPad - bottomPad - colBlockH) / 2;
      list.forEach((n, idx) => {
        positioned[n.id] = {
          ...n,
          x: colX[c],
          y: startY + idx * (NODE_HEIGHT + rowGap),
          w: NODE_WIDTH,
          h: NODE_HEIGHT,
          col: c,
        };
      });
    });

    return {
      nodes: positioned,
      edges: rawEdges,
      width: totalW,
      height: totalH,
      colCenters: {
        0: colX[0] + NODE_WIDTH / 2,
        1: colX[1] + NODE_WIDTH / 2,
        2: colX[2] + NODE_WIDTH / 2,
      },
      hasMiddleCol: middleExists,
    };
  }, [scan.graph_nodes, scan.graph_edges, scopeMode, activePath, highlightedIds]);

  // Fit cleanly inside the visible container width whenever scope or container size changes
  useEffect(() => {
    const avail = Math.max(320, stageWidth - 28);
    const fit = Math.min(1, Number((avail / Math.max(1, width)).toFixed(2)));
    setZoom(scopeMode === "all" ? Math.min(fit, 0.9) : fit);
  }, [scopeMode, stageWidth, width]);

  const currentSource = activeFile
    ? patchedFiles?.[activeFile] ?? sourceCache[`${scan.scan_id}:${activeFile}`]
    : null;

  return (
    <div className="space-y-4">
      {/* Interactive HTML-Node + SVG-Edge Call Graph */}
      <div className="bg-[#070b16] border border-slate-800/90 rounded-2xl overflow-hidden shadow-lg shadow-black/30">
        <div className="px-4 py-2.5 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2.5 bg-[#0b1222]">
          <div className="flex items-center gap-2.5">
            <GitBranch className="h-4 w-4 text-cyan-400 shrink-0" aria-hidden="true" />
            <span className="text-xs font-semibold text-slate-100">
              Attack-Surface Call Graph
            </span>
            <span className="text-[11px] font-mono text-slate-400 px-2 py-0.5 rounded bg-slate-900/90 border border-slate-800">
              {Object.keys(nodes).length} nodes · {edges.length} edges
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 text-[11px]">
            <div
              role="group"
              aria-label="Call graph scope"
              className="inline-flex rounded-lg bg-slate-950 border border-slate-800 p-0.5 font-mono text-[11px]"
            >
              <button
                type="button"
                onClick={() => setScopeMode("active")}
                className={`px-2.5 py-1 rounded-md cursor-pointer transition ${
                  scopeMode === "active"
                    ? "bg-cyan-500/20 text-cyan-300 font-semibold"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Active CVE Path
              </button>
              <button
                type="button"
                onClick={() => setScopeMode("all")}
                className={`px-2.5 py-1 rounded-md cursor-pointer transition ${
                  scopeMode === "all"
                    ? "bg-cyan-500/20 text-cyan-300 font-semibold"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Full Repo Graph
              </button>
            </div>

            <div className="hidden sm:flex items-center gap-2.5 text-[11px] font-mono px-2">
              <span className="flex items-center gap-1.5 text-rose-300">
                <span className="h-2 w-2 rounded-full bg-rose-500" /> Exploitable
              </span>
              <span className="flex items-center gap-1.5 text-emerald-300">
                <span className="h-2 w-2 rounded-full bg-emerald-500" /> Guarded
              </span>
            </div>

            <div className="flex items-center border border-slate-700 rounded-lg overflow-hidden bg-slate-950/80">
              <button
                onClick={() =>
                  setZoom((z) => Math.max(0.6, Number((z - 0.1).toFixed(2))))
                }
                className="p-1.5 hover:bg-slate-800 text-slate-300 cursor-pointer"
                aria-label="Zoom out"
                title="Zoom out"
              >
                <ZoomOut className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <span className="px-2 font-mono text-slate-300 tabular-nums text-[11px]">
                {Math.round(zoom * 100)}%
              </span>
              <button
                onClick={() =>
                  setZoom((z) => Math.min(1.4, Number((z + 0.1).toFixed(2))))
                }
                className="p-1.5 hover:bg-slate-800 text-slate-300 cursor-pointer"
                aria-label="Zoom in"
                title="Zoom in"
              >
                <ZoomIn className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                onClick={() => setZoom(scopeMode === "all" ? 0.85 : 1)}
                className="p-1.5 hover:bg-slate-800 text-slate-300 border-l border-slate-700 cursor-pointer"
                aria-label="Reset zoom"
                title="Reset zoom"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                onClick={() => setExpandedGraph((v) => !v)}
                className="p-1.5 hover:bg-slate-800 text-slate-300 border-l border-slate-700 cursor-pointer"
                aria-label="Toggle graph height"
                title="Toggle height"
              >
                {expandedGraph ? (
                  <Minimize2 className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Maximize2 className="h-3.5 w-3.5" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>
        </div>

        {/* Scrollable Graph Stage */}
        <div
          ref={stageRef}
          className={`overflow-auto bg-[#050811] bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:20px_20px] p-3 ${
            expandedGraph ? "min-h-[460px] max-h-[600px]" : "min-h-[260px] max-h-[400px]"
          }`}
        >
          {Object.keys(nodes).length === 0 ? (
            <div className="h-[220px] flex flex-col items-center justify-center text-center px-6">
              <ShieldCheck className="h-8 w-8 text-slate-500 mb-2" />
              <p className="text-sm font-medium text-slate-200">
                No Reachable Execution Path for {finding.contract.cve_id}
              </p>
              <p className="text-xs text-slate-400 mt-1 max-w-md">
                Switch to <span className="text-cyan-300 font-mono">Full Repo Graph</span>{" "}
                above to inspect all parsed entrypoints and dependency sinks.
              </p>
            </div>
          ) : (
            <div
              className="relative mx-auto"
              style={{
                width: width * zoom,
                height: height * zoom,
              }}
            >
              <div
                className="relative origin-top-left"
                style={{
                  width,
                  height,
                  transform: `scale(${zoom})`,
                }}
              >
                {/* Column Header Labels */}
                <div
                  style={{ left: colCenters[0] - 110, top: 14, width: 220 }}
                  className="absolute text-center text-[10px] font-mono font-semibold uppercase tracking-widest text-cyan-300/80 pointer-events-none"
                >
                  1. Public Entrypoints
                </div>
                {hasMiddleCol && (
                  <div
                    style={{ left: colCenters[1] - 110, top: 14, width: 220 }}
                    className="absolute text-center text-[10px] font-mono font-semibold uppercase tracking-widest text-indigo-300/80 pointer-events-none"
                  >
                    2. Service Handlers
                  </div>
                )}
                <div
                  style={{ left: colCenters[2] - 110, top: 14, width: 220 }}
                  className="absolute text-center text-[10px] font-mono font-semibold uppercase tracking-widest text-rose-300/80 pointer-events-none"
                >
                  {hasMiddleCol ? "3. Vulnerable Sinks" : "2. Vulnerable Sinks"}
                </div>

                {/* SVG Edge Layer (Zero objectBoundingBox filter clipping!) */}
                <svg
                  width={width}
                  height={height}
                  viewBox={`0 0 ${width} ${height}`}
                  className="absolute inset-0 pointer-events-none overflow-visible"
                >
                  <defs>
                    <marker
                      id="tg-arrow-rose"
                      markerWidth="10"
                      markerHeight="10"
                      refX="8"
                      refY="5"
                      orient="auto"
                      markerUnits="userSpaceOnUse"
                    >
                      <path d="M0,1 L9,5 L0,9 Z" fill="#f43f5e" />
                    </marker>
                    <marker
                      id="tg-arrow-emerald"
                      markerWidth="10"
                      markerHeight="10"
                      refX="8"
                      refY="5"
                      orient="auto"
                      markerUnits="userSpaceOnUse"
                    >
                      <path d="M0,1 L9,5 L0,9 Z" fill="#10b981" />
                    </marker>
                    <marker
                      id="tg-arrow-slate"
                      markerWidth="10"
                      markerHeight="10"
                      refX="8"
                      refY="5"
                      orient="auto"
                      markerUnits="userSpaceOnUse"
                    >
                      <path d="M0,1 L9,5 L0,9 Z" fill="#64748b" />
                    </marker>
                  </defs>

                  {edges.map((e: GraphEdgeDTO) => {
                    const src = nodes[e.source];
                    const tgt = nodes[e.target];
                    if (!src || !tgt) return null;

                    const x1 = src.x + src.w;
                    const y1 = src.y + src.h / 2;
                    const x2 = tgt.x - 4;
                    const y2 = tgt.y + tgt.h / 2;
                    const cOffset = Math.max(48, Math.abs(x2 - x1) * 0.45);
                    const pathD = `M ${x1} ${y1} C ${x1 + cOffset} ${y1}, ${x2 - cOffset} ${y2}, ${x2} ${y2}`;

                    const isFocused = highlightedIds.edgePairSet.has(
                      `${e.source}->${e.target}`
                    );
                    const stroke =
                      e.status === "reachable"
                        ? "#f43f5e"
                        : e.status === "mitigated"
                        ? "#10b981"
                        : "#64748b";
                    const halo =
                      e.status === "reachable"
                        ? "rgba(244,63,94,0.22)"
                        : e.status === "mitigated"
                        ? "rgba(16,185,129,0.18)"
                        : "transparent";
                    const marker =
                      e.status === "reachable"
                        ? "url(#tg-arrow-rose)"
                        : e.status === "mitigated"
                        ? "url(#tg-arrow-emerald)"
                        : "url(#tg-arrow-slate)";

                    return (
                      <g
                        key={e.id}
                        opacity={isFocused || scopeMode === "active" ? 1 : 0.35}
                      >
                        {isFocused && halo !== "transparent" && (
                          <path
                            d={pathD}
                            fill="none"
                            stroke={halo}
                            strokeWidth={8}
                            strokeLinecap="round"
                          />
                        )}
                        <path
                          d={pathD}
                          fill="none"
                          stroke={stroke}
                          strokeWidth={isFocused ? 2.6 : 1.75}
                          strokeLinecap="round"
                          className={
                            e.status === "reachable" && isFocused
                              ? "animate-attack-flow"
                              : undefined
                          }
                          strokeDasharray={
                            e.status === "mitigated"
                              ? "6 4"
                              : e.status === "reachable" && !isFocused
                              ? "6 4"
                              : undefined
                          }
                          markerEnd={marker}
                        />
                      </g>
                    );
                  })}
                </svg>

                {/* Floating Edge Pills (Guarded / Tainted Flow) */}
                {edges.map((e: GraphEdgeDTO) => {
                  const src = nodes[e.source];
                  const tgt = nodes[e.target];
                  if (!src || !tgt) return null;
                  const isFocused = highlightedIds.edgePairSet.has(
                    `${e.source}->${e.target}`
                  );
                  if (!isFocused && scopeMode === "all" && e.guards.length === 0) {
                    return null;
                  }
                  const midX = (src.x + src.w + tgt.x) / 2;
                  const midY = (src.y + src.h / 2 + tgt.y + tgt.h / 2) / 2;

                  if (e.guards.length > 0) {
                    return (
                      <div
                        key={`pill-${e.id}`}
                        style={{
                          left: midX,
                          top: midY - 14,
                          transform: "translate(-50%, -50%)",
                        }}
                        className="absolute z-10 pointer-events-none px-2 py-0.5 rounded-full bg-[#052e22] border border-emerald-500/70 text-emerald-200 text-[10px] font-mono whitespace-nowrap max-w-[132px] truncate shadow"
                      >
                        ✓ {e.guards[0]}
                      </div>
                    );
                  }
                  if (e.status === "reachable" && isFocused) {
                    return (
                      <div
                        key={`pill-${e.id}`}
                        style={{
                          left: midX,
                          top: midY - 14,
                          transform: "translate(-50%, -50%)",
                        }}
                        className="absolute z-10 pointer-events-none px-2 py-0.5 rounded-full bg-rose-950 border border-rose-500/70 text-rose-200 text-[10px] font-mono whitespace-nowrap shadow"
                      >
                        TAINTED FLOW
                      </div>
                    );
                  }
                  return null;
                })}

                {/* HTML Node Cards (Clean Wrapping, Zero Text Overflow) */}
                {Object.values(nodes).map((n) => {
                  const isFocused = highlightedIds.nodeSet.has(n.id);
                  const lines = n.label.split("\n");
                  const primaryText = lines[0] || n.label;
                  const secondaryText =
                    lines[1] ||
                    (n.file_path ? `${n.file_path}:${n.line || 1}` : n.kind);

                  const isSink = n.kind === "sink";
                  const isEntry = n.kind === "entrypoint";

                  const badgeText = isSink
                    ? n.verdict || "SINK"
                    : FULL_LANG_LABEL[(n.language || "").toLowerCase()] ||
                      (n.language ? n.language.toUpperCase() : "FUNCTION");

                  const cardBorder = isSink
                    ? n.verdict === "REACHABLE"
                      ? isFocused
                        ? "border-rose-500 ring-2 ring-rose-500/25 bg-[#1b0811]"
                        : "border-rose-500/50 bg-[#18070f]"
                      : n.verdict === "MITIGATED"
                      ? isFocused
                        ? "border-emerald-500 ring-2 ring-emerald-500/20 bg-[#041d15]"
                        : "border-emerald-500/45 bg-[#041912]"
                      : "border-slate-700 bg-slate-900/90"
                    : isEntry
                    ? isFocused
                      ? "border-cyan-400 ring-2 ring-cyan-400/20 bg-[#0a1628]"
                      : "border-cyan-500/45 bg-[#0a1424]"
                    : isFocused
                    ? "border-indigo-400 ring-2 ring-indigo-400/20 bg-[#0d1429]"
                    : "border-indigo-500/40 bg-[#0b1224]";

                  const leftStripe = isSink
                    ? n.verdict === "REACHABLE"
                      ? "bg-rose-500"
                      : n.verdict === "MITIGATED"
                      ? "bg-emerald-500"
                      : "bg-slate-500"
                    : isEntry
                    ? "bg-cyan-400"
                    : "bg-indigo-400";

                  const badgeCls = isSink
                    ? n.verdict === "REACHABLE"
                      ? "bg-rose-500/20 text-rose-200 border-rose-500/40"
                      : n.verdict === "MITIGATED"
                      ? "bg-emerald-500/20 text-emerald-200 border-emerald-500/40"
                      : "bg-slate-800 text-slate-300 border-slate-700"
                    : isEntry
                    ? "bg-cyan-500/15 text-cyan-200 border-cyan-500/35"
                    : "bg-indigo-500/15 text-indigo-200 border-indigo-500/35";

                  const handleColor = isSink
                    ? n.verdict === "REACHABLE"
                      ? "bg-rose-500"
                      : n.verdict === "MITIGATED"
                      ? "bg-emerald-500"
                      : "bg-slate-500"
                    : isEntry
                    ? "bg-cyan-400"
                    : "bg-indigo-400";

                  return (
                    <button
                      key={n.id}
                      type="button"
                      style={{
                        left: n.x,
                        top: n.y,
                        width: n.w,
                        height: n.h,
                      }}
                      onClick={() => {
                        const fid = n.meta?.finding_id;
                        if (typeof fid === "string") {
                          onSelectFindingById(fid);
                        } else if (n.file_path) {
                          setActiveFile(n.file_path);
                          setActiveLine(n.line || 1);
                        }
                      }}
                      title={`${primaryText}\n${secondaryText}`}
                      className={`absolute text-left rounded-xl border p-3 pl-4 transition cursor-pointer flex flex-col justify-between overflow-hidden shadow-md ${cardBorder} ${
                        isFocused || scopeMode === "active" || isSink
                          ? "opacity-100"
                          : "opacity-60 hover:opacity-95"
                      }`}
                    >
                      {/* Left Accent Stripe */}
                      <span
                        className={`absolute left-0 top-2 bottom-2 w-1 rounded-r ${leftStripe}`}
                      />

                      {/* Connection Port Dots */}
                      {n.col > 0 && (
                        <span
                          className={`absolute -left-1.5 top-1/2 -translate-y-1/2 h-2.5 w-2.5 rounded-full border border-[#050811] ${handleColor}`}
                        />
                      )}
                      {n.col < 2 && (
                        <span
                          className={`absolute -right-1.5 top-1/2 -translate-y-1/2 h-2.5 w-2.5 rounded-full border border-[#050811] ${handleColor}`}
                        />
                      )}

                      <div className="flex items-start justify-between gap-2 min-w-0">
                        <span className="font-mono text-[11px] font-semibold text-white leading-snug line-clamp-2 break-words">
                          {primaryText}
                        </span>
                        <span
                          className={`shrink-0 text-[9px] font-mono font-bold px-1.5 py-0.5 rounded border whitespace-nowrap ${badgeCls}`}
                        >
                          {badgeText}
                        </span>
                      </div>

                      <div className="text-[10.5px] font-mono text-slate-400 truncate mt-1">
                        {secondaryText}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Call-Path Hop Trace + Inline Source Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 bg-[#0a1020] border border-slate-800/80 rounded-2xl p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2 whitespace-nowrap">
              {finding.verdict === "REACHABLE" ? (
                <ShieldAlert className="h-4 w-4 text-rose-400 shrink-0" />
              ) : (
                <ShieldCheck className="h-4 w-4 text-emerald-400 shrink-0" />
              )}
              Call-Path &amp; Guard Chain
            </h3>
            {finding.verdict === "REACHABLE" && onGoToFix && (
              <button
                onClick={onGoToFix}
                className="text-[11px] font-mono font-semibold px-3 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 border border-rose-500/40 transition cursor-pointer whitespace-nowrap"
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
                className={`w-full text-left p-3 rounded-xl border transition cursor-pointer ${
                  activeFile === activePath.entrypoint.file_path &&
                  activeLine === activePath.entrypoint.line
                    ? "bg-cyan-950/50 border-cyan-400/60"
                    : "bg-cyan-950/25 border-cyan-500/30 hover:border-cyan-400/50"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] uppercase font-mono text-cyan-300 font-semibold">
                    Entrypoint ({activePath.entrypoint.language})
                  </span>
                  <span className="text-[10px] font-mono text-slate-400">
                    Line {activePath.entrypoint.line}
                  </span>
                </div>
                <div className="text-xs font-mono font-semibold text-white mt-1 break-all">
                  {activePath.entrypoint.route || activePath.entrypoint.name}
                </div>
                <div className="text-[11px] font-mono text-slate-400 mt-0.5 truncate">
                  {activePath.entrypoint.file_path}
                </div>
              </button>

              {activePath.edges.map((edge, idx) => {
                const isSelectedHop =
                  activeFile === edge.file_path && activeLine === edge.line;
                return (
                  <button
                    key={`${edge.file_path}:${edge.line}:${idx}`}
                    onClick={() => {
                      setActiveFile(edge.file_path);
                      setActiveLine(edge.line);
                    }}
                    className={`w-full text-left p-3 rounded-xl border transition cursor-pointer ${
                      isSelectedHop
                        ? "bg-slate-800/80 border-cyan-500/50"
                        : "bg-slate-900/70 border-slate-800 hover:border-slate-600"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[10px] font-mono text-slate-400">
                      <span className="truncate">
                        Hop #{idx + 1} · {edge.file_path}:{edge.line}
                      </span>
                      {edge.tainted ? (
                        <span className="shrink-0 px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                          TAINTED
                        </span>
                      ) : (
                        <span className="shrink-0 inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                          <CheckCircle2 className="h-2.5 w-2.5" /> GUARDED
                        </span>
                      )}
                    </div>
                    <div className="text-xs font-mono text-slate-100 mt-1 break-all">
                      → {edge.callee_symbol}
                    </div>
                    {edge.guards.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {edge.guards.map((g, gi) => (
                          <span
                            key={gi}
                            className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                          >
                            guard: {g.label}
                          </span>
                        ))}
                      </div>
                    )}
                    {edge.arg_facts.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap gap-1.5">
                        {edge.arg_facts.map((af, ai) => (
                          <span
                            key={ai}
                            className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/30"
                          >
                            {af.label}
                          </span>
                        ))}
                      </div>
                    )}
                  </button>
                );
              })}
            </div>
          ) : (
            <div className="rounded-xl bg-slate-900/60 border border-slate-800 p-4 text-xs text-slate-300 leading-relaxed">
              <p className="font-semibold text-slate-100 mb-1">
                Zero Production Entrypoint Paths
              </p>
              <p className="text-slate-400">
                TriageGraph scanned all {scan.metrics.total_functions} functions and{" "}
                {scan.metrics.total_entrypoints} production entrypoints. No execution
                path reaches{" "}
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
          <div className="px-4 py-2.5 border-b border-slate-800/80 flex items-center justify-between gap-2 bg-slate-900/50">
            <div className="flex items-center gap-2 text-xs font-mono text-slate-200 min-w-0">
              <Code2 className="h-4 w-4 text-cyan-400 shrink-0" />
              <span className="truncate">
                {activeFile || "Select a call hop or node to inspect source"}
              </span>
            </div>
            {activeLine && (
              <span className="text-[11px] font-mono text-cyan-300 shrink-0 px-2 py-0.5 rounded bg-cyan-950/50 border border-cyan-500/30">
                Line {activeLine}
              </span>
            )}
          </div>
          <div className="p-3 overflow-auto max-h-[380px] bg-[#060913] font-mono text-xs leading-5">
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
                    <span className="w-7 text-right text-slate-500 select-none shrink-0">
                      {ln}
                    </span>
                    <span className="text-slate-200 whitespace-pre">
                      {lineText || " "}
                    </span>
                  </div>
                );
              })
            ) : (
              <div className="py-16 text-center text-slate-500">
                No source sink location for unreachable CVEs.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
