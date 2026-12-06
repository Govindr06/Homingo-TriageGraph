"""Inter-procedural multi-language call-graph builder and path enumerator."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from triagegraph.analyzer.js_ast import analyze_js_ts_files
from triagegraph.analyzer.polyglot_ast import analyze_go_file, analyze_java_file, analyze_rust_file
from triagegraph.analyzer.python_ast import PythonFileAnalysis, analyze_python_file
from triagegraph.models import CallEdge, CallPath, ConstraintPredicate, Entrypoint, FunctionNode


SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "target",
    ".mypy_cache",
}


@dataclass
class RepoCallGraph:
    """Whole-repository inter-procedural call graph across Python and JS/TS."""

    repo_root: Path
    functions: Dict[str, FunctionNode] = field(default_factory=dict)
    entrypoints: List[Entrypoint] = field(default_factory=list)
    edges: List[CallEdge] = field(default_factory=list)
    adj: Dict[str, List[CallEdge]] = field(default_factory=dict)
    languages: List[str] = field(default_factory=list)

    def find_paths_to_symbols(
        self,
        target_symbols: List[str],
        ecosystem: Optional[str] = None,
        include_non_prod: bool = False,
        max_depth: int = 10,
    ) -> List[CallPath]:
        """Enumerate all call paths from entrypoints to any matching vulnerable symbol."""
        normalized_targets = [s.lower() for s in target_symbols if s]
        allowed_langs: Optional[Set[str]] = None
        if ecosystem == "PyPI":
            allowed_langs = {"python"}
        elif ecosystem == "npm":
            allowed_langs = {"typescript", "javascript"}
        elif ecosystem == "Go":
            allowed_langs = {"go"}
        elif ecosystem == "Maven":
            allowed_langs = {"java"}
        elif ecosystem == "crates.io":
            allowed_langs = {"rust"}

        paths: List[CallPath] = []

        for ep in self.entrypoints:
            if not include_non_prod and not ep.is_production:
                continue
            if allowed_langs and ep.language not in allowed_langs:
                continue
            self._dfs(
                entrypoint=ep,
                curr_id=ep.id,
                visited={ep.id},
                node_chain=[ep.id],
                edge_chain=[],
                normalized_targets=normalized_targets,
                paths=paths,
                max_depth=max_depth,
            )
        return paths

    def _matches_target(self, callee_symbol: str, targets: List[str]) -> bool:
        low = callee_symbol.lower()
        for t in targets:
            if low == t:
                return True
            if "." in t and (low.endswith("." + t) or t.endswith("." + low)):
                return True
        return False

    def _dfs(
        self,
        entrypoint: Entrypoint,
        curr_id: str,
        visited: Set[str],
        node_chain: List[str],
        edge_chain: List[CallEdge],
        normalized_targets: List[str],
        paths: List[CallPath],
        max_depth: int,
    ) -> None:
        if len(edge_chain) >= max_depth:
            return

        for edge in self.adj.get(curr_id, []):
            new_edges = [*edge_chain, edge]
            if self._matches_target(edge.callee_symbol, normalized_targets):
                agg_guards: List[ConstraintPredicate] = []
                agg_args: List[ConstraintPredicate] = []
                tainted = False
                for e in new_edges:
                    agg_guards.extend(e.guards)
                    agg_args.extend(e.arg_facts)
                    tainted = tainted or e.tainted

                paths.append(
                    CallPath(
                        entrypoint=entrypoint,
                        node_ids=[*node_chain, f"sink:{edge.callee_symbol}"],
                        edges=new_edges,
                        sink_symbol=edge.callee_symbol,
                        sink_file=edge.file_path,
                        sink_line=edge.line,
                        guards=agg_guards,
                        arg_facts=agg_args,
                        tainted=tainted,
                    )
                )
            if edge.callee_id and edge.callee_id not in visited and edge.callee_id in self.functions:
                visited.add(edge.callee_id)
                self._dfs(
                    entrypoint=entrypoint,
                    curr_id=edge.callee_id,
                    visited=visited,
                    node_chain=[*node_chain, edge.callee_id],
                    edge_chain=new_edges,
                    normalized_targets=normalized_targets,
                    paths=paths,
                    max_depth=max_depth,
                )
                visited.remove(edge.callee_id)


def _iter_source_files(
    repo_root: Path,
    exclude_dirs: Optional[Set[str]] = None,
) -> Tuple[List[Path], List[Path], List[Path], List[Path], List[Path]]:
    py_files: List[Path] = []
    js_files: List[Path] = []
    go_files: List[Path] = []
    java_files: List[Path] = []
    rust_files: List[Path] = []
    skip = SKIP_DIRS | ({d.strip("/\\") for d in exclude_dirs if d.strip()} if exclude_dirs else set())
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root)
        rel_posix = rel.as_posix().lower()
        if any(part in skip for part in rel.parts) or any(
            "/" in ex.lower() and (rel_posix == ex.lower() or rel_posix.startswith(ex.lower() + "/"))
            for ex in skip
        ):
            continue
        suf = path.suffix.lower()
        if suf == ".py":
            py_files.append(path)
        elif suf in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            js_files.append(path)
        elif suf == ".go":
            go_files.append(path)
        elif suf == ".java":
            java_files.append(path)
        elif suf == ".rs":
            rust_files.append(path)
    return py_files, js_files, go_files, java_files, rust_files


def _resolve_internal_callees(
    analyses: List[PythonFileAnalysis],
    functions: Dict[str, FunctionNode],
) -> None:
    """Resolve CallEdge.callee_id across files using module paths, imports, and function names."""
    by_mod_fn: Dict[str, str] = {}
    by_short_name: Dict[str, List[str]] = {}
    by_file_fn: Dict[Tuple[str, str], str] = {}

    for fn in functions.values():
        mod = Path(fn.file_path).with_suffix("").as_posix().replace("/", ".")
        if mod.endswith(".__init__"):
            mod = mod[: -len(".__init__")]
        by_mod_fn[f"{mod}.{fn.qualname}"] = fn.id
        by_mod_fn[f"{mod}.{fn.name}"] = fn.id
        by_short_name.setdefault(fn.name, []).append(fn.id)
        by_file_fn[(fn.file_path, fn.name)] = fn.id
        by_file_fn[(fn.file_path, fn.qualname)] = fn.id

    for analysis in analyses:
        caller_dir = Path(analysis.rel_path).parent
        for edge in analysis.edges:
            sym = edge.callee_symbol
            norm_sym = sym.replace("::", ".")
            # 1. Exact module.symbol match (from `from app.legacy_export import foo`)
            if sym in by_mod_fn:
                edge.callee_id = by_mod_fn[sym]
                continue
            if norm_sym in by_mod_fn:
                edge.callee_id = by_mod_fn[norm_sym]
                continue
            # 2. Same-file function call
            if (analysis.rel_path, sym) in by_file_fn:
                edge.callee_id = by_file_fn[(analysis.rel_path, sym)]
                continue
            # 3. Relative JS/TS import match (`./guards.isAllowedWebhookOrigin`)
            if sym.startswith("./") or sym.startswith("../"):
                parts = sym.split(".")
                rel_mod = ".".join(parts[:-1])
                fn_name = parts[-1]
                # Try resolving relative to caller directory
                for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs"):
                    cand = (caller_dir / (rel_mod + ext)).as_posix()
                    # Normalize path without escaping repo
                    norm_cand = Path(cand).as_posix()
                    if (norm_cand, fn_name) in by_file_fn:
                        edge.callee_id = by_file_fn[(norm_cand, fn_name)]
                        break
                if edge.callee_id:
                    continue
            # 4. Unique short-name match within same language if unambiguous
            short = norm_sym.split(".")[-1]
            cands = by_short_name.get(short, [])
            if len(cands) == 1:
                # Avoid linking external library functions like `template` to unrelated local functions unless internal
                if "." not in sym or sym.startswith("app.") or sym.startswith("./") or "::" in sym:
                    edge.callee_id = cands[0]


def build_call_graph(repo_root: Path, exclude_dirs: Optional[Set[str]] = None) -> RepoCallGraph:
    """Parse Python, JS/TS, Go, Java, and Rust files under repo_root into a unified RepoCallGraph."""
    py_files, js_files, go_files, java_files, rust_files = _iter_source_files(repo_root, exclude_dirs=exclude_dirs)
    analyses: List[PythonFileAnalysis] = []

    languages: List[str] = []
    if py_files:
        languages.append("python")
        for py in py_files:
            analyses.append(analyze_python_file(py, repo_root))

    if js_files:
        if any(f.suffix.lower() in {".ts", ".tsx"} for f in js_files):
            languages.append("typescript")
        if any(f.suffix.lower() in {".js", ".jsx", ".mjs", ".cjs"} for f in js_files):
            languages.append("javascript")
        analyses.extend(analyze_js_ts_files(js_files, repo_root))

    if go_files:
        languages.append("go")
        for gf in go_files:
            analyses.append(analyze_go_file(gf, repo_root))

    if java_files:
        languages.append("java")
        for jf in java_files:
            analyses.append(analyze_java_file(jf, repo_root))

    if rust_files:
        languages.append("rust")
        for rf in rust_files:
            analyses.append(analyze_rust_file(rf, repo_root))

    graph = RepoCallGraph(repo_root=repo_root, languages=sorted(set(languages)))
    for analysis in analyses:
        for fn in analysis.functions:
            graph.functions[fn.id] = fn
        graph.entrypoints.extend(analysis.entrypoints)
        graph.edges.extend(analysis.edges)

    _resolve_internal_callees(analyses, graph.functions)

    for edge in graph.edges:
        graph.adj.setdefault(edge.caller_id, []).append(edge)

    return graph
