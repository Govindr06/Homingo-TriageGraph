"""Python bridge to the TypeScript Compiler API AST extractor for JS/TS files."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Dict, List

from triagegraph.analyzer.python_ast import PythonFileAnalysis
from triagegraph.models import CallEdge, Entrypoint, FunctionNode


HELPER_SCRIPT = Path(__file__).with_name("js_ast_helper.mjs")


def analyze_js_ts_files(files: List[Path], repo_root: Path) -> List[PythonFileAnalysis]:
    """Analyze a batch of .js/.jsx/.ts/.tsx files via Node + TypeScript compiler AST."""
    if not files:
        return []

    payload = {
        "repo_root": str(repo_root),
        "files": [str(f) for f in files],
    }

    proc = subprocess.run(
        ["node", str(HELPER_SCRIPT)],
        input=json.dumps(payload),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return []

    parsed = json.loads(proc.stdout)
    results: List[PythonFileAnalysis] = []
    for item in parsed.get("files", []):
        analysis = PythonFileAnalysis(
            rel_path=item["rel_path"],
            functions=[FunctionNode.model_validate(fn) for fn in item.get("functions", [])],
            entrypoints=[Entrypoint.model_validate(ep) for ep in item.get("entrypoints", [])],
            edges=[CallEdge.model_validate(edge) for edge in item.get("edges", [])],
            imports=item.get("imports", {}),
        )
        results.append(analysis)
    return results
