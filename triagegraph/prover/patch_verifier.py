"""Formal patch verifier: applies proposed diffs in an isolated copy and re-runs AST + Z3."""

from __future__ import annotations

import difflib
from pathlib import Path
import shutil
import tempfile
from typing import Dict, Optional, Union

from triagegraph.analyzer.callgraph import build_call_graph
from triagegraph.analyzer.env_parser import load_repo_env_config
from triagegraph.models import Finding, PatchProposal
from triagegraph.prover.z3_engine import prove_vulnerability_reachability


def verify_patch_with_z3(
    repo_root: Path,
    finding: Finding,
    rel_file_path: str,
    patched_code: str,
    explanation: str,
    generator_mode: str = "deterministic_synthesizer",
    env_overrides: Dict[str, Union[bool, str, int]] | None = None,
    file_overrides: Optional[Dict[str, str]] = None,
) -> PatchProposal:
    """Write patched_code into a clean temp copy of repo_root, rebuild AST/callgraph, and re-solve with Z3."""
    target_file = repo_root / rel_file_path
    if file_overrides and rel_file_path in file_overrides:
        original_code = file_overrides[rel_file_path]
    else:
        original_code = target_file.read_text(encoding="utf-8", errors="replace") if target_file.is_file() else ""

    diff_lines = list(
        difflib.unified_diff(
            original_code.splitlines(keepends=True),
            patched_code.splitlines(keepends=True),
            fromfile=f"a/{rel_file_path}",
            tofile=f"b/{rel_file_path}",
            n=3,
        )
    )
    unified_diff = "".join(diff_lines)

    with tempfile.TemporaryDirectory(prefix="triagegraph_patch_") as tmp_dir:
        tmp_repo = Path(tmp_dir) / "repo"
        shutil.copytree(
            repo_root,
            tmp_repo,
            ignore=shutil.ignore_patterns(".git", ".venv", "venv", "node_modules", "__pycache__", "dist"),
        )
        if file_overrides:
            tmp_root_resolved = tmp_repo.resolve()
            for ov_rel, ov_content in file_overrides.items():
                ov_dest = (tmp_repo / ov_rel.lstrip("/\\")).resolve()
                if ov_dest.is_relative_to(tmp_root_resolved):
                    ov_dest.parent.mkdir(parents=True, exist_ok=True)
                    ov_dest.write_text(ov_content, encoding="utf-8")

        patched_target = tmp_repo / rel_file_path
        patched_target.parent.mkdir(parents=True, exist_ok=True)
        patched_target.write_text(patched_code, encoding="utf-8")

        new_graph = build_call_graph(tmp_repo)
        env_cfg = load_repo_env_config(tmp_repo)
        if env_overrides:
            for k, v in env_overrides.items():
                env_cfg[k.upper()] = v

        new_paths = new_graph.find_paths_to_symbols(
            finding.contract.vulnerable_symbols,
            ecosystem=finding.contract.ecosystem,
        )
        after_proof = prove_vulnerability_reachability(
            contract=finding.contract,
            paths=new_paths,
            env_config=env_cfg,
        )

    verified_mitigated = after_proof.verdict in {"MITIGATED", "UNREACHABLE"}
    return PatchProposal(
        finding_id=finding.id,
        cve_id=finding.contract.cve_id,
        file_path=rel_file_path,
        original_code=original_code,
        patched_code=patched_code,
        unified_diff=unified_diff,
        explanation=explanation,
        generator_mode=generator_mode,  # type: ignore[arg-type]
        before_verdict=finding.verdict,
        after_verdict=after_proof.verdict,
        verified_mitigated=verified_mitigated,
        after_proof=after_proof,
        before_proof=finding.proof,
    )
