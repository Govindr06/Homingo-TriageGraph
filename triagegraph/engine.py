"""End-to-end TriageGraph scanning and graph projection orchestrator."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple, Union
from urllib.parse import urlparse
import uuid

from triagegraph.advisory.compiler import compile_advisories_batch
from triagegraph.advisory.manifests import parse_repo_manifests
from triagegraph.advisory.osv_client import RawAdvisory, lookup_advisories_for_dependencies
from triagegraph.analyzer.callgraph import RepoCallGraph, build_call_graph
from triagegraph.analyzer.env_parser import load_repo_env_config, parse_env_text
from triagegraph.models import (
    CallPath,
    CustomScanRequest,
    DependencyItem,
    Finding,
    GraphEdgeDTO,
    GraphNodeDTO,
    ScanMetrics,
    ScanResult,
    ThreatLevel,
    Verdict,
)
from triagegraph.prover.z3_engine import prove_vulnerability_reachability


def _compute_effective_threat(verdict: Verdict, severity: str) -> ThreatLevel:
    if verdict == "REACHABLE":
        return severity  # type: ignore[return-value]
    if verdict == "MITIGATED":
        return "LOW" if severity in {"CRITICAL", "HIGH", "MEDIUM"} else "NONE"
    return "NONE"


def _compute_repo_threat(findings: List[Finding]) -> Tuple[ThreatLevel, float]:
    reachable = [f for f in findings if f.verdict == "REACHABLE"]
    mitigated = [f for f in findings if f.verdict == "MITIGATED"]
    if not reachable:
        residual = min(15.0, round(len(mitigated) * 2.5, 1))
        return ("LOW" if mitigated else "NONE"), residual

    max_cvss = max(f.contract.cvss_score for f in reachable)
    extra = sum(f.contract.cvss_score * 1.2 for f in reachable[1:])
    score = min(100.0, round(max_cvss * 8.5 + extra, 1))

    sevs = {f.contract.severity for f in reachable}
    if "CRITICAL" in sevs or score >= 85.0:
        level: ThreatLevel = "CRITICAL"
    elif "HIGH" in sevs or score >= 60.0:
        level = "HIGH"
    elif "MEDIUM" in sevs or score >= 35.0:
        level = "MEDIUM"
    else:
        level = "LOW"
    return level, score


def _build_impact_summary(verdict: Verdict, package: str, proof_reasons: List[str], reachable_path: Optional[CallPath]) -> str:
    if verdict == "REACHABLE" and reachable_path:
        route = reachable_path.entrypoint.route or reachable_path.entrypoint.name
        return (
            f"Provably reachable from `{route}` to `{reachable_path.sink_symbol}` "
            f"({reachable_path.sink_file}:{reachable_path.sink_line}) with valid Z3 SAT exploit witness."
        )
    if verdict == "MITIGATED":
        reason_preview = proof_reasons[0] if proof_reasons else "Code/environment guard contradiction"
        return f"Static path exists for `{package}`, but Z3 proved exploitation UNSAT ({reason_preview})."
    return f"Unreachable in production: 0 call paths from production entrypoints reach vulnerable `{package}` symbols."


def _project_visual_graph(
    callgraph: RepoCallGraph,
    findings: List[Finding],
) -> Tuple[List[GraphNodeDTO], List[GraphEdgeDTO]]:
    """Build a clean, rich directed call-graph DTO for the interactive UI canvas."""
    nodes: Dict[str, GraphNodeDTO] = {}
    edges: Dict[str, GraphEdgeDTO] = {}

    # Seed production entrypoints
    for ep in callgraph.entrypoints:
        if not ep.is_production:
            continue
        nodes[ep.id] = GraphNodeDTO(
            id=ep.id,
            label=ep.route or ep.name,
            kind="entrypoint",
            file_path=ep.file_path,
            line=ep.line,
            language=ep.language,
            meta={"qualname": ep.name},
        )

    for finding in findings:
        verdict = finding.verdict
        edge_status = "reachable" if verdict == "REACHABLE" else ("mitigated" if verdict == "MITIGATED" else "neutral")
        sink_id = f"sink:{finding.contract.cve_id}"
        sink_path = finding.proof.reachable_path

        nodes[sink_id] = GraphNodeDTO(
            id=sink_id,
            label=f"{finding.contract.cve_id}\n({finding.contract.package})",
            kind="sink",
            file_path=sink_path.sink_file if sink_path else None,
            line=sink_path.sink_line if sink_path else None,
            verdict=verdict,
            meta={
                "cve_id": finding.contract.cve_id,
                "severity": finding.contract.severity,
                "package": finding.contract.package,
                "finding_id": finding.id,
            },
        )

        # Trace all discovered paths (or primary path)
        paths_to_draw = finding.all_paths[:3] if finding.all_paths else []
        for path in paths_to_draw:
            ep = path.entrypoint
            if ep.id not in nodes:
                nodes[ep.id] = GraphNodeDTO(
                    id=ep.id,
                    label=ep.route or ep.name,
                    kind="entrypoint",
                    file_path=ep.file_path,
                    line=ep.line,
                    language=ep.language,
                )

            prev_id = ep.id
            for idx, edge in enumerate(path.edges):
                is_last = idx == len(path.edges) - 1
                target_id = sink_id if is_last else (edge.callee_id or f"fn:{edge.callee_symbol}")
                if target_id not in nodes:
                    fn_node = callgraph.functions.get(target_id)
                    nodes[target_id] = GraphNodeDTO(
                        id=target_id,
                        label=fn_node.name if fn_node else edge.callee_symbol,
                        kind="function",
                        file_path=fn_node.file_path if fn_node else edge.file_path,
                        line=fn_node.line if fn_node else edge.line,
                        language=fn_node.language if fn_node else None,
                    )

                guard_labels = [g.label for g in edge.guards if g.label]
                # Check if edge crosses a guard condition
                edge_id = f"{prev_id}->{target_id}@{edge.line}"
                # Upgrade status priority: reachable > mitigated > neutral
                prev_edge = edges.get(edge_id)
                resolved_status = edge_status
                if prev_edge and prev_edge.status == "reachable":
                    resolved_status = "reachable"

                edges[edge_id] = GraphEdgeDTO(
                    id=edge_id,
                    source=prev_id,
                    target=target_id,
                    label=edge.callee_symbol.split(".")[-1],
                    status=resolved_status,  # type: ignore[arg-type]
                    guards=guard_labels,
                    line=edge.line,
                )
                prev_id = target_id

    return list(nodes.values()), list(edges.values())


def _run_pipeline(
    repo_root: Path,
    target_name: str,
    deps: List[DependencyItem],
    advisory_pairs: List[Tuple[DependencyItem, RawAdvisory]],
    env_overrides: Optional[Dict[str, Union[bool, str, int]]] = None,
    api_key: Optional[str] = None,
    use_gemini: bool = True,
    gemini_model: Optional[str] = None,
    exclude_dirs: Optional[List[str]] = None,
) -> ScanResult:
    env_cfg = load_repo_env_config(repo_root)
    if env_overrides:
        for k, v in env_overrides.items():
            env_cfg[k.upper()] = v

    callgraph = build_call_graph(repo_root, exclude_dirs=set(exclude_dirs) if exclude_dirs else None)
    findings: List[Finding] = []
    llm_modes: set[str] = set()
    z3_total_ms = 0.0

    contracts = compile_advisories_batch(
        [raw_adv for _, raw_adv in advisory_pairs],
        api_key=api_key,
        use_gemini=use_gemini,
        model=gemini_model,
    )

    for idx, ((dep, _raw_adv), contract) in enumerate(zip(advisory_pairs, contracts)):
        llm_modes.add(contract.compiler_mode)
        paths = callgraph.find_paths_to_symbols(contract.vulnerable_symbols, ecosystem=contract.ecosystem)
        proof = prove_vulnerability_reachability(
            contract=contract,
            paths=paths,
            env_config=env_cfg,
        )
        z3_total_ms += proof.solve_time_ms

        findings.append(
            Finding(
                id=f"finding-{idx + 1}-{contract.cve_id.lower()}",
                contract=contract,
                installed_version=dep.version,
                verdict=proof.verdict,
                effective_threat=_compute_effective_threat(proof.verdict, contract.severity),
                proof=proof,
                all_paths=paths,
                impact_summary=_build_impact_summary(
                    proof.verdict,
                    contract.package,
                    proof.blocking_reasons,
                    proof.reachable_path,
                ),
            )
        )

    # Sort findings: REACHABLE first (by CVSS desc), then MITIGATED, then UNREACHABLE
    rank = {"REACHABLE": 0, "MITIGATED": 1, "UNREACHABLE": 2}
    findings.sort(key=lambda f: (rank[f.verdict], -f.contract.cvss_score, f.contract.cve_id))

    total = len(findings)
    reachable_count = sum(1 for f in findings if f.verdict == "REACHABLE")
    mitigated_count = sum(1 for f in findings if f.verdict == "MITIGATED")
    unreachable_count = sum(1 for f in findings if f.verdict == "UNREACHABLE")
    non_reachable = mitigated_count + unreachable_count
    noise_reduction_pct = round((non_reachable / total) * 100.0, 1) if total > 0 else 0.0
    # Conservative industry benchmark: ~2.5 engineering hours per manual CVE triage + PR verification
    estimated_hours_saved = round(non_reachable * 2.5, 1)
    threat_level, risk_score = _compute_repo_threat(findings)

    graph_nodes, graph_edges = _project_visual_graph(callgraph, findings)
    metrics = ScanMetrics(
        total_cves=total,
        reachable_count=reachable_count,
        mitigated_count=mitigated_count,
        unreachable_count=unreachable_count,
        noise_reduction_pct=noise_reduction_pct,
        estimated_hours_saved=estimated_hours_saved,
        z3_total_ms=round(z3_total_ms, 2),
        total_functions=len(callgraph.functions),
        total_entrypoints=sum(1 for e in callgraph.entrypoints if e.is_production),
        total_call_edges=len(callgraph.edges),
        threat_level=threat_level,
        risk_score=risk_score,
    )

    return ScanResult(
        scan_id=f"tg-{uuid.uuid4().hex[:10]}",
        target_name=target_name,
        target_path=str(repo_root),
        scanned_at=datetime.now(timezone.utc).isoformat(),
        languages=callgraph.languages,
        dependencies=deps,
        env_config=env_cfg,
        entrypoints=[e for e in callgraph.entrypoints if e.is_production],
        findings=findings,
        graph_nodes=graph_nodes,
        graph_edges=graph_edges,
        metrics=metrics,
        llm_mode="gemini" if "gemini" in llm_modes else "deterministic_rules",
    )


def scan_repository(
    repo_path: Path,
    target_name: Optional[str] = None,
    env_overrides: Optional[Dict[str, Union[bool, str, int]]] = None,
    api_key: Optional[str] = None,
    use_gemini: bool = True,
    enable_live_osv: bool = False,
    gemini_model: Optional[str] = None,
    exclude_dirs: Optional[List[str]] = None,
) -> ScanResult:
    """Scan a real repository directory on disk for dependency CVE reachability."""
    resolved = repo_path.resolve()
    if not resolved.is_dir():
        raise FileNotFoundError(f"Target repository path does not exist: {resolved}")

    deps = parse_repo_manifests(resolved, exclude_dirs=set(exclude_dirs) if exclude_dirs else None)
    advisory_pairs = lookup_advisories_for_dependencies(deps, enable_live_osv=enable_live_osv)
    return _run_pipeline(
        repo_root=resolved,
        target_name=target_name or resolved.name,
        deps=deps,
        advisory_pairs=advisory_pairs,
        env_overrides=env_overrides,
        api_key=api_key,
        use_gemini=use_gemini,
        gemini_model=gemini_model,
        exclude_dirs=exclude_dirs,
    )


def scan_custom_snippet(
    req: CustomScanRequest,
    workspace_dir: Path,
    api_key: Optional[str] = None,
    gemini_model: Optional[str] = None,
) -> Tuple[ScanResult, Path]:
    """Persist custom inline snippet + CVE advisory in a workspace folder and run full AST+Z3 scan."""
    workspace_dir.mkdir(parents=True, exist_ok=True)
    code_file = workspace_dir / req.filename
    code_file.parent.mkdir(parents=True, exist_ok=True)
    code_file.write_text(req.code, encoding="utf-8")

    lang_eco = {
        "python": "PyPI",
        "typescript": "npm",
        "javascript": "npm",
        "go": "Go",
        "java": "Maven",
        "rust": "crates.io",
    }
    ecosystem = lang_eco.get(req.language, "PyPI")
    if ecosystem == "PyPI":
        (workspace_dir / "requirements.txt").write_text(f"{req.package}=={req.version}\n", encoding="utf-8")
        manifest_path = "requirements.txt"
    elif ecosystem == "npm":
        (workspace_dir / "package.json").write_text(
            json.dumps({"name": req.project_name, "dependencies": {req.package: req.version}}, indent=2),
            encoding="utf-8",
        )
        manifest_path = "package.json"
    elif ecosystem == "Go":
        (workspace_dir / "go.mod").write_text(
            f"module custom/service\n\ngo 1.22\n\nrequire {req.package} v{req.version.lstrip('v')}\n",
            encoding="utf-8",
        )
        manifest_path = "go.mod"
    elif ecosystem == "crates.io":
        (workspace_dir / "Cargo.toml").write_text(
            f'[package]\nname = "custom-crate"\nversion = "0.1.0"\n\n[dependencies]\n{req.package} = "{req.version}"\n',
            encoding="utf-8",
        )
        manifest_path = "Cargo.toml"
    else:
        gid, aid = req.package.split(":", 1) if ":" in req.package else ("com.acme", req.package)
        (workspace_dir / "pom.xml").write_text(
            f"<project><modelVersion>4.0.0</modelVersion><dependencies><dependency><groupId>{gid}</groupId><artifactId>{aid}</artifactId><version>{req.version}</version></dependency></dependencies></project>\n",
            encoding="utf-8",
        )
        manifest_path = "pom.xml"

    if req.env_text.strip():
        (workspace_dir / "prod.env").write_text(req.env_text, encoding="utf-8")

    dep = DependencyItem(
        package=req.package.lower(),
        version=req.version,
        ecosystem=ecosystem,  # type: ignore[arg-type]
        manifest_path=manifest_path,
    )
    raw_adv = RawAdvisory(
        cve_id=req.cve_id,
        package=req.package.lower(),
        ecosystem=ecosystem,
        affected_versions=f"<={req.version}",
        severity="HIGH",
        cvss_score=8.1,
        cwe_id="CWE-94",
        title=f"Custom Advisory {req.cve_id} in {req.package}",
        advisory_text=req.advisory_text,
    )
    env_overrides = parse_env_text(req.env_text) if req.env_text.strip() else None

    result = _run_pipeline(
        repo_root=workspace_dir,
        target_name=req.project_name,
        deps=[dep],
        advisory_pairs=[(dep, raw_adv)],
        env_overrides=env_overrides,
        api_key=api_key,
        use_gemini=req.use_gemini,
        gemini_model=gemini_model,
    )
    return result, workspace_dir


def scan_public_git_repo(
    repo_url: str,
    workspace_dir: Path,
    branch: Optional[str] = None,
    api_key: Optional[str] = None,
    use_gemini: bool = True,
    enable_live_osv: bool = True,
    gemini_model: Optional[str] = None,
) -> Tuple[ScanResult, Path]:
    """Shallow-clone a public HTTPS/HTTP Git repository into workspace_dir and run AST + Z3 scan."""
    clean_url = repo_url.strip()
    parsed = urlparse(clean_url)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc or clean_url.startswith("-"):
        raise ValueError("Only public http:// or https:// Git repository URLs are supported.")
    if branch and (branch.startswith("-") or not re.fullmatch(r"[A-Za-z0-9._/\-]+", branch)):
        raise ValueError("Invalid branch name.")

    if workspace_dir.exists():
        import shutil
        shutil.rmtree(workspace_dir, ignore_errors=True)
    workspace_dir.parent.mkdir(parents=True, exist_ok=True)

    cmd = ["git", "clone", "--depth", "1"]
    if branch:
        cmd.extend(["--branch", branch])
    cmd.extend(["--", clean_url, str(workspace_dir)])

    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45, check=False)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "git clone failed").strip()
        raise RuntimeError(f"Failed to clone public repository: {err[:300]}")

    repo_name = Path(parsed.path.rstrip("/").removesuffix(".git")).name or parsed.netloc
    result = scan_repository(
        repo_path=workspace_dir,
        target_name=repo_name,
        api_key=api_key,
        use_gemini=use_gemini,
        enable_live_osv=enable_live_osv,
        gemini_model=gemini_model,
    )
    return result, workspace_dir
