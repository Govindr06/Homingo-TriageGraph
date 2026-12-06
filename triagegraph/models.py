"""Core Pydantic schemas for TriageGraph's neuro-symbolic analysis pipeline."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Union
from pydantic import BaseModel, Field


Verdict = Literal["REACHABLE", "MITIGATED", "UNREACHABLE"]
PredicateOp = Literal["eq", "neq", "is_true", "is_false"]
PredicateSource = Literal[
    "cve_precondition",
    "code_guard",
    "env_config",
    "call_arg",
    "taint_flow",
    "patch_guard",
]
Language = Literal["python", "typescript", "javascript", "go", "java", "rust"]
Ecosystem = Literal["PyPI", "npm", "Go", "Maven", "crates.io"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
ThreatLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]


class ConstraintPredicate(BaseModel):
    """Atomic symbolic constraint predicate shared across AST guards, env config, and Z3."""

    var: str = Field(description="Canonical variable name, e.g., env:ENABLE_LEGACY_YAML or arg:autoescape")
    op: PredicateOp = Field(description="Comparison operation")
    value: Optional[Union[bool, str, int]] = Field(
        default=None, description="Target value for eq/neq operations"
    )
    source: PredicateSource = Field(default="code_guard")
    label: str = Field(default="", description="Human-readable explanation")
    file_path: Optional[str] = None
    line: Optional[int] = None


class VulnerabilityContract(BaseModel):
    """Formalized CVE reachability contract compiled from unstructured advisory prose."""

    cve_id: str
    package: str
    ecosystem: Ecosystem = "PyPI"
    affected_versions: str = "*"
    severity: Severity = "HIGH"
    cvss_score: float = 7.5
    cwe_id: str = "CWE-94"
    title: str
    advisory_text: str
    vulnerable_symbols: List[str] = Field(default_factory=list)
    exploit_preconditions: List[ConstraintPredicate] = Field(default_factory=list)
    remediation_guidance: str = ""
    compiler_mode: Literal["gemini", "deterministic_rules"] = "deterministic_rules"
    compiler_confidence: float = 0.95
    compiler_rationale: str = ""


class DependencyItem(BaseModel):
    """A dependency parsed from requirements.txt, pyproject.toml, or package.json."""

    package: str
    version: str
    ecosystem: Ecosystem
    manifest_path: str
    dev_only: bool = False


class Entrypoint(BaseModel):
    """Executable entrypoint (HTTP route, CLI command, worker, or exported handler)."""

    id: str
    name: str
    kind: Literal["http_route", "cli", "worker", "exported_handler"] = "http_route"
    route: Optional[str] = None
    file_path: str
    line: int
    language: Language
    is_production: bool = True


class FunctionNode(BaseModel):
    """AST function/method node inside the repository call graph."""

    id: str
    name: str
    qualname: str
    file_path: str
    line: int
    end_line: int
    language: Language
    is_entrypoint: bool = False
    is_production: bool = True
    route: Optional[str] = None
    params: List[str] = Field(default_factory=list)
    source_excerpt: str = ""


class CallEdge(BaseModel):
    """Directed call edge between caller function and internal callee or external symbol."""

    caller_id: str
    callee_id: Optional[str] = None
    callee_symbol: str
    file_path: str
    line: int
    guards: List[ConstraintPredicate] = Field(default_factory=list)
    arg_facts: List[ConstraintPredicate] = Field(default_factory=list)
    tainted: bool = False
    snippet: str = ""


class CallPath(BaseModel):
    """Concrete static call path from a production entrypoint to a vulnerable sink."""

    entrypoint: Entrypoint
    node_ids: List[str]
    edges: List[CallEdge]
    sink_symbol: str
    sink_file: str
    sink_line: int
    guards: List[ConstraintPredicate] = Field(default_factory=list)
    arg_facts: List[ConstraintPredicate] = Field(default_factory=list)
    tainted: bool = False


class Z3ProofResult(BaseModel):
    """Formal Z3 SMT result for a vulnerability against repository call paths."""

    verdict: Verdict
    solver_status: Literal["sat", "unsat", "no_path"]
    solve_time_ms: float
    smt2_formula: str
    sat_witness: Dict[str, Union[bool, str, int]] = Field(default_factory=dict)
    unsat_core: List[str] = Field(default_factory=list)
    blocking_reasons: List[str] = Field(default_factory=list)
    reachable_path: Optional[CallPath] = None
    evaluated_paths_count: int = 0


class Finding(BaseModel):
    """Full CVE triage finding combining dependency, contract, call paths, and Z3 proof."""

    id: str
    contract: VulnerabilityContract
    installed_version: Optional[str] = None
    verdict: Verdict
    effective_threat: ThreatLevel = "NONE"
    proof: Z3ProofResult
    all_paths: List[CallPath] = Field(default_factory=list)
    impact_summary: str


class GraphNodeDTO(BaseModel):
    """Graph node representation for interactive UI visualization."""

    id: str
    label: str
    kind: Literal["entrypoint", "function", "guard", "sink"]
    file_path: Optional[str] = None
    line: Optional[int] = None
    language: Optional[str] = None
    verdict: Optional[Verdict] = None
    meta: Dict[str, Any] = Field(default_factory=dict)


class GraphEdgeDTO(BaseModel):
    """Graph edge representation for interactive UI visualization."""

    id: str
    source: str
    target: str
    label: str = ""
    status: Literal["reachable", "mitigated", "neutral"] = "neutral"
    guards: List[str] = Field(default_factory=list)
    line: Optional[int] = None


class ScanMetrics(BaseModel):
    """Executive AppSec noise-reduction & solver metrics."""

    total_cves: int
    reachable_count: int
    mitigated_count: int
    unreachable_count: int
    noise_reduction_pct: float
    estimated_hours_saved: float
    z3_total_ms: float
    total_functions: int
    total_entrypoints: int
    total_call_edges: int
    threat_level: ThreatLevel = "NONE"
    risk_score: float = 0.0


class ScanResult(BaseModel):
    """Complete scan output returned by CLI, API, and UI."""

    scan_id: str
    target_name: str
    target_path: str
    scanned_at: str
    languages: List[str]
    dependencies: List[DependencyItem]
    env_config: Dict[str, Union[bool, str, int]]
    entrypoints: List[Entrypoint]
    findings: List[Finding]
    graph_nodes: List[GraphNodeDTO]
    graph_edges: List[GraphEdgeDTO]
    metrics: ScanMetrics
    llm_mode: str = "deterministic_rules"


class PatchProposal(BaseModel):
    """Synthesized patch paired with before/after Z3 formal verification."""

    finding_id: str
    cve_id: str
    file_path: str
    original_code: str
    patched_code: str
    unified_diff: str
    explanation: str
    generator_mode: Literal["gemini", "deterministic_synthesizer"] = "deterministic_synthesizer"
    before_verdict: Verdict
    after_verdict: Verdict
    verified_mitigated: bool
    after_proof: Z3ProofResult
    before_proof: Z3ProofResult


class CustomScanRequest(BaseModel):
    """Request payload for scanning custom inline code + dependency + CVE advisory."""

    project_name: str = "Custom Service"
    language: Language = "python"
    filename: str = "app.py"
    code: str
    package: str
    version: str = "1.0.0"
    cve_id: str = "CVE-CUSTOM-0001"
    advisory_text: str
    env_text: str = ""
    use_gemini: bool = True


class RepoUrlScanRequest(BaseModel):
    """Request payload for shallow-cloning and scanning a public Git repository URL."""

    repo_url: str
    branch: Optional[str] = None
    use_gemini: bool = True
    enable_live_osv: bool = False


class SimulateEnvRequest(BaseModel):
    """Request payload for What-If production environment flag simulation."""

    target_id: str = "finpay_core"
    target_path: Optional[str] = None
    env_overrides: Dict[str, Union[bool, str, int]] = Field(default_factory=dict)
    file_overrides: Dict[str, str] = Field(default_factory=dict)


class CopilotChatRequest(BaseModel):
    """Request payload for grounded AI Security Copilot Q&A."""

    target_id: str = "finpay_core"
    target_path: Optional[str] = None
    finding_id: Optional[str] = None
    question: str
    env_overrides: Dict[str, Union[bool, str, int]] = Field(default_factory=dict)
    file_overrides: Dict[str, str] = Field(default_factory=dict)
    previous_interaction_id: Optional[str] = None


class CopilotChatResponse(BaseModel):
    """Grounded Security Copilot response."""

    answer: str
    cited_nodes: List[str] = Field(default_factory=list)
    mode: Literal["gemini", "deterministic_grounded"] = "deterministic_grounded"
    interaction_id: Optional[str] = None


class PRGateRequest(BaseModel):
    """Request payload for running Z3 Pull Request blast-radius gating."""

    target_id: str = "finpay_core"
    target_path: Optional[str] = None
    pr_title: str = "PR #418: Proposed Code / Config Change"
    file_edits: Dict[str, str] = Field(default_factory=dict)
    env_overrides: Dict[str, Union[bool, str, int]] = Field(default_factory=dict)


class PRFindingDelta(BaseModel):
    """Per-CVE verdict delta introduced by a Pull Request."""

    cve_id: str
    package: str
    severity: Severity
    before_verdict: Verdict
    after_verdict: Verdict
    change: Literal["introduced_reachable", "resolved_reachable", "changed_other", "unchanged"]
    summary: str


class PRGateResult(BaseModel):
    """CI/CD Pull Request merge gate result backed by Z3 reachability comparison."""

    pr_title: str
    decision: Literal["BLOCK", "PASS"]
    exit_code: int
    before_reachable: int
    after_reachable: int
    before_mitigated: int
    after_mitigated: int
    unified_diffs: Dict[str, str] = Field(default_factory=dict)
    deltas: List[PRFindingDelta] = Field(default_factory=list)
    pr_comment_markdown: str
    after_scan: ScanResult
