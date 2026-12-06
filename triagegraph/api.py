"""FastAPI server powering the TriageGraph Web Workbench & REST integrations."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import tempfile
from typing import Dict, Optional, Union

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from triagegraph import load_dotenv_if_present
from triagegraph.engine import scan_custom_snippet, scan_public_git_repo, scan_repository
from triagegraph.exporters.markdown_report import export_markdown
from triagegraph.exporters.openvex import export_openvex
from triagegraph.exporters.remediation_json import export_remediation_json
from triagegraph.exporters.sarif import export_sarif
from triagegraph.models import (
    CopilotChatRequest,
    CopilotChatResponse,
    CustomScanRequest,
    PRGateRequest,
    PRGateResult,
    PatchProposal,
    RepoUrlScanRequest,
    ScanResult,
    SimulateEnvRequest,
)
from triagegraph.prover.patch_verifier import verify_patch_with_z3
from triagegraph.prover.pr_gate import evaluate_pr_gate, get_pr_presets
from triagegraph.remediation.copilot import ask_copilot, generate_and_verify_patch


load_dotenv_if_present()

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
DEMO_REPOS_DIR = PACKAGE_ROOT / "demo_repos"
FRONTEND_DIST = PACKAGE_ROOT / "frontend" / "dist"
WORKFLOW_FILE = PACKAGE_ROOT / ".github" / "workflows" / "triagegraph-gate.yml"

BUILTIN_TARGETS: Dict[str, Dict[str, str]] = {
    "finpay_core": {
        "id": "finpay_core",
        "name": "FinPay Core (Python FastAPI + TS Express)",
        "description": "Polyglot payment & webhook microservices with production config flags and SSRF/template paths.",
        "path": str(DEMO_REPOS_DIR / "finpay_core"),
    },
    "cloudops_gateway": {
        "id": "cloudops_gateway",
        "name": "CloudOps Gateway (K8s Deployment Service)",
        "description": "Kubernetes manifest applicator & cluster webhook notifier.",
        "path": str(DEMO_REPOS_DIR / "cloudops_gateway"),
    },
    "payments_go_service": {
        "id": "payments_go_service",
        "name": "Payments Go + Rust Edge (Go Gin + Rust Regex)",
        "description": "Polyglot Go Gin & Rust microservice showcasing YAML, JWT, and ReDoS reachability.",
        "path": str(DEMO_REPOS_DIR / "payments_go_service"),
    },
    "enterprise_java_portal": {
        "id": "enterprise_java_portal",
        "name": "Enterprise Java Portal (Spring Boot + Log4Shell)",
        "description": "Java Maven service demonstrating Log4Shell (CVE-2021-44228) & Jackson/Spring4Shell proofs.",
        "path": str(DEMO_REPOS_DIR / "enterprise_java_portal"),
    },
}

# In-memory registry of active scans & temp custom snippet workspaces
_CUSTOM_WORKSPACES: Dict[str, Path] = {}
_LAST_SCANS: Dict[str, ScanResult] = {}


class VerifyCustomPatchRequest(BaseModel):
    target_id: str = "finpay_core"
    target_path: Optional[str] = None
    file_path: str
    patched_code: str
    env_overrides: Dict[str, Union[bool, str, int]] = {}
    file_overrides: Dict[str, str] = {}


class GeneratePatchRequest(BaseModel):
    target_id: str = "finpay_core"
    target_path: Optional[str] = None
    env_overrides: Dict[str, Union[bool, str, int]] = {}
    file_overrides: Dict[str, str] = {}
    use_gemini: bool = True


class SaveFileRequest(BaseModel):
    target_id: str = "finpay_core"
    target_path: Optional[str] = None
    file_path: str
    content: str
    env_overrides: Dict[str, Union[bool, str, int]] = {}
    file_overrides: Dict[str, str] = {}
    use_gemini: bool = False


def _scan_with_optional_overrides(
    repo_root: Path,
    target_name: str,
    env_overrides: Optional[Dict[str, Union[bool, str, int]]] = None,
    file_overrides: Optional[Dict[str, str]] = None,
    api_key: Optional[str] = None,
    use_gemini: bool = False,
    gemini_model: Optional[str] = None,
) -> ScanResult:
    if not file_overrides:
        return scan_repository(
            repo_path=repo_root,
            target_name=target_name,
            env_overrides=env_overrides,
            api_key=api_key,
            use_gemini=use_gemini,
            gemini_model=gemini_model,
        )

    with tempfile.TemporaryDirectory(prefix="triagegraph_overlay_") as tmp_dir:
        tmp_repo = Path(tmp_dir) / "repo"
        shutil.copytree(
            repo_root,
            tmp_repo,
            ignore=shutil.ignore_patterns(".git", ".venv", "venv", "node_modules", "__pycache__", "dist"),
        )
        tmp_resolved = tmp_repo.resolve()
        for rel_p, text in file_overrides.items():
            dest = (tmp_repo / rel_p.lstrip("/\\")).resolve()
            if dest.is_relative_to(tmp_resolved):
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(text, encoding="utf-8")

        result = scan_repository(
            repo_path=tmp_repo,
            target_name=target_name,
            env_overrides=env_overrides,
            api_key=api_key,
            use_gemini=use_gemini,
            gemini_model=gemini_model,
        )
        return result.model_copy(update={"target_path": str(repo_root)})


def _resolve_target_path(target_id: Optional[str], target_path: Optional[str]) -> tuple[str, Path, str]:
    if target_path:
        p = Path(target_path).expanduser().resolve()
        if not p.is_dir():
            raise HTTPException(status_code=404, detail=f"Repository directory not found: {p}")
        return f"local:{p.name}", p, p.name

    tid = target_id or "finpay_core"
    if tid in BUILTIN_TARGETS:
        info = BUILTIN_TARGETS[tid]
        return tid, Path(info["path"]), info["name"]
    if tid in _CUSTOM_WORKSPACES and _CUSTOM_WORKSPACES[tid].is_dir():
        return tid, _CUSTOM_WORKSPACES[tid], tid
    raise HTTPException(status_code=404, detail=f"Unknown target '{tid}'")


app = FastAPI(
    title="TriageGraph API",
    version="0.1.0",
    description="Neuro-Symbolic CVE Reachability, Z3 Formal Proof & Verified Remediation API",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "gemini_env_configured": bool(os.getenv("GEMINI_API_KEY")),
        "targets": list(BUILTIN_TARGETS.keys()),
    }


@app.get("/api/targets")
def list_targets() -> dict:
    items = list(BUILTIN_TARGETS.values())
    for cid, cpath in _CUSTOM_WORKSPACES.items():
        if cpath.is_dir():
            items.append(
                {
                    "id": cid,
                    "name": f"Custom: {cid}",
                    "description": "User-submitted inline repository scan",
                    "path": str(cpath),
                }
            )
    return {"targets": items}


@app.get("/api/scan", response_model=ScanResult)
def run_scan(
    target_id: str = Query(default="finpay_core"),
    target_path: Optional[str] = Query(default=None),
    live_osv: bool = Query(default=False),
    use_gemini: bool = Query(default=True),
    x_gemini_api_key: Optional[str] = Header(default=None),
    x_gemini_model: Optional[str] = Header(default=None),
) -> ScanResult:
    key, path, name = _resolve_target_path(target_id, target_path)
    result = scan_repository(
        repo_path=path,
        target_name=name,
        api_key=x_gemini_api_key,
        use_gemini=use_gemini,
        enable_live_osv=live_osv,
        gemini_model=x_gemini_model,
    )
    _LAST_SCANS[key] = result
    return result


@app.post("/api/simulate-env", response_model=ScanResult)
def simulate_env(
    req: SimulateEnvRequest,
    x_gemini_api_key: Optional[str] = Header(default=None),
    x_gemini_model: Optional[str] = Header(default=None),
) -> ScanResult:
    """Re-run Z3 reachability proofs instantaneously with modified production environment flags or file edits."""
    key, path, name = _resolve_target_path(req.target_id, req.target_path)
    result = _scan_with_optional_overrides(
        repo_root=path,
        target_name=name,
        env_overrides=req.env_overrides,
        file_overrides=req.file_overrides,
        api_key=x_gemini_api_key,
        use_gemini=False,  # Instant deterministic Z3 re-solve for interactive What-If / Re-Verify
        gemini_model=x_gemini_model,
    )
    _LAST_SCANS[key] = result
    return result


@app.post("/api/files/save", response_model=ScanResult)
def save_file_and_rescan(
    req: SaveFileRequest,
    x_gemini_api_key: Optional[str] = Header(default=None),
    x_gemini_model: Optional[str] = Header(default=None),
) -> ScanResult:
    """Persist edited/patched file content to the target workspace and re-run AST + Z3 verification."""
    key, path, name = _resolve_target_path(req.target_id, req.target_path)
    root_resolved = path.resolve()
    dest = (path / req.file_path.lstrip("/\\")).resolve()
    if not dest.is_relative_to(root_resolved):
        raise HTTPException(status_code=400, detail=f"Invalid file path outside workspace: {req.file_path}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(req.content, encoding="utf-8")

    remaining_overrides = {
        k: v for k, v in req.file_overrides.items() if k.lstrip("/\\") != req.file_path.lstrip("/\\")
    }
    result = _scan_with_optional_overrides(
        repo_root=path,
        target_name=name,
        env_overrides=req.env_overrides,
        file_overrides=remaining_overrides,
        api_key=x_gemini_api_key,
        use_gemini=req.use_gemini,
        gemini_model=x_gemini_model,
    )
    _LAST_SCANS[key] = result
    return result


@app.post("/api/scan-custom", response_model=ScanResult)
def scan_custom(
    req: CustomScanRequest,
    x_gemini_api_key: Optional[str] = Header(default=None),
    x_gemini_model: Optional[str] = Header(default=None),
) -> ScanResult:
    """Scan custom inline source code + dependency + CVE advisory prose."""
    slug = re.sub(r"[^a-z0-9-]+", "-", req.project_name.lower()).strip("-")[:24] or "snippet"
    safe_id = f"custom-{slug}"
    tmp_base = Path(tempfile.gettempdir()) / "triagegraph_custom" / safe_id
    if tmp_base.exists():
        for f in tmp_base.rglob("*"):
            if f.is_file():
                f.unlink()
    result, ws = scan_custom_snippet(
        req, tmp_base, api_key=x_gemini_api_key, gemini_model=x_gemini_model
    )
    _CUSTOM_WORKSPACES[safe_id] = ws
    _LAST_SCANS[safe_id] = result
    return result


@app.post("/api/scan-repo-url", response_model=ScanResult)
def scan_repo_url(
    req: RepoUrlScanRequest,
    x_gemini_api_key: Optional[str] = Header(default=None),
    x_gemini_model: Optional[str] = Header(default=None),
) -> ScanResult:
    """Shallow-clone a public Git repository URL and run full multi-language AST + Z3 scan."""
    slug = re.sub(r"[^a-z0-9-]+", "-", req.repo_url.rstrip("/").split("/")[-1].removesuffix(".git").lower()).strip("-")[:24] or "repo"
    safe_id = f"git-{slug}"
    tmp_base = Path(tempfile.gettempdir()) / "triagegraph_git" / safe_id
    try:
        result, ws = scan_public_git_repo(
            repo_url=req.repo_url,
            workspace_dir=tmp_base,
            branch=req.branch,
            api_key=x_gemini_api_key,
            use_gemini=req.use_gemini,
            enable_live_osv=req.enable_live_osv,
            gemini_model=x_gemini_model,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    _CUSTOM_WORKSPACES[safe_id] = ws
    _LAST_SCANS[safe_id] = result
    return result


@app.post("/api/findings/{finding_id}/patch", response_model=PatchProposal)
def synthesize_and_verify_patch(
    finding_id: str,
    req: GeneratePatchRequest,
    x_gemini_api_key: Optional[str] = Header(default=None),
    x_gemini_model: Optional[str] = Header(default=None),
) -> PatchProposal:
    key, path, name = _resolve_target_path(req.target_id, req.target_path)
    scan = _LAST_SCANS.get(key) or scan_repository(
        repo_path=path,
        target_name=name,
        env_overrides=req.env_overrides,
        use_gemini=False,
    )
    finding = next((f for f in scan.findings if f.id == finding_id), None)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")

    return generate_and_verify_patch(
        repo_root=path,
        finding=finding,
        api_key=x_gemini_api_key,
        use_gemini=req.use_gemini,
        env_overrides=req.env_overrides,
        model=x_gemini_model,
        file_overrides=req.file_overrides,
    )


@app.post("/api/findings/{finding_id}/verify-custom-patch", response_model=PatchProposal)
def verify_user_patch(finding_id: str, req: VerifyCustomPatchRequest) -> PatchProposal:
    key, path, name = _resolve_target_path(req.target_id, req.target_path)
    scan = _LAST_SCANS.get(key) or scan_repository(
        repo_path=path,
        target_name=name,
        env_overrides=req.env_overrides,
        use_gemini=False,
    )
    finding = next((f for f in scan.findings if f.id == finding_id), None)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")

    return verify_patch_with_z3(
        repo_root=path,
        finding=finding,
        rel_file_path=req.file_path,
        patched_code=req.patched_code,
        explanation="User-edited patch formally verified against AST call graph & Z3 constraints.",
        generator_mode="deterministic_synthesizer",
        env_overrides=req.env_overrides,
        file_overrides=req.file_overrides,
    )


@app.post("/api/copilot/chat", response_model=CopilotChatResponse)
def copilot_chat(
    req: CopilotChatRequest,
    x_gemini_api_key: Optional[str] = Header(default=None),
    x_gemini_model: Optional[str] = Header(default=None),
) -> CopilotChatResponse:
    key, path, name = _resolve_target_path(req.target_id, req.target_path)
    scan = _LAST_SCANS.get(key)
    if not scan or req.env_overrides or req.file_overrides:
        scan = _scan_with_optional_overrides(
            repo_root=path,
            target_name=name,
            env_overrides=req.env_overrides,
            file_overrides=req.file_overrides,
            use_gemini=False,
        )
    return ask_copilot(
        scan=scan,
        question=req.question,
        finding_id=req.finding_id,
        api_key=x_gemini_api_key,
        previous_interaction_id=req.previous_interaction_id,
        model=x_gemini_model,
    )


@app.get("/api/source")
def read_source_file(
    target_id: str = Query(default="finpay_core"),
    target_path: Optional[str] = Query(default=None),
    file_path: str = Query(...),
) -> dict:
    _, root, _ = _resolve_target_path(target_id, target_path)
    candidate = (root / file_path).resolve()
    if not str(candidate).startswith(str(root.resolve())) or not candidate.is_file():
        raise HTTPException(status_code=404, detail=f"File not found: {file_path}")
    content = candidate.read_text(encoding="utf-8", errors="replace")
    return {"file_path": file_path, "content": content}


@app.get("/api/pr-gate/presets")
def pr_gate_presets(
    target_id: str = Query(default="finpay_core"),
    target_path: Optional[str] = Query(default=None),
) -> dict:
    tid, path, _ = _resolve_target_path(target_id, target_path)
    return {"presets": get_pr_presets(path, tid)}


@app.post("/api/pr-gate", response_model=PRGateResult)
def run_pr_gate(req: PRGateRequest) -> PRGateResult:
    _, path, name = _resolve_target_path(req.target_id, req.target_path)
    return evaluate_pr_gate(
        repo_root=path,
        target_name=name,
        pr_title=req.pr_title,
        file_edits=req.file_edits,
        env_overrides=req.env_overrides,
    )


@app.get("/api/export/{fmt}")
def export_report(
    fmt: str,
    target_id: str = Query(default="finpay_core"),
    target_path: Optional[str] = Query(default=None),
):
    if fmt == "github-action":
        if WORKFLOW_FILE.is_file():
            return PlainTextResponse(WORKFLOW_FILE.read_text(encoding="utf-8"))
        raise HTTPException(status_code=404, detail="Workflow template missing")

    key, path, name = _resolve_target_path(target_id, target_path)
    scan = _LAST_SCANS.get(key) or scan_repository(repo_path=path, target_name=name, use_gemini=False)

    if fmt == "openvex":
        return JSONResponse(content=export_openvex(scan))
    if fmt == "sarif":
        return JSONResponse(content=export_sarif(scan))
    if fmt == "remediation-json":
        return JSONResponse(content=export_remediation_json(scan))
    if fmt == "markdown":
        return PlainTextResponse(export_markdown(scan))
    raise HTTPException(status_code=400, detail=f"Unsupported export format: {fmt}")


# Mount built React UI in production mode
if FRONTEND_DIST.is_dir():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        candidate = FRONTEND_DIST / full_path
        if full_path and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(FRONTEND_DIST / "index.html"))
