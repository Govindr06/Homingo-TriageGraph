"""FastAPI server powering the TriageGraph Web Workbench & REST integrations."""

from __future__ import annotations

import os
from pathlib import Path
import re
import tempfile
from typing import Dict, Optional, Union

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from triagegraph.engine import scan_custom_snippet, scan_repository
from triagegraph.exporters.markdown_report import export_markdown
from triagegraph.exporters.openvex import export_openvex
from triagegraph.exporters.sarif import export_sarif
from triagegraph.models import (
    CopilotChatRequest,
    CopilotChatResponse,
    CustomScanRequest,
    PRGateRequest,
    PRGateResult,
    PatchProposal,
    ScanResult,
    SimulateEnvRequest,
)
from triagegraph.prover.patch_verifier import verify_patch_with_z3
from triagegraph.prover.pr_gate import evaluate_pr_gate, get_pr_presets
from triagegraph.remediation.copilot import ask_copilot, generate_and_verify_patch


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


class GeneratePatchRequest(BaseModel):
    target_id: str = "finpay_core"
    target_path: Optional[str] = None
    env_overrides: Dict[str, Union[bool, str, int]] = {}
    use_gemini: bool = True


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
) -> ScanResult:
    """Re-run Z3 reachability proofs instantaneously with modified production environment flags."""
    key, path, name = _resolve_target_path(req.target_id, req.target_path)
    result = scan_repository(
        repo_path=path,
        target_name=name,
        env_overrides=req.env_overrides,
        api_key=x_gemini_api_key,
        use_gemini=False,  # Instant deterministic Z3 re-solve for interactive What-If toggles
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
    )


@app.post("/api/copilot/chat", response_model=CopilotChatResponse)
def copilot_chat(
    req: CopilotChatRequest,
    x_gemini_api_key: Optional[str] = Header(default=None),
    x_gemini_model: Optional[str] = Header(default=None),
) -> CopilotChatResponse:
    key, path, name = _resolve_target_path(req.target_id, req.target_path)
    scan = _LAST_SCANS.get(key)
    if not scan or req.env_overrides:
        scan = scan_repository(
            repo_path=path,
            target_name=name,
            env_overrides=req.env_overrides,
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
