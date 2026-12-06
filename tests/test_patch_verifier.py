"""Tests for formal patch verification (SAT -> UNSAT) and rejection of broken patches."""

from pathlib import Path
from triagegraph.engine import scan_repository
from triagegraph.prover.patch_verifier import verify_patch_with_z3
from triagegraph.remediation.copilot import generate_and_verify_patch


DEMO_FINPAY = Path(__file__).resolve().parent.parent / "demo_repos" / "finpay_core"


def test_auto_patch_and_verify_python_jinja2():
    scan = scan_repository(DEMO_FINPAY, use_gemini=False)
    jinja = next(f for f in scan.findings if f.contract.cve_id == "CVE-2024-34064")
    assert jinja.verdict == "REACHABLE"

    proposal = generate_and_verify_patch(DEMO_FINPAY, jinja, use_gemini=False)
    assert proposal.before_verdict == "REACHABLE"
    assert proposal.after_verdict == "MITIGATED"
    assert proposal.verified_mitigated is True
    assert "autoescape=True" in proposal.patched_code


def test_auto_patch_and_verify_typescript_lodash_template():
    scan = scan_repository(DEMO_FINPAY, use_gemini=False)
    lodash_tpl = next(f for f in scan.findings if f.contract.cve_id == "CVE-2021-23337")
    assert lodash_tpl.verdict == "REACHABLE"

    proposal = generate_and_verify_patch(DEMO_FINPAY, lodash_tpl, use_gemini=False)
    assert proposal.before_verdict == "REACHABLE"
    assert proposal.after_verdict == "MITIGATED"
    assert proposal.verified_mitigated is True
    assert "validateSafeTemplate" in proposal.patched_code


def test_noop_patch_honestly_fails_z3_verification():
    scan = scan_repository(DEMO_FINPAY, use_gemini=False)
    jinja = next(f for f in scan.findings if f.contract.cve_id == "CVE-2024-34064")
    orig = (DEMO_FINPAY / "app/invoice_service.py").read_text(encoding="utf-8")

    # Adding a comment does not fix autoescape=False! Z3 must reject it!
    fake_patch = orig + "\n# Just a comment\n"
    proposal = verify_patch_with_z3(
        repo_root=DEMO_FINPAY,
        finding=jinja,
        rel_file_path="app/invoice_service.py",
        patched_code=fake_patch,
        explanation="No-op edit",
    )
    assert proposal.after_verdict == "REACHABLE"
    assert proposal.verified_mitigated is False
