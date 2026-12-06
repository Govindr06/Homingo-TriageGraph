"""Tests for Z3 SMT reachability proofs, UNSAT cores, SAT witnesses, and config drift."""

from pathlib import Path
from triagegraph.engine import scan_repository


DEMO_FINPAY = Path(__file__).resolve().parent.parent / "demo_repos" / "finpay_core"
DEMO_CLOUDOPS = Path(__file__).resolve().parent.parent / "demo_repos" / "cloudops_gateway"


def test_finpay_baseline_verdicts_and_proofs():
    res = scan_repository(DEMO_FINPAY, use_gemini=False)
    by_cve = {f.contract.cve_id: f for f in res.findings}

    assert res.metrics.total_cves == 10
    assert res.metrics.reachable_count == 2
    assert res.metrics.mitigated_count == 4
    assert res.metrics.unreachable_count == 4
    assert res.metrics.noise_reduction_pct == 80.0

    # Reachable SAT witnesses
    jinja = by_cve["CVE-2024-34064"]
    assert jinja.verdict == "REACHABLE"
    assert jinja.proof.solver_status == "sat"
    assert jinja.proof.sat_witness["arg:autoescape"] is False
    assert jinja.proof.sat_witness["taint:input_untrusted"] is True

    lodash_tpl = by_cve["CVE-2021-23337"]
    assert lodash_tpl.verdict == "REACHABLE"
    assert lodash_tpl.proof.solver_status == "sat"
    assert lodash_tpl.proof.sat_witness["arg:template_compiled"] is True

    # Formally Mitigated UNSAT proofs
    pyyaml = by_cve["CVE-2020-14343"]
    assert pyyaml.verdict == "MITIGATED"
    assert pyyaml.proof.solver_status == "unsat"
    assert any("ENABLE_LEGACY_YAML_IMPORT" in u for u in pyyaml.proof.unsat_core)

    reqs = by_cve["CVE-2024-35195"]
    assert reqs.verdict == "MITIGATED"
    assert reqs.proof.solver_status == "unsat"

    lodash_merge = by_cve["CVE-2020-8203"]
    assert lodash_merge.verdict == "MITIGATED"
    assert lodash_merge.proof.solver_status == "unsat"

    # Unreachable dead code
    assert by_cve["CVE-2023-50447"].verdict == "UNREACHABLE"
    assert by_cve["CVE-2023-50447"].proof.solver_status == "no_path"


def test_config_drift_flips_mitigated_to_reachable():
    drifted = scan_repository(
        DEMO_FINPAY,
        env_overrides={"ENABLE_LEGACY_YAML_IMPORT": True, "DISABLE_SSRF_GUARD": True},
        use_gemini=False,
    )
    by_cve = {f.contract.cve_id: f for f in drifted.findings}
    assert by_cve["CVE-2020-14343"].verdict == "REACHABLE"
    assert by_cve["CVE-2024-35195"].verdict == "REACHABLE"
    assert drifted.metrics.reachable_count == 4


def test_cloudops_gateway_scan():
    res = scan_repository(DEMO_CLOUDOPS, use_gemini=False)
    by_cve = {f.contract.cve_id: f for f in res.findings}
    assert by_cve["CVE-2020-14343"].verdict == "REACHABLE"
    assert by_cve["CVE-2024-35195"].verdict == "MITIGATED"
    assert by_cve["CVE-2024-34069"].verdict == "UNREACHABLE"
