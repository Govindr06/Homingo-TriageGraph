"""Structured JSON Remediation Recommendation Exporter grounded in Z3 proofs."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from triagegraph.models import Finding, ScanResult


def _priority_for_finding(f: Finding) -> str:
    if f.verdict == "REACHABLE":
        return "P0-IMMEDIATE" if f.contract.severity == "CRITICAL" else "P1-HIGH"
    if f.verdict == "MITIGATED":
        return "P3-MONITOR"
    return "P4-NO_ACTION"


def _recommended_actions(f: Finding) -> Dict[str, Any]:
    c = f.contract
    ver = c.affected_versions
    upgrade_hint = f"Upgrade `{c.package}` beyond `{ver}`" if ver and ver != "*" else f"Upgrade `{c.package}` to latest patched release"
    path = f.proof.reachable_path

    if f.verdict == "REACHABLE":
        code_fix = c.remediation_guidance
        verification = "Apply patch, click Save Changes, and verify Z3 flips SAT -> UNSAT."
    elif f.verdict == "MITIGATED":
        code_fix = f"Existing protection verified: {'; '.join(f.proof.blocking_reasons) or c.remediation_guidance}"
        verification = "Keep production guards/flags enforced in CI via TriageGraph PR Gate."
    else:
        code_fix = "No production code change required; dependency symbol is unreachable from entrypoints."
        verification = "Export OpenVEX attestation (`vulnerable_code_not_in_execute_path`) or prune unused dependency."

    return {
        "code_or_config_fix": code_fix,
        "package_upgrade": upgrade_hint,
        "verification_step": verification,
        "sink_location": f"{path.sink_file}:{path.sink_line}" if path else None,
        "entrypoint": path.entrypoint.route if path else None,
        "call_chain": [
            {"file": e.file_path, "line": e.line, "symbol": e.callee_symbol}
            for e in (path.edges if path else [])
        ],
    }


def export_remediation_json(scan: ScanResult) -> Dict[str, Any]:
    """Produce an actionable JSON remediation plan ordered by real exploitability & threat level."""
    recommendations: List[Dict[str, Any]] = []
    for f in scan.findings:
        c = f.contract
        recommendations.append(
            {
                "finding_id": f.id,
                "priority": _priority_for_finding(f),
                "cve_id": c.cve_id,
                "cwe_id": c.cwe_id,
                "package": c.package,
                "ecosystem": c.ecosystem,
                "installed_version": f.installed_version,
                "affected_versions": c.affected_versions,
                "base_severity": c.severity,
                "cvss_score": c.cvss_score,
                "verdict": f.verdict,
                "effective_threat": f.effective_threat,
                "title": c.title,
                "recommended_fix": _recommended_actions(f),
                "z3_evidence": {
                    "solver_status": f.proof.solver_status,
                    "solve_time_ms": f.proof.solve_time_ms,
                    "sat_witness": f.proof.sat_witness,
                    "blocking_reasons": f.proof.blocking_reasons,
                    "unsat_core": f.proof.unsat_core,
                },
            }
        )

    return {
        "schema": "https://triagegraph.dev/schemas/remediation-plan/v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan_id": scan.scan_id,
        "target": {
            "name": scan.target_name,
            "path": scan.target_path,
            "languages": scan.languages,
        },
        "risk_summary": {
            "threat_level": scan.metrics.threat_level,
            "risk_score": scan.metrics.risk_score,
            "total_cves": scan.metrics.total_cves,
            "reachable_count": scan.metrics.reachable_count,
            "mitigated_count": scan.metrics.mitigated_count,
            "unreachable_count": scan.metrics.unreachable_count,
            "noise_reduction_pct": scan.metrics.noise_reduction_pct,
        },
        "recommendations": recommendations,
    }
