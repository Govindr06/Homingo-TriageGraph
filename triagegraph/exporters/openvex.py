"""OpenVEX v0.2.0 attestation exporter for Wiz, Trivy, Grype, and SOC2 compliance workflows."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from triagegraph.models import Finding, ScanResult


def export_openvex(scan: ScanResult) -> Dict[str, Any]:
    """Generate an OpenVEX v0.2.0 JSON document backed by Z3 formal proofs."""
    timestamp = datetime.now(timezone.utc).isoformat()
    statements: List[Dict[str, Any]] = []

    for finding in scan.findings:
        c = finding.contract
        purl_type = "pypi" if c.ecosystem == "PyPI" else "npm"
        ver = finding.installed_version or c.affected_versions.lstrip("<=~^ ") or "unknown"
        purl = f"pkg:{purl_type}/{c.package}@{ver}"

        stmt: Dict[str, Any] = {
            "vulnerability": {
                "name": c.cve_id,
                "description": c.title,
            },
            "products": [
                {
                    "@id": purl,
                    "identifiers": {"purl": purl},
                }
            ],
            "timestamp": timestamp,
        }

        if finding.verdict == "REACHABLE":
            stmt["status"] = "affected"
            stmt["action_statement"] = (
                f"Action required: {c.remediation_guidance} "
                f"(Z3 SAT Witness: {finding.proof.sat_witness})"
            )
            stmt["action_statement_timestamp"] = timestamp
        elif finding.verdict == "MITIGATED":
            stmt["status"] = "not_affected"
            stmt["justification"] = "inline_mitigations_already_exist"
            stmt["impact_statement"] = (
                f"TriageGraph Z3 SMT solver proved all {finding.proof.evaluated_paths_count} static path(s) "
                f"UNSAT ({finding.proof.solve_time_ms}ms). Blocking guarantees: "
                + "; ".join(finding.proof.blocking_reasons)
            )
        else:
            stmt["status"] = "not_affected"
            stmt["justification"] = "vulnerable_code_not_in_execute_path"
            stmt["impact_statement"] = (
                f"Static AST call graph across {scan.metrics.total_entrypoints} production entrypoints "
                f"found 0 paths reaching vulnerable symbol(s): {', '.join(c.vulnerable_symbols)}."
            )

        statements.append(stmt)

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://triagegraph.dev/vex/{scan.scan_id}",
        "author": "TriageGraph Formal Reachability Engine",
        "role": "Automated AppSec Formal Verifier (AST + Z3 SMT)",
        "timestamp": timestamp,
        "version": 1,
        "tooling": "TriageGraph v0.1.0 (z3-solver)",
        "statements": statements,
    }
