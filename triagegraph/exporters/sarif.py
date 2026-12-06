"""SARIF 2.1.0 exporter compatible with GitHub Code Scanning and CI security tabs."""

from __future__ import annotations

from typing import Any, Dict, List

from triagegraph.models import ScanResult


def export_sarif(scan: ScanResult, include_suppressed: bool = True) -> Dict[str, Any]:
    """Generate a SARIF 2.1.0 log with Z3 witness / unsat justifications and call-flow locations."""
    rules: List[Dict[str, Any]] = []
    seen_rules: set[str] = set()
    results: List[Dict[str, Any]] = []

    for f in scan.findings:
        c = f.contract
        if c.cve_id not in seen_rules:
            seen_rules.add(c.cve_id)
            rules.append(
                {
                    "id": c.cve_id,
                    "name": f"{c.package}-{c.cwe_id}",
                    "shortDescription": {"text": f"[{c.severity}] {c.title}"},
                    "fullDescription": {"text": c.advisory_text},
                    "help": {"text": c.remediation_guidance},
                    "properties": {
                        "tags": ["security", c.cwe_id, c.ecosystem],
                        "security-severity": str(c.cvss_score),
                    },
                }
            )

        if f.verdict != "REACHABLE" and not include_suppressed:
            continue

        path = f.proof.reachable_path
        uri = path.sink_file if path else (scan.dependencies[0].manifest_path if scan.dependencies else "README.md")
        line = path.sink_line if path else 1

        level = "error" if f.verdict == "REACHABLE" and c.severity in {"CRITICAL", "HIGH"} else (
            "warning" if f.verdict == "REACHABLE" else "note"
        )

        msg = (
            f"[{f.verdict}] {c.cve_id} in `{c.package}`: {f.impact_summary}"
        )

        entry: Dict[str, Any] = {
            "ruleId": c.cve_id,
            "level": level,
            "message": {"text": msg},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": max(1, line)},
                    }
                }
            ],
            "properties": {
                "triagegraphVerdict": f.verdict,
                "z3SolverStatus": f.proof.solver_status,
                "z3SolveTimeMs": f.proof.solve_time_ms,
                "satWitness": f.proof.sat_witness,
                "unsatCore": f.proof.unsat_core,
            },
        }

        if path:
            thread_locs = []
            for edge in path.edges:
                thread_locs.append(
                    {
                        "location": {
                            "physicalLocation": {
                                "artifactLocation": {"uri": edge.file_path},
                                "region": {"startLine": max(1, edge.line)},
                            },
                            "message": {"text": f"Call -> {edge.callee_symbol}"},
                        }
                    }
                )
            entry["codeFlows"] = [{"threadFlows": [{"locations": thread_locs}]}]

        if f.verdict != "REACHABLE":
            entry["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": "; ".join(f.proof.blocking_reasons) or f.verdict,
                }
            ]

        results.append(entry)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TriageGraph",
                        "semanticVersion": "0.1.0",
                        "informationUri": "https://triagegraph.dev",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
