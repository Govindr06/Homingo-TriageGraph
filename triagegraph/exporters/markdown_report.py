"""Markdown executive & GitHub Pull Request security report exporter."""

from __future__ import annotations

from triagegraph.models import ScanResult


def export_markdown(scan: ScanResult) -> str:
    """Format a GitHub PR / CI audit summary in Markdown."""
    m = scan.metrics
    lines = [
        f"# TriageGraph Reachability & Z3 Proof Report — `{scan.target_name}`",
        "",
        f"| Metric | Value |",
        f"|---|---|",
        f"| Total Dependency CVEs | **{m.total_cves}** |",
        f"| Provably Reachable (Z3 `SAT`) | **{m.reachable_count}** |",
        f"| Formally Mitigated (Z3 `UNSAT`) | **{m.mitigated_count}** |",
        f"| Unreachable Dead Code (`NO_PATH`) | **{m.unreachable_count}** |",
        f"| Alert Noise Reduction | **{m.noise_reduction_pct}%** (~{m.estimated_hours_saved} hrs saved) |",
        f"| Total Z3 Solving Time | `{m.z3_total_ms} ms` |",
        "",
        "## Findings Breakdown",
        "",
        "| CVE | Package | Severity | Verdict | Entrypoint / Sink | Z3 Formal Evidence |",
        "|---|---|---|---|---|---|",
    ]

    for f in scan.findings:
        c = f.contract
        badge = {
            "REACHABLE": "REACHABLE (SAT)",
            "MITIGATED": "MITIGATED (UNSAT)",
            "UNREACHABLE": "UNREACHABLE (NO_PATH)",
        }[f.verdict]
        loc = (
            f"`{f.proof.reachable_path.entrypoint.route or f.proof.reachable_path.entrypoint.name}` → "
            f"`{f.proof.reachable_path.sink_file}:{f.proof.reachable_path.sink_line}`"
            if f.proof.reachable_path
            else "No production call path"
        )
        evidence = (
            f"Witness: `{f.proof.sat_witness}`"
            if f.verdict == "REACHABLE"
            else "; ".join(f.proof.blocking_reasons[:2])
        )
        lines.append(f"| `{c.cve_id}` | `{c.package}` | {c.severity} ({c.cvss_score}) | **{badge}** | {loc} | {evidence} |")

    return "\n".join(lines) + "\n"
