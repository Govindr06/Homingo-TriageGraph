"""Tests for OpenVEX v0.2.0, SARIF 2.1.0, and Markdown enterprise exporters."""

from pathlib import Path
from triagegraph.engine import scan_repository
from triagegraph.exporters.markdown_report import export_markdown
from triagegraph.exporters.openvex import export_openvex
from triagegraph.exporters.sarif import export_sarif


DEMO_FINPAY = Path(__file__).resolve().parent.parent / "demo_repos" / "finpay_core"


def test_openvex_and_sarif_schemas():
    scan = scan_repository(DEMO_FINPAY, use_gemini=False)

    vex = export_openvex(scan)
    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert len(vex["statements"]) == 10
    statuses = {s["vulnerability"]["name"]: s for s in vex["statements"]}
    assert statuses["CVE-2024-34064"]["status"] == "affected"
    assert statuses["CVE-2020-14343"]["status"] == "not_affected"
    assert statuses["CVE-2020-14343"]["justification"] == "inline_mitigations_already_exist"
    assert statuses["CVE-2023-50447"]["justification"] == "vulnerable_code_not_in_execute_path"

    sarif = export_sarif(scan)
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == 10
    reach = next(r for r in results if r["ruleId"] == "CVE-2024-34064")
    assert reach["level"] == "error"
    assert len(reach["codeFlows"]) == 1

    md = export_markdown(scan)
    assert "80.0%" in md
    assert "CVE-2024-34064" in md
