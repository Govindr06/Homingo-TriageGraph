"""Tests for Go/Java/Rust AST analyzers, expanded CVEs, Threat Level, Remediation JSON, and Git URL validation."""

from pathlib import Path
from fastapi.testclient import TestClient

from triagegraph.api import app
from triagegraph.cli import main as cli_main
from triagegraph.engine import scan_repository
from triagegraph.exporters.remediation_json import export_remediation_json
from triagegraph.remediation.copilot import generate_and_verify_patch


DEMO_GO_RUST = Path(__file__).resolve().parent.parent / "demo_repos" / "payments_go_service"
DEMO_JAVA = Path(__file__).resolve().parent.parent / "demo_repos" / "enterprise_java_portal"
client = TestClient(app)


def test_go_and_rust_demo_repo_reachability_and_patching():
    res = scan_repository(DEMO_GO_RUST, use_gemini=False)
    assert set(res.languages) == {"go", "rust"}
    assert res.metrics.threat_level == "HIGH"
    assert res.metrics.risk_score > 0

    by_cve = {f.contract.cve_id: f for f in res.findings}
    assert by_cve["CVE-2022-28948"].verdict == "REACHABLE"
    assert by_cve["CVE-2022-24713"].verdict == "REACHABLE"
    assert by_cve["CVE-2020-26160"].verdict == "MITIGATED"
    assert by_cve["CVE-2023-29401"].verdict == "UNREACHABLE"
    assert by_cve["CVE-2023-26964"].verdict == "UNREACHABLE"

    # Auto-fix Go YAML & Rust Regex and verify Z3 flips REACHABLE -> MITIGATED
    go_patch = generate_and_verify_patch(DEMO_GO_RUST, by_cve["CVE-2022-28948"], use_gemini=False)
    assert go_patch.verified_mitigated is True
    assert "UnmarshalStrict" in go_patch.patched_code

    rs_patch = generate_and_verify_patch(DEMO_GO_RUST, by_cve["CVE-2022-24713"], use_gemini=False)
    assert rs_patch.verified_mitigated is True
    assert "sanitize_regex_pattern" in rs_patch.patched_code


def test_java_log4shell_and_config_drift():
    res = scan_repository(DEMO_JAVA, use_gemini=False)
    assert res.languages == ["java"]
    assert res.metrics.threat_level == "CRITICAL"

    by_cve = {f.contract.cve_id: f for f in res.findings}
    assert by_cve["CVE-2021-44228"].verdict == "REACHABLE"
    assert by_cve["CVE-2021-44228"].effective_threat == "CRITICAL"
    assert by_cve["CVE-2019-12384"].verdict == "MITIGATED"
    assert by_cve["CVE-2019-12384"].effective_threat == "LOW"
    assert by_cve["CVE-2022-22965"].verdict == "UNREACHABLE"

    # Simulate Config Drift turning on ENABLE_LEGACY_JACKSON & LOG4J_FORMAT_MSG_NO_LOOKUPS
    drifted = scan_repository(
        DEMO_JAVA,
        env_overrides={"ENABLE_LEGACY_JACKSON": True, "LOG4J_FORMAT_MSG_NO_LOOKUPS": True},
        use_gemini=False,
    )
    d_by_cve = {f.contract.cve_id: f for f in drifted.findings}
    assert d_by_cve["CVE-2019-12384"].verdict == "REACHABLE"
    assert d_by_cve["CVE-2021-44228"].verdict == "MITIGATED"


def test_remediation_json_exporter_and_cli(tmp_path):
    res = scan_repository(DEMO_JAVA, use_gemini=False)
    doc = export_remediation_json(res)
    assert doc["risk_summary"]["threat_level"] == "CRITICAL"
    assert doc["recommendations"][0]["cve_id"] == "CVE-2021-44228"
    assert doc["recommendations"][0]["priority"] == "P0-IMMEDIATE"

    out_file = tmp_path / "remediation.json"
    rc = cli_main(["scan", str(DEMO_JAVA), "--format", "remediation-json", "--out", str(out_file), "--no-gemini"])
    assert rc == 0
    assert out_file.is_file() and "P0-IMMEDIATE" in out_file.read_text(encoding="utf-8")

    # API endpoint check
    r_exp = client.get("/api/export/remediation-json", params={"target_id": "enterprise_java_portal"})
    assert r_exp.status_code == 200
    assert r_exp.json()["risk_summary"]["threat_level"] == "CRITICAL"


def test_scan_repo_url_rejects_non_http_schemes():
    r_bad = client.post("/api/scan-repo-url", json={"repo_url": "file:///etc/passwd"})
    assert r_bad.status_code == 400
