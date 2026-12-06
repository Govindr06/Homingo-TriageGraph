"""Comprehensive end-to-end tests covering every UI action, API endpoint, and CLI mode."""

from pathlib import Path
import subprocess
import sys

from fastapi.testclient import TestClient

from triagegraph.api import app
from triagegraph.cli import main as cli_main


DEMO_FINPAY = Path(__file__).resolve().parent.parent / "demo_repos" / "finpay_core"
DEMO_CLOUDOPS = Path(__file__).resolve().parent.parent / "demo_repos" / "cloudops_gateway"
client = TestClient(app)


def test_every_ui_button_and_api_workflow():
    # 1. Health, Targets & SPA Static Bundle
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_targets = client.get("/api/targets")
    assert r_targets.status_code == 200
    target_ids = {t["id"] for t in r_targets.json()["targets"]}
    assert {"finpay_core", "cloudops_gateway"}.issubset(target_ids)

    r_spa = client.get("/")
    assert r_spa.status_code == 200
    assert "TriageGraph" in r_spa.text

    # 2. Target 1 Scan (FinPay Core) + Source Viewer for Python & TypeScript hops
    r_scan = client.get("/api/scan", params={"target_id": "finpay_core", "use_gemini": "false"})
    assert r_scan.status_code == 200
    scan_data = r_scan.json()
    assert scan_data["metrics"]["reachable_count"] == 2
    assert scan_data["metrics"]["mitigated_count"] == 4
    assert scan_data["metrics"]["unreachable_count"] == 4

    for fpath in ("app/main.py", "app/invoice_service.py", "app/legacy_export.py", "gateway/server.ts"):
        rs = client.get("/api/source", params={"target_id": "finpay_core", "file_path": fpath})
        assert rs.status_code == 200
        assert len(rs.json()["content"]) > 20

    # 3. Auto-Fix & Verify Patch on BOTH Python (Jinja2) and TypeScript (Lodash.template)
    by_cve = {f["contract"]["cve_id"]: f for f in scan_data["findings"]}
    jinja_id = by_cve["CVE-2024-34064"]["id"]
    lodash_id = by_cve["CVE-2021-23337"]["id"]

    r_patch_py = client.post(
        f"/api/findings/{jinja_id}/patch",
        json={"target_id": "finpay_core", "use_gemini": False},
    )
    assert r_patch_py.status_code == 200
    assert r_patch_py.json()["before_verdict"] == "REACHABLE"
    assert r_patch_py.json()["after_verdict"] == "MITIGATED"
    assert r_patch_py.json()["verified_mitigated"] is True

    r_patch_ts = client.post(
        f"/api/findings/{lodash_id}/patch",
        json={"target_id": "finpay_core", "use_gemini": False},
    )
    assert r_patch_ts.status_code == 200
    assert r_patch_ts.json()["before_verdict"] == "REACHABLE"
    assert r_patch_ts.json()["after_verdict"] == "MITIGATED"
    assert r_patch_ts.json()["verified_mitigated"] is True

    # 4. Interactive Patch Sandbox: valid manual edit vs unsafe manual edit
    orig_src = client.get(
        "/api/source",
        params={"target_id": "finpay_core", "file_path": "app/invoice_service.py"},
    ).json()["content"]
    r_manual_ok = client.post(
        f"/api/findings/{jinja_id}/verify-custom-patch",
        json={
            "target_id": "finpay_core",
            "file_path": "app/invoice_service.py",
            "patched_code": orig_src.replace("autoescape=False", "autoescape=True"),
        },
    )
    assert r_manual_ok.status_code == 200
    assert r_manual_ok.json()["verified_mitigated"] is True

    r_manual_bad = client.post(
        f"/api/findings/{jinja_id}/verify-custom-patch",
        json={
            "target_id": "finpay_core",
            "file_path": "app/invoice_service.py",
            "patched_code": orig_src + "\n# harmless comment\n",
        },
    )
    assert r_manual_bad.status_code == 200
    assert r_manual_bad.json()["verified_mitigated"] is False

    # 5. What-If Config Drift Simulator toggles & reset
    r_sim_1 = client.post(
        "/api/simulate-env",
        json={"target_id": "finpay_core", "env_overrides": {"ENABLE_LEGACY_YAML_IMPORT": True}},
    )
    assert r_sim_1.status_code == 200
    assert r_sim_1.json()["metrics"]["reachable_count"] == 3

    r_sim_2 = client.post(
        "/api/simulate-env",
        json={
            "target_id": "finpay_core",
            "env_overrides": {"ENABLE_LEGACY_YAML_IMPORT": True, "DISABLE_SSRF_GUARD": True},
        },
    )
    assert r_sim_2.status_code == 200
    assert r_sim_2.json()["metrics"]["reachable_count"] == 4

    r_sim_reset = client.post(
        "/api/simulate-env",
        json={"target_id": "finpay_core", "env_overrides": {}},
    )
    assert r_sim_reset.status_code == 200
    assert r_sim_reset.json()["metrics"]["reachable_count"] == 2

    # 6. Proof-Grounded Security Copilot across Reachable, Mitigated, Unreachable, and Summary
    for fid, expected_token in [
        (jinja_id, "CVE-2024-34064"),
        (by_cve["CVE-2020-14343"]["id"], "CVE-2020-14343"),
        (by_cve["CVE-2023-50447"]["id"], "CVE-2023-50447"),
        (None, "80.0%"),
    ]:
        rc = client.post(
            "/api/copilot/chat",
            json={
                "target_id": "finpay_core",
                "finding_id": fid,
                "question": "Explain this status",
            },
        )
        assert rc.status_code == 200
        assert expected_token in rc.json()["answer"]

    # 7. Target Switcher -> CloudOps Gateway
    r_cloudops = client.get("/api/scan", params={"target_id": "cloudops_gateway", "use_gemini": "false"})
    assert r_cloudops.status_code == 200
    assert r_cloudops.json()["metrics"]["reachable_count"] == 1

    # 8. Scan Repo / Custom Modal: Local Filesystem Repo + Copilot with target_path
    r_local = client.get("/api/scan", params={"target_path": str(DEMO_CLOUDOPS), "use_gemini": "false"})
    assert r_local.status_code == 200
    assert r_local.json()["metrics"]["total_cves"] == 4

    r_local_chat = client.post(
        "/api/copilot/chat",
        json={
            "target_id": "finpay_core",
            "target_path": str(DEMO_CLOUDOPS),
            "question": "Summarize critical reachable risks",
        },
    )
    assert r_local_chat.status_code == 200
    assert "cloudops_gateway" in r_local_chat.json()["answer"]

    # 9. Custom Inline Code + CVE Sandbox (both reachable and mitigated)
    r_custom_safe = client.post(
        "/api/scan-custom",
        json={
            "project_name": "Inline Probe",
            "language": "python",
            "filename": "app.py",
            "code": (
                "from fastapi import FastAPI\n"
                "import yaml\n"
                "app = FastAPI()\n"
                "@app.post('/run')\n"
                "def run(payload: str):\n"
                "    return yaml.safe_load(payload)\n"
            ),
            "package": "pyyaml",
            "version": "5.3.1",
            "cve_id": "CVE-2020-14343",
            "advisory_text": "PyYAML before 5.4 allows arbitrary code execution via yaml.load with FullLoader.",
            "env_text": "",
            "use_gemini": False,
        },
    )
    assert r_custom_safe.status_code == 200
    assert r_custom_safe.json()["findings"][0]["verdict"] == "MITIGATED"

    # Custom TypeScript inline scan with special chars in project_name + patch verification
    r_custom_ts = client.post(
        "/api/scan-custom",
        json={
            "project_name": "My/App v1.0!",
            "language": "typescript",
            "filename": "server.ts",
            "code": (
                "import express from 'express';\n"
                "import _ from 'lodash';\n"
                "const app = express();\n"
                "app.post('/render', (req: any, res: any) => {\n"
                "  const fn = _.template(req.body.layout);\n"
                "  return res.json({ html: fn(req.body.data) });\n"
                "});\n"
            ),
            "package": "lodash",
            "version": "4.17.19",
            "cve_id": "CVE-2021-23337",
            "advisory_text": "Lodash before 4.17.21 allows Command Injection via lodash.template.",
            "env_text": "",
            "use_gemini": False,
        },
    )
    assert r_custom_ts.status_code == 200
    ts_data = r_custom_ts.json()
    assert ts_data["findings"][0]["verdict"] == "REACHABLE"
    ts_tid = Path(ts_data["target_path"]).name
    r_custom_patch = client.post(
        f"/api/findings/{ts_data['findings'][0]['id']}/patch",
        json={"target_id": ts_tid, "use_gemini": False},
    )
    assert r_custom_patch.status_code == 200
    assert r_custom_patch.json()["verified_mitigated"] is True

    # 10. All Enterprise Export Endpoints
    for fmt in ("openvex", "sarif", "markdown", "github-action"):
        rexp = client.get(f"/api/export/{fmt}", params={"target_id": "finpay_core"})
        assert rexp.status_code == 200
        assert len(rexp.text) > 100

    # 11. PR Merge Gate Presets & Differential Z3 Blocking/Approval
    r_presets = client.get("/api/pr-gate/presets", params={"target_id": "finpay_core"})
    assert r_presets.status_code == 200
    presets = r_presets.json()["presets"]
    assert len(presets) == 2

    reg_preset = next(p for p in presets if "418" in p["id"])
    r_pr_block = client.post(
        "/api/pr-gate",
        json={
            "target_id": "finpay_core",
            "pr_title": reg_preset["title"],
            "file_edits": reg_preset["file_edits"],
            "env_overrides": reg_preset["env_overrides"],
        },
    )
    assert r_pr_block.status_code == 200
    pr_block = r_pr_block.json()
    assert pr_block["decision"] == "BLOCK"
    assert pr_block["exit_code"] == 2
    assert pr_block["after_reachable"] == 3
    assert any(
        d["cve_id"] == "CVE-2020-14343" and d["change"] == "introduced_reachable"
        for d in pr_block["deltas"]
    )

    fix_preset = next(p for p in presets if "419" in p["id"])
    r_pr_pass = client.post(
        "/api/pr-gate",
        json={
            "target_id": "finpay_core",
            "pr_title": fix_preset["title"],
            "file_edits": fix_preset["file_edits"],
            "env_overrides": fix_preset["env_overrides"],
        },
    )
    assert r_pr_pass.status_code == 200
    pr_pass = r_pr_pass.json()
    assert pr_pass["decision"] == "PASS"
    assert pr_pass["exit_code"] == 0
    assert pr_pass["after_reachable"] == 0
    resolved_cves = {d["cve_id"] for d in pr_pass["deltas"] if d["change"] == "resolved_reachable"}
    assert {"CVE-2024-34064", "CVE-2021-23337"}.issubset(resolved_cves)


def test_cli_all_formats_and_gate_exit_codes(tmp_path):
    assert cli_main(["scan", str(DEMO_FINPAY), "--fail-on-reachable", "--no-gemini"]) == 2
    proc = subprocess.run(
        [sys.executable, "-m", "triagegraph.cli", "scan", str(DEMO_FINPAY), "--fail-on-reachable", "--no-gemini"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    assert "exiting with code 2" in proc.stderr
    assert cli_main(["scan", str(DEMO_FINPAY), "--no-gemini"]) == 0
    # Scanning repo root while excluding intentionally vulnerable demo_repos passes gate
    repo_root = Path(__file__).resolve().parent.parent
    assert cli_main(["scan", str(repo_root), "--exclude", "demo_repos", "--fail-on-reachable", "--no-gemini"]) == 0

    for fmt, fname in (
        ("json", "out.json"),
        ("openvex", "out.vex.json"),
        ("sarif", "out.sarif"),
        ("markdown", "out.md"),
    ):
        out_file = tmp_path / fname
        rc = cli_main(["scan", str(DEMO_FINPAY), "--format", fmt, "--out", str(out_file), "--no-gemini"])
        assert rc == 0
        assert out_file.is_file() and out_file.stat().st_size > 100


def test_save_file_and_file_overrides_persistence(tmp_path):
    (tmp_path / "requirements.txt").write_text("jinja2==3.1.2\n", encoding="utf-8")
    vuln_code = (
        "from fastapi import FastAPI\n"
        "import jinja2\n"
        "app = FastAPI()\n"
        "@app.post('/preview')\n"
        "def preview(template_str: str):\n"
        "    return jinja2.Template(template_str, autoescape=False).render()\n"
    )
    (tmp_path / "app.py").write_text(vuln_code, encoding="utf-8")

    # 1. Initial scan is REACHABLE
    r0 = client.get("/api/scan", params={"target_path": str(tmp_path), "use_gemini": "false"})
    assert r0.status_code == 200
    assert r0.json()["metrics"]["reachable_count"] == 1

    # 2. Re-verify via /api/simulate-env with unsaved file_overrides preserves updated code
    fixed_code = vuln_code.replace("autoescape=False", "autoescape=True")
    r_ov = client.post(
        "/api/simulate-env",
        json={"target_path": str(tmp_path), "env_overrides": {}, "file_overrides": {"app.py": fixed_code}},
    )
    assert r_ov.status_code == 200
    assert r_ov.json()["metrics"]["reachable_count"] == 0
    assert r_ov.json()["findings"][0]["verdict"] == "MITIGATED"

    # 3. Save changes to disk via /api/files/save and verify fresh GET /api/scan sees saved fix
    r_save = client.post(
        "/api/files/save",
        json={"target_path": str(tmp_path), "file_path": "app.py", "content": fixed_code},
    )
    assert r_save.status_code == 200
    assert r_save.json()["metrics"]["reachable_count"] == 0
    assert "autoescape=True" in (tmp_path / "app.py").read_text(encoding="utf-8")

    r_rescan = client.get("/api/scan", params={"target_path": str(tmp_path), "use_gemini": "false"})
    assert r_rescan.status_code == 200
    assert r_rescan.json()["metrics"]["reachable_count"] == 0
