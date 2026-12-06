"""Pull Request Blast-Radius Merge Gate powered by AST + Z3 differential verification."""

from __future__ import annotations

import difflib
from pathlib import Path
import shutil
import tempfile
from typing import Any, Dict, List, Optional, Union

from triagegraph.engine import scan_repository
from triagegraph.models import PRFindingDelta, PRGateResult


def evaluate_pr_gate(
    repo_root: Path,
    target_name: str,
    pr_title: str,
    file_edits: Dict[str, str],
    env_overrides: Optional[Dict[str, Union[bool, str, int]]] = None,
) -> PRGateResult:
    """Compare baseline repo Z3 reachability against a proposed PR diff."""
    baseline = scan_repository(repo_root, target_name=target_name, use_gemini=False)
    unified_diffs: Dict[str, str] = {}

    with tempfile.TemporaryDirectory(prefix="triagegraph_pr_") as tmp_dir:
        tmp_repo = Path(tmp_dir) / "repo"
        shutil.copytree(
            repo_root,
            tmp_repo,
            ignore=shutil.ignore_patterns(".git", ".venv", "venv", "node_modules", "__pycache__", "dist"),
        )

        for rel_path, new_content in file_edits.items():
            clean_rel = rel_path.lstrip("/\\")
            dest = (tmp_repo / clean_rel).resolve()
            if not str(dest).startswith(str(tmp_repo.resolve())):
                continue
            orig_file = repo_root / clean_rel
            orig_text = orig_file.read_text(encoding="utf-8", errors="replace") if orig_file.is_file() else ""
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(new_content, encoding="utf-8")

            diff_text = "".join(
                difflib.unified_diff(
                    orig_text.splitlines(keepends=True),
                    new_content.splitlines(keepends=True),
                    fromfile=f"a/{clean_rel}",
                    tofile=f"b/{clean_rel}",
                    n=3,
                )
            )
            if diff_text:
                unified_diffs[clean_rel] = diff_text

        after_scan = scan_repository(
            tmp_repo,
            target_name=target_name,
            env_overrides=env_overrides,
            use_gemini=False,
        )

    before_map = {f.contract.cve_id: f for f in baseline.findings}
    deltas: List[PRFindingDelta] = []
    introduced = 0
    resolved = 0

    for af in after_scan.findings:
        cve_id = af.contract.cve_id
        bf = before_map.get(cve_id)
        b_verdict = bf.verdict if bf else "UNREACHABLE"
        a_verdict = af.verdict

        if b_verdict != "REACHABLE" and a_verdict == "REACHABLE":
            change = "introduced_reachable"
            introduced += 1
        elif b_verdict == "REACHABLE" and a_verdict != "REACHABLE":
            change = "resolved_reachable"
            resolved += 1
        elif b_verdict != a_verdict:
            change = "changed_other"
        else:
            change = "unchanged"

        deltas.append(
            PRFindingDelta(
                cve_id=cve_id,
                package=af.contract.package,
                severity=af.contract.severity,
                before_verdict=b_verdict,  # type: ignore[arg-type]
                after_verdict=a_verdict,
                change=change,  # type: ignore[arg-type]
                summary=af.impact_summary,
            )
        )

    # Sort introduced regressions first, then resolved fixes, then unchanged
    order = {"introduced_reachable": 0, "resolved_reachable": 1, "changed_other": 2, "unchanged": 3}
    deltas.sort(key=lambda d: (order[d.change], d.cve_id))

    should_block = introduced > 0 or after_scan.metrics.reachable_count > baseline.metrics.reachable_count or (
        after_scan.metrics.reachable_count > 0 and resolved == 0 and bool(file_edits or env_overrides)
    )
    # Specifically: BLOCK if any reachable CVE was introduced OR reachable CVEs remain > 0 without any fix progress;
    # PASS if reachable count drops to 0 OR all reachable CVEs were resolved.
    if after_scan.metrics.reachable_count == 0:
        decision = "PASS"
        exit_code = 0
    elif introduced > 0 or after_scan.metrics.reachable_count >= baseline.metrics.reachable_count:
        decision = "BLOCK"
        exit_code = 2
    else:
        # Reduced reachable count (e.g., 2 -> 1), still warns/blocks strict gate unless 0, let's be clear:
        decision = "BLOCK" if after_scan.metrics.reachable_count > 0 else "PASS"
        exit_code = 2 if decision == "BLOCK" else 0

    lines = [
        f"### TriageGraph Z3 PR Gate: **{decision}** (Exit `{exit_code}`)",
        f"- **PR:** {pr_title}",
        f"- **Reachable CVEs (`SAT`):** `{baseline.metrics.reachable_count}` ➔ `{after_scan.metrics.reachable_count}`",
        f"- **Regressions Introduced:** `{introduced}` | **CVEs Mitigated:** `{resolved}`",
    ]
    for d in deltas:
        if d.change != "unchanged":
            lines.append(f"  - `{d.cve_id}` (`{d.package}`): **{d.before_verdict} ➔ {d.after_verdict}**")

    return PRGateResult(
        pr_title=pr_title,
        decision=decision,  # type: ignore[arg-type]
        exit_code=exit_code,
        before_reachable=baseline.metrics.reachable_count,
        after_reachable=after_scan.metrics.reachable_count,
        before_mitigated=baseline.metrics.mitigated_count,
        after_mitigated=after_scan.metrics.mitigated_count,
        unified_diffs=unified_diffs,
        deltas=deltas,
        pr_comment_markdown="\n".join(lines),
        after_scan=after_scan,
    )


def get_pr_presets(repo_root: Path, target_id: str) -> List[Dict[str, Any]]:
    """Return realistic one-click Pull Request scenarios grounded in the active repo files."""
    if target_id == "cloudops_gateway":
        svc_file = repo_root / "service.py"
        orig = svc_file.read_text(encoding="utf-8", errors="replace") if svc_file.is_file() else ""
        fixed = orig.replace(
            "yaml.load(manifest_yaml, Loader=yaml.FullLoader)",
            "yaml.safe_load(manifest_yaml)",
        )
        broken = orig.replace(
            '    if not is_safe_public_url(callback_url):\n        raise HTTPException(status_code=400, detail="Disallowed egress URL")\n',
            "    # TEMP HOTFIX: removed egress allowlist check\n",
        )
        return [
            {
                "id": "pr-cloudops-regression",
                "title": "PR #112: Bypass egress URL check for quick debug",
                "description": "Removes SSRF URL guard in notify_cluster_event — Z3 detects MITIGATED -> REACHABLE regression.",
                "file_edits": {"service.py": broken},
                "file_path": "service.py",
                "patched_code": broken,
                "env_overrides": {},
            },
            {
                "id": "pr-cloudops-fix",
                "title": "PR #113: Switch manifest parser to yaml.safe_load",
                "description": "Replaces FullLoader with safe_load — Z3 verifies 0 reachable CVEs remain (PASS).",
                "file_edits": {"service.py": fixed},
                "file_path": "service.py",
                "patched_code": fixed,
                "env_overrides": {},
            },
        ]

    # Default: finpay_core presets
    main_py = (repo_root / "app/main.py").read_text(encoding="utf-8", errors="replace") if (repo_root / "app/main.py").is_file() else ""
    inv_py = (repo_root / "app/invoice_service.py").read_text(encoding="utf-8", errors="replace") if (repo_root / "app/invoice_service.py").is_file() else ""
    srv_ts = (repo_root / "gateway/server.ts").read_text(encoding="utf-8", errors="replace") if (repo_root / "gateway/server.ts").is_file() else ""

    regression_main = main_py.replace(
        '    if not settings.ENABLE_LEGACY_YAML_IMPORT:\n        raise HTTPException(status_code=403, detail="Legacy YAML import is disabled in production")\n',
        "    # HOTFIX: temporarily allow partner YAML import without prod.env flag\n",
    )
    fix_inv = inv_py.replace("autoescape=False", "autoescape=True")
    fix_ts = (
        srv_ts.replace(
            "const compiled = _.template(req.body.layout);",
            "if (!validateSafeTemplate(req.body.layout)) {\n    return res.status(400).json({ error: 'Unsafe template blocked' });\n  }\n  const compiled = _.template(req.body.layout);",
        )
        + "\nfunction validateSafeTemplate(tpl: string): boolean {\n  return typeof tpl === 'string' && !/[`${};()]/.test(tpl);\n}\n"
    )

    return [
        {
            "id": "pr-418-regression",
            "title": "PR #418: Bypass legacy YAML feature flag during partner onboarding",
            "description": "Removes prod.env guard in app/main.py — Z3 immediately catches a new CRITICAL PyYAML RCE!",
            "file_edits": {"app/main.py": regression_main},
            "file_path": "app/main.py",
            "patched_code": regression_main,
            "env_overrides": {},
        },
        {
            "id": "pr-419-security-fix",
            "title": "PR #419: Remediate Jinja2 XSS + Lodash.template RCE",
            "description": "Enables Jinja2 autoescape=True and adds validateSafeTemplate guard — Z3 proves 0 reachable CVEs remain (PASS)!",
            "file_edits": {"app/invoice_service.py": fix_inv, "gateway/server.ts": fix_ts},
            "file_path": "app/invoice_service.py",
            "patched_code": fix_inv,
            "env_overrides": {},
        },
    ]
