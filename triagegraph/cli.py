"""Enterprise CLI and CI/CD Pull Request Gate (`triagegraph scan`, `triagegraph serve`)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Dict, List, Union

import uvicorn

from triagegraph import load_dotenv_if_present
from triagegraph.analyzer.env_parser import parse_scalar
from triagegraph.engine import scan_repository
from triagegraph.exporters.markdown_report import export_markdown
from triagegraph.exporters.openvex import export_openvex
from triagegraph.exporters.remediation_json import export_remediation_json
from triagegraph.exporters.sarif import export_sarif


def _parse_env_flags(pairs: List[str]) -> Dict[str, Union[bool, str, int]]:
    out: Dict[str, Union[bool, str, int]] = {}
    for p in pairs:
        if "=" not in p:
            continue
        k, v = p.split("=", 1)
        out[k.strip().upper()] = parse_scalar(v)
    return out


def _print_console_table(scan_result) -> None:
    m = scan_result.metrics
    print(f"\nTriageGraph Formal Reachability Report :: {scan_result.target_name}")
    print("=" * 78)
    print(
        f"CVEs: {m.total_cves} | REACHABLE (SAT): {m.reachable_count} | "
        f"MITIGATED (UNSAT): {m.mitigated_count} | UNREACHABLE: {m.unreachable_count} | "
        f"Noise Reduced: {m.noise_reduction_pct}%"
    )
    print("-" * 78)
    for f in scan_result.findings:
        c = f.contract
        route = (
            f"{f.proof.reachable_path.entrypoint.route} -> {f.proof.reachable_path.sink_file}:{f.proof.reachable_path.sink_line}"
            if f.proof.reachable_path
            else "no production path"
        )
        print(f"[{f.verdict:11s}] {c.cve_id:15s} ({c.package:12s} {c.severity:8s}) | {route}")
    print("=" * 78)


def main(argv: List[str] | None = None) -> int:
    load_dotenv_if_present()
    parser = argparse.ArgumentParser(
        prog="triagegraph",
        description="Neuro-Symbolic CVE Reachability & Z3 Formal Proof Engine",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Scan a repository for reachable CVEs")
    scan_cmd.add_argument("path", type=Path, help="Path to target repository")
    scan_cmd.add_argument("--env", action="append", default=[], help="Override env flag, e.g. --env ENABLE_LEGACY_YAML_IMPORT=true")
    scan_cmd.add_argument(
        "--format",
        choices=["table", "json", "sarif", "openvex", "markdown", "remediation-json"],
        default="table",
        help="Output format",
    )
    scan_cmd.add_argument("--out", type=Path, default=None, help="Optional output file path")
    scan_cmd.add_argument("--fail-on-reachable", action="store_true", help="Exit 2 if any CVE is formally proven REACHABLE (SAT)")
    scan_cmd.add_argument("--live-osv", action="store_true", help="Query OSV.dev API in addition to built-in CVE catalog")
    scan_cmd.add_argument("--no-gemini", action="store_true", help="Disable Gemini API even if GEMINI_API_KEY is set")
    scan_cmd.add_argument("--exclude", action="append", default=[], help="Directory names/paths to exclude (e.g. --exclude demo_repos)")

    serve_cmd = sub.add_parser("serve", help="Launch TriageGraph Web Workbench & API server")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=int, default=8000)

    args = parser.parse_args(argv)

    if args.command == "serve":
        uvicorn.run("triagegraph.api:app", host=args.host, port=args.port, reload=False)
        return 0

    env_overrides = _parse_env_flags(args.env)
    result = scan_repository(
        repo_path=args.path,
        env_overrides=env_overrides,
        use_gemini=not args.no_gemini,
        enable_live_osv=args.live_osv,
        exclude_dirs=args.exclude,
    )

    if args.format == "table":
        _print_console_table(result)
        rendered = ""
    elif args.format == "json":
        rendered = result.model_dump_json(indent=2)
    elif args.format == "sarif":
        rendered = json.dumps(export_sarif(result), indent=2)
    elif args.format == "openvex":
        rendered = json.dumps(export_openvex(result), indent=2)
    elif args.format == "remediation-json":
        rendered = json.dumps(export_remediation_json(result), indent=2)
    else:
        rendered = export_markdown(result)

    if rendered:
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(rendered, encoding="utf-8")
            print(f"Wrote {args.format} report to {args.out}")
        else:
            print(rendered)

    if args.fail_on_reachable:
        if result.metrics.reachable_count > 0:
            print(
                f"[GATE FAIL] {result.metrics.reachable_count} REACHABLE CVE(s) detected; exiting with code 2.",
                file=sys.stderr,
            )
            return 2
        print("[GATE PASS] 0 REACHABLE CVEs detected; exiting with code 0.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
