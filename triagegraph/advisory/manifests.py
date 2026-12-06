"""Parsers for Python and JavaScript/TypeScript dependency manifests."""

from __future__ import annotations

import json
from pathlib import Path
import re
import tomllib
from typing import List

from triagegraph.models import DependencyItem


SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}


def _parse_req_line(line: str, rel_manifest: str) -> DependencyItem | None:
    cleaned = line.split("#", 1)[0].strip()
    if not cleaned or cleaned.startswith(("-", "--")):
        return None
    cleaned = cleaned.split(";", 1)[0].strip()
    m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*([=<>!~]+\s*[^\s,]+)?", cleaned)
    if not m:
        return None
    pkg = m.group(1).lower()
    ver_spec = (m.group(2) or "*").strip()
    ver = re.sub(r"^[=<>!~]+\s*", "", ver_spec) if ver_spec != "*" else "*"
    return DependencyItem(
        package=pkg,
        version=ver,
        ecosystem="PyPI",
        manifest_path=rel_manifest,
        dev_only="dev" in rel_manifest.lower(),
    )


def parse_repo_manifests(repo_root: Path) -> List[DependencyItem]:
    """Discover and parse all dependency manifests inside repo_root."""
    deps: List[DependencyItem] = []
    seen: set[tuple[str, str, str]] = set()

    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        rel_str = rel.as_posix()

        if path.name.endswith("requirements.txt") or path.name == "requirements-dev.txt":
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                item = _parse_req_line(line, rel_str)
                if item and (item.ecosystem, item.package, item.manifest_path) not in seen:
                    seen.add((item.ecosystem, item.package, item.manifest_path))
                    deps.append(item)

        elif path.name == "pyproject.toml":
            try:
                data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
            except tomllib.TOMLDecodeError:
                continue
            proj_deps = data.get("project", {}).get("dependencies", [])
            if isinstance(proj_deps, list):
                for line in proj_deps:
                    if isinstance(line, str):
                        item = _parse_req_line(line, rel_str)
                        if item and (item.ecosystem, item.package, item.manifest_path) not in seen:
                            seen.add((item.ecosystem, item.package, item.manifest_path))
                            deps.append(item)

        elif path.name == "package.json":
            try:
                data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
            for section, is_dev in (("dependencies", False), ("devDependencies", True)):
                sec = data.get(section, {})
                if isinstance(sec, dict):
                    for pkg, ver in sec.items():
                        clean_ver = str(ver).lstrip("^~>=< ")
                        key = ("npm", pkg.lower(), rel_str)
                        if key not in seen:
                            seen.add(key)
                            deps.append(
                                DependencyItem(
                                    package=pkg.lower(),
                                    version=clean_ver or "*",
                                    ecosystem="npm",
                                    manifest_path=rel_str,
                                    dev_only=is_dev,
                                )
                            )

    return deps
