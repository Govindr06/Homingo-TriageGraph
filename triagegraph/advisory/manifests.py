"""Parsers for Python, JS/TS, Go, Java (Maven/Gradle), and Rust dependency manifests."""

from __future__ import annotations

import json
from pathlib import Path
import re
import tomllib
from typing import List, Optional, Set
import xml.etree.ElementTree as ET

from triagegraph.models import DependencyItem


SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", "target"}


def _is_excluded(rel: Path, skip: Set[str]) -> bool:
    rel_posix = rel.as_posix().lower()
    if any(part in skip for part in rel.parts):
        return True
    for ex in skip:
        ex_clean = ex.strip("/\\").lower()
        if "/" in ex_clean and (rel_posix == ex_clean or rel_posix.startswith(ex_clean + "/")):
            return True
    return False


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


def parse_repo_manifests(repo_root: Path, exclude_dirs: Optional[Set[str]] = None) -> List[DependencyItem]:
    """Discover and parse all dependency manifests inside repo_root."""
    deps: List[DependencyItem] = []
    seen: set[tuple[str, str, str]] = set()
    skip = SKIP_DIRS | ({d.strip("/\\") for d in exclude_dirs if d.strip()} if exclude_dirs else set())

    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root)
        if _is_excluded(rel, skip):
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

        elif path.name == "go.mod":
            in_block = False
            for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.split("//", 1)[0].strip()
                if not line:
                    continue
                if line.startswith("require ("):
                    in_block = True
                    continue
                if in_block and line == ")":
                    in_block = False
                    continue
                if line.startswith("require "):
                    line = line[8:].strip()
                elif not in_block:
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    mod = parts[0].lower()
                    ver = parts[1].lstrip("v")
                    key = ("Go", mod, rel_str)
                    if key not in seen:
                        seen.add(key)
                        deps.append(
                            DependencyItem(
                                package=mod,
                                version=ver or "*",
                                ecosystem="Go",
                                manifest_path=rel_str,
                            )
                        )

        elif path.name == "Cargo.toml":
            try:
                data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
            except tomllib.TOMLDecodeError:
                continue
            for section, is_dev in (("dependencies", False), ("dev-dependencies", True)):
                sec = data.get(section, {})
                if isinstance(sec, dict):
                    for crate, spec in sec.items():
                        if isinstance(spec, str):
                            ver = spec.lstrip("^~>=< ")
                        elif isinstance(spec, dict):
                            ver = str(spec.get("version", "*")).lstrip("^~>=< ")
                        else:
                            ver = "*"
                        key = ("crates.io", crate.lower(), rel_str)
                        if key not in seen:
                            seen.add(key)
                            deps.append(
                                DependencyItem(
                                    package=crate.lower(),
                                    version=ver or "*",
                                    ecosystem="crates.io",
                                    manifest_path=rel_str,
                                    dev_only=is_dev,
                                )
                            )

        elif path.name == "pom.xml":
            try:
                root = ET.fromstring(path.read_text(encoding="utf-8", errors="replace"))
            except ET.ParseError:
                continue
            props: dict[str, str] = {}
            for prop_el in root.findall(".//{*}properties/*"):
                tag = prop_el.tag.split("}")[-1]
                if prop_el.text:
                    props[tag] = prop_el.text.strip()
            for dep_el in root.findall(".//{*}dependency"):
                gid = (dep_el.findtext("{*}groupId") or "").strip().lower()
                aid = (dep_el.findtext("{*}artifactId") or "").strip().lower()
                ver = (dep_el.findtext("{*}version") or "*").strip()
                scope = (dep_el.findtext("{*}scope") or "").strip().lower()
                if ver.startswith("${") and ver.endswith("}"):
                    ver = props.get(ver[2:-1], "*")
                if not aid:
                    continue
                coord = f"{gid}:{aid}" if gid else aid
                key = ("Maven", coord, rel_str)
                if key not in seen:
                    seen.add(key)
                    deps.append(
                        DependencyItem(
                            package=coord,
                            version=ver or "*",
                            ecosystem="Maven",
                            manifest_path=rel_str,
                            dev_only=scope == "test",
                        )
                    )

        elif path.name in {"build.gradle", "build.gradle.kts"}:
            text = path.read_text(encoding="utf-8", errors="replace")
            for m in re.finditer(
                r"(implementation|api|compileOnly|testImplementation)\s*\(?\s*['\"]([^:'\"]+):([^:'\"]+):([^'\"]+)['\"]",
                text,
            ):
                scope, gid, aid, ver = m.groups()
                coord = f"{gid.lower()}:{aid.lower()}"
                key = ("Maven", coord, rel_str)
                if key not in seen:
                    seen.add(key)
                    deps.append(
                        DependencyItem(
                            package=coord,
                            version=ver.strip() or "*",
                            ecosystem="Maven",
                            manifest_path=rel_str,
                            dev_only="test" in scope.lower(),
                        )
                    )

    return deps
