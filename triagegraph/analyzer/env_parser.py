"""Deployment environment & feature-flag configuration parser (.env, YAML, Docker/K8s)."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Dict, Union
import yaml


EnvValue = Union[bool, str, int]


def parse_scalar(raw: object) -> EnvValue:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int):
        return raw
    text = str(raw).strip().strip('"').strip("'")
    low = text.lower()
    if low in {"true", "yes", "on", "1"}:
        return True
    if low in {"false", "no", "off", "0"}:
        return False
    if re.fullmatch(r"-?\d+", text):
        try:
            return int(text)
        except ValueError:
            pass
    return text


def parse_env_text(text: str) -> Dict[str, EnvValue]:
    config: Dict[str, EnvValue] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].strip()
        if "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        clean_key = key.strip().upper()
        if clean_key:
            config[clean_key] = parse_scalar(val)
    return config


def load_repo_env_config(repo_root: Path) -> Dict[str, EnvValue]:
    """Load production environment variables and feature flags from repo config files."""
    config: Dict[str, EnvValue] = {}

    env_candidates = [
        ".env.production",
        ".env.prod",
        "prod.env",
        "production.env",
        ".env",
    ]
    for name in env_candidates:
        candidate = repo_root / name
        if candidate.is_file():
            config.update(parse_env_text(candidate.read_text(encoding="utf-8", errors="replace")))

    for yaml_name in ("config.yaml", "config.yml", "deploy.yaml", "deployment.yaml"):
        yfile = repo_root / yaml_name
        if not yfile.is_file():
            continue
        try:
            doc = yaml.safe_load(yfile.read_text(encoding="utf-8", errors="replace"))
        except yaml.YAMLError:
            continue
        if isinstance(doc, dict):
            _extract_yaml_env(doc, config)

    return config


def _extract_yaml_env(doc: dict, out: Dict[str, EnvValue]) -> None:
    for k, v in doc.items():
        if k in {"env", "environment", "feature_flags", "features"}:
            if isinstance(v, dict):
                for sub_k, sub_v in v.items():
                    if isinstance(sub_v, (bool, str, int)):
                        out[str(sub_k).upper()] = parse_scalar(sub_v)
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, dict) and "name" in item and "value" in item:
                        out[str(item["name"]).upper()] = parse_scalar(item["value"])
        elif isinstance(v, dict):
            _extract_yaml_env(v, out)
        elif isinstance(v, (bool, str, int)) and str(k).isupper():
            out[str(k)] = parse_scalar(v)
