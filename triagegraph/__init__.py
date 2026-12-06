"""TriageGraph: Neuro-Symbolic CVE Reachability & Z3 Formal Proof Platform."""

from __future__ import annotations

import os
from pathlib import Path

__version__ = "0.1.0"


def load_dotenv_if_present() -> None:
    """Load key=value pairs from .env without overriding explicit env vars (skipped under pytest)."""
    if os.getenv("PYTEST_CURRENT_TEST"):
        return
    candidates = [
        Path(__file__).resolve().parent.parent / ".env",
        Path.cwd() / ".env",
    ]
    seen: set[Path] = set()
    for env_file in candidates:
        resolved = env_file.resolve()
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        for raw_line in resolved.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            key, val = line.split("=", 1)
            clean_key = key.strip()
            clean_val = val.strip()
            if len(clean_val) >= 2 and clean_val[0] == clean_val[-1] and clean_val[0] in {'"', "'"}:
                clean_val = clean_val[1:-1]
            if clean_key and clean_key not in os.environ:
                os.environ[clean_key] = clean_val
