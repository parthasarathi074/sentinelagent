"""Zero-dependency .env parser and process environment loader for SentinelAgent CLIs."""

from __future__ import annotations

import os
from pathlib import Path


def strip_env_value(raw: str | None) -> str:
    """Trim whitespace and matching single/double outer quotes from an environment value."""
    if raw is None:
        return ""
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in {'"', "'"}:
        val = val[1:-1].strip()
    return val


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse KEY=VALUE pairs from a .env file without expanding secrets into logs."""
    parsed: dict[str, str] = {}
    if not path.is_file():
        return parsed
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        clean_key = key.strip()
        if not clean_key:
            continue
        parsed[clean_key] = strip_env_value(value)
    return parsed


def load_env_file(path: Path, *, override: bool = False) -> dict[str, int]:
    """Load missing/empty environment variables from a .env file; never overwrites non-empty env vars."""
    entries = parse_env_file(path)
    loaded = 0
    kept = 0
    for key, val in entries.items():
        existing = os.environ.get(key)
        if override or existing is None or existing.strip() == "":
            os.environ[key] = val
            loaded += 1
        else:
            kept += 1
    return {"total_keys": len(entries), "loaded": loaded, "kept_existing": kept}
