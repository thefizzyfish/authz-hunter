"""Load and validate a bug-bounty program policy from YAML."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import yaml

_REQUIRED_PATHS: list[tuple[str, ...]] = [
    ("program", "name"),
    ("scope", "allow"),
    ("scope", "deny"),
    ("limits", "rps"),
    ("limits", "concurrency"),
    ("actions", "allowed"),
    ("actions", "denied"),
]


def _resolve(data: Dict[str, Any], keys: tuple[str, ...]) -> Any:
    """Walk nested dicts; return sentinel if any key is missing."""
    current = data
    for k in keys:
        if not isinstance(current, dict) or k not in current:
            return _MISSING
        current = current[k]
    return current


_MISSING = object()


def load_program(path: str) -> dict:
    """Read a program YAML file, validate required keys, return the dict.

    Raises ``ValueError`` if the file is malformed or missing required keys.
    """
    text = Path(path).read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError(f"Expected a YAML mapping at top level, got {type(data).__name__}")

    missing = [".".join(p) for p in _REQUIRED_PATHS if _resolve(data, p) is _MISSING]
    if missing:
        raise ValueError(f"Missing required policy keys: {', '.join(missing)}")

    return data
