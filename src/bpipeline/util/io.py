"""JSONL read/write helpers."""

from __future__ import annotations

import json
from pathlib import Path


def write_jsonl(path: str, rows: list[dict]) -> None:
    """Write a list of dicts as newline-delimited JSON."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def append_jsonl(path: str, row: dict) -> None:
    """Append a single dict as one JSONL line."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
