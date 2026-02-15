"""Path template inference — replace likely identifiers with placeholders."""

from __future__ import annotations

import re

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX_RE = re.compile(r"^[0-9a-f]+$", re.I)


def _is_id_segment(seg: str) -> bool:
    if seg.isdigit() and len(seg) >= 2:
        return True
    if _UUID_RE.match(seg):
        return True
    if _HEX_RE.match(seg) and len(seg) >= 16:
        return True
    return False


def infer_path_template(path: str) -> tuple[str, dict[str, str]]:
    """Replace likely identifiers in *path* with ``{id}`` placeholders.

    Returns (templated_path, path_params) where path_params maps
    placeholder names to original values.
    """
    segments = path.split("/")
    result: list[str] = []
    params: dict[str, str] = {}
    id_count = 0

    for seg in segments:
        if seg and _is_id_segment(seg):
            id_count += 1
            key = "id" if id_count == 1 else f"id{id_count}"
            params[key] = seg
            result.append("{id}")
        else:
            result.append(seg)

    return "/".join(result), params
