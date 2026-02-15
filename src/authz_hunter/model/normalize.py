"""Normalize staging JSONL (from Burp ingest) into canonical NormalizedRequest JSONL."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qsl

from authz_hunter.model.template import infer_path_template
from authz_hunter.model.types import (
    BodyType,
    HttpBody,
    NormalizedRequest,
    NormalizedResponse,
    SourceType,
)
from authz_hunter.util.io import read_jsonl

_BODY_SAMPLE_LIMIT = 4096


def _lowercase_headers(h: dict) -> dict[str, str]:
    return {k.lower(): str(v) for k, v in h.items()}


def _make_body(sample: str) -> HttpBody:
    if not sample:
        return HttpBody()
    return HttpBody(
        body_type=BodyType.TEXT,
        value=sample,
        size_bytes=len(sample.encode("utf-8", errors="replace")),
        truncated=len(sample) >= _BODY_SAMPLE_LIMIT,
    )


def _normalize_entry(entry: dict, index: int) -> NormalizedRequest:
    """Convert a single staging dict to a NormalizedRequest."""
    host = entry.get("host", "")
    method = entry.get("method", "GET")
    path = entry.get("path", "/")
    query_raw = entry.get("query_raw", "")
    raw_url = entry.get("url", "")

    path_template, path_params = infer_path_template(path)
    query_params = dict(parse_qsl(query_raw, keep_blank_values=True))

    req_headers = _lowercase_headers(entry.get("request_headers", {}))
    req_body = _make_body(entry.get("request_body_sample", ""))

    # Build response if status is present
    response = None
    status = entry.get("status")
    if status is not None:
        resp_headers = _lowercase_headers(entry.get("response_headers", {}))
        resp_body = _make_body(entry.get("response_body_sample", ""))
        response = NormalizedResponse(
            status_code=int(status),
            headers=resp_headers,
            body=resp_body,
        )

    return NormalizedRequest(
        id=f"req_{index:06d}",
        host=host,
        method=method,
        path=path,
        raw_url=raw_url,
        path_template=path_template,
        path_params=path_params,
        query_params=query_params,
        headers=req_headers,
        body=req_body,
        source=SourceType.BURP,
        response=response,
    )


def normalize_burp_staging_jsonl(
    staging_jsonl_path: str,
    out_normalized_jsonl_path: str,
    run_id: str | None = None,
) -> dict:
    """Read staging JSONL, emit canonical NormalizedRequest JSONL."""
    rows = read_jsonl(staging_jsonl_path)
    out = Path(out_normalized_jsonl_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    normalized = 0
    errors = 0

    with out.open("w", encoding="utf-8") as f:
        for idx, entry in enumerate(rows):
            try:
                req = _normalize_entry(entry, idx)
                f.write(req.model_dump_json() + "\n")
                normalized += 1
            except Exception:
                errors += 1

    return {
        "total": len(rows),
        "normalized": normalized,
        "skipped": 0,
        "errors": errors,
    }
