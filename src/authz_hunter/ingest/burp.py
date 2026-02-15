"""Parse Burp Suite XML exports into structured dicts."""

from __future__ import annotations

import base64
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

from authz_hunter.policy.scope import is_url_in_scope
from authz_hunter.util.io import append_jsonl

_BODY_SAMPLE_LIMIT = 4096


def _text(el: ET.Element | None, default: str = "") -> str:
    if el is None or el.text is None:
        return default
    return el.text


def _decode_body(el: ET.Element | None) -> str:
    """Return decoded body text, bounded to _BODY_SAMPLE_LIMIT chars."""
    if el is None or not el.text:
        return ""
    if el.get("base64", "false") == "true":
        try:
            raw = base64.b64decode(el.text, validate=True)
            text = raw.decode("utf-8", errors="replace")
        except Exception:
            text = el.text
    else:
        text = el.text
    return text[:_BODY_SAMPLE_LIMIT]


def _parse_headers(raw: str) -> dict[str, str]:
    """Parse HTTP header block into a dict (first line may be request/status line)."""
    headers: dict[str, str] = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        name = name.strip()
        if name:
            headers[name] = value.strip()
    return headers


def _split_request_parts(raw_request: str) -> tuple[str, str]:
    """Split raw HTTP request into (headers_block, body)."""
    parts = raw_request.split("\r\n\r\n", 1)
    if len(parts) == 2:
        return parts[0], parts[1]
    parts = raw_request.split("\n\n", 1)
    if len(parts) == 2:
        return parts[0], parts[1]
    return raw_request, ""


def _split_response_parts(raw_response: str) -> tuple[str, str]:
    """Split raw HTTP response into (headers_block, body)."""
    return _split_request_parts(raw_response)


def parse_burp_xml(path: str) -> list[dict]:
    """Parse a Burp XML export file and return a list of entry dicts."""
    tree = ET.parse(path)
    root = tree.getroot()
    results: list[dict] = []

    for idx, item in enumerate(root.iter("item")):
        try:
            url = _text(item.find("url"))
            parsed = urlparse(url)
            host = _text(item.find("host"), parsed.hostname or "")
            method = _text(item.find("method"), "GET")
            path_val = parsed.path or "/"
            query_raw = parsed.query or ""

            status_text = _text(item.find("status"))
            status = int(status_text) if status_text.isdigit() else None

            # Request
            req_body_el = item.find("request")
            raw_req = _decode_body(req_body_el)
            req_headers_block, req_body_inline = _split_request_parts(raw_req)
            request_headers = _parse_headers(req_headers_block)
            request_body_sample = req_body_inline[:_BODY_SAMPLE_LIMIT]

            # Response
            resp_body_el = item.find("response")
            raw_resp = _decode_body(resp_body_el)
            resp_headers_block, resp_body_inline = _split_response_parts(raw_resp)
            response_headers = _parse_headers(resp_headers_block)
            response_body_sample = resp_body_inline[:_BODY_SAMPLE_LIMIT]

            results.append({
                "source": "burp",
                "index": idx,
                "url": url,
                "host": host,
                "method": method,
                "path": path_val,
                "query_raw": query_raw,
                "status": status,
                "request_headers": request_headers,
                "response_headers": response_headers,
                "request_body_sample": request_body_sample,
                "response_body_sample": response_body_sample,
            })
        except Exception:
            # Robust: skip malformed items, counted as parse_errors by caller
            results.append({
                "source": "burp",
                "index": idx,
                "_parse_error": True,
            })

    return results


def ingest_burp_xml(
    burp_xml_path: str,
    out_jsonl_path: str,
    allow: list[str],
    deny: list[str],
) -> dict:
    """Parse Burp XML, filter by scope, write JSONL, return summary report."""
    entries = parse_burp_xml(burp_xml_path)
    total = len(entries)
    in_scope = 0
    skipped = 0
    parse_errors = 0

    # Truncate output file
    from pathlib import Path
    Path(out_jsonl_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_jsonl_path).write_text("", encoding="utf-8")

    for entry in entries:
        if entry.get("_parse_error"):
            parse_errors += 1
            continue
        if is_url_in_scope(entry["url"], allow, deny):
            append_jsonl(out_jsonl_path, entry)
            in_scope += 1
        else:
            skipped += 1

    return {
        "total": total,
        "in_scope": in_scope,
        "skipped_out_of_scope": skipped,
        "parse_errors": parse_errors,
    }
