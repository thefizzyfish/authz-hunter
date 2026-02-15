"""Tests for Burp XML ingestion."""

from __future__ import annotations

import json
import os

from authz_hunter.ingest import ingest_burp_xml, parse_burp_xml

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "burp_sample.xml")
ALLOW = ["*.example.com"]
DENY: list[str] = []

REQUIRED_KEYS = {
    "source", "index", "url", "host", "method", "path", "query_raw",
    "status", "request_headers", "response_headers",
    "request_body_sample", "response_body_sample",
}


def test_parse_burp_xml_returns_all_items():
    entries = parse_burp_xml(FIXTURE)
    assert len(entries) == 2
    assert all(REQUIRED_KEYS <= set(e) for e in entries)


def test_parse_burp_xml_fields():
    entries = parse_burp_xml(FIXTURE)
    first = entries[0]
    assert first["source"] == "burp"
    assert first["index"] == 0
    assert first["host"] == "a.example.com"
    assert first["method"] == "GET"
    assert first["query_raw"] == "x=1"
    assert first["status"] == 200
    assert first["request_body_sample"] != ""
    assert first["response_body_sample"] != ""


def test_ingest_filters_scope(tmp_path):
    out = str(tmp_path / "out.jsonl")
    report = ingest_burp_xml(FIXTURE, out, ALLOW, DENY)

    assert report["total"] == 2
    assert report["in_scope"] == 1
    assert report["skipped_out_of_scope"] == 1
    assert report["parse_errors"] == 0

    with open(out, encoding="utf-8") as f:
        lines = [json.loads(line) for line in f if line.strip()]

    assert len(lines) == 1
    entry = lines[0]
    assert entry["host"] == "a.example.com"
    assert REQUIRED_KEYS <= set(entry)


def test_body_samples_bounded():
    entries = parse_burp_xml(FIXTURE)
    for e in entries:
        assert len(e.get("request_body_sample", "")) <= 4096
        assert len(e.get("response_body_sample", "")) <= 4096
