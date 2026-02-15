"""Tests for normalization pipeline: staging JSONL -> normalized JSONL -> endpoint inventory."""

from __future__ import annotations

import json
import os

from authz_hunter.ingest import ingest_burp_xml
from authz_hunter.model import (
    build_endpoint_inventory,
    infer_path_template,
    normalize_burp_staging_jsonl,
)
from authz_hunter.model.types import NormalizedRequest

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "burp_sample.xml")
ALLOW = ["*.example.com"]
DENY: list[str] = []


def test_infer_path_template_numeric():
    tpl, params = infer_path_template("/users/42/posts")
    assert tpl == "/users/{id}/posts"
    assert params == {"id": "42"}


def test_infer_path_template_uuid():
    tpl, params = infer_path_template("/item/550e8400-e29b-41d4-a716-446655440000")
    assert tpl == "/item/{id}"
    assert params["id"] == "550e8400-e29b-41d4-a716-446655440000"


def test_infer_path_template_hex():
    tpl, params = infer_path_template("/obj/abcdef0123456789")
    assert tpl == "/obj/{id}"


def test_infer_path_template_multiple():
    tpl, params = infer_path_template("/org/99/user/88")
    assert tpl == "/org/{id}/user/{id}"
    assert "id" in params
    assert "id2" in params


def test_infer_path_template_no_replacement():
    tpl, params = infer_path_template("/api/v1/health")
    assert tpl == "/api/v1/health"
    assert params == {}


def test_full_pipeline(tmp_path):
    # Step 1: ingest
    staging = str(tmp_path / "staging.jsonl")
    ingest_burp_xml(FIXTURE, staging, ALLOW, DENY)

    # Step 2: normalize
    normalized = str(tmp_path / "normalized.jsonl")
    report = normalize_burp_staging_jsonl(staging, normalized)
    assert report["normalized"] == 1
    assert report["errors"] == 0

    # Read and validate normalized output
    with open(normalized, encoding="utf-8") as f:
        records = [json.loads(line) for line in f if line.strip()]

    assert len(records) == 1
    rec = records[0]

    # Validate fields come from the Pydantic model (not injected extras)
    assert rec["id"] == "req_000000"
    assert rec["source"] == "burp"
    assert rec["raw_url"] == "https://a.example.com/path?x=1"
    assert rec["host"] == "a.example.com"
    assert rec["method"] == "GET"
    assert rec["path"] == "/path"
    assert "path_template" in rec
    assert isinstance(rec["query_params"], dict)
    assert rec["query_params"].get("x") == "1"

    # Round-trip through Pydantic must succeed (no unexpected fields)
    parsed = NormalizedRequest.model_validate(rec)
    assert parsed.id == "req_000000"
    assert parsed.raw_url == "https://a.example.com/path?x=1"
    assert parsed.source.value == "burp"

    # Step 3: endpoint inventory
    inventory_path = str(tmp_path / "inventory.json")
    inv_report = build_endpoint_inventory(normalized, inventory_path)
    assert inv_report["endpoints"] == 1

    with open(inventory_path, encoding="utf-8") as f:
        inv = json.load(f)

    assert inv["schema_version"] == "1.0.0"
    endpoints = inv["endpoints"]
    assert len(endpoints) == 1
    ep = next(iter(endpoints.values()))
    assert ep["stats"]["request_count"] == 1
