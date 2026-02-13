"""End-to-end test: ingest -> normalize -> inventory -> features -> scoring."""

from __future__ import annotations

import os

from bpipeline.features import build_features
from bpipeline.ingest import ingest_burp_xml
from bpipeline.model import build_endpoint_inventory, normalize_burp_staging_jsonl
from bpipeline.scoring import score_endpoints
from bpipeline.util.io import read_json

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "burp_sample.xml")
ALLOW = ["*.example.com"]
DENY: list[str] = []


def test_end_to_end_scoring(tmp_path):
    staging = str(tmp_path / "staging.jsonl")
    ingest_burp_xml(FIXTURE, staging, ALLOW, DENY)

    normalized = str(tmp_path / "normalized.jsonl")
    normalize_burp_staging_jsonl(staging, normalized)

    inventory = str(tmp_path / "inventory.json")
    build_endpoint_inventory(normalized, inventory)

    features_path = str(tmp_path / "features.json")
    feat_report = build_features(normalized, inventory, features_path)
    assert feat_report["endpoints"] == 1
    assert feat_report["features_written"] == 1

    features = read_json(features_path)
    assert len(features) == 1
    fs = next(iter(features.values()))
    assert "features" in fs
    assert "endpoint_key" in fs

    scored_path = str(tmp_path / "scored_candidates.json")
    score_report = score_endpoints(features_path, scored_path)
    assert score_report["candidates"] == 1

    ranking = read_json(scored_path)
    assert len(ranking["candidates"]) == 1

    candidate = ranking["candidates"][0]
    assert 0 <= candidate["total_score"] <= 100
    assert candidate["severity_hint"] in {"critical", "high", "medium", "low", "info"}
    assert candidate["endpoint_key"] == fs["endpoint_key"]
