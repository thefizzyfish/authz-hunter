"""End-to-end test: ingest -> normalize -> inventory -> features -> scoring."""

from __future__ import annotations

import os

from authz_hunter.features import build_features
from authz_hunter.features.extract import _is_static_asset, _is_platform_plumbing
from authz_hunter.ingest import ingest_burp_xml
from authz_hunter.model import build_endpoint_inventory, normalize_burp_staging_jsonl
from authz_hunter.model.types import CandidateRanking, SeverityHint
from authz_hunter.scoring import score_endpoints
from authz_hunter.util.io import read_json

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

    scored_path = str(tmp_path / "scored_candidates.json")
    score_report = score_endpoints(features_path, scored_path)
    assert score_report["candidates"] == 1

    # Parse through Pydantic to verify schema conformance
    ranking = CandidateRanking.model_validate(read_json(scored_path))
    assert len(ranking.candidates) >= 1

    candidate = ranking.candidates[0]
    assert 0 <= candidate.score <= 100
    assert "|" in candidate.endpoint
    assert isinstance(candidate.score_breakdown, list)
    assert candidate.severity_hint in set(SeverityHint)
    assert candidate.features is not None


def test_static_asset_detection():
    assert _is_static_asset("cdn.example.com", "/img/logo.png", []) is True
    assert _is_static_asset("www.example.com", "/style.css", []) is True
    assert _is_static_asset("www.example.com", "/resources/app.js.map", []) is True
    assert _is_static_asset("www.example.com", "/api/users", []) is False


def test_platform_plumbing_detection():
    assert _is_platform_plumbing("/angular.do") is True
    assert _is_platform_plumbing("/api/now/sp/page") is True
    assert _is_platform_plumbing("/api/now/v1/batch") is True
    assert _is_platform_plumbing("/portal/sp/widget") is True
    assert _is_platform_plumbing("/api/accounts/login") is False


def test_noise_penalty_lowers_score(tmp_path):
    """Static assets with object refs should score lower than equivalent API endpoints."""
    from authz_hunter.model.types import FeatureSet
    from authz_hunter.util.io import write_json

    features = {
        "api_endpoint": FeatureSet(
            endpoint="www.example.com|GET|/api/users/{id}",
            object_reference_present=True,
        ).model_dump(),
        "cdn_asset": FeatureSet(
            endpoint="cdn.example.com|GET|/public/{id}/image.webp",
            object_reference_present=True,
            notes=["static_asset"],
        ).model_dump(),
    }
    features_path = str(tmp_path / "features.json")
    write_json(features_path, features)

    scored_path = str(tmp_path / "scored.json")
    score_endpoints(features_path, scored_path)

    ranking = CandidateRanking.model_validate(read_json(scored_path))
    assert len(ranking.candidates) == 2

    # API endpoint should rank above CDN asset
    assert ranking.candidates[0].endpoint == "www.example.com|GET|/api/users/{id}"
    assert ranking.candidates[0].score > ranking.candidates[1].score
