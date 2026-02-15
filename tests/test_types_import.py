"""Smoke test: import key classes and instantiate models."""

from authz_hunter.model.types import (
    SCHEMA_VERSION,
    BodyType,
    CandidateRanking,
    Endpoint,
    EndpointInventory,
    EndpointKey,
    EndpointStats,
    FeatureSet,
    HttpBody,
    HttpMessage,
    NormalizedRequest,
    NormalizedResponse,
    RedactionMode,
    RedactionNote,
    ScoreComponent,
    ScoredCandidate,
    SeverityHint,
    SourceType,
    endpoint_key_str,
)


def test_schema_version():
    assert SCHEMA_VERSION == "1.0.0"


def test_normalized_request_minimal():
    req = NormalizedRequest(
        id="req_000000",
        host="example.com",
        method="GET",
        path="/api/v1/users",
        raw_url="https://example.com/api/v1/users",
        source=SourceType.BURP,
    )
    assert req.id == "req_000000"
    assert req.host == "example.com"
    assert req.method == "GET"
    assert req.path == "/api/v1/users"
    assert req.raw_url == "https://example.com/api/v1/users"
    assert req.source == SourceType.BURP
    assert req.headers == {}
    assert req.body.body_type == BodyType.NONE
    assert req.redactions == []
    assert req.response is None


def test_endpoint_key_str():
    assert endpoint_key_str("example.com", "get", "/users/{id}") == "example.com|GET|/users/{id}"


def test_json_round_trip():
    req = NormalizedRequest(
        id="req_000001",
        host="example.com",
        method="POST",
        path="/login",
        raw_url="https://example.com/login",
    )
    data = req.model_dump_json()
    restored = NormalizedRequest.model_validate_json(data)
    assert restored.id == req.id
    assert restored.host == req.host
    assert restored.raw_url == req.raw_url


def test_scored_candidate_new_fields():
    sc = ScoredCandidate(
        endpoint="example.com|POST|/api/users",
        score=65,
        severity_hint=SeverityHint.MEDIUM,
        score_breakdown=[
            ScoreComponent(signal="object_reference_present", points=30),
            ScoreComponent(signal="state_changing", points=20),
        ],
    )
    assert sc.endpoint == "example.com|POST|/api/users"
    assert sc.score == 65
    assert len(sc.score_breakdown) == 2
    assert sc.score_breakdown[0].signal == "object_reference_present"
    assert sc.hypothesis is None
    assert sc.features is None
    assert sc.evidence_request_ids == []


def test_scored_candidate_backward_compat():
    """Old-format dicts with endpoint_key/total_score/components should parse."""
    old_data = {
        "endpoint_key": "example.com|GET|/path",
        "total_score": 45.0,
        "severity_hint": "low",
        "components": [
            {"name": "state_changing", "weight": 20.0, "raw_score": 1.0, "weighted_score": 20.0},
            {"name": "has_auth_header", "weight": 10.0, "raw_score": 1.0, "weighted_score": 10.0},
        ],
    }
    sc = ScoredCandidate.model_validate(old_data)
    assert sc.endpoint == "example.com|GET|/path"
    assert sc.score == 45
    assert len(sc.score_breakdown) == 2
    assert sc.score_breakdown[0].signal == "state_changing"
    assert sc.score_breakdown[0].points == 20
    # Old keys should NOT be on the model
    assert not hasattr(sc, "endpoint_key") or "endpoint_key" not in sc.model_fields
    assert not hasattr(sc, "total_score") or "total_score" not in sc.model_fields
    assert not hasattr(sc, "components") or "components" not in sc.model_fields


def test_candidate_ranking_round_trip():
    ranking = CandidateRanking(candidates=[
        ScoredCandidate(
            endpoint="h|GET|/a",
            score=80,
            severity_hint=SeverityHint.HIGH,
        ),
    ])
    restored = CandidateRanking.model_validate_json(ranking.model_dump_json())
    assert len(restored.candidates) == 1
    assert restored.candidates[0].endpoint == "h|GET|/a"
    assert restored.candidates[0].score == 80


def test_feature_set_new_fields():
    fs = FeatureSet(endpoint="h|GET|/x", state_changing=True)
    assert fs.endpoint == "h|GET|/x"
    assert fs.state_changing is True
    assert fs.has_auth_header is False
    assert fs.object_reference_fields == []
    assert fs.distinct_statuses == []


def test_feature_set_backward_compat():
    """Old-format with endpoint_key and features dict should parse."""
    old = {
        "endpoint_key": "h|POST|/y",
        "features": {
            "state_changing": 1.0,
            "has_auth_header": 0.0,
            "object_reference_present": 1.0,
        },
    }
    fs = FeatureSet.model_validate(old)
    assert fs.endpoint == "h|POST|/y"
    assert fs.state_changing is True
    assert fs.has_auth_header is False
    assert fs.object_reference_present is True
