"""Smoke test: import key classes and instantiate a minimal NormalizedRequest."""

from bpipeline.model.types import (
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
    req = NormalizedRequest(host="example.com", method="GET", path="/api/v1/users")
    assert req.host == "example.com"
    assert req.method == "GET"
    assert req.path == "/api/v1/users"
    assert req.headers == {}
    assert req.body.body_type == BodyType.NONE
    assert req.redactions == []
    assert req.response is None


def test_endpoint_key_str():
    assert endpoint_key_str("example.com", "get", "/users/{id}") == "example.com|GET|/users/{id}"


def test_json_round_trip():
    req = NormalizedRequest(host="example.com", method="POST", path="/login")
    data = req.model_dump_json()
    restored = NormalizedRequest.model_validate_json(data)
    assert restored.host == req.host
