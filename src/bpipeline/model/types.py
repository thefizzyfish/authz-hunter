"""Canonical data models for the bounty pipeline."""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, model_validator

SCHEMA_VERSION = "1.0.0"


# ── Enums ────────────────────────────────────────────────────────────────────


class SourceType(str, enum.Enum):
    """Where the traffic was captured."""
    BURP = "burp"
    PROXY = "proxy"
    CRAWL = "crawl"
    MANUAL = "manual"
    REPLAY = "replay"


class BodyType(str, enum.Enum):
    JSON = "json"
    FORM = "form"
    XML = "xml"
    TEXT = "text"
    BINARY = "binary"
    NONE = "none"


class RedactionMode(str, enum.Enum):
    FULL = "full"
    PARTIAL = "partial"
    HASH = "hash"


class SeverityHint(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ── Supporting models ────────────────────────────────────────────────────────


class RedactionNote(BaseModel):
    model_config = ConfigDict(frozen=True)

    field: str
    mode: RedactionMode
    reason: str = ""


class HttpBody(BaseModel):
    """Safe-by-default body wrapper with size tracking."""
    model_config = ConfigDict()

    body_type: BodyType = BodyType.NONE
    value: Optional[Union[str, dict, list]] = None
    size_bytes: int = 0
    truncated: bool = False


class HttpMessage(BaseModel):
    model_config = ConfigDict()

    headers: Dict[str, str] = Field(default_factory=dict)
    body: HttpBody = Field(default_factory=HttpBody)
    redactions: List[RedactionNote] = Field(default_factory=list)


# ── Normalized request / response ────────────────────────────────────────────


class NormalizedResponse(HttpMessage):
    status_code: int
    reason: str = ""


class NormalizedRequest(HttpMessage):
    id: str
    host: str
    method: str
    path: str
    raw_url: str
    path_template: str = ""
    query_params: Dict[str, str] = Field(default_factory=dict)
    path_params: Dict[str, str] = Field(default_factory=dict)
    source: SourceType = SourceType.PROXY
    timestamp: Optional[datetime] = None
    response: Optional[NormalizedResponse] = None


# ── Endpoint models ─────────────────────────────────────────────────────────


def endpoint_key_str(host: str, method: str, path_template: str) -> str:
    return f"{host}|{method.upper()}|{path_template}"


class EndpointKey(BaseModel):
    model_config = ConfigDict(frozen=True)

    host: str
    method: str
    path_template: str

    def as_string(self) -> str:
        return endpoint_key_str(self.host, self.method, self.path_template)


class EndpointStats(BaseModel):
    request_count: int = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    status_codes: List[int] = Field(default_factory=list)


class Endpoint(BaseModel):
    key: EndpointKey
    stats: EndpointStats = Field(default_factory=EndpointStats)
    requests: List[NormalizedRequest] = Field(default_factory=list)


# ── Feature / scoring models ────────────────────────────────────────────────


class FeatureSet(BaseModel):
    """Extracted features for a single endpoint."""
    model_config = ConfigDict()

    endpoint: str = ""
    state_changing: bool = False
    has_auth_header: bool = False
    likely_requires_auth: bool = False
    sets_cookies: bool = False
    object_reference_present: bool = False
    object_reference_fields: List[str] = Field(default_factory=list)
    reflection_candidate: bool = False
    reflected_params: List[str] = Field(default_factory=list)
    multiple_roles_seen: bool = False
    distinct_statuses: List[int] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _compat(cls, values: Any) -> Any:
        if isinstance(values, dict):
            if "endpoint_key" in values and "endpoint" not in values:
                values["endpoint"] = values.pop("endpoint_key")
            # Unpack old features dict into top-level bool fields
            feat = values.pop("features", None)
            if isinstance(feat, dict):
                for k, v in feat.items():
                    if k not in values:
                        values[k] = bool(v) if isinstance(v, (int, float)) else v
        return values


class ScoreComponent(BaseModel):
    model_config = ConfigDict(frozen=True)

    signal: str
    points: int
    detail: Optional[str] = None

    @model_validator(mode="before")
    @classmethod
    def _compat(cls, values: Any) -> Any:
        if isinstance(values, dict):
            # Map old field names to new
            if "name" in values and "signal" not in values:
                values["signal"] = values.pop("name")
            if "weighted_score" in values and "points" not in values:
                values["points"] = int(values.pop("weighted_score"))
            # Drop old-only keys
            values.pop("weight", None)
            values.pop("raw_score", None)
        return values


class ScoredCandidate(BaseModel):
    endpoint: str
    score: int = 0
    score_breakdown: List[ScoreComponent] = Field(default_factory=list)
    severity_hint: SeverityHint = SeverityHint.INFO
    hypothesis: Optional[str] = None
    features: Optional[FeatureSet] = None
    evidence_request_ids: List[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _compat(cls, values: Any) -> Any:
        if isinstance(values, dict):
            if "endpoint_key" in values and "endpoint" not in values:
                values["endpoint"] = values.pop("endpoint_key")
            if "total_score" in values and "score" not in values:
                values["score"] = int(values.pop("total_score"))
            if "components" in values and "score_breakdown" not in values:
                values["score_breakdown"] = values.pop("components")
        return values


# ── Containers ───────────────────────────────────────────────────────────────


class EndpointInventory(BaseModel):
    """Top-level container for all discovered endpoints."""
    schema_version: str = SCHEMA_VERSION
    endpoints: Dict[str, Endpoint] = Field(default_factory=dict)


class CandidateRanking(BaseModel):
    schema_version: str = SCHEMA_VERSION
    candidates: List[ScoredCandidate] = Field(default_factory=list)
