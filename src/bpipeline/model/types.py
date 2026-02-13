"""Canonical data models for the bounty pipeline."""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Dict, List, Optional, Union

from pydantic import BaseModel, ConfigDict, Field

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
    """Extracted features for a single endpoint (extensible dict-of-floats)."""
    model_config = ConfigDict()

    endpoint_key: str = ""
    features: Dict[str, float] = Field(default_factory=dict)


class ScoreComponent(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    weight: float = 1.0
    raw_score: float = 0.0
    weighted_score: float = 0.0


class ScoredCandidate(BaseModel):
    endpoint_key: str
    total_score: float = 0.0
    severity_hint: SeverityHint = SeverityHint.INFO
    components: List[ScoreComponent] = Field(default_factory=list)


# ── Containers ───────────────────────────────────────────────────────────────


class EndpointInventory(BaseModel):
    """Top-level container for all discovered endpoints."""
    schema_version: str = SCHEMA_VERSION
    endpoints: Dict[str, Endpoint] = Field(default_factory=dict)


class CandidateRanking(BaseModel):
    schema_version: str = SCHEMA_VERSION
    candidates: List[ScoredCandidate] = Field(default_factory=list)
