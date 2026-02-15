"""Deterministic risk scoring from extracted features."""

from __future__ import annotations

from authz_hunter.model.types import (
    CandidateRanking,
    FeatureSet,
    ScoreComponent,
    ScoredCandidate,
    SeverityHint,
)
from authz_hunter.util.io import read_json, write_json

_RUBRIC: list[tuple[str, int]] = [
    ("object_reference_present", 30),
    ("state_changing", 20),
    ("likely_requires_auth", 15),
    ("has_auth_header", 10),
    ("reflection_candidate", 10),
    ("multiple_roles_seen", 10),
    ("sets_cookies", 5),
]

# Penalties applied after rubric scoring
_PENALTY_STATIC_ASSET = 30
_PENALTY_PLATFORM_PLUMBING = 15


def _severity_from_score(score: float) -> SeverityHint:
    if score >= 90:
        return SeverityHint.CRITICAL
    if score >= 75:
        return SeverityHint.HIGH
    if score >= 50:
        return SeverityHint.MEDIUM
    if score >= 25:
        return SeverityHint.LOW
    return SeverityHint.INFO


def _load_feature_sets(features_path: str) -> list[FeatureSet]:
    """Load FeatureSets from JSON — supports dict-keyed or list format."""
    raw = read_json(features_path)
    if isinstance(raw, dict):
        return [FeatureSet.model_validate(v) for v in raw.values()]
    if isinstance(raw, list):
        return [FeatureSet.model_validate(item) for item in raw]
    raise ValueError(f"Unexpected features format: {type(raw).__name__}")


def score_endpoints(
    features_path: str,
    out_scored_candidates_path: str,
    run_id: str | None = None,
    top_n: int = 50,
) -> dict:
    """Score each endpoint from features and write CandidateRanking JSON."""
    feature_sets = _load_feature_sets(features_path)

    candidates: list[ScoredCandidate] = []
    for fs in feature_sets:
        breakdown: list[ScoreComponent] = []
        total = 0.0

        for signal_name, weight in _RUBRIC:
            val = 1.0 if getattr(fs, signal_name, False) else 0.0
            points = int(val * weight)
            if val > 0:
                breakdown.append(ScoreComponent(
                    signal=signal_name,
                    points=points,
                ))
            total += val * weight

        # Apply penalties for noise endpoints
        notes = fs.notes or []
        if "static_asset" in notes:
            penalty = min(_PENALTY_STATIC_ASSET, total)
            total -= penalty
            if penalty > 0:
                breakdown.append(ScoreComponent(
                    signal="static_asset_penalty",
                    points=-int(penalty),
                ))
        if "platform_plumbing" in notes:
            penalty = min(_PENALTY_PLATFORM_PLUMBING, total)
            total -= penalty
            if penalty > 0:
                breakdown.append(ScoreComponent(
                    signal="platform_plumbing_penalty",
                    points=-int(penalty),
                ))

        total = max(0.0, min(total, 100.0))

        candidates.append(ScoredCandidate(
            endpoint=fs.endpoint,
            score=int(total),
            severity_hint=_severity_from_score(total),
            score_breakdown=breakdown,
            features=fs,
        ))

    candidates.sort(key=lambda c: c.score, reverse=True)
    candidates = candidates[:top_n]

    ranking = CandidateRanking(candidates=candidates)
    write_json(out_scored_candidates_path, ranking.model_dump())
    return {"candidates": len(candidates)}
