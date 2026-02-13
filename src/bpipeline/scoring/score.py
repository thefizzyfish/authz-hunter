"""Deterministic risk scoring from extracted features."""

from __future__ import annotations

from bpipeline.model.types import (
    CandidateRanking,
    FeatureSet,
    ScoreComponent,
    ScoredCandidate,
    SeverityHint,
)
from bpipeline.util.io import read_json, write_json

_RUBRIC: list[tuple[str, int]] = [
    ("object_reference_present", 30),
    ("state_changing", 20),
    ("likely_requires_auth", 15),
    ("has_auth_header", 10),
    ("reflection_candidate", 10),
    ("multiple_roles_seen", 10),
    ("sets_cookies", 5),
]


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


def score_endpoints(
    features_path: str,
    out_scored_candidates_path: str,
    run_id: str | None = None,
    top_n: int = 50,
) -> dict:
    """Score each endpoint from features and write CandidateRanking JSON."""
    raw = read_json(features_path)

    candidates: list[ScoredCandidate] = []
    for key_str, fs_data in raw.items():
        fs = FeatureSet.model_validate(fs_data)
        components: list[ScoreComponent] = []
        total = 0.0

        for signal, weight in _RUBRIC:
            raw_val = fs.features.get(signal, 0.0)
            weighted = raw_val * weight
            if raw_val > 0:
                components.append(ScoreComponent(
                    name=signal,
                    weight=float(weight),
                    raw_score=raw_val,
                    weighted_score=weighted,
                ))
            total += weighted

        total = min(total, 100.0)

        candidates.append(ScoredCandidate(
            endpoint_key=key_str,
            total_score=total,
            severity_hint=_severity_from_score(total),
            components=components,
        ))

    candidates.sort(key=lambda c: c.total_score, reverse=True)
    candidates = candidates[:top_n]

    ranking = CandidateRanking(candidates=candidates)
    write_json(out_scored_candidates_path, ranking.model_dump())
    return {"candidates": len(candidates)}
