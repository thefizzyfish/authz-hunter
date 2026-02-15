"""Deterministic diff between two pipeline run directories."""

from __future__ import annotations

import os
from pathlib import Path

from authz_hunter.model.types import CandidateRanking, EndpointInventory, ScoredCandidate
from authz_hunter.util.io import read_json


def _load_run(run_dir: str) -> tuple[EndpointInventory, CandidateRanking]:
    inv = EndpointInventory.model_validate(
        read_json(os.path.join(run_dir, "endpoint_inventory.json"))
    )
    ranking = CandidateRanking.model_validate(
        read_json(os.path.join(run_dir, "scored_candidates.json"))
    )
    return inv, ranking


def _candidate_map(ranking: CandidateRanking) -> dict[str, ScoredCandidate]:
    return {c.endpoint: c for c in ranking.candidates}


def _feature_flags(c: ScoredCandidate) -> str:
    """Build a short feature commentary string."""
    if c.features is None:
        return ""
    tags: list[str] = []
    if c.features.object_reference_present:
        tags.append("object_reference_present")
    if c.features.state_changing:
        tags.append("state_changing")
    if c.features.likely_requires_auth:
        tags.append("likely_requires_auth")
    if c.features.multiple_roles_seen:
        tags.append("multiple_roles_seen")
    return ", ".join(tags)


def diff_runs(
    run_a_dir: str,
    run_b_dir: str,
    out_md_path: str,
    top_n: int = 30,
) -> dict:
    """Compare two run directories and write a markdown diff report."""
    inv_a, rank_a = _load_run(run_a_dir)
    inv_b, rank_b = _load_run(run_b_dir)

    eps_a = set(inv_a.endpoints.keys())
    eps_b = set(inv_b.endpoints.keys())
    a_only = sorted(eps_a - eps_b)
    b_only = sorted(eps_b - eps_a)

    map_a = _candidate_map(rank_a)
    map_b = _candidate_map(rank_b)

    # Score deltas for endpoints in both candidate lists
    common = sorted(set(map_a.keys()) & set(map_b.keys()))
    deltas: list[tuple[str, int, int, int]] = []  # (endpoint, score_a, score_b, delta)
    for ep in common:
        sa = map_a[ep].score
        sb = map_b[ep].score
        deltas.append((ep, sa, sb, sb - sa))

    increases = sorted([d for d in deltas if d[3] > 0], key=lambda d: d[3], reverse=True)[:top_n]
    decreases = sorted([d for d in deltas if d[3] < 0], key=lambda d: d[3])[:top_n]

    # Authz suspects: rank by |delta| desc, then max(score_a, score_b) desc
    suspects = sorted(
        deltas,
        key=lambda d: (abs(d[3]), max(d[1], d[2])),
        reverse=True,
    )[:15]

    # Build markdown
    lines: list[str] = []
    lines.append("# Run diff\n")

    lines.append("## Summary\n")
    lines.append(f"- Endpoints in A: {len(eps_a)}")
    lines.append(f"- Endpoints in B: {len(eps_b)}")
    lines.append(f"- Candidates in A: {len(rank_a.candidates)}")
    lines.append(f"- Candidates in B: {len(rank_b.candidates)}")
    lines.append(f"- A-only endpoints: {len(a_only)}")
    lines.append(f"- B-only endpoints: {len(b_only)}")
    lines.append("")

    lines.append("## Endpoints only in A\n")
    if a_only:
        for ep in a_only:
            lines.append(f"- `{ep}`")
    else:
        lines.append("None")
    lines.append("")

    lines.append("## Endpoints only in B\n")
    if b_only:
        for ep in b_only:
            lines.append(f"- `{ep}`")
    else:
        lines.append("None")
    lines.append("")

    lines.append("## Top score increases (B - A)\n")
    if increases:
        for ep, sa, sb, delta in increases:
            sev_a = map_a[ep].severity_hint.value
            sev_b = map_b[ep].severity_hint.value
            lines.append(f"- `{ep}`: {sa} -> {sb} (delta {delta:+d}), severity {sev_a} -> {sev_b}")
    else:
        lines.append("None")
    lines.append("")

    lines.append("## Top score decreases (B - A)\n")
    if decreases:
        for ep, sa, sb, delta in decreases:
            sev_a = map_a[ep].severity_hint.value
            sev_b = map_b[ep].severity_hint.value
            lines.append(f"- `{ep}`: {sa} -> {sb} (delta {delta:+d}), severity {sev_a} -> {sev_b}")
    else:
        lines.append("None")
    lines.append("")

    lines.append("## Authz suspects\n")
    if suspects:
        for ep, sa, sb, delta in suspects:
            sev_a = map_a[ep].severity_hint.value
            sev_b = map_b[ep].severity_hint.value
            line = f"- `{ep}`: {sa} -> {sb} (delta {delta:+d}), severity {sev_a} -> {sev_b}"
            # Pick the candidate with more info for feature commentary
            c = map_b[ep] if map_b[ep].features else map_a[ep]
            why = _feature_flags(c)
            if why:
                line += f"  — {why}"
            lines.append(line)
    else:
        lines.append("None")
    lines.append("")

    md = "\n".join(lines)
    Path(out_md_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_md_path).write_text(md, encoding="utf-8")

    return {
        "endpoints_a": len(eps_a),
        "endpoints_b": len(eps_b),
        "candidates_a": len(rank_a.candidates),
        "candidates_b": len(rank_b.candidates),
        "a_only": len(a_only),
        "b_only": len(b_only),
        "score_increases": len(increases),
        "score_decreases": len(decreases),
        "suspects": len(suspects),
    }
