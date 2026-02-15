"""Test diff_runs: compare two pipeline runs and produce a markdown report."""

from __future__ import annotations

import os

from authz_hunter.diff import diff_runs
from authz_hunter.features import build_features
from authz_hunter.ingest import ingest_burp_xml
from authz_hunter.model import build_endpoint_inventory, normalize_burp_staging_jsonl
from authz_hunter.scoring import score_endpoints
from authz_hunter.util.io import read_jsonl, write_jsonl

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "burp_sample.xml")
ALLOW = ["*.example.com"]
DENY: list[str] = []


def _build_run(run_dir: str, tweak_normalized: bool = False) -> None:
    """Run the full pipeline into *run_dir*."""
    staging = os.path.join(run_dir, "parsed_burp.jsonl")
    ingest_burp_xml(FIXTURE, staging, ALLOW, DENY)

    normalized = os.path.join(run_dir, "normalized_requests.jsonl")
    normalize_burp_staging_jsonl(staging, normalized)

    if tweak_normalized:
        rows = read_jsonl(normalized)
        for row in rows:
            # Add an auth header and a 403 response to shift scores
            row["headers"]["authorization"] = "Bearer tweaked"
            if row.get("response"):
                row["response"]["status_code"] = 403
            else:
                row["response"] = {
                    "status_code": 403,
                    "reason": "Forbidden",
                    "headers": {},
                    "body": {"body_type": "none"},
                    "redactions": [],
                }
        write_jsonl(normalized, rows)

    inventory = os.path.join(run_dir, "endpoint_inventory.json")
    build_endpoint_inventory(normalized, inventory)

    features = os.path.join(run_dir, "features.json")
    build_features(normalized, inventory, features)

    scored = os.path.join(run_dir, "scored_candidates.json")
    score_endpoints(features, scored)


def test_diff_runs_report(tmp_path):
    run_a = str(tmp_path / "run_a")
    run_b = str(tmp_path / "run_b")
    os.makedirs(run_a)
    os.makedirs(run_b)

    _build_run(run_a, tweak_normalized=False)
    _build_run(run_b, tweak_normalized=True)

    out_md = str(tmp_path / "diff.md")
    stats = diff_runs(run_a, run_b, out_md)

    # File exists
    assert os.path.isfile(out_md)
    content = open(out_md, encoding="utf-8").read()

    # Required headings present
    assert "# Run diff" in content
    assert "## Authz suspects" in content
    assert "## Summary" in content

    # Stats dict has expected keys with non-negative counts
    for key in (
        "endpoints_a", "endpoints_b", "candidates_a", "candidates_b",
        "a_only", "b_only", "score_increases", "score_decreases", "suspects",
    ):
        assert key in stats, f"Missing stats key: {key}"
        assert stats[key] >= 0

    # Both runs have the same endpoint so a_only/b_only should be 0
    assert stats["a_only"] == 0
    assert stats["b_only"] == 0

    # The tweak should produce a score change — look for "->" in report
    assert "->" in content
