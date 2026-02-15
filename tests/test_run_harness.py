"""Test the end-to-end Burp pipeline harness."""

from __future__ import annotations

import os

from authz_hunter.model.types import CandidateRanking
from authz_hunter.run import run_burp_pipeline
from authz_hunter.util.io import read_json

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "burp_sample.xml")
PROGRAM = os.path.join(os.path.dirname(__file__), os.pardir, "examples", "program.yaml")

EXPECTED_FILES = [
    "parsed_burp.jsonl",
    "normalized_requests.jsonl",
    "endpoint_inventory.json",
    "features.json",
    "scored_candidates.json",
]


def test_run_burp_pipeline(tmp_path):
    out_dir = str(tmp_path / "run_output")
    summary = run_burp_pipeline(PROGRAM, FIXTURE, out_dir, run_id="test-001")

    assert summary["run_id"] == "test-001"
    assert summary["candidates"] >= 1

    for name in EXPECTED_FILES:
        assert os.path.isfile(os.path.join(out_dir, name)), f"Missing {name}"

    candidates_path = os.path.join(out_dir, "scored_candidates.json")
    ranking = CandidateRanking.model_validate(read_json(candidates_path))
    assert len(ranking.candidates) >= 1
