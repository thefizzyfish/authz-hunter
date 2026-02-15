"""Tests for Claude prompt emitters."""

from __future__ import annotations

import os
import shutil

from authz_hunter.claude import render_analyze_prompt, render_plan_prompt
from authz_hunter.features import build_features
from authz_hunter.ingest import ingest_burp_xml
from authz_hunter.model import build_endpoint_inventory, normalize_burp_staging_jsonl
from authz_hunter.scoring import score_endpoints

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "burp_sample.xml")
PROGRAM = os.path.join(os.path.dirname(__file__), os.pardir, "examples", "program.yaml")
ALLOW = ["*.example.com"]
DENY: list[str] = []


def _run_pipeline(tmp_path) -> tuple[str, str, str]:
    """Run full pipeline and return (program_path, scored_path, inventory_path)."""
    staging = str(tmp_path / "staging.jsonl")
    ingest_burp_xml(FIXTURE, staging, ALLOW, DENY)

    normalized = str(tmp_path / "normalized.jsonl")
    normalize_burp_staging_jsonl(staging, normalized)

    inventory = str(tmp_path / "inventory.json")
    build_endpoint_inventory(normalized, inventory)

    features = str(tmp_path / "features.json")
    build_features(normalized, inventory, features)

    scored = str(tmp_path / "scored.json")
    score_endpoints(features, scored)

    program = str(tmp_path / "program.yaml")
    shutil.copy(PROGRAM, program)

    return program, scored, inventory


def test_render_analyze_prompt(tmp_path):
    program, scored, inventory = _run_pipeline(tmp_path)
    md = render_analyze_prompt(program, scored, inventory)

    assert "## Context" in md
    assert "Example Bug Bounty" in md
    assert "|" in md  # endpoint key format host|METHOD|path
    assert "authorization:" not in md.lower()
    assert "cookie:" not in md.lower()
    assert "## Top hypotheses" in md


def test_render_plan_prompt(tmp_path):
    program, scored, inventory = _run_pipeline(tmp_path)
    md = render_plan_prompt(program, scored, inventory)

    assert "## Context" in md
    assert "## Test plan" in md
    assert "Example Bug Bounty" in md
    assert "authorization:" not in md.lower()
    assert "cookie:" not in md.lower()
