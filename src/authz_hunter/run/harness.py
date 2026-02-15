"""End-to-end Burp pipeline harness."""

from __future__ import annotations

import os
import uuid

from authz_hunter.features import build_features
from authz_hunter.ingest import ingest_burp_xml
from authz_hunter.model import build_endpoint_inventory, normalize_burp_staging_jsonl
from authz_hunter.policy import load_program
from authz_hunter.scoring import score_endpoints


def run_burp_pipeline(
    program_yaml_path: str,
    burp_xml_path: str,
    out_dir: str,
    run_id: str | None = None,
    top_n: int = 20,
) -> dict:
    """Execute the full Burp-based pipeline and write artifacts to *out_dir*."""
    if run_id is None:
        run_id = uuid.uuid4().hex[:12]

    program = load_program(program_yaml_path)
    allow = program["scope"]["allow"]
    deny = program["scope"]["deny"]

    os.makedirs(out_dir, exist_ok=True)

    parsed_path = os.path.join(out_dir, "parsed_burp.jsonl")
    normalized_path = os.path.join(out_dir, "normalized_requests.jsonl")
    inventory_path = os.path.join(out_dir, "endpoint_inventory.json")
    features_path = os.path.join(out_dir, "features.json")
    candidates_path = os.path.join(out_dir, "scored_candidates.json")

    ingest_report = ingest_burp_xml(burp_xml_path, parsed_path, allow, deny)
    norm_report = normalize_burp_staging_jsonl(parsed_path, normalized_path, run_id=run_id)
    inv_report = build_endpoint_inventory(normalized_path, inventory_path, run_id=run_id)
    build_features(normalized_path, inventory_path, features_path, run_id=run_id)
    score_report = score_endpoints(features_path, candidates_path, run_id=run_id, top_n=top_n)

    return {
        "run_id": run_id,
        "out_dir": out_dir,
        "files": {
            "parsed_burp": parsed_path,
            "normalized_requests": normalized_path,
            "endpoint_inventory": inventory_path,
            "features": features_path,
            "scored_candidates": candidates_path,
        },
        "in_scope": ingest_report.get("in_scope", 0),
        "normalized": norm_report.get("normalized", 0),
        "endpoints": inv_report.get("endpoints", 0),
        "candidates": score_report.get("candidates", 0),
    }
