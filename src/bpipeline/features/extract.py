"""Deterministic feature extraction from normalized requests + endpoint inventory."""

from __future__ import annotations

import re
from collections import OrderedDict

from bpipeline.model.types import (
    EndpointInventory,
    FeatureSet,
    NormalizedRequest,
    endpoint_key_str,
)
from bpipeline.util.io import read_json, read_jsonl, write_json

_STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

_OBJECT_REF_PARAMS = {
    "id", "userid", "accountid", "orgid", "memberid", "customerid", "profileid",
}


def _extract_features_for_endpoint(
    key_str: str,
    requests: list[NormalizedRequest],
) -> FeatureSet:
    """Compute feature signals for a single endpoint from its requests."""
    state_changing = False
    has_auth_header = False
    likely_requires_auth = False
    sets_cookies = False
    object_reference_present = False
    reflection_candidate = False
    multiple_roles_seen = False

    for req in requests:
        if req.method.upper() in _STATE_CHANGING_METHODS:
            state_changing = True
        if "authorization" in req.headers:
            has_auth_header = True

        # Check path_template for {id}
        if "{id}" in req.path_template:
            object_reference_present = True

        # Check query param names for common object references
        for qk in req.query_params:
            if qk.lower() in _OBJECT_REF_PARAMS:
                object_reference_present = True

        resp = req.response
        if resp is not None:
            if resp.status_code in {401, 403}:
                likely_requires_auth = True
            if "set-cookie" in resp.headers:
                sets_cookies = True

            # Reflection detection
            resp_body_val = resp.body.value if resp.body else None
            if isinstance(resp_body_val, str) and len(resp_body_val) > 0:
                for qk, qv in req.query_params.items():
                    if len(qv) >= 3 and qv in resp_body_val:
                        reflection_candidate = True

    features: dict[str, float] = {
        "state_changing": 1.0 if state_changing else 0.0,
        "has_auth_header": 1.0 if has_auth_header else 0.0,
        "likely_requires_auth": 1.0 if likely_requires_auth else 0.0,
        "sets_cookies": 1.0 if sets_cookies else 0.0,
        "object_reference_present": 1.0 if object_reference_present else 0.0,
        "reflection_candidate": 1.0 if reflection_candidate else 0.0,
        "multiple_roles_seen": 1.0 if multiple_roles_seen else 0.0,
    }

    return FeatureSet(endpoint_key=key_str, features=features)


def build_features(
    normalized_jsonl_path: str,
    endpoint_inventory_path: str,
    out_features_path: str,
    run_id: str | None = None,
) -> dict:
    """Extract features per endpoint and write to JSON."""
    inv_data = read_json(endpoint_inventory_path)
    inventory = EndpointInventory.model_validate(inv_data)

    rows = read_jsonl(normalized_jsonl_path)
    requests = [NormalizedRequest.model_validate(r) for r in rows]

    # Group requests by endpoint key
    grouped: OrderedDict[str, list[NormalizedRequest]] = OrderedDict()
    for req in requests:
        key_str = endpoint_key_str(req.host, req.method, req.path_template)
        grouped.setdefault(key_str, []).append(req)

    feature_sets: dict[str, dict] = {}
    for key_str in inventory.endpoints:
        reqs = grouped.get(key_str, [])
        fs = _extract_features_for_endpoint(key_str, reqs)
        feature_sets[key_str] = fs.model_dump()

    write_json(out_features_path, feature_sets)
    return {"endpoints": len(inventory.endpoints), "features_written": len(feature_sets)}
