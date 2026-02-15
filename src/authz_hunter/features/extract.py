"""Deterministic feature extraction from normalized requests + endpoint inventory."""

from __future__ import annotations

from collections import OrderedDict

from authz_hunter.model.types import (
    EndpointInventory,
    FeatureSet,
    NormalizedRequest,
    endpoint_key_str,
)
from authz_hunter.util.io import read_json, read_jsonl, write_json

_STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

_OBJECT_REF_PARAMS = {
    "id", "userid", "accountid", "orgid", "memberid", "customerid", "profileid",
}

_STATIC_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".css", ".js", ".woff", ".woff2", ".ttf", ".eot", ".map",
}


def _is_static_asset(host: str, path: str, requests: list[NormalizedRequest]) -> bool:
    if host.startswith("cdn."):
        return True
    lp = path.lower()
    for ext in _STATIC_EXTENSIONS:
        if lp.endswith(ext):
            return True
    for req in requests:
        resp = req.response
        if resp is not None:
            ct = resp.headers.get("content-type", "").lower()
            if ct.startswith("image/") or ct == "text/css" or "javascript" in ct:
                return True
    return False


def _is_platform_plumbing(path: str) -> bool:
    lp = path.lower()
    if lp == "/angular.do" or lp.endswith("/angular.do"):
        return True
    if lp.startswith("/api/now/"):
        return True
    if "/sp/" in lp:
        return True
    return False


def _extract_features_for_endpoint(
    key_str: str,
    requests: list[NormalizedRequest],
) -> FeatureSet:
    """Compute feature signals for a single endpoint from its requests."""
    # Parse host/path from the key string
    parts = key_str.split("|", 2)
    host = parts[0] if len(parts) > 0 else ""
    path = parts[2] if len(parts) > 2 else ""

    state_changing = False
    has_auth_header = False
    likely_requires_auth = False
    sets_cookies = False
    object_reference_present = False
    reflection_candidate = False
    multiple_roles_seen = False
    notes: list[str] = []

    # Noise detection
    if _is_static_asset(host, path, requests):
        notes.append("static_asset")
    if _is_platform_plumbing(path):
        notes.append("platform_plumbing")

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

    return FeatureSet(
        endpoint=key_str,
        state_changing=state_changing,
        has_auth_header=has_auth_header,
        likely_requires_auth=likely_requires_auth,
        sets_cookies=sets_cookies,
        object_reference_present=object_reference_present,
        reflection_candidate=reflection_candidate,
        multiple_roles_seen=multiple_roles_seen,
        notes=notes,
    )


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
