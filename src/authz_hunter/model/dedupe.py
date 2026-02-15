"""Build an EndpointInventory by grouping normalized requests."""

from __future__ import annotations

from collections import OrderedDict
from pathlib import Path

from authz_hunter.model.types import (
    Endpoint,
    EndpointInventory,
    EndpointKey,
    EndpointStats,
    NormalizedRequest,
    endpoint_key_str,
)
from authz_hunter.util.io import read_jsonl


def build_endpoint_inventory(
    normalized_jsonl_path: str,
    out_inventory_path: str,
    run_id: str | None = None,
) -> dict:
    """Group normalized requests by endpoint key, write EndpointInventory JSON."""
    rows = read_jsonl(normalized_jsonl_path)

    # Accumulators keyed by endpoint key string
    buckets: OrderedDict[str, dict] = OrderedDict()

    for raw in rows:
        req = NormalizedRequest.model_validate(raw)
        key_str = endpoint_key_str(req.host, req.method, req.path_template)

        if key_str not in buckets:
            buckets[key_str] = {
                "key": EndpointKey(
                    host=req.host,
                    method=req.method,
                    path_template=req.path_template,
                ),
                "seen_count": 0,
                "status_codes": [],
            }

        b = buckets[key_str]
        b["seen_count"] += 1

        if req.response is not None:
            sc = req.response.status_code
            if sc not in b["status_codes"]:
                b["status_codes"].append(sc)

    # Build inventory
    endpoints: dict[str, Endpoint] = {}
    for key_str, b in buckets.items():
        stats = EndpointStats(
            request_count=b["seen_count"],
            status_codes=b["status_codes"],
        )
        endpoints[key_str] = Endpoint(key=b["key"], stats=stats)

    inventory = EndpointInventory(endpoints=endpoints)

    out = Path(out_inventory_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(inventory.model_dump_json(indent=2), encoding="utf-8")

    return {"endpoints": len(endpoints)}
