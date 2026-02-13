"""Render markdown prompts for Claude from pipeline outputs."""

from __future__ import annotations

from pathlib import Path

from bpipeline.model.types import CandidateRanking, EndpointInventory
from bpipeline.policy.load import load_program
from bpipeline.util.io import read_json

_PROMPTS_DIR = Path(__file__).resolve().parent.parent.parent.parent / "prompts"


def _read_prompt(name: str) -> str:
    return (_PROMPTS_DIR / name).read_text(encoding="utf-8").strip()


def _render_context(
    program: dict,
    ranking: CandidateRanking,
    inventory: EndpointInventory,
    max_candidates: int,
) -> str:
    lines: list[str] = ["## Context", ""]

    # Program info
    lines.append(f"**Program:** {program['program']['name']}")
    lines.append(f"**Scope allow:** {', '.join(program['scope']['allow'])}")
    lines.append(f"**Scope deny:** {', '.join(program['scope']['deny'])}")
    limits = program["limits"]
    lines.append(f"**Limits:** rps={limits['rps']}, concurrency={limits['concurrency']}")
    actions = program["actions"]
    lines.append(f"**Allowed actions:** {', '.join(actions['allowed'])}")
    lines.append(f"**Denied actions:** {', '.join(actions['denied'])}")
    lines.append("")

    # Inventory summary
    ep_keys = list(inventory.endpoints.keys())
    lines.append(f"**Endpoints in inventory:** {len(ep_keys)}")
    for k in ep_keys:
        ep = inventory.endpoints[k]
        lines.append(f"- `{k}` (requests: {ep.stats.request_count})")
    lines.append("")

    # Candidates
    candidates = ranking.candidates[:max_candidates]
    lines.append(f"**Top {len(candidates)} candidates:**")
    for i, c in enumerate(candidates, 1):
        breakdown = ", ".join(
            f"{comp.name}={comp.weighted_score:.0f}" for comp in c.components
        )
        lines.append(
            f"{i}. `{c.endpoint_key}` — score={c.total_score:.0f}, "
            f"severity={c.severity_hint.value} [{breakdown}]"
        )

    return "\n".join(lines)


def render_analyze_prompt(
    program_yaml_path: str,
    scored_candidates_path: str,
    endpoint_inventory_path: str,
    max_candidates: int = 20,
) -> str:
    program = load_program(program_yaml_path)
    ranking = CandidateRanking.model_validate(read_json(scored_candidates_path))
    inventory = EndpointInventory.model_validate(read_json(endpoint_inventory_path))

    parts = [
        _read_prompt("claude.md"),
        "",
        _read_prompt("analyze.md"),
        "",
        _render_context(program, ranking, inventory, max_candidates),
    ]
    return "\n".join(parts) + "\n"


def render_plan_prompt(
    program_yaml_path: str,
    scored_candidates_path: str,
    endpoint_inventory_path: str,
    max_candidates: int = 10,
) -> str:
    program = load_program(program_yaml_path)
    ranking = CandidateRanking.model_validate(read_json(scored_candidates_path))
    inventory = EndpointInventory.model_validate(read_json(endpoint_inventory_path))

    parts = [
        _read_prompt("claude.md"),
        "",
        _read_prompt("plan_tests.md"),
        "",
        _render_context(program, ranking, inventory, max_candidates),
    ]
    return "\n".join(parts) + "\n"
