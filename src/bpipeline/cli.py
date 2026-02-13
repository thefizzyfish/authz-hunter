"""Minimal CLI for bounty-pipeline."""

from __future__ import annotations

import argparse
from pathlib import Path

from bpipeline.claude.emit import render_analyze_prompt, render_plan_prompt


def _cmd_claude_analyze(args: argparse.Namespace) -> None:
    md = render_analyze_prompt(
        args.program, args.candidates, args.inventory,
        max_candidates=args.max_candidates,
    )
    Path(args.out).write_text(md, encoding="utf-8")
    print(f"Wrote analysis prompt to {args.out}")


def _cmd_claude_plan(args: argparse.Namespace) -> None:
    md = render_plan_prompt(
        args.program, args.candidates, args.inventory,
        max_candidates=args.max_candidates,
    )
    Path(args.out).write_text(md, encoding="utf-8")
    print(f"Wrote plan prompt to {args.out}")


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--program", required=True, help="Path to program.yaml")
    parser.add_argument("--candidates", required=True, help="Path to scored_candidates.json")
    parser.add_argument("--inventory", required=True, help="Path to endpoint_inventory.json")
    parser.add_argument("--out", required=True, help="Output markdown path")
    parser.add_argument("--max-candidates", type=int, default=20, help="Max candidates to include")


def main() -> None:
    parser = argparse.ArgumentParser(prog="bpipeline", description="Bounty pipeline CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("claude-analyze", help="Generate analysis prompt for Claude")
    _add_common_args(analyze)
    analyze.set_defaults(func=_cmd_claude_analyze)

    plan = sub.add_parser("claude-plan", help="Generate test plan prompt for Claude")
    _add_common_args(plan)
    plan.set_defaults(func=_cmd_claude_plan)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
