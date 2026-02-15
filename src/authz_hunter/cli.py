"""Minimal CLI for authz-hunter."""

from __future__ import annotations

import argparse
from pathlib import Path

from authz_hunter.claude.emit import render_analyze_prompt, render_plan_prompt
from authz_hunter.diff import diff_runs
from authz_hunter.run import run_burp_pipeline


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


def _cmd_run_burp(args: argparse.Namespace) -> None:
    summary = run_burp_pipeline(
        args.program, args.burp, args.out_dir,
        run_id=args.run_id, top_n=args.top_n,
    )
    print(f"Run ID:     {summary['run_id']}")
    print(f"Candidates: {summary['candidates']}")
    print(f"Output:     {summary['files']['scored_candidates']}")


def _cmd_diff_runs(args: argparse.Namespace) -> None:
    stats = diff_runs(args.a, args.b, args.out, top_n=args.top_n)
    print(f"Diff written to {args.out} — {stats['suspects']} authz suspect(s)")


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--program", required=True, help="Path to program.yaml")
    parser.add_argument("--candidates", required=True, help="Path to scored_candidates.json")
    parser.add_argument("--inventory", required=True, help="Path to endpoint_inventory.json")
    parser.add_argument("--out", required=True, help="Output markdown path")
    parser.add_argument("--max-candidates", type=int, default=20, help="Max candidates to include")


def main() -> None:
    parser = argparse.ArgumentParser(prog="authz-hunter", description="AuthZ vulnerability hunter — endpoint scoring and analysis CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("claude-analyze", help="Generate analysis prompt for Claude")
    _add_common_args(analyze)
    analyze.set_defaults(func=_cmd_claude_analyze)

    plan = sub.add_parser("claude-plan", help="Generate test plan prompt for Claude")
    _add_common_args(plan)
    plan.set_defaults(func=_cmd_claude_plan)

    run_burp = sub.add_parser("run-burp", help="Run full Burp pipeline end-to-end")
    run_burp.add_argument("--program", required=True, help="Path to program.yaml")
    run_burp.add_argument("--burp", required=True, help="Path to Burp XML export")
    run_burp.add_argument("--out-dir", required=True, help="Output directory for artifacts")
    run_burp.add_argument("--run-id", default=None, help="Optional run ID")
    run_burp.add_argument("--top-n", type=int, default=20, help="Top N candidates to keep")
    run_burp.set_defaults(func=_cmd_run_burp)

    diff_cmd = sub.add_parser("diff-runs", help="Diff two run directories")
    diff_cmd.add_argument("--a", required=True, help="Run directory A")
    diff_cmd.add_argument("--b", required=True, help="Run directory B")
    diff_cmd.add_argument("--out", required=True, help="Output markdown path")
    diff_cmd.add_argument("--top-n", type=int, default=30, help="Top N deltas to show")
    diff_cmd.set_defaults(func=_cmd_diff_runs)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
