"""ProofGate command-line interface. Stdlib only."""

from __future__ import annotations

import argparse
import json
import sys


def _print_json(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n")


def _cmd_init(args: argparse.Namespace) -> int:
    from proofgate.config import create_default_config
    from proofgate.templates import list_templates

    if getattr(args, "list_templates", False):
        for name in list_templates():
            sys.stdout.write(name + "\n")
        return 0
    try:
        destination = create_default_config(
            args.target, filename=args.filename, template=args.template
        )
    except ValueError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    sys.stdout.write(str(destination) + "\n")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    from proofgate.gates import run_check
    from proofgate.receipt import render_markdown
    from proofgate.sarif import write_sarif

    result = run_check(args.config, receipt_path=args.receipt)
    if args.sarif:
        write_sarif(result, args.sarif)
    if args.markdown:
        sys.stdout.write(render_markdown(result))
    else:
        _print_json(
            {
                "status": result.get("status"),
                "passed": result.get("passed"),
                "receipt_sha256": result.get("receipt_sha256"),
                "receipt_path": result.get("receipt_path"),
                "gates": [
                    {
                        "id": gate.get("id"),
                        "type": gate.get("type"),
                        "passed": gate.get("passed"),
                        "summary": gate.get("summary"),
                    }
                    for gate in result.get("gates") or []
                    if isinstance(gate, dict)
                ],
            }
        )
    return 0 if result.get("status") == "CERTIFIED" else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    from proofgate.receipt import verify_receipt

    report = verify_receipt(args.receipt, base_dir=args.base_dir)
    _print_json(report)
    return 0 if report.get("valid") is True and report.get("code_untweaked") is True else 1


def _cmd_badge(args: argparse.Namespace) -> int:
    from proofgate.badge import write_badge_svg

    _written, summary = write_badge_svg(
        args.receipt, args.out, base_dir=args.base_dir, label=args.label
    )
    _print_json(summary)
    return 0 if summary.get("certified") is True else 1


def _cmd_mcp(_args: argparse.Namespace) -> int:
    from proofgate.mcp_server import serve_stdio

    return serve_stdio()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="proofgate", description="Fail-closed release gate")
    sub = parser.add_subparsers(dest="command", required=True)

    init_p = sub.add_parser("init", help="Write a starter proofgate.json")
    init_p.add_argument("--target", default=".", help="Directory that receives the config")
    init_p.add_argument("--filename", default="proofgate.json")
    init_p.add_argument(
        "--template",
        default="default",
        help="Named config template (default, ai-eval, healthcare-hipaa, ci-security)",
    )
    init_p.add_argument(
        "--list-templates",
        action="store_true",
        help="Print available starter template names and exit",
    )
    init_p.set_defaults(func=_cmd_init)

    check_p = sub.add_parser("check", help="Run gates and optionally write a receipt")
    check_p.add_argument("--config", default="proofgate.json", help="Path to proofgate.json (default: proofgate.json)")
    check_p.add_argument("--receipt", default=None, help="Where to write the receipt JSON")
    check_p.add_argument("--sarif", default=None, help="Optional path to write a SARIF v2.1.0 report")
    check_p.add_argument("--markdown", action="store_true", help="Print a markdown summary")
    check_p.set_defaults(func=_cmd_check)

    verify_p = sub.add_parser("verify", help="Re-check a stored receipt and sealed bytes")
    verify_p.add_argument("receipt", help="Receipt JSON path")
    verify_p.add_argument("--base-dir", default=None, help="Root used to resolve sealed paths")
    verify_p.set_defaults(func=_cmd_verify)

    badge_p = sub.add_parser("badge", help="Verify a receipt and write a deterministic SVG status badge")
    badge_p.add_argument("receipt", help="Receipt JSON path")
    badge_p.add_argument("--out", default="proofgate-badge.svg", help="Output SVG file path")
    badge_p.add_argument("--base-dir", default=None, help="Root used to resolve sealed paths")
    badge_p.add_argument("--label", default="ProofGate", help="Left-hand SVG badge label")
    badge_p.set_defaults(func=_cmd_badge)

    mcp_p = sub.add_parser("mcp", help="Serve the MCP stdio server")
    mcp_p.set_defaults(func=_cmd_mcp)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Dispatch init, check, verify, or mcp. Returns a process exit code."""
    parser = build_parser()
    try:
        args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 2
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
