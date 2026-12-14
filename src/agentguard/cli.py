"""Command-line interface for AgentGuard."""

import argparse
import json
from pathlib import Path
import sys

from .firewall import ContextFirewall
from .models import FirewallPolicy


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentguard",
        description="Zero-dependency Context Firewall & Tool-Output Sanitizer for AI Agents",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    sanitize_p = subparsers.add_parser("sanitize", help="Sanitize untrusted input from file or stdin")
    sanitize_p.add_argument("path", nargs="?", help="Optional file path (reads stdin if omitted)")
    sanitize_p.add_argument("--source", default="stdin", help="Provenance label for the input")
    sanitize_p.add_argument("--max-chars", type=int, default=8000, help="Maximum output character budget")
    sanitize_p.add_argument("--redact-pii", action="store_true", help="Also redact emails, phones, and SSNs")
    sanitize_p.add_argument("--block-high-risk", action="store_true", help="Block high/critical risk payloads")
    sanitize_p.add_argument("--json", action="store_true", dest="as_json", help="Emit full JSON report")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "sanitize":
        if args.path:
            raw = Path(args.path).read_text(encoding="utf-8")
            source = args.source if args.source != "stdin" else args.path
        else:
            raw = sys.stdin.read()
            source = args.source

        policy = FirewallPolicy(
            max_chars=args.max_chars,
            redact_pii=args.redact_pii,
            block_on_high_risk=args.block_high_risk,
        )
        result = ContextFirewall(policy).sanitize(raw, source=source)

        if args.as_json:
            print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(result.wrapped_content)

        return 2 if result.blocked else 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
