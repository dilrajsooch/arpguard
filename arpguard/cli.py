"""Command-line interface for ARPGuard.

Usage::

    arpguard scan <files...> [--gateway IP] [--flood-threshold N]
                             [--format text|json] [--no-oui]

Exit codes:
    0  clean (no findings)
    1  findings present
    2  usage / input error
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional, Sequence

from arpguard import __version__
from arpguard.engine import Analyzer, AnalyzerConfig
from arpguard.models import Finding


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="arpguard",
        description="Offline ARP spoofing / MITM detector.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="arpguard {0}".format(__version__),
    )
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser(
        "scan",
        help="Scan one or more ARP snapshot files for spoofing evidence.",
    )
    scan.add_argument(
        "files",
        nargs="+",
        help="ARP snapshot files (arp -a text or ip,mac,interface,timestamp CSV).",
    )
    scan.add_argument(
        "--gateway",
        dest="gateway",
        default=None,
        help="Designated gateway IP for the gateway-MAC-change detector.",
    )
    scan.add_argument(
        "--flood-threshold",
        dest="flood_threshold",
        type=int,
        default=5,
        help="Distinct-IP count at which a single MAC is flagged (default 5).",
    )
    scan.add_argument(
        "--format",
        dest="output_format",
        choices=["text", "json"],
        default="text",
        help="Output format (default text).",
    )
    scan.add_argument(
        "--no-oui",
        dest="check_oui",
        action="store_false",
        help="Disable the locally-administered / suspicious-OUI heuristic.",
    )
    scan.set_defaults(check_oui=True)
    return parser


def format_text(findings: List[Finding]) -> str:
    """Render findings as human-readable text."""
    if not findings:
        return "OK: no ARP spoofing indicators found."
    lines = ["Found {0} finding(s):".format(len(findings)), ""]
    for finding in findings:
        location = finding.snapshot_label or "(cross-snapshot)"
        lines.append(
            "[{sev}] {rule}: {msg}".format(
                sev=finding.severity.label.upper(),
                rule=finding.rule_id,
                msg=finding.message,
            )
        )
        lines.append("    snapshot: {0}".format(location))
    return "\n".join(lines)


def format_json(findings: List[Finding]) -> str:
    """Render findings as a JSON document."""
    payload = {
        "tool": "arpguard",
        "version": __version__,
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point.

    Args:
        argv: Optional argument vector (defaults to ``sys.argv[1:]``).

    Returns:
        Process exit code (0 clean, 1 findings, 2 usage/input error).
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command != "scan":
        parser.print_help(sys.stderr)
        return 2

    # L1 fix: a flood threshold below 1 can never be exceeded meaningfully and
    # is almost certainly a user mistake. Treat it as a usage error (exit 2).
    if args.flood_threshold < 1:
        sys.stderr.write(
            "error: --flood-threshold must be >= 1 (got {0}).\n".format(
                args.flood_threshold
            )
        )
        return 2

    config = AnalyzerConfig(
        gateway_ip=args.gateway,
        flood_threshold=args.flood_threshold,
        check_oui=args.check_oui,
    )
    analyzer = Analyzer(config)

    try:
        findings = analyzer.analyze_files(list(args.files))
    except (OSError, ValueError) as exc:
        # M2 fix: reading a non-UTF8 file raises UnicodeDecodeError, which is a
        # subclass of ValueError (as is ParseError). Catching ValueError here
        # turns those into a clean "error" message + exit code 2 instead of an
        # uncaught traceback.
        sys.stderr.write("error: {0}\n".format(exc))
        return 2

    if args.output_format == "json":
        sys.stdout.write(format_json(findings) + "\n")
    else:
        sys.stdout.write(format_text(findings) + "\n")

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
