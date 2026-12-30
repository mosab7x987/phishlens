"""Command line interface.

    python -m phishlens url <url> [--json]
    python -m phishlens text "<message>" [--json]

Exit code is the risk band: 0 low, 1 caution, 2 suspicious, 3 high,
4 critical. Usage errors exit 64 so they can never be confused with a
risk verdict in a script.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .models import Report
from .text_analyzer import analyze_text
from .url_analyzer import analyze_url

USAGE_EXIT = 64


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # keep 2 free for "suspicious"
        self.print_usage(sys.stderr)
        self.exit(USAGE_EXIT, f"{self.prog}: error: {message}\n")


def _bar(score: int, width: int = 20) -> str:
    filled = round(score / 100 * width)
    return "#" * filled + "-" * (width - filled)


def render(report: Report) -> str:
    lines = [
        f"PHISHLENS - {report.kind.upper()} analysis",
        f"Target:  {report.target}",
        f"Score:   {report.score}/100  [{_bar(report.score)}]",
        f"Verdict: {report.verdict_label} / {report.verdict_label_ar}",
        "",
    ]
    evidence = report.sorted_evidence()
    if evidence:
        lines.append("Evidence:")
        for item in evidence:
            lines.append(f"  +{item.points:<3} {item.title}")
            lines.append(f"       {item.detail}")
    else:
        lines.append("Evidence: none. No heuristic fired.")
    for note in report.notes:
        lines.append(f"Note: {note}")
    for url in report.urls:
        lines.append("")
        lines.append(f"Embedded link: {url.target} "
                     f"-> {url.score}/100 {url.verdict_label}")
        for item in url.sorted_evidence():
            lines.append(f"  +{item.points:<3} {item.title}")
    lines.append("")
    lines.append(f"Action: {report.action}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="phishlens",
        description="Arabic/English phishing URL and message analyzer. "
                    "Offline heuristics; nothing is fetched.",
    )
    parser.add_argument("--version", action="version",
                        version=f"phishlens {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    url_parser = subparsers.add_parser("url", help="analyze one URL")
    url_parser.add_argument("url", help="the URL to score (never fetched)")
    url_parser.add_argument("--json", action="store_true",
                            help="machine-readable JSON output")

    text_parser = subparsers.add_parser("text", help="analyze one message")
    text_parser.add_argument("message", help="the message text to score")
    text_parser.add_argument("--json", action="store_true",
                             help="machine-readable JSON output")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "url":
        report = analyze_url(args.url)
    else:
        report = analyze_text(args.message)
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(render(report))
    return report.exit_code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
