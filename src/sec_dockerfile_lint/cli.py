"""CLI for sec-dockerfile-lint."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import lint_file


def build_parser():
    p = argparse.ArgumentParser(
        prog="sec-dockerfile-lint", description="Lint Dockerfiles for security issues."
    )
    p.add_argument("path", type=Path, nargs="?", default=Path("Dockerfile"))
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on-findings", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        findings = lint_file(args.path)
        if args.format == "json":
            print(json.dumps([f.to_dict() for f in findings], indent=2))
        else:
            for finding in findings:
                print(f"{finding.line}: {finding.severity} {finding.rule}: {finding.message}")
            print(f"findings: {len(findings)}")
        return 1 if args.fail_on_findings and findings else 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
