"""Command line entry point for SupLens."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass

from suplens import __version__
from suplens.findings import VERDICT_REVIEW, VERDICT_SUSPICIOUS

# npm names: optional @scope/, then lowercase URL-safe characters.
_NAME_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$")

EXIT_OK = 0
EXIT_FLAGGED = 1
EXIT_USAGE = 2
EXIT_ERROR = 3


@dataclass(frozen=True)
class PackageSpec:
    name: str
    version: str


def parse_spec(spec: str) -> PackageSpec:
    """Parse ``name@version`` (scoped names like ``@scope/pkg@1.2.3`` included)."""
    at = spec.rfind("@")
    if at <= 0:
        raise ValueError(f"expected <package>@<version>, got {spec!r}")
    name, version = spec[:at], spec[at + 1 :]
    if not version:
        raise ValueError(f"missing version in {spec!r}")
    if not _NAME_RE.match(name):
        raise ValueError(f"invalid npm package name: {name!r}")
    return PackageSpec(name=name, version=version)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="suplens",
        description="Compare a published npm release with its previous version and its source.",
    )
    parser.add_argument("--version", action="version", version=f"suplens {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser(
        "check",
        help="check one release, e.g. suplens check axios@1.8.2",
        description="Check one npm release. Exit code: 0 ok, 1 flagged, 2 usage, 3 error.",
    )
    check.add_argument("spec", help="<package>@<version> (the version can be a dist-tag)")
    check.add_argument("--previous", metavar="VERSION", help="release to compare against")
    check.add_argument("--repo", metavar="OWNER/REPO", help="GitHub repository to compare with")
    check.add_argument("--ref", help="git tag, branch or commit to compare with")
    check.add_argument(
        "--no-source", action="store_true", help="skip the comparison with the repository"
    )
    check.add_argument("--json", action="store_true", help="print the result as JSON")
    check.add_argument("--all", action="store_true", help="also show informational findings")
    check.add_argument(
        "--fail-on",
        choices=("suspicious", "review", "never"),
        default="suspicious",
        help="verdict that makes the exit code 1 (default: suspicious)",
    )
    return parser


def _exit_code(verdict: str, fail_on: str) -> int:
    if fail_on == "never":
        return EXIT_OK
    if verdict == VERDICT_SUSPICIOUS or (fail_on == "review" and verdict == VERDICT_REVIEW):
        return EXIT_FLAGGED
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        try:
            spec = parse_spec(args.spec)
        except ValueError as exc:
            parser.error(str(exc))

        # Imported lazily so `suplens --help` stays instant.
        from suplens import report
        from suplens.check import check_release

        try:
            result = check_release(
                spec.name,
                spec.version,
                previous=args.previous,
                repo=args.repo,
                ref=args.ref,
                compare_source=not args.no_source,
            )
        except Exception as exc:  # noqa: BLE001 (report any failure cleanly)
            print(f"suplens: {exc}", file=sys.stderr)
            return EXIT_ERROR
        print(report.to_json(result) if args.json else report.to_text(result, show_info=args.all))
        return _exit_code(result.verdict, args.fail_on)

    return EXIT_USAGE  # unreachable: argparse enforces a command
