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
        description=(
            "Check one npm release. "
            "Exit code: 0 ok, 1 flagged, 2 usage, 3 error or incomplete check."
        ),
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

    watch = sub.add_parser(
        "watch",
        help="check recent releases of your packages (maintainer mode)",
        description=(
            "Check every release of the given packages published in the last hours. "
            "Meant to run on a schedule. Exit code: 0 ok, 1 flagged, 3 error."
        ),
    )
    watch.add_argument("packages", nargs="*", help="npm package names (default: from --manifest)")
    watch.add_argument(
        "--manifest", default="package.json", help="package.json to read the name from"
    )
    watch.add_argument(
        "--since-hours", type=float, default=25.0, help="how far back to look (default: 25)"
    )
    watch.add_argument("--repo", metavar="OWNER/REPO", help="repository the packages come from")
    watch.add_argument(
        "--issues-repo",
        metavar="OWNER/REPO",
        help="open an issue there for each flagged release (needs GITHUB_TOKEN)",
    )
    watch.add_argument(
        "--fail-on", choices=("suspicious", "review"), default="suspicious", help="alarm threshold"
    )
    return parser


def _watch(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    import os
    from pathlib import Path

    from suplens import github, watch

    packages = list(args.packages)
    if not packages:
        try:
            packages = watch.packages_from_manifest(Path(args.manifest))
        except (OSError, ValueError) as exc:
            parser.error(f"no packages given and cannot read {args.manifest}: {exc}")
    for name in packages:
        if not _NAME_RE.match(name):
            parser.error(f"invalid npm package name: {name!r}")

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    tracker = None
    if args.issues_repo:
        if not token:
            parser.error("--issues-repo needs a GITHUB_TOKEN environment variable")
        tracker = github.IssueTracker(args.issues_repo, github.token_requester(token))

    try:
        outcome = watch.run_watch(
            packages,
            since=watch.since_hours(args.since_hours),
            fail_on=args.fail_on,
            repo=args.repo,
            github_token=token,
            tracker=tracker,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"suplens: {exc}", file=sys.stderr)
        return EXIT_ERROR
    watch.write_step_summary(outcome)
    for error in outcome.errors:
        print(f"suplens: {error}", file=sys.stderr)
    if outcome.flagged:
        return EXIT_FLAGGED
    return EXIT_ERROR if outcome.errors else EXIT_OK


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
        code = _exit_code(result.verdict, args.fail_on)
        if code == EXIT_OK and not result.complete:
            return EXIT_ERROR
        return code

    if args.command == "watch":
        return _watch(args, parser)

    return EXIT_USAGE  # unreachable: argparse enforces a command
