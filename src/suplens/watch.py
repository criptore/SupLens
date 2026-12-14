"""Maintainer mode: check every recent release of your packages, raise an alarm if one is off.

Meant to run on a schedule (see ``action.yml``). Each run looks at releases published in the
last few hours; runs may overlap safely, because an issue is only opened once per release.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from suplens import http, npm
from suplens.check import CheckResult, check_release
from suplens.findings import VERDICT_OK, VERDICT_SUSPICIOUS, Severity
from suplens.github import IssueTracker

SEVERITY_ORDER = {"review": 1, "suspicious": 2}


def _parse_time(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def recent_versions(packument: dict, since: datetime) -> list[str]:
    """Versions published at or after ``since``, oldest first."""
    versions = (packument.get("versions") or {}).keys()
    times = packument.get("time") or {}
    recent = []
    for version in versions:
        published = _parse_time(times.get(version, ""))
        if published is not None and published >= since:
            recent.append((published, version))
    return [v for _, v in sorted(recent)]


def packages_from_manifest(path: Path) -> list[str]:
    """The package name declared in a ``package.json``."""
    data = json.loads(path.read_text(encoding="utf-8"))
    name = data.get("name") if isinstance(data, dict) else None
    if not name:
        raise ValueError(f"{path} has no package name")
    return [name]


def issue_title(result: CheckResult) -> str:
    return f"SupLens: {result.release.name}@{result.release.version} needs a look"


_MARKDOWN_ESCAPES = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "|": "&#124;",
    "[": "&#91;",
    "]": "&#93;",
    "@": "&#64;",  # no @mentions from package or file names
    "`": "&#96;",
    "*": "&#42;",
    "_": "&#95;",
    "#": "&#35;",
}


def _cell(text: str) -> str:
    """Plain text that renders literally inside a Markdown table cell (no links, mentions,
    HTML or formatting, whatever a package or file name contains)."""
    text = " ".join(text.split())
    return "".join(_MARKDOWN_ESCAPES.get(ch, ch) for ch in text)


def _code_cell(text: str) -> str:
    """Text for a code span inside a table cell: only backticks and pipes need handling."""
    return " ".join(text.split()).replace("`", "'").replace("|", "/")


def issue_body(result: CheckResult) -> str:
    r = result.release
    lines = [
        f"SupLens found changes in **{r.name}@{r.version}** that don't look like this "
        f"project's usual releases (verdict: **{result.verdict}**).",
        "",
        "If you published this version yourself, check the findings below and close this issue. "
        "If you didn't, act now: deprecate or unpublish the version, revoke your npm tokens and "
        "review who has publish access.",
        "",
        f"- npm: https://www.npmjs.com/package/{r.name}/v/{r.version}",
    ]
    if result.previous_version:
        lines.append(f"- compared with: {result.previous_version}")
    tree = result.source.tree if result.source else None
    if tree is not None:
        lines.append(f"- source: `{tree.repo}` at `{tree.ref}` ({tree.ref_kind})")
    lines += ["", "| Severity | Finding |", "| --- | --- |"]
    for f in sorted(result.findings, key=lambda f: -f.severity):
        if f.severity == Severity.INFO:
            continue
        evidence = "<br>".join(f"`{_code_cell(e[:150])}`" for e in f.evidence[:3])
        message = _cell(f.message)
        lines.append(f"| {f.severity} | {message}{'<br>' + evidence if evidence else ''} |")
    for error in result.errors:
        lines.append(f"| error | {_cell(error)} (this part of the check did not run) |")
    lines += [
        "",
        "SupLens only reads package files, it never runs them. False alarm? "
        "[Tell us](https://github.com/criptore/SupLens/issues/new?template=false_alarm.md).",
    ]
    return "\n".join(lines)


@dataclass
class WatchOutcome:
    checked: list[CheckResult]
    flagged: list[CheckResult]
    issues: list[str]
    errors: list[str]
    # Flagged in an earlier run (its issue exists): listed, but no longer fails the job.
    already_reported: list[CheckResult] = field(default_factory=list)


def run_watch(
    packages: Sequence[str],
    *,
    since: datetime,
    fail_on: str = "suspicious",
    repo: str | None = None,
    github_token: str | None = None,
    tracker: IssueTracker | None = None,
    fetch: npm.Fetch = http.get,
    log: Callable[[str], None] = print,
) -> WatchOutcome:
    threshold = SEVERITY_ORDER.get(fail_on, SEVERITY_ORDER["suspicious"])
    outcome = WatchOutcome([], [], [], [])
    existing: set[str] = set()
    if tracker is not None:
        tracker.ensure_label()
        try:
            existing = tracker.existing_titles()
        except Exception as exc:  # noqa: BLE001 (keep checking; the job still fails if flagged)
            # Without the list we can't avoid duplicates, so don't open issues this run.
            outcome.errors.append(f"cannot list existing issues, none will be opened: {exc}")
            tracker = None

    for name in packages:
        try:
            versions = recent_versions(npm.fetch_packument(name, fetch=fetch), since)
        except Exception as exc:  # noqa: BLE001 (keep watching the other packages)
            outcome.errors.append(f"{name}: {exc}")
            continue
        if not versions:
            log(f"{name}: no release since {since:%Y-%m-%d %H:%M} UTC")
        for version in versions:
            try:
                result = check_release(
                    name,
                    version,
                    repo=repo,
                    fetch=fetch,
                    github_token=github_token,
                    maintainer=True,
                )
            except Exception as exc:  # noqa: BLE001
                outcome.errors.append(f"{name}@{version}: {exc}")
                continue
            outcome.checked.append(result)
            log(f"{name}@{version}: {result.verdict}{'' if result.complete else ' (incomplete)'}")
            outcome.errors += [f"{name}@{version}: {error}" for error in result.errors]
            if result.verdict == VERDICT_OK or SEVERITY_ORDER[result.verdict] < threshold:
                continue
            title = issue_title(result)
            if tracker and title in existing:
                outcome.already_reported.append(result)
                log("  already reported in an earlier run")
                continue
            outcome.flagged.append(result)
            if tracker:
                try:
                    url = tracker.open(title, issue_body(result))
                except Exception as exc:  # noqa: BLE001 (report it, keep watching)
                    outcome.errors.append(f"{name}@{version}: cannot open an issue: {exc}")
                    continue
                existing.add(title)
                if url:
                    outcome.issues.append(url)
                    log(f"  opened {url}")
    return outcome


def step_summary(outcome: WatchOutcome) -> str:
    lines = ["## SupLens", ""]
    if not outcome.checked and not outcome.errors:
        lines.append("No new release to check.")
    for result in outcome.checked:
        r = result.release
        icon = {VERDICT_OK: "✅", VERDICT_SUSPICIOUS: "🚨"}.get(result.verdict, "⚠️")
        if result.verdict == VERDICT_OK and not result.complete:
            icon = "❔"
        note = "" if result.complete else " (incomplete)"
        if any(r is result for r in outcome.already_reported):
            note += " (already reported)"
        lines.append(f"- {icon} `{r.name}@{r.version}`: {result.verdict}{note}")
    for error in outcome.errors:
        lines.append(f"- ❌ {error}")
    return "\n".join(lines) + "\n"


def since_hours(hours: float) -> datetime:
    return datetime.now(UTC) - timedelta(hours=hours)


def write_step_summary(outcome: WatchOutcome) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(step_summary(outcome))
