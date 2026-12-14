"""Human-readable and machine-readable output for a check."""

from __future__ import annotations

import json

from suplens.check import CheckResult
from suplens.findings import VERDICT_OK, VERDICT_REVIEW, Severity

_ICONS = {
    Severity.HIGH: "[HIGH]  ",
    Severity.MEDIUM: "[MEDIUM]",
    Severity.LOW: "[LOW]   ",
    Severity.INFO: "[INFO]  ",
}
_VERDICTS = {
    VERDICT_OK: "OK: nothing unusual found",
    VERDICT_REVIEW: "REVIEW: some changes deserve a look",
}


def to_json(result: CheckResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def to_text(result: CheckResult, *, show_info: bool = False) -> str:
    data = result.to_dict()
    lines = [f"{data['package']}@{data['version']}"]
    if data["previous_version"]:
        lines.append(f"  compared with {data['previous_version']}")
    src = data["source"]
    if src and src["ref"]:
        lines.append(
            f"  source: github.com/{src['repository']} at {src['ref']} ({src['ref_kind']})"
        )
    lines.append("")
    shown = [f for f in result.findings if show_info or f.severity > Severity.INFO]
    for finding in sorted(shown, key=lambda f: -f.severity):
        lines.append(f"{_ICONS[finding.severity]} {finding.message}")
        for item in finding.evidence:
            lines.append(f"           {item}")
    if shown:
        lines.append("")
    for error in result.errors:
        lines.append(f"[ERROR]  {error}")
    if result.errors:
        lines.append("")
    lines.append(_VERDICTS.get(result.verdict, "SUSPICIOUS: this release needs attention now"))
    if not result.complete:
        lines.append("INCOMPLETE: some checks could not run, so this verdict is partial")
    return "\n".join(lines)
