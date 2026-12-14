"""What SupLens reports: findings with a severity, and an overall verdict."""

from __future__ import annotations

import enum
from dataclasses import asdict, dataclass, field


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    message: str
    path: str | None = None
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = str(self.severity)
        return data


VERDICT_OK = "ok"
VERDICT_REVIEW = "review"
VERDICT_SUSPICIOUS = "suspicious"


def verdict(findings: list[Finding]) -> str:
    worst = max((f.severity for f in findings), default=Severity.INFO)
    if worst >= Severity.HIGH:
        return VERDICT_SUSPICIOUS
    if worst >= Severity.MEDIUM:
        return VERDICT_REVIEW
    return VERDICT_OK
