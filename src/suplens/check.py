"""Check one npm release end to end: download, compare, report."""

from __future__ import annotations

from dataclasses import dataclass, field

from suplens import http, npm
from suplens.archive import ArchiveError
from suplens.compare import compare_releases, compare_with_source
from suplens.findings import Finding, Severity, verdict
from suplens.source import SourceError, SourceLookup, find_source


@dataclass
class CheckResult:
    release: npm.Release
    source: SourceLookup | None
    findings: list[Finding] = field(default_factory=list)
    previous_version: str | None = None  # the baseline actually compared against
    errors: list[str] = field(default_factory=list)  # checks that could not run

    @property
    def verdict(self) -> str:
        return verdict(self.findings)

    @property
    def complete(self) -> bool:
        """False when part of the check failed, so ``ok`` can't be trusted."""
        return not self.errors

    def to_dict(self) -> dict:
        source = None
        if self.source is not None:
            tree = self.source.tree
            source = {
                "repository": str(self.source.repo) if self.source.repo else None,
                "ref": tree.ref if tree else None,
                "ref_kind": tree.ref_kind if tree else None,
                "refs_tried": self.source.tried,
            }
        return {
            "package": self.release.name,
            "version": self.release.version,
            "previous_version": self.previous_version,
            "published_at": self.release.published_at,
            "source": source,
            "verdict": self.verdict,
            "complete": self.complete,
            "errors": self.errors,
            "findings": [f.to_dict() for f in sorted(self.findings, key=lambda f: -f.severity)],
        }


def check_release(
    name: str,
    version: str,
    *,
    previous: str | None = None,
    repo: str | None = None,
    ref: str | None = None,
    compare_source: bool = True,
    fetch: npm.Fetch = http.get,
    github_token: str | None = None,
    maintainer: bool = False,
) -> CheckResult:
    """Check one release.

    ``maintainer`` is for people checking their *own* package (``suplens watch``): there a
    release with no matching commit or tag in the repository is itself the alarm, so those
    findings are raised to HIGH.
    """
    release = npm.get_release(name, version, fetch=fetch)
    files = npm.download_files(release, fetch=fetch)
    findings: list[Finding] = []
    errors: list[str] = []

    anomalies = getattr(files, "anomalies", [])
    if anomalies:
        findings.append(
            Finding(
                "tarball-anomaly",
                Severity.MEDIUM,
                "the tarball has entries npm pack never produces (links, absolute or unsafe "
                "paths, duplicates)",
                evidence=anomalies[:10],
            )
        )

    old_version = previous or release.previous_version
    if old_version:
        # Each comparison runs on its own: one failing must not hide what the other finds.
        try:
            old_release = npm.get_release(name, old_version, fetch=fetch)
            old_files = npm.download_files(old_release, fetch=fetch)
        except (npm.NpmError, ArchiveError, http.HTTPError) as exc:
            errors.append(f"could not compare with the previous release {old_version}: {exc}")
        else:
            old_version = old_release.version  # resolves a dist-tag given as --previous
            findings += compare_releases(files, old_files, old_version=old_version)
    else:
        findings.append(
            Finding("first-release", Severity.INFO, "no earlier release to compare with")
        )

    lookup: SourceLookup | None = None
    if compare_source:
        try:
            lookup = find_source(
                release,
                repo_override=repo,
                ref_override=ref,
                fetch=fetch,
                github_token=github_token,
            )
        except (SourceError, ArchiveError, http.HTTPError) as exc:
            # Not the same as "no matching tag": the comparison didn't happen at all, so the
            # result must not read as a clean bill of health.
            errors.append(f"could not compare with the source repository: {exc}")
        else:
            findings += _source_findings(release, lookup, files, maintainer=maintainer)

    return CheckResult(
        release=release,
        source=lookup,
        findings=findings,
        previous_version=old_version,
        errors=errors,
    )


def _source_findings(
    release: npm.Release, lookup: SourceLookup, files: dict[str, bytes], *, maintainer: bool
) -> list[Finding]:
    findings: list[Finding] = []
    if lookup.repo is None:
        findings.append(
            Finding(
                "no-repository",
                Severity.LOW,
                "package.json has no GitHub repository, so the release can't be matched to source",
            )
        )
        return findings
    if lookup.git_head_missing:
        findings.append(
            Finding(
                "release-commit-missing",
                Severity.HIGH if maintainer else Severity.MEDIUM,
                f"the release says it was built from commit {release.git_head}, "
                f"which {lookup.repo} doesn't have (unpushed, force-pushed, or not built from it)",
                evidence=[str(release.git_head)],
            )
        )
    if lookup.tree is None:
        findings.append(
            Finding(
                "no-source-ref",
                # For your own package, a release that matches no commit and no tag of your
                # repository is exactly what a stolen token looks like.
                Severity.HIGH if maintainer else Severity.LOW,
                f"no commit or tag for {release.version} found in {lookup.repo}",
                evidence=lookup.tried,
            )
        )
        return findings
    findings += compare_with_source(files, lookup.tree.files, ref=lookup.tree.ref)
    return findings
