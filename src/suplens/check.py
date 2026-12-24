"""Check one npm release end to end: download, compare, report."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta

from suplens import http, npm
from suplens.archive import ArchiveError, ArchiveLimitError
from suplens.compare import (
    compare_releases,
    compare_with_source,
    new_registry_dependencies,
)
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
    try:
        files = npm.download_files(release, fetch=fetch)
    except (npm.IntegrityError, ArchiveError, http.ResponseTooLarge) as exc:
        # The release itself is the problem: say so loudly instead of failing the run.
        return CheckResult(release=release, source=None, findings=[_tarball_finding(exc)])
    findings: list[Finding] = []
    errors: list[str] = []

    hidden = getattr(files, "hidden", [])
    if hidden:
        findings.append(
            Finding(
                "tarball-hidden-entries",
                Severity.HIGH,
                "the tarball hides data behind zero or invalid blocks: other tools stop "
                "reading there, npm installs what follows",
                evidence=hidden[:10],
            )
        )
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
            findings += _publishing_findings(release, old_release)
            dep_findings, dep_errors = _young_dependency_findings(
                release, new_registry_dependencies(files, old_files), fetch=fetch
            )
            findings += dep_findings
            errors += dep_errors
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
                verify_git_head=maintainer,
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


# The npm user name shown for releases published from GitHub Actions without a token.
CI_PUBLISHER = "GitHub Actions"


def _publishing_findings(release: npm.Release, old: npm.Release) -> list[Finding]:
    """A package that is published with provenance, then suddenly isn't: what a release pushed
    from a laptop with a stolen token looks like when the project publishes from CI."""
    if not old.provenance or release.provenance:
        return []
    # Still published by CI: more likely a broken workflow than a stolen token.
    from_ci = release.publisher is not None and release.publisher == old.publisher == CI_PUBLISHER
    who = f", published by {release.publisher}" if release.publisher else ""
    return [
        Finding(
            "provenance-dropped",
            Severity.MEDIUM if from_ci else Severity.HIGH,
            f"{old.version} was published with a provenance attestation, this release has none"
            + who,
        )
    ]


# Attackers create the malicious dependency hours before the release that pulls it in.
YOUNG_DEPENDENCY = timedelta(days=30)
MAX_DEPENDENCY_LOOKUPS = 50


def _young_dependency_findings(
    release: npm.Release, added: list[str], *, fetch: npm.Fetch
) -> tuple[list[Finding], list[str]]:
    """Newly added dependencies that barely existed when the release came out."""
    findings: list[Finding] = []
    errors: list[str] = []
    released = npm.parse_time(release.published_at)
    if released is None:
        return findings, errors
    if len(added) > MAX_DEPENDENCY_LOOKUPS:
        skipped = len(added) - MAX_DEPENDENCY_LOOKUPS
        errors.append(f"too many new dependencies, the age of {skipped} was not checked")
        added = added[:MAX_DEPENDENCY_LOOKUPS]
    scope = release.name.split("/")[0] if release.name.startswith("@") else None
    for name in added:
        try:
            packument = npm.fetch_packument(name, fetch=fetch)
        except (npm.NpmError, http.HTTPError) as exc:
            errors.append(f"could not check the new dependency {name}: {exc}")
            continue
        first = npm.first_published(packument)
        if first is None or released - first >= YOUNG_DEPENDENCY:
            continue
        # Projects do split themselves into new packages. Still worth a look: whoever steals an
        # account can also publish the dependency from it.
        sibling = (scope is not None and name.startswith(f"{scope}/")) or bool(
            release.maintainers & npm.maintainer_names(packument)
        )
        findings.append(
            Finding(
                "young-dependency",
                Severity.MEDIUM if sibling else Severity.HIGH,
                f"new dependency {name} was first published {_age(released - first)} this release",
                path="package.json",
                evidence=[f"{name}: first published {first:%Y-%m-%d %H:%M} UTC"],
            )
        )
    return findings, errors


def _age(delta: timedelta) -> str:
    if delta < timedelta(0):
        return "after"
    if delta < timedelta(days=2):
        return f"{int(delta.total_seconds() // 3600)} hours before"
    return f"{delta.days} days before"


def _tarball_finding(exc: Exception) -> Finding:
    if isinstance(exc, npm.IntegrityError):
        rule, what = "integrity-mismatch", "doesn't match the hash the registry published"
    elif isinstance(exc, (ArchiveLimitError, http.ResponseTooLarge)):
        rule, what = "oversized-tarball", "is larger than any normal package (padding or a bomb)"
    else:
        rule, what = "unreadable-tarball", "is not a valid gzip tarball"
    return Finding(
        rule=rule,
        severity=Severity.HIGH,
        message=f"the published tarball {what}; it was not analysed further",
        evidence=[str(exc)],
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
    if lookup.git_head_unreachable:
        findings.append(
            Finding(
                "release-commit-unreachable",
                Severity.HIGH,
                f"the release was built from commit {release.git_head}, which is on no branch "
                f"or tag of {lookup.repo} (a commit pushed to a fork looks like this)",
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
