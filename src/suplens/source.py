"""Fetch the source tree a release claims to come from (GitHub only for now)."""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass

from suplens import http
from suplens.archive import read_tar_gz, subtree
from suplens.npm import Fetch, Release

CODELOAD = "https://codeload.github.com"

_GITHUB_RE = re.compile(
    r"""^(?:git\+)?(?:https?|git|ssh)://(?:[^@/]+@)?github\.com[/:]
        (?P<owner>[A-Za-z0-9-]+)/(?P<repo>[A-Za-z0-9._-]+?)(?:\.git)?/?(?:[#?].*)?$""",
    re.VERBOSE,
)
_SHORTHAND_RE = re.compile(r"^(?:github:)?(?P<owner>[A-Za-z0-9-]+)/(?P<repo>[A-Za-z0-9._-]+)$")
_SCP_RE = re.compile(
    r"^git@github\.com:(?P<owner>[A-Za-z0-9-]+)/(?P<repo>[A-Za-z0-9._-]+?)(?:\.git)?$"
)


class SourceError(RuntimeError):
    """The source repository can't be located or downloaded."""


@dataclass(frozen=True)
class GitHubRepo:
    owner: str
    repo: str

    def __str__(self) -> str:
        return f"{self.owner}/{self.repo}"


@dataclass(frozen=True)
class SourceTree:
    repo: GitHubRepo
    ref: str
    ref_kind: str  # "gitHead", "tag" or "user"
    files: dict[str, bytes]


def parse_github_url(url: str | None) -> GitHubRepo | None:
    """Recognise the repository URL formats npm accepts, for github.com."""
    if not url:
        return None
    url = url.strip()
    for pattern in (_GITHUB_RE, _SCP_RE, _SHORTHAND_RE):
        match = pattern.match(url)
        if match:
            return GitHubRepo(match["owner"], match["repo"])
    return None


def candidate_tags(name: str, version: str) -> list[str]:
    """Tag spellings used in the wild, most common first."""
    bare = name.rsplit("/", 1)[-1]
    tags = [f"v{version}", version, f"{name}@{version}", f"{bare}@{version}", f"{bare}-v{version}"]
    return list(dict.fromkeys(tags))


def _archive_url(repo: GitHubRepo, ref: str) -> str:
    return f"{CODELOAD}/{repo.owner}/{repo.repo}/tar.gz/{urllib.parse.quote(ref, safe='')}"


def _download(repo: GitHubRepo, ref: str, fetch: Fetch) -> dict[str, bytes] | None:
    try:
        data = fetch(_archive_url(repo, ref))
    except http.HTTPError as exc:
        if exc.status == 404:
            return None
        raise SourceError(str(exc)) from exc
    return read_tar_gz(data, strip_components=1)


@dataclass(frozen=True)
class SourceLookup:
    tree: SourceTree | None
    repo: GitHubRepo | None
    tried: list[str]
    git_head_missing: bool  # the release names a commit that the repository doesn't have


def find_source(
    release: Release,
    *,
    repo_override: str | None = None,
    ref_override: str | None = None,
    fetch: Fetch = http.get,
) -> SourceLookup:
    """Locate the source tree of ``release``: its ``gitHead`` commit, else a matching tag."""
    repo = parse_github_url(repo_override) if repo_override else None
    if repo_override and repo is None:
        raise SourceError(f"not a GitHub repository: {repo_override!r}")
    repo = repo or parse_github_url(release.repository_url)
    if repo is None:
        return SourceLookup(None, None, [], False)

    attempts: list[tuple[str, str]] = []
    if ref_override:
        attempts.append((ref_override, "user"))
    else:
        if release.git_head:
            attempts.append((release.git_head, "gitHead"))
        attempts += [(tag, "tag") for tag in candidate_tags(release.name, release.version)]

    tried: list[str] = []
    git_head_missing = False
    for ref, kind in attempts:
        tried.append(ref)
        files = _download(repo, ref, fetch)
        if files is None:
            if kind == "gitHead":
                git_head_missing = True
            continue
        if release.repository_directory:
            files = subtree(files, release.repository_directory)
        return SourceLookup(SourceTree(repo, ref, kind, files), repo, tried, git_head_missing)
    return SourceLookup(None, repo, tried, git_head_missing)
