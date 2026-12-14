"""Fetch the source tree a release claims to come from (GitHub only for now)."""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass

from suplens import http
from suplens.archive import read_tar_gz, subtree
from suplens.npm import Fetch, Release

CODELOAD = "https://codeload.github.com"
GITHUB_API = "https://api.github.com"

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


def _archive_url(repo: GitHubRepo, ref: str, *, api: bool = False) -> str:
    quoted = urllib.parse.quote(ref, safe="")
    if api:
        return f"{GITHUB_API}/repos/{repo.owner}/{repo.repo}/tarball/{quoted}"
    return f"{CODELOAD}/{repo.owner}/{repo.repo}/tar.gz/{quoted}"


def authenticated_fetch(token: str) -> Fetch:
    """A fetch that can read private repositories through the GitHub API."""

    def fetch(url: str) -> bytes:
        headers = {"Authorization": f"Bearer {token}", "X-GitHub-Api-Version": "2022-11-28"}
        return http.request(url, headers=headers)

    return fetch


def _download(
    repo: GitHubRepo, ref: str, fetch: Fetch, *, api: bool = False
) -> dict[str, bytes] | None:
    try:
        data = fetch(_archive_url(repo, ref, api=api))
    except http.HTTPError as exc:
        if exc.status == 404:
            return None
        raise SourceError(str(exc)) from exc
    return read_tar_gz(data, strip_components=1)


def _manifest_name(raw: bytes) -> str | None:
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return None
    return data.get("name") if isinstance(data, dict) else None


def package_directory(files: dict[str, bytes], name: str) -> str:
    """Where ``name`` lives in a repository, for monorepos that don't set
    ``repository.directory``: the root if its package.json has that name, else the shallowest
    directory whose package.json does, else the root."""
    root = files.get("package.json")
    if root is not None and _manifest_name(root) == name:
        return ""
    matches = [
        path[: -len("/package.json")]
        for path, raw in files.items()
        if path.endswith("/package.json")
        and "node_modules/" not in path
        and _manifest_name(raw) == name
    ]
    return min(matches, key=lambda p: (p.count("/"), p)) if matches else ""


@dataclass(frozen=True)
class SourceLookup:
    tree: SourceTree | None
    repo: GitHubRepo | None
    tried: list[str]
    git_head_missing: bool  # the release names a commit that the repository doesn't have
    # The commit exists, but on no branch or tag of the repository: GitHub serves commits pushed
    # to any fork through the parent, so an attacker can make up a matching gitHead that way.
    git_head_unreachable: bool = False


def find_source(
    release: Release,
    *,
    repo_override: str | None = None,
    ref_override: str | None = None,
    fetch: Fetch = http.get,
    github_token: str | None = None,
    verify_git_head: bool = False,
) -> SourceLookup:
    """Locate the source tree of ``release``: its ``gitHead`` commit, else a matching tag.

    With ``github_token``, archives come from the GitHub API, which also works for private
    repositories.
    """
    if github_token:
        fetch = authenticated_fetch(github_token)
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
    git_head_unreachable = False
    for ref, kind in attempts:
        tried.append(ref)
        if kind == "gitHead" and verify_git_head:
            reachable = commit_reachable(
                repo, ref, fetch, tags=candidate_tags(release.name, release.version)
            )
            if reachable is None:
                git_head_missing = True
                continue
            if not reachable:
                git_head_unreachable = True
                continue  # don't trust that tree; fall back to tags
        files = _download(repo, ref, fetch, api=bool(github_token))
        if files is None:
            if kind == "user":
                # A ref the user asked for must exist: a typo must not pass as "no tag found".
                raise SourceError(f"{ref!r} not found in {repo}")
            if kind == "gitHead":
                git_head_missing = True
            continue
        if release.repository_directory:
            files = subtree(files, release.repository_directory)
        else:
            files = subtree(files, package_directory(files, release.name))
        return SourceLookup(
            SourceTree(repo, ref, kind, files), repo, tried, git_head_missing, git_head_unreachable
        )
    return SourceLookup(None, repo, tried, git_head_missing, git_head_unreachable)


def _api_json(url: str, fetch: Fetch) -> object | None:
    """GET a GitHub API URL; ``None`` on 404/422, :class:`SourceError` on other failures."""
    try:
        raw = fetch(url)
    except http.HTTPError as exc:
        if exc.status in (404, 422):
            return None
        raise SourceError(str(exc)) from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SourceError(f"invalid JSON from {url}") from exc


def _tag_commit(base: str, tag: str, fetch: Fetch) -> str | None:
    """The commit a tag points to, following annotated tags."""
    ref = _api_json(f"{base}/git/ref/tags/{urllib.parse.quote(tag, safe='')}", fetch)
    obj = ref.get("object") if isinstance(ref, dict) else None
    for _ in range(5):  # annotated tags can point to other tags; don't follow forever
        if not isinstance(obj, dict):
            return None
        if obj.get("type") == "commit":
            return obj.get("sha")
        if obj.get("type") != "tag" or not obj.get("sha"):
            return None
        tag_obj = _api_json(f"{base}/git/tags/{obj['sha']}", fetch)
        obj = tag_obj.get("object") if isinstance(tag_obj, dict) else None
    return None


def commit_reachable(
    repo: GitHubRepo, sha: str, fetch: Fetch, *, tags: list[str] | tuple[str, ...] = ()
) -> bool | None:
    """Is ``sha`` part of the repository's own history?

    ``None``: the commit doesn't exist at all. ``True``: it is in the default branch's
    history, is the head of a branch, or is what one of ``tags`` (annotated or not) points to.
    ``False``: it exists but only outside those, typically a commit pushed to a fork. A release
    cut from a branch that has moved on since, and left untagged, reads as ``False``.
    """
    base = f"{GITHUB_API}/repos/{repo.owner}/{repo.repo}"
    quoted = urllib.parse.quote(sha, safe="")
    commit = _api_json(f"{base}/commits/{quoted}", fetch)
    if not isinstance(commit, dict):
        return None
    full_sha = commit.get("sha", sha)
    info = _api_json(base, fetch)
    default = info.get("default_branch") if isinstance(info, dict) else None
    if default:
        branch = urllib.parse.quote(default, safe="")
        cmp = _api_json(f"{base}/compare/{branch}...{full_sha}", fetch)
        if isinstance(cmp, dict) and cmp.get("status") in ("behind", "identical"):
            return True
    heads = _api_json(f"{base}/commits/{full_sha}/branches-where-head", fetch)
    if isinstance(heads, list) and heads:
        return True
    # Ask for the release's own tag spellings directly: a repository can have far more tags
    # than one page lists, and a backport tag sits on a branch that has moved on since.
    for tag in tags:
        if _tag_commit(base, tag, fetch) == full_sha:
            return True
    return False
