"""Talk to the npm registry: release metadata and verified tarballs."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from suplens import http
from suplens.archive import read_tar_gz

REGISTRY = "https://registry.npmjs.org"

Fetch = Callable[[str], bytes]


class NpmError(RuntimeError):
    """The registry doesn't know this package or version, or returned something unusable."""


class IntegrityError(NpmError):
    """The downloaded tarball doesn't match the hash the registry published."""


@dataclass(frozen=True)
class Release:
    """One published version of a package, as the registry describes it."""

    name: str
    version: str
    tarball_url: str
    integrity: str | None
    shasum: str | None
    repository_url: str | None
    repository_directory: str | None
    git_head: str | None
    published_at: str | None
    previous_version: str | None


def packument_url(name: str, registry: str = REGISTRY) -> str:
    # Scoped names keep their "@" but the slash must be encoded: @scope%2fname.
    return f"{registry.rstrip('/')}/{urllib.parse.quote(name, safe='@')}"


def fetch_packument(name: str, *, fetch: Fetch = http.get, registry: str = REGISTRY) -> dict:
    try:
        raw = fetch(packument_url(name, registry))
    except http.HTTPError as exc:
        if exc.status == 404:
            raise NpmError(f"package {name!r} not found on the npm registry") from exc
        raise
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise NpmError(f"registry returned invalid JSON for {name!r}") from exc


_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def semver_key(version: str) -> tuple | None:
    """Sort key following semver precedence, or ``None`` if ``version`` isn't semver."""
    match = _SEMVER_RE.match(version)
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    if pre is None:
        pre_key: tuple = ((1,),)  # a release sorts after all of its pre-releases
    else:
        pre_key = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
        pre_key = ((0,), *pre_key)
    return (int(major), int(minor), int(patch), pre_key)


def previous_version(packument: dict, version: str) -> str | None:
    """The release to compare ``version`` against.

    That is the highest version below ``version`` among those published before it, so a 1.x
    backport published after 2.0 is still compared with the 1.x line. Falls back to publication
    order when versions aren't semver.
    """
    times: dict[str, str] = packument.get("time") or {}
    versions = set((packument.get("versions") or {}).keys())
    published = times.get(version)
    candidates = [
        v for v in versions if v != version and (published is None or times.get(v, "") < published)
    ]
    if not candidates:
        return None
    target = semver_key(version)
    if target is not None:
        lower = [v for v in candidates if (k := semver_key(v)) is not None and k < target]
        if lower:
            return max(lower, key=semver_key)
    dated = [v for v in candidates if v in times]
    return max(dated, key=lambda v: times[v]) if dated else None


def _repository(meta: dict[str, Any]) -> tuple[str | None, str | None]:
    repo = meta.get("repository")
    if isinstance(repo, str):
        return repo, None
    if isinstance(repo, dict):
        return repo.get("url"), repo.get("directory")
    return None, None


def get_release(
    name: str, version: str, *, fetch: Fetch = http.get, registry: str = REGISTRY
) -> Release:
    packument = fetch_packument(name, fetch=fetch, registry=registry)
    tags = packument.get("dist-tags")
    tags = tags if isinstance(tags, dict) else {}
    if version in tags:
        version = tags[version]
    elif version == "latest":
        raise NpmError(f"{name} has no 'latest' dist-tag")
    meta = (packument.get("versions") or {}).get(version)
    if meta is None:
        raise NpmError(f"{name}@{version} is not published on the npm registry")
    dist = meta.get("dist") or {}
    if not dist.get("tarball"):
        raise NpmError(f"{name}@{version} has no tarball URL")
    repo_url, repo_dir = _repository(meta)
    return Release(
        name=name,
        version=version,
        tarball_url=dist["tarball"],
        integrity=dist.get("integrity"),
        shasum=dist.get("shasum"),
        repository_url=repo_url,
        repository_directory=repo_dir,
        git_head=meta.get("gitHead"),
        published_at=(packument.get("time") or {}).get(version),
        previous_version=previous_version(packument, version),
    )


def verify_integrity(data: bytes, integrity: str | None, shasum: str | None) -> None:
    """Check the tarball against the registry's Subresource Integrity string (or sha1)."""
    if integrity:
        for entry in integrity.split():
            algo, _, expected = entry.partition("-")
            if algo in ("sha512", "sha384", "sha256"):
                actual = base64.b64encode(hashlib.new(algo, data).digest()).decode()
                if actual != expected:
                    raise IntegrityError(f"tarball {algo} does not match the registry's integrity")
                return
    if shasum:
        if hashlib.sha1(data).hexdigest() != shasum.lower():  # noqa: S324 (npm's legacy hash)
            raise IntegrityError("tarball sha1 does not match the registry's shasum")
        return
    raise NpmError("registry gave no integrity hash for this tarball")


def download_files(release: Release, *, fetch: Fetch = http.get) -> dict[str, bytes]:
    """Download, verify and unpack a release's tarball in memory."""
    data = fetch(release.tarball_url)
    verify_integrity(data, release.integrity, release.shasum)
    return read_tar_gz(data, strip_components=1)
