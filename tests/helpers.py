"""Build fake npm tarballs and registry responses in memory, for offline tests.

Malicious samples here are inert strings that only *look* like malware to the rules.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile

from suplens import http


def make_tgz(files: dict[str, bytes | str], prefix: str = "package/") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path, content in files.items():
            data = content.encode() if isinstance(content, str) else content
            info = tarfile.TarInfo(prefix + path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def integrity(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


class FakeWeb:
    """A ``fetch`` stand-in: serves registered URLs, 404s everything else."""

    def __init__(self) -> None:
        self.routes: dict[str, bytes] = {}
        self.requested: list[str] = []

    def __call__(self, url: str) -> bytes:
        self.requested.append(url)
        if url not in self.routes:
            raise http.HTTPError(url, 404, "Not Found")
        return self.routes[url]

    def publish(
        self,
        name: str,
        releases: dict[str, dict[str, bytes | str]],
        *,
        repository: str | None = "git+https://github.com/acme/widget.git",
        git_heads: dict[str, str] | None = None,
        times: dict[str, str] | None = None,
        provenance: tuple[str, ...] = (),
        maintainers: tuple[str, ...] = ("alice",),
        publisher: str = "alice",
    ) -> None:
        versions, published = {}, {}
        for i, (version, files) in enumerate(releases.items()):
            tgz = make_tgz(files)
            url = f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"
            self.routes[url] = tgz
            meta = {"name": name, "version": version}
            meta["dist"] = {"tarball": url, "integrity": integrity(tgz)}
            meta["_npmUser"] = {"name": publisher}
            if version in provenance:
                meta["dist"]["attestations"] = {"url": "https://registry.npmjs.org/-/npm/v1/x"}
            if repository:
                meta["repository"] = {"type": "git", "url": repository}
            if git_heads and version in git_heads:
                meta["gitHead"] = git_heads[version]
            versions[version] = meta
            published[version] = (times or {}).get(version, f"2026-01-{i + 1:02d}T00:00:00.000Z")
        packument = {
            "name": name,
            "dist-tags": {"latest": list(releases)[-1]},
            "versions": versions,
            "time": published,
            "maintainers": [{"name": m} for m in maintainers],
        }
        self.routes[f"https://registry.npmjs.org/{name.replace('/', '%2F')}"] = json.dumps(
            packument
        ).encode()

    def repo_archive(self, owner_repo: str, ref: str, files: dict[str, bytes | str]) -> None:
        url = f"https://codeload.github.com/{owner_repo}/tar.gz/{ref}"
        self.routes[url] = make_tgz(files, prefix=f"{owner_repo.split('/')[1]}-{ref}/")


def package_json(**fields) -> str:
    return json.dumps({"name": "widget", "version": "0.0.0", **fields})
