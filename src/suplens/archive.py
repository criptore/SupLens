"""Read ``.tar.gz`` archives into memory, safely.

SupLens never writes package contents to disk and never executes them. Archives come from
untrusted sources, so this module refuses links, absolute paths and ``..`` components, and caps
the number and size of files to avoid decompression bombs.
"""

from __future__ import annotations

import io
import posixpath
import re
import tarfile
from collections.abc import Mapping

# Generous limits: the biggest popular npm packages unpack to a few hundred MB at most.
MAX_FILES = 50_000
MAX_FILE_SIZE = 64 * 1024 * 1024
MAX_TOTAL_SIZE = 512 * 1024 * 1024

FileMap = Mapping[str, bytes]


class ArchiveError(ValueError):
    """The archive is malformed, unsafe or too large."""


class ArchiveLimitError(ArchiveError):
    """The archive has too many entries or unpacks to too much data."""


class Files(dict[str, bytes]):
    """``{relative_path: content}``, plus the entries that were dropped or overwritten.

    Anomalies matter: ``npm pack`` never produces links, absolute paths or duplicate entries,
    so a tarball that has them was crafted by hand.
    """

    def __init__(self) -> None:
        super().__init__()
        self.anomalies: list[str] = []


_ABSOLUTE_RE = re.compile(r"^(?:[A-Za-z]:)?/+")


def _clean_path(name: str) -> str | None:
    """Normalise a member name the way node-tar does when npm installs a package.

    Leading ``/`` and Windows drive letters are stripped (node-tar does the same, so the file
    still lands inside the package). ``..`` components make node-tar skip the entry, so they
    return ``None``.
    """
    name = _ABSOLUTE_RE.sub("", name.replace("\\", "/"))
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def read_tar_gz(
    data: bytes,
    *,
    strip_components: int = 1,
    max_files: int = MAX_FILES,
    max_file_size: int = MAX_FILE_SIZE,
    max_total_size: int = MAX_TOTAL_SIZE,
) -> Files:
    """Return every regular file in a ``.tar.gz``, keyed by relative path.

    ``strip_components`` drops leading directories, like ``tar --strip-components``: npm
    tarballs wrap everything in ``package/`` and GitHub archives in ``<repo>-<ref>/``.
    Links, devices and ``..`` paths are never extracted; they and any absolute path, stray
    top-level file or duplicate entry are listed in ``Files.anomalies``.
    """
    files = Files()
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            entries = 0
            while (member := tar.next()) is not None:
                # tarfile remembers every member it reads: forget them as we go, and count
                # every entry (directories, headers, links), not only files, so a tarball of
                # empty entries can't exhaust memory.
                tar.members = []
                entries += 1
                if entries > max_files:
                    raise ArchiveLimitError(f"archive has more than {max_files} entries")
                if member.isdir():
                    continue
                if member.type in (tarfile.XHDTYPE, tarfile.XGLTYPE):
                    continue  # pax headers, handled by tarfile
                if not member.isfile():
                    kind = "link" if member.issym() or member.islnk() else "special file"
                    files.anomalies.append(f"{member.name}: {kind} skipped")
                    continue
                path = _clean_path(member.name)
                if path is None:
                    files.anomalies.append(f"{member.name}: unsafe path skipped")
                    continue
                if _ABSOLUTE_RE.match(member.name.replace("\\", "/")):
                    files.anomalies.append(f"{member.name}: absolute path made relative")
                parts = path.split("/")
                if len(parts) <= strip_components:
                    files.anomalies.append(f"{member.name}: outside the top directory, skipped")
                    continue
                path = "/".join(parts[strip_components:])
                if member.size > max_file_size:
                    raise ArchiveLimitError(f"{path} is too large ({member.size} bytes)")
                total += member.size
                if total > max_total_size:
                    raise ArchiveLimitError("archive unpacks to more than the size limit")
                extracted = tar.extractfile(member)
                if extracted is None:
                    continue
                if path in files:
                    # The last entry wins on extraction, so a later duplicate can hide behind
                    # an innocent first copy in tools that read only the first one.
                    files.anomalies.append(f"{path}: duplicate entry, the last one is kept")
                files[path] = extracted.read()
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ArchiveError(f"cannot read archive: {exc}") from exc
    return files


def subtree(files: FileMap, directory: str) -> dict[str, bytes]:
    """Return the files under ``directory``, with paths made relative to it."""
    directory = posixpath.normpath(directory.replace("\\", "/").strip("/"))
    if directory in (".", ""):
        return dict(files)
    prefix = directory + "/"
    return {path[len(prefix) :]: data for path, data in files.items() if path.startswith(prefix)}
