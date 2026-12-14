"""Read ``.tar.gz`` archives into memory, safely.

SupLens never writes package contents to disk and never executes them. Archives come from
untrusted sources, so this module refuses links, absolute paths and ``..`` components, and caps
the number and size of files to avoid decompression bombs.
"""

from __future__ import annotations

import io
import posixpath
import tarfile
from collections.abc import Mapping

# Generous limits: the biggest popular npm packages unpack to a few hundred MB at most.
MAX_FILES = 50_000
MAX_FILE_SIZE = 64 * 1024 * 1024
MAX_TOTAL_SIZE = 512 * 1024 * 1024

FileMap = Mapping[str, bytes]


class ArchiveError(ValueError):
    """The archive is malformed, unsafe or too large."""


def _clean_path(name: str) -> str | None:
    """Return a normalised relative path, or ``None`` if the entry must be refused."""
    name = name.replace("\\", "/")
    if name.startswith("/"):
        return None
    norm = posixpath.normpath(name)
    if norm in (".", "") or norm.startswith("../") or norm == "..":
        return None
    return norm


def read_tar_gz(
    data: bytes,
    *,
    strip_components: int = 1,
    max_files: int = MAX_FILES,
    max_file_size: int = MAX_FILE_SIZE,
    max_total_size: int = MAX_TOTAL_SIZE,
) -> dict[str, bytes]:
    """Return ``{relative_path: content}`` for every regular file in a ``.tar.gz``.

    ``strip_components`` drops leading directories, like ``tar --strip-components``: npm
    tarballs wrap everything in ``package/`` and GitHub archives in ``<repo>-<ref>/``.
    Symlinks, hard links, devices and unsafe paths are skipped, never followed.
    """
    files: dict[str, bytes] = {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                path = _clean_path(member.name)
                if path is None:
                    continue
                parts = path.split("/")
                if len(parts) <= strip_components:
                    continue
                path = "/".join(parts[strip_components:])
                if member.size > max_file_size:
                    raise ArchiveError(f"{path} is too large ({member.size} bytes)")
                total += member.size
                if total > max_total_size:
                    raise ArchiveError("archive unpacks to more than the size limit")
                if len(files) >= max_files:
                    raise ArchiveError(f"archive has more than {max_files} files")
                extracted = tar.extractfile(member)
                if extracted is None:
                    continue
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
