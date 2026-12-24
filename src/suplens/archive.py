"""Read ``.tar.gz`` archives into memory, safely.

SupLens never writes package contents to disk and never executes them. Archives come from
untrusted sources, so this module refuses links, absolute paths and ``..`` components, and caps
the number and size of files to avoid decompression bombs.
"""

from __future__ import annotations

import gzip
import io
import posixpath
import re
import tarfile
import zlib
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
        # Entries or data a strict tar reader would not see, while npm does (or the reverse):
        # the classic way to show a scanner one package and install another.
        self.hidden: list[str] = []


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


_RECORD_CAP = 1024 * 1024  # legitimate gaps (pax global headers) are a few blocks


class _LimitedStream(io.RawIOBase):
    """A read-only, forward-only view of a decompressed stream.

    It refuses to go past ``limit`` bytes, so a gzip bomb (even one made of zero blocks that
    tar skips) can't run forever, and it records what is read from a marked position on, so
    the blocks tar skips between two entries can be inspected without seeking back (seeking
    back in a gzip stream means decompressing it again from the start)."""

    def __init__(self, raw: gzip.GzipFile, limit: int) -> None:
        self.raw = raw
        self.limit = limit
        self.mark(0)

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def mark(self, offset: int) -> None:
        """Start recording the bytes read from ``offset`` on."""
        self.rec_start = offset
        self.rec = bytearray()
        self.rec_len = 0  # bytes recorded, including those past the cap
        self.rec_nonzero = False

    def _check(self) -> None:
        if self.raw.tell() > self.limit:
            raise ArchiveLimitError("archive unpacks to more than the size limit")

    def read(self, size: int = -1) -> bytes:
        pos = self.raw.tell()
        if size is None or size < 0:
            size = self.limit + 1 - pos
        data = self.raw.read(min(size, self.limit + 1 - pos))
        self._check()
        if pos == self.rec_start + self.rec_len and data:  # contiguous with the recording
            room = _RECORD_CAP - len(self.rec)
            if room > 0:
                self.rec += data[:room]
            self.rec_len += len(data)
            self.rec_nonzero = self.rec_nonzero or bool(data.strip(b"\0"))
        return data

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        pos = self.raw.seek(offset, whence)
        self._check()
        return pos

    def tell(self) -> int:
        return self.raw.tell()


def _only_global_headers(gap: bytes) -> bool:
    """True if ``gap`` holds only pax global headers (``git archive`` writes one first);
    tarfile consumes those without returning a member."""
    pos = 0
    while pos < len(gap):
        try:
            info = tarfile.TarInfo.frombuf(gap[pos : pos + tarfile.BLOCKSIZE], "utf-8", "strict")
        except (tarfile.HeaderError, UnicodeDecodeError):
            return False
        if info.type != tarfile.XGLTYPE:
            return False
        pos += tarfile.BLOCKSIZE + -(-info.size // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE
    return pos == len(gap)


def read_tar_gz(
    data: bytes,
    *,
    strip_components: int = 1,
    max_files: int = MAX_FILES,
    max_file_size: int = MAX_FILE_SIZE,
    max_total_size: int = MAX_TOTAL_SIZE,
) -> Files:
    """Return every regular file in a ``.tar.gz``, keyed by relative path.

    The archive is read the way node-tar reads it when npm installs a package: zero blocks
    and blocks with a bad header checksum are skipped and reading goes on, so entries placed
    after a fake end-of-archive are seen. Anything a stricter reader would have missed is
    recorded in ``Files.hidden``.

    ``strip_components`` drops leading directories, like ``tar --strip-components``: npm
    tarballs wrap everything in ``package/`` and GitHub archives in ``<repo>-<ref>/``.
    Links, devices and ``..`` paths are never extracted; they and any absolute path, stray
    top-level file or duplicate entry are listed in ``Files.anomalies``.
    """
    files = Files()
    total = 0
    # Headers and padding add a little on top of the file contents.
    stream_limit = max_total_size + 512 * (2 * max_files + 64)
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as gz:
            stream = _LimitedStream(gz, stream_limit)
            tar = tarfile.open(fileobj=stream, mode="r:", ignore_zeros=True)
            entries = 0
            expected = 0  # where the next header should start if nothing was skipped
            while (member := tar.next()) is not None:
                # tarfile remembers every member it reads: forget them as we go, and count
                # every entry (directories, headers, links), not only files, so a tarball of
                # empty entries can't exhaust memory.
                tar.members = []
                gap = member.offset - expected
                if gap and not (
                    stream.rec_start == expected
                    and stream.rec_len >= gap
                    and gap <= len(stream.rec)
                    and _only_global_headers(bytes(stream.rec[:gap]))
                ):
                    files.hidden.append(
                        f"{gap} bytes of zero or invalid blocks before "
                        f"{member.name}: tar stops there, npm reads on"
                    )
                expected = tar.offset
                stream.mark(expected)
                entries += 1
                if entries > max_files:
                    raise ArchiveLimitError(f"archive has more than {max_files} entries")
                if member.isdir():
                    continue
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
                content = extracted.read()
                if files.get(path, content) != content:
                    # The last entry wins on extraction, so a later duplicate can hide behind
                    # an innocent first copy in tools that read only the first one. Identical
                    # copies hide nothing, and pnpm packs the main file twice.
                    files.anomalies.append(f"{path}: duplicate entry, the last one is kept")
                files[path] = content
            # The last next() read everything after the last entry: it must all be zeros.
            if stream.rec_start == expected and stream.rec_nonzero:
                files.hidden.append("non-zero data after the last entry")
    except (tarfile.TarError, EOFError, OSError, gzip.BadGzipFile, zlib.error) as exc:
        raise ArchiveError(f"cannot read archive: {exc}") from exc
    return files


def subtree(files: FileMap, directory: str) -> dict[str, bytes]:
    """Return the files under ``directory``, with paths made relative to it."""
    directory = posixpath.normpath(directory.replace("\\", "/").strip("/"))
    if directory in (".", ""):
        return dict(files)
    prefix = directory + "/"
    return {path[len(prefix) :]: data for path, data in files.items() if path.startswith(prefix)}
