import io
import tarfile

import pytest
from helpers import make_tgz

from suplens.archive import ArchiveError, ArchiveLimitError, read_tar_gz, subtree


def test_strips_the_top_directory():
    files = read_tar_gz(make_tgz({"index.js": "x", "lib/a.js": "y"}))
    assert files == {"index.js": b"x", "lib/a.js": b"y"}


def _tgz_with(member: tarfile.TarInfo, data: bytes = b"") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.addfile(member, io.BytesIO(data) if data else None)
    return buf.getvalue()


def test_skips_path_traversal():
    member = tarfile.TarInfo("package/../../etc/passwd")
    member.size = 3
    files = read_tar_gz(_tgz_with(member, b"bad"))
    assert files == {}
    assert "unsafe path" in files.anomalies[0]


def test_skips_symlinks():
    member = tarfile.TarInfo("package/link")
    member.type = tarfile.SYMTYPE
    member.linkname = "/home/user/.npmrc"
    files = read_tar_gz(_tgz_with(member))
    assert files == {}
    assert "link skipped" in files.anomalies[0]


def test_absolute_paths_are_kept_like_node_tar():
    member = tarfile.TarInfo("/package/setup.js")
    member.size = 1
    files = read_tar_gz(_tgz_with(member, b"x"))
    assert files == {"setup.js": b"x"}
    assert "absolute path" in files.anomalies[0]


def test_duplicate_entries_keep_the_last_and_are_reported():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for content in (b"innocent", b"payload"):
            info = tarfile.TarInfo("package/index.js")
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    files = read_tar_gz(buf.getvalue())
    assert files == {"index.js": b"payload"}
    assert "duplicate" in files.anomalies[0]


def test_clean_tarball_has_no_anomalies():
    assert read_tar_gz(make_tgz({"index.js": "x", "./lib/a.js": "y"})).anomalies == []


def test_rejects_oversized_files():
    with pytest.raises(ArchiveError):
        read_tar_gz(make_tgz({"big.bin": b"0" * 100}), max_file_size=10)


def test_rejects_garbage():
    with pytest.raises(ArchiveError):
        read_tar_gz(b"not a tarball")


def test_subtree():
    files = {"packages/a/index.js": b"1", "packages/b/index.js": b"2"}
    assert subtree(files, "packages/a/") == {"index.js": b"1"}
    assert subtree(files, "") == files


def test_subtree_normalises_the_directory():
    files = {"packages/core/index.js": b"1", "README.md": b"r"}
    assert subtree(files, "./packages/core") == {"index.js": b"1"}
    assert subtree(files, "packages//core/") == {"index.js": b"1"}
    assert subtree(files, ".") == files
    assert subtree(files, "./") == files


def test_every_entry_counts_towards_the_limit():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for i in range(20):
            info = tarfile.TarInfo(f"package/d{i}")
            info.type = tarfile.DIRTYPE
            tar.addfile(info)
    with pytest.raises(ArchiveLimitError):
        read_tar_gz(buf.getvalue(), max_files=10)


def test_size_limits_are_limit_errors():
    with pytest.raises(ArchiveLimitError):
        read_tar_gz(make_tgz({"a": b"0" * 100}), max_file_size=10)
    with pytest.raises(ArchiveLimitError):
        read_tar_gz(make_tgz({"a": b"0" * 60, "b": b"0" * 60}), max_total_size=100)
