import io
import tarfile

import pytest
from helpers import make_tgz

from suplens.archive import ArchiveError, read_tar_gz, subtree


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
    assert read_tar_gz(_tgz_with(member, b"bad")) == {}


def test_skips_symlinks():
    member = tarfile.TarInfo("package/link")
    member.type = tarfile.SYMTYPE
    member.linkname = "/home/user/.npmrc"
    assert read_tar_gz(_tgz_with(member)) == {}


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
