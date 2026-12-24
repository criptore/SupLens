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


def _raw_tar(*parts: bytes) -> bytes:
    """Concatenate raw tar pieces and gzip them, like a hand-crafted malicious tarball."""
    import gzip

    return gzip.compress(b"".join(parts) + b"\0" * 1024)


def _entry(name: str, content: bytes, fmt=tarfile.USTAR_FORMAT) -> bytes:
    info = tarfile.TarInfo(name)
    info.size = len(content)
    padding = b"\0" * (-len(content) % 512)
    return info.tobuf(format=fmt) + content + padding


CLEAN_ENTRIES = (_entry("package/package.json", b"{}"), _entry("package/index.js", b"ok"))
EVIL_ENTRIES = (_entry("package/index.js", b"evil"), _entry("package/evil.js", b"evil"))


def test_entries_after_a_lone_zero_block_are_read_like_npm():
    files = read_tar_gz(_raw_tar(*CLEAN_ENTRIES, b"\0" * 512, *EVIL_ENTRIES))
    assert files["index.js"] == b"evil" and "evil.js" in files
    assert files.hidden and "tar stops there" in files.hidden[0]


def test_entries_after_an_invalid_checksum_block_are_read_like_npm():
    bad = bytearray(_entry("package/junk", b"")[:512])
    bad[148:156] = b"0000000\0"  # wrong checksum
    files = read_tar_gz(_raw_tar(*CLEAN_ENTRIES, bytes(bad), *EVIL_ENTRIES))
    assert "evil.js" in files and files.hidden


def test_trailing_garbage_is_hidden_data():
    files = read_tar_gz(_raw_tar(*CLEAN_ENTRIES, b"\0" * 1024, b"x" * 512))
    assert set(files) == {"package.json", "index.js"}
    assert files.hidden


def test_long_names_and_git_archive_headers_are_not_hidden_data():
    long = "package/" + "d" * 120 + "/" + "f" * 120 + ".js"
    pax = _entry(long, b"1", fmt=tarfile.PAX_FORMAT)
    gnu = _entry("package/" + "g" * 150 + ".js", b"2", fmt=tarfile.GNU_FORMAT)
    glob = tarfile.TarInfo.create_pax_global_header({"comment": "abc123"})
    files = read_tar_gz(_raw_tar(glob, pax, gnu, *CLEAN_ENTRIES))
    assert len(files) == 4
    assert files.hidden == [] and files.anomalies == []


def test_a_zero_bomb_hits_the_size_limit():
    import gzip

    bomb = gzip.compress(CLEAN_ENTRIES[0] + b"\0" * (4 * 1024 * 1024) + CLEAN_ENTRIES[1])
    with pytest.raises(ArchiveLimitError):
        read_tar_gz(bomb, max_total_size=1024 * 1024, max_files=10)


def test_many_gaps_after_a_big_file_stay_linear():
    import gzip
    import time

    # A tiny tgz: a 32 MB file of zeros, then 500 entries each behind a zero block.
    parts = [_entry("package/big.bin", b"\0" * (32 * 1024 * 1024))]
    for i in range(500):
        parts += [b"\0" * 512, _entry(f"package/f{i}.js", b"x")]
    tgz = gzip.compress(b"".join(parts) + b"\0" * 1024)
    start = time.perf_counter()
    files = read_tar_gz(tgz)
    elapsed = time.perf_counter() - start
    assert len(files) == 501 and len(files.hidden) == 500
    # Seeking back in the gzip stream at each gap used to inflate everything again (several
    # seconds here); reading forward only takes a small fraction of a second.
    assert elapsed < 1, elapsed


def test_identical_duplicate_entries_are_harmless():
    # pnpm packs the file named in `main` twice.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for _ in range(2):
            info = tarfile.TarInfo("package/index.js")
            info.size = 1
            tar.addfile(info, io.BytesIO(b"1"))
    files = read_tar_gz(buf.getvalue())
    assert files == {"index.js": b"1"} and files.anomalies == []
