"""Replay real npm account takeovers against SupLens, as they looked when they were published.

Samples come from https://github.com/DataDog/malicious-software-packages-dataset (Apache-2.0):
password-protected zips holding the unpacked files of each hijacked release, plus the registry
metadata captured at the time. THE SAMPLES ARE LIVE MALWARE. This script only reads them: it
unpacks each one to a fresh temporary directory, loads it in memory and deletes it.

    git clone --depth 1 https://github.com/DataDog/malicious-software-packages-dataset
    python benchmarks/replay_attacks.py malicious-software-packages-dataset --out replay.jsonl

What is real and what is rebuilt: file contents and registry metadata are the originals; the
tarball around them is rebuilt, because the dataset doesn't keep the original archive. Tarball
level checks (hidden entries, integrity) are therefore not exercised here. The previous release
is downloaded from npm, or taken from the dataset if it was malicious too and is gone from npm.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import subprocess
import tarfile
import tempfile
import time
from collections import Counter
from functools import partial
from pathlib import Path

from common import cached_get, run_all

from suplens import http, npm
from suplens.check import check_release

SAMPLES = Path("samples/npm/compromised_lib")


def load_sample(path: Path) -> tuple[bytes, dict]:
    """``(tarball, packument)`` of a sample zip."""
    with tempfile.TemporaryDirectory(prefix="suplens-sample-") as tmp:
        subprocess.run(
            ["unzip", "-q", "-o", "-P", "infected", str(path), "-d", tmp],
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
        )
        info = next(Path(tmp).rglob("package_info-*.json"))
        packument = json.loads(info.read_bytes())
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=1, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                for file in sorted(info.parent.rglob("*")):
                    if file == info or file.is_symlink() or not file.is_file():
                        continue
                    data = file.read_bytes()
                    member = tarfile.TarInfo(file.relative_to(info.parent).as_posix())
                    member.size = len(data)
                    tar.addfile(member, io.BytesIO(data))
    return buf.getvalue(), packument


def list_samples(dataset: Path) -> dict[tuple[str, str], Path]:
    samples = {}
    for path in sorted((dataset / SAMPLES).glob("*/*/*.zip")):
        folder, version = path.parts[-3], path.parts[-2]
        name = "@" + folder[1:].replace("@", "/", 1) if folder.startswith("@") else folder
        samples[name, version] = path
    return samples


def replay(samples: dict[tuple[str, str], Path], key: tuple[str, str]) -> dict:
    name, version = key
    row: dict = {"package": name, "version": version, "sample": samples[key].name}
    start = time.monotonic()
    try:
        tarball, packument = load_sample(samples[key])
        meta = packument["versions"][version]
        url = meta["dist"]["tarball"]
        digest = base64.b64encode(hashlib.sha512(tarball).digest()).decode()
        meta["dist"]["integrity"] = f"sha512-{digest}"  # of the rebuilt archive
        previous = npm.previous_version(packument, version)
        row["previous_is_malicious"] = (name, previous) in samples

        def fetch(wanted: str) -> bytes:
            if wanted == url:
                return tarball
            if wanted == npm.packument_url(name):
                return json.dumps(packument).encode()
            try:
                return cached_get(wanted)
            except http.HTTPError:
                if previous and (name, previous) in samples:
                    old_tarball, _ = load_sample(samples[name, previous])
                    old = packument["versions"][previous]["dist"]
                    if wanted == old["tarball"]:
                        return old_tarball
                raise

        if previous and (name, previous) in samples:
            old_tarball, _ = load_sample(samples[name, previous])
            digest = base64.b64encode(hashlib.sha512(old_tarball).digest()).decode()
            packument["versions"][previous]["dist"]["integrity"] = f"sha512-{digest}"
        result = check_release(name, version, fetch=fetch, compare_source=False)
        row.update(result.to_dict())
    except Exception as exc:  # noqa: BLE001 (one bad sample must not stop the run)
        row["crash"] = f"{type(exc).__name__}: {exc}"[:300]
    row["seconds"] = round(time.monotonic() - start, 2)
    return row


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("dataset", type=Path)
    parser.add_argument("--out", type=Path, default=Path("replay.jsonl"))
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--every", type=int, default=1, help="only replay one sample in N")
    parser.add_argument("--only", help="only replay this package")
    args = parser.parse_args()

    samples = list_samples(args.dataset)
    keys = [k for k in samples if args.only in (None, k[0])][:: args.every]
    rows = run_all(partial(replay, samples), keys, args.out, args.jobs)
    print(Counter(r.get("verdict", "crash") for r in rows))


if __name__ == "__main__":
    main()
