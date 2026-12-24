"""Run SupLens on releases of the most downloaded npm packages and count what it flags.

These releases are presumed clean, so every ``suspicious`` or ``review`` is a false alarm until
someone shows otherwise. The package list comes from the ``npm-high-impact`` package.

    python benchmarks/false_alarms.py --top 1000 --out alarms.jsonl

The comparison with the source repository is off by default because it needs one GitHub
download per release; turn it on with ``--source``.
"""

from __future__ import annotations

import argparse
import re
import time
from collections import Counter
from functools import partial
from pathlib import Path

from common import cached_get, run_all

from suplens import npm
from suplens.check import check_release


def top_packages(count: int) -> list[str]:
    release = npm.get_release("npm-high-impact", "latest", fetch=cached_get)
    files = npm.download_files(release, fetch=cached_get)
    names = re.findall(r"^\s*'([^']+)',?$", files["lib/top-download.js"].decode(), re.M)
    return names[:count]


def releases(name: str, count: int) -> list[str]:
    """The latest release, then the stable ones published before it, newest first."""
    packument = npm.fetch_packument(name, fetch=cached_get)
    times = packument.get("time") or {}
    latest = (packument.get("dist-tags") or {}).get("latest")
    stable = [
        v
        for v in packument.get("versions") or {}
        if v in times and "-" not in v and v != latest and times[v] < times.get(latest, "")
    ]
    stable.sort(key=times.__getitem__, reverse=True)
    return ([latest] if latest else []) + stable[: count - 1]


def check(source: bool, count: int, name: str) -> dict:
    row: dict = {"package": name, "releases": []}
    try:
        versions = releases(name, count)
    except Exception as exc:  # noqa: BLE001
        return row | {"crash": f"{type(exc).__name__}: {exc}"[:300]}
    for version in versions:
        start = time.monotonic()
        try:
            result = check_release(name, version, fetch=cached_get, compare_source=source).to_dict()
        except Exception as exc:  # noqa: BLE001
            result = {"version": version, "crash": f"{type(exc).__name__}: {exc}"[:300]}
        result["seconds"] = round(time.monotonic() - start, 2)
        row["releases"].append(result)
    return row


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--top", type=int, default=1000)
    parser.add_argument("--releases", type=int, default=1, help="releases to check per package")
    parser.add_argument("--source", action="store_true", help="also compare with GitHub")
    parser.add_argument("--out", type=Path, default=Path("alarms.jsonl"))
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()

    rows = run_all(
        partial(check, args.source, args.releases), top_packages(args.top), args.out, args.jobs
    )
    done = [r for row in rows for r in row["releases"]]
    print(Counter(r.get("verdict", "crash") for r in done))
    print(Counter(f["rule"] for r in done for f in r.get("findings", ())).most_common())


if __name__ == "__main__":
    main()
