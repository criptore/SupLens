"""Shared helpers for the benchmark scripts: a disk-cached fetch and a small process pool."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from collections.abc import Callable, Iterable
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from suplens import http, rules

CACHE = Path(os.environ.get("SUPLENS_BENCH_CACHE", Path.home() / ".cache" / "suplens-bench"))


def cached_get(url: str) -> bytes:
    """``http.get`` with an on-disk cache, so reruns after a rule change are fast.

    Only use it for immutable URLs, or when a stale answer is fine."""
    path = CACHE / hashlib.sha256(url.encode()).hexdigest()
    if path.exists():
        return path.read_bytes()
    data = http.get(url)
    _write(path, data)
    return data


def cache_content_matches() -> None:
    """Remember rule hits per file content across processes and runs.

    Worms ship the same multi-megabyte payload in hundreds of packages. The key covers the
    source of rules.py, so editing a rule invalidates everything."""
    scan = rules.content_matches
    version = Path(rules.__file__).read_bytes()

    def cached(text: str) -> dict[str, dict[str, str]]:
        if len(text) < 200_000:
            return scan(text)
        key = hashlib.sha256(version + text.encode("utf-8", "replace")).hexdigest()
        path = CACHE / f"{key}.hits.json"
        if path.exists():
            return json.loads(path.read_text())
        hits = scan(text)
        _write(path, json.dumps(hits).encode())
        return hits

    rules.content_matches = cached


def _write(path: Path, data: bytes) -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}")
    tmp.write_bytes(data)
    tmp.replace(path)


def run_all(
    work: Callable[[object], dict], items: Iterable[object], out: Path, jobs: int
) -> list[dict]:
    """Run ``work`` over ``items`` in parallel and write one JSON object per line to ``out``."""
    rows = []
    with ProcessPoolExecutor(jobs, initializer=cache_content_matches) as pool, out.open("w") as fh:
        futures = [pool.submit(work, item) for item in items]
        for n, future in enumerate(as_completed(futures), 1):
            row = future.result()
            rows.append(row)
            fh.write(json.dumps(row) + "\n")
            if n % 100 == 0:
                print(f"{n}/{len(futures)}", file=sys.stderr)
    return rows
