#!/usr/bin/env python3
"""The FreshBench M1 corpus, fetched file by file and hash-checked.

CI jobs that decompile real binaries take them from FreshBench M1
(docs/BENCHMARK_FRESHBENCH.md, ADR 0019).

- The manifest comes from the FreshBench repository at a pinned commit. Its
  sha256 is checked against the one FreshBench publishes.
- Each file comes from the Hugging Face dataset at a pinned revision. Its size
  and sha256 are checked against the manifest.
- Files land under `<root>/m1/<path>`, the layout `freshbench sweep run
  <root>/m1` reads.
- Corpus binaries are never executed natively. `verify_coverage.py` runs
  sample functions in Fission's emulator (ADR 0021, roadmap item 5).

Move FRESHBENCH_COMMIT, REVISION and MANIFEST_SHA256 together: a new revision
is a new corpus.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import random
import re
import shutil
import threading
import time
from email.utils import parsedate_to_datetime
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, build_opener

FRESHBENCH_REPO = "fission-systems/freshbench"
# Also the scorer: CI builds `freshbench` from this commit.
FRESHBENCH_COMMIT = "31f3358c4d0de8a4c53162bc4546b4d8e0b63c78"
DATASET = "sjkim1127/freshbench-v2"
REVISION = "15b6f2c52c379cf9361f22edaa75886602e5e1ff"
# Uncompressed `corpus/m1/manifest.jsonl.gz`, as corpus/m1/README.md states.
MANIFEST_SHA256 = "d64f8af35369769b0fe0b49a3b15f7165bf800c2f1997d2f1e0eca7671318318"
REPO = Path(__file__).resolve().parents[2]
ATTEMPTS = 8
# Hugging Face meters `resolve` requests per client address in fixed 300 s
# windows (`RateLimit: "resolvers";r=<left>;t=<seconds to reset>`), and every
# anonymous GitHub-hosted runner shares that pool with the other shards.
MAX_WAIT = 330
# Stop issuing requests this close to the end of the window instead of
# spending the last of it and being refused.
LOW_WATER = 16


class DownloadError(SystemExit):
    """A file that could not be fetched. A SystemExit so a CI step ends with
    the message and no traceback."""


class _Gate:
    """A pause every download thread honours: a refusal for one request is a
    refusal for all of them, so they stop together instead of each retrying
    into the same wall."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._resume_at = 0.0

    def pause(self, seconds: float) -> None:
        with self._lock:
            self._resume_at = max(self._resume_at, time.monotonic() + seconds)

    def wait(self) -> None:
        with self._lock:
            delay = self._resume_at - time.monotonic()
        if delay > 0:
            time.sleep(delay)


_GATE = _Gate()


def _ratelimit(headers) -> tuple[int | None, int | None]:
    """(requests left, seconds until the window resets) from a `RateLimit`
    header, or Nones."""
    text = headers.get("RateLimit") or ""
    left = re.search(r"\br=(\d+)", text)
    reset = re.search(r"\bt=(\d+)", text)
    return (int(left.group(1)) if left else None, int(reset.group(1)) if reset else None)


def _refusal_wait(headers, attempt: int) -> float:
    """How long to stay away after a 429: what the server said (`Retry-After`,
    else the window's reset), else an exponential guess; never more than one
    window plus slack."""
    retry_after = (headers.get("Retry-After") or "").strip()
    _, reset = _ratelimit(headers)
    said = None
    if retry_after.isdigit():
        said = int(retry_after)
    elif retry_after:
        try:  # the HTTP-date form
            said = max(0, int(parsedate_to_datetime(retry_after).timestamp() - time.time()))
        except (TypeError, ValueError):
            said = None
    if said is None:
        said = reset if reset is not None else 15 * 2 ** attempt
    return min(MAX_WAIT, said + 1) + random.uniform(0, 5)


def _note_quota(headers) -> None:
    left, reset = _ratelimit(headers)
    if left is not None and reset is not None and left <= LOW_WATER:
        _GATE.pause(reset + 1 + random.uniform(0, 5))


class _Redirects(HTTPRedirectHandler):
    """`resolve` answers with a redirect; the quota is on that first answer
    and the follow-up carries no `RateLimit` header, so read it here."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _note_quota(headers)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = build_opener(_Redirects)


def _download(url: str, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".part")
    reason = ""
    for attempt in range(ATTEMPTS):
        _GATE.wait()
        try:
            with _OPENER.open(url, timeout=120) as response, open(partial, "wb") as out:
                _note_quota(response.headers)
                shutil.copyfileobj(response, out, 1 << 20)
            partial.replace(target)
            return
        except HTTPError as err:
            reason = f"HTTP {err.code} {err.reason}"
            if err.code == 429:
                _GATE.pause(_refusal_wait(err.headers, attempt))
            elif err.code not in (408, 425) and err.code < 500:
                partial.unlink(missing_ok=True)
                raise DownloadError(f"FreshBench download failed, not retried: {url}: {reason}")
            else:
                time.sleep(2 ** attempt)
        except OSError as err:
            reason = f"{type(err).__name__}: {err}"
            time.sleep(2 ** attempt)
    partial.unlink(missing_ok=True)
    raise DownloadError(f"FreshBench download failed after {ATTEMPTS} attempts: {url}: {reason}"
                        + (" (rate limited by Hugging Face; every shard on this runner address shares one quota)"
                           if reason.startswith("HTTP 429") else ""))


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            hasher.update(block)
    return hasher.hexdigest()


def manifest(root: Path) -> list[dict]:
    """Every manifest entry: path (relative to m1/), sha256, size, kind,
    project, arch, compiler, config."""
    cached = root / "manifest.jsonl.gz"
    if not cached.exists():
        _download(
            f"https://raw.githubusercontent.com/{FRESHBENCH_REPO}/{FRESHBENCH_COMMIT}/corpus/m1/manifest.jsonl.gz",
            cached,
        )
    raw = gzip.decompress(cached.read_bytes())
    if hashlib.sha256(raw).hexdigest() != MANIFEST_SHA256:
        cached.unlink()
        raise SystemExit("FreshBench M1 manifest hash differs from the pinned one")
    return [json.loads(line) for line in raw.decode().splitlines() if line.strip()]


def build_of(entry: dict) -> str:
    """`gcc-O2`, `i686-gcc-O0`, ...: the path's second component for
    binaries, stripped binaries and truth."""
    return entry["path"].split("/")[1]


def fetch(entry: dict, root: Path) -> Path:
    """The file for `entry` under `<root>/m1/`, downloaded once and checked."""
    target = root / "m1" / entry["path"]
    if not (target.exists() and target.stat().st_size == entry["size"] and digest(target) == entry["sha256"]):
        _download(
            f"https://huggingface.co/datasets/{DATASET}/resolve/{REVISION}/m1/{quote(entry['path'])}",
            target,
        )
        if target.stat().st_size != entry["size"] or digest(target) != entry["sha256"]:
            raise SystemExit(f"FreshBench file differs from the manifest: {entry['path']}")
    return target


def fetch_all(entries: list[dict], root: Path, workers: int = 8) -> list[Path]:
    """Fetch every entry. The first file that cannot be fetched ends the run:
    the files still queued are dropped, not downloaded to no purpose."""
    pool = ThreadPoolExecutor(workers)
    try:
        return list(pool.map(lambda entry: fetch(entry, root), entries))
    finally:
        pool.shutdown(wait=True, cancel_futures=True)


def stripped(entries: list[dict]) -> list[dict]:
    """The decompiler inputs."""
    return [entry for entry in entries if entry["kind"] == "stripped"]


def scoring_files(entries: list[dict], units: set[tuple[str, str]]) -> list[dict]:
    """Everything `freshbench sweep run` reads for the given (build, project)
    units: stripped and unstripped binaries, the targets, and the project's
    preprocessed sources for that architecture."""
    archs = {
        (entry["arch"], entry["project"])
        for entry in entries
        if entry["kind"] == "ground_truth" and (build_of(entry), entry["project"]) in units
    }
    chosen = []
    for entry in entries:
        kind = entry["kind"]
        if kind in ("stripped", "binary", "ground_truth"):
            if (build_of(entry), entry["project"]) in units:
                chosen.append(entry)
        elif kind == "source" and (entry["arch"], entry["project"]) in archs:
            chosen.append(entry)
    return chosen


def telemetry_free_env() -> dict[str, str]:
    """`freshbench sweep run` refuses to measure with error reporting on."""
    env = dict(os.environ)
    for name in ("FRESHBENCH_SENTRY", "FISSION_SENTRY", "SENTRY_DSN"):
        env.pop(name, None)
    return env
