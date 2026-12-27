"""Unpack dependency source without running any of it.

pip only ever fetches wheels here: a wheel is a zip, while asking pip for an sdist runs its setup code.
When a release has no wheel, the sdist is downloaded directly, checked against PyPI's hash and unpacked
as a plain archive.
"""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath

MAX_BYTES = 300 * 1024 * 1024


def safe_extract(wheel: Path, dest: Path) -> None:
    dest = dest.resolve()
    total = 0
    with zipfile.ZipFile(wheel) as z:
        for info in z.infolist():
            if not info.filename.endswith(".py") and ".dist-info/" not in info.filename:
                continue
            target = (dest / info.filename).resolve()
            if not target.is_relative_to(dest):
                raise ValueError(f"unsafe path in wheel: {info.filename}")
            total += info.file_size
            if total > MAX_BYTES:
                raise ValueError("wheel too large")
            if not info.is_dir():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(z.read(info))


def _get(url: str) -> bytes:
    if not url.startswith(("https://pypi.org/", "https://files.pythonhosted.org/")):
        raise ValueError(f"refusing to fetch {url}")
    with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310
        return r.read(MAX_BYTES)


def download_sdist(name: str, version: str, slot: Path, get=_get) -> Path | None:
    try:
        meta = json.loads(get(f"https://pypi.org/pypi/{name}/{version}/json"))
        src = next(u for u in meta["urls"] if u["packagetype"] == "sdist" and u["filename"].endswith(".tar.gz"))
        data = get(src["url"])
    except (OSError, StopIteration, KeyError, ValueError):
        return None
    if hashlib.sha256(data).hexdigest() != src["digests"]["sha256"]:
        raise ValueError(f"hash mismatch for {src['filename']}")
    slot.mkdir(parents=True, exist_ok=True)
    out = slot / PurePosixPath(src["filename"]).name
    out.write_bytes(data)
    return out


def extract_sdist(archive: Path, dest: Path) -> None:
    """Copy .py files, dropping the release folder and a src/, lib/ or lib3/ prefix."""
    dest = dest.resolve()
    total = 0
    with tarfile.open(fileobj=io.BytesIO(archive.read_bytes()), mode="r:gz") as t:
        members = [m for m in t.getmembers() if m.isfile() and m.name.endswith(".py")]
        tops = {PurePosixPath(m.name).parts[1] for m in members if len(PurePosixPath(m.name).parts) > 2}
        prefix = next((p for p in ("src", "lib3", "lib") if p in tops), None)
        for m in members:
            parts = PurePosixPath(m.name).parts[1:]
            if prefix:
                if parts[0] != prefix:
                    continue
                parts = parts[1:]
            if not parts or parts[0] in ("setup.py", "tests", "test", "docs", "examples"):
                continue
            target = dest.joinpath(*parts).resolve()
            if not target.is_relative_to(dest):
                raise ValueError(f"unsafe path in sdist: {m.name}")
            total += m.size
            if total > MAX_BYTES:
                raise ValueError("sdist too large")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(t.extractfile(m).read())


def _download(name: str, version: str, cache: Path) -> Path | None:
    slot = cache / f"{name}-{version}"
    if hit := [*slot.glob("*.whl"), *slot.glob("*.tar.gz")]:
        return hit[0]
    base = [sys.executable, "-m", "pip", "download", "-q", "--no-deps", "--disable-pip-version-check",
            "--only-binary", ":all:", "-d", str(slot)]
    for extra in ([], ["--python-version", "3.8"]):
        subprocess.run([*base, *extra, f"{name}=={version}"], capture_output=True, timeout=180)
        if hit := list(slot.glob("*.whl")):
            return hit[0]
    return download_sdist(name, version, slot)


def fetch(deps, cache: Path, site: Path) -> list[str]:
    """Download each pin and unpack its Python files into site. Returns the names with no usable source.

    A name pinned to two versions in different files is unpacked once, from the first file.
    """
    cache.mkdir(parents=True, exist_ok=True)
    site.mkdir(parents=True, exist_ok=True)
    first = {d.name: d.version for d in reversed(deps)}
    with ThreadPoolExecutor(8) as pool:
        files = dict(zip(first, pool.map(lambda nv: _download(*nv, cache), first.items()), strict=True))
    for f in files.values():
        if f:
            (safe_extract if f.suffix == ".whl" else extract_sdist)(f, site)
    return sorted(n for n, f in files.items() if f is None)
